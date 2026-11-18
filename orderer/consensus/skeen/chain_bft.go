// chain_bft.go — Skeen-BFT: replicação intra-shard via protocolo BFT (Algoritmo 3)
//
// Implementa o comprometimento BFT intra-shard descrito na Seção 3.2 do paper
// "Conflict-free atomic cross-chain transactions". O protocolo Skeen cross-shard
// (chain.go) roda exclusivamente no coordenador (ID=1). Blocos comprometidos
// são replicados para as demais réplicas via protocolo de 2 rodadas:
//
//   Fase 1 (análoga a FINAL_LOCAL A-broadcast do Alg. 3):
//     Coordenador → PROPOSE(bloco) → demais réplicas
//     Réplicas    → ACCEPT          → coordenador
//     (quorum: 2f+1 accepts; para n=4, f=1 → precisa de 3 accepts)
//
//   Fase 2 (análoga a DELIVER_LOCAL R-broadcast do Alg. 3):
//     Coordenador → COMMIT(bloco)  → demais réplicas
//     Todas       → entregam bloco ao ledger
//
// Esta implementação cobre as duas rodadas intra-shard do Algoritmo 3 que
// diferenciam o Skeen-BFT do Skeen-CFT em termos de overhead de comunicação.
// A fase START_LOCAL (primeira A-broadcast do Alg. 3) é implementada de forma
// simplificada: o coordenador atribui o timestamp local diretamente (válido
// em ausência de falhas Byzantinas, conforme common case do Alg. 3).
//
// Variáveis de ambiente:
//   SKEEN_BFT_ID    — ID desta réplica (1 = coordenador, 2, 3, 4)
//   SKEEN_BFT_PEERS — endereços TCP BFT de TODAS as réplicas, em ordem de ID
//                     ex: "127.0.0.1:37050,127.0.0.1:37051,127.0.0.1:37052,127.0.0.1:37053"
//   Porta BFT de cada réplica: ORDERER_GENERAL_LISTENPORT + 30000
//
//   SKEEN_BFT_BATCH_SIZE       — máx. de transações por rodada PROPOSE/ACCEPT/
//                                COMMIT (padrão 50). Antes desta otimização,
//                                cada transação pagava sua própria rodada BFT
//                                completa (1 assinatura ECDSA + 1 fsync de WAL
//                                POR MENSAGEM POR DESTINATÁRIO); o SmartBFT
//                                nativo do Fabric amortiza isso agrupando
//                                centenas de requisições por proposta
//                                (RequestBatchMaxCount/RequestBatchMaxInterval).
//                                Este parâmetro replica essa ideia no lado
//                                intra-shard do Skeen-BFT.
//   SKEEN_BFT_BATCH_TIMEOUT_MS — tempo máx. em ms aguardando o lote encher
//                                antes de disparar incompleto (padrão 10).

package skeen

import (
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/vmihailenco/msgpack/v5"
	googleproto "google.golang.org/protobuf/proto"
)

// =============================================================================
// ESTADO BFT
// =============================================================================

// bftState agrupa todo o estado BFT da réplica. É nil quando BFT está desativado.
type bftState struct {
	myID  uint64   // ID desta réplica (1-based; 1 = coordenador)
	peers []string // endereços TCP BFT de todas as réplicas (índice = ID-1)
	f     int      // tolerância a falhas: f = (n-1)/3

	msgC    chan bftNetMsg // mensagens BFT recebidas da rede
	pendMu  sync.Mutex
	pending map[uint64]*bftPend // propostas aguardando quorum de accepts, por seqID (lote)

	// Batching intra-shard (coordenador): acumula deliveryItems entre rodadas
	// PROPOSE/ACCEPT/COMMIT em vez de pagar uma rodada BFT completa por
	// transação — ver SKEEN_BFT_BATCH_SIZE/SKEEN_BFT_BATCH_TIMEOUT_MS.
	batchMu      sync.Mutex
	batchItems   []deliveryItem
	batchEnvBs   [][]byte
	batchTimer   *time.Timer
	batchSize    int
	batchTimeout time.Duration
}

// bftPend rastreia um PROPOSE (contendo um LOTE de transações) aguardando
// quorum de ACCEPTs.
type bftPend struct {
	mu      sync.Mutex
	seqID   uint64
	accepts map[uint64]bool // IDs das réplicas que enviaram ACCEPT (inclui self)
	done    bool            // true após quorum atingido (evita duplo commit)
	items   []deliveryItem  // lote de blocos a entregar
	envBs   [][]byte        // envelopes serializados (para o COMMIT), mesma ordem de items
}

// bftNetMsg é o envelope de transporte para mensagens BFT intra-shard.
// MsgType: "PROPOSE" | "ACCEPT" | "COMMIT". PROPOSE/COMMIT carregam um LOTE
// de transações (TxIDs/EnvBs); ACCEPT só precisa do SeqID do lote.
type bftNetMsg struct {
	MsgType string   `msgpack:"t"`
	SeqID   uint64   `msgpack:"q"`
	TxIDs   []string `msgpack:"i,omitempty"`
	EnvBs   [][]byte `msgpack:"e,omitempty"` // presente em PROPOSE e COMMIT
	FromID  uint64   `msgpack:"f"`           // ID do remetente (usado em ACCEPT)

	// Dest/TS: usados apenas pelas mensagens de coordenação de grupo do
	// coordenador dinâmico (GSYNC/GACK/GDONE — ver chain_cft_coord.go, modo
	// BFT). Reaproveitam o mesmo tipo/transporte/assinatura de PROPOSE/
	// ACCEPT/COMMIT em vez de duplicar a infraestrutura de crypto.
	Dest []string  `msgpack:"d,omitempty"`
	TS   Timestamp `msgpack:"ts,omitempty"`
	// Clocks/WM: relógio por tx e marca d'água do relógio (ver groupMsg).
	Clocks []uint64 `msgpack:"cs,omitempty"`
	WM     uint64   `msgpack:"wm,omitempty"`
}

// bftSeqCounter é o contador global de sequência de propostas (lotes).
var bftSeqCounter atomic.Uint64

// =============================================================================
// INICIALIZAÇÃO
// =============================================================================

// newBFTState lê variáveis de ambiente e cria o estado BFT.
// Retorna nil se SKEEN_BFT_ID não estiver definido ou se CFT também estiver ativo.
func newBFTState() *bftState {
	// BFT e CFT são mutuamente exclusivos
	if os.Getenv("SKEEN_CFT_RAFT_ID") != "" {
		return nil
	}
	idStr := os.Getenv("SKEEN_BFT_ID")
	if idStr == "" {
		return nil
	}
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil || id == 0 {
		return nil
	}
	peersEnv := os.Getenv("SKEEN_BFT_PEERS")
	if peersEnv == "" {
		return nil
	}
	peers := strings.Split(peersEnv, ",")
	for i := range peers {
		peers[i] = strings.TrimSpace(peers[i])
	}
	n := len(peers)
	if n < 1 {
		return nil
	}
	return &bftState{
		myID:         id,
		peers:        peers,
		f:            (n - 1) / 3,
		msgC:         make(chan bftNetMsg, 8192),
		pending:      make(map[uint64]*bftPend),
		batchSize:    envIntParam("SKEEN_BFT_BATCH_SIZE", 50),
		batchTimeout: time.Duration(envIntParam("SKEEN_BFT_BATCH_TIMEOUT_MS", 10)) * time.Millisecond,
	}
}

func (s *bftState) isCoordinator() bool { return s.myID == 1 }
func (s *bftState) quorum() int         { return 2*s.f + 1 } // 2f+1 para BFT

// =============================================================================
// PONTO DE INTEGRAÇÃO COM chain.go
// =============================================================================

// replicatedDeliver roteia a entrega pelo mecanismo de replicação ativo:
// SmartBFT real > BFT simplificado > CFT. Chamada por tryDeliver em chain.go.
func (c *chain) replicatedDeliver(item deliveryItem) {
	if c.innerChain != nil {
		c.innerDeliver(item)
	} else if c.bft != nil {
		c.bftDeliver(item)
	} else {
		c.cftDeliver(item)
	}
}

// innerDeliver submete o envelope já ordenado pelo Skeen (cross-shard) ao
// motor SmartBFT/etcdraft real do Fabric, que faz sua própria replicação
// intra-shard (certificados de quorum/maioria, view-change/eleição) e
// escreve o bloco sozinho via o mesmo ConsenterSupport do canal —
// chain.go's doDeliverToFabric não é chamado para esses itens (deliveryCh
// nunca recebe nada neste modo).
//
// Por isso o decremento de c.inFlight (Seção "Controle de Admissão" em
// chain.go), que em doDeliverToFabric marca o ponto de commit real, precisa
// ser feito aqui: é aqui que a responsabilidade da transação passa do
// controle de admissão do Skeen para o do motor real (que tem seu próprio
// RequestPoolSize). Sem isso, c.inFlight nunca decrementa neste modo — toda
// submissão aceita fica "em voo" para sempre do ponto de vista do Skeen, o
// pool de admissão enche de forma permanente (skeenRequestPoolSize, Order())
// assim que a soma de submissões aceitas ao longo da vida do processo
// atinge o limite, e todo Broadcast() subsequente é rejeitado com
// SERVICE_UNAVAILABLE — mesmo que o motor real continue comprometendo
// blocos normalmente. Esse bug ficava mascarado em baterias que reiniciam o
// processo orderer entre medições (o contador reseta a cada bootstrap), mas
// é fatal em qualquer medição de longa duração ou com múltiplos pontos sobre
// o mesmo processo (ex.: sweep de fração cross-shard).
func (c *chain) innerDeliver(item deliveryItem) {
	c.inFlight.Add(-1)
	if item.env == nil {
		fabLogger.Warnf("[SKEEN-BFT-REAL] innerDeliver(%s): env nil", item.txID)
		return
	}
	if err := c.innerChain.Order(item.env, 0); err != nil {
		fabLogger.Warnf("[SKEEN-BFT-REAL] innerChain.Order(%s): %v", item.txID, err)
	}
}

// bftDeliver: ponto de entrada para replicação BFT.
// Coordenador enfileira o item no lote em construção (ver bftEnqueueBatch);
// followers não propõem — recebem blocos via mensagem COMMIT.
func (c *chain) bftDeliver(item deliveryItem) {
	if !c.bft.isCoordinator() {
		return
	}
	var envB []byte
	if item.env != nil {
		var err error
		if envB, err = googleproto.Marshal(item.env); err != nil {
			fabLogger.Warnf("[BFT] bftDeliver marshal: %v", err)
			return
		}
	}
	c.bftEnqueueBatch(item, envB)
}

// bftEnqueueBatch acumula um item no lote em construção. Dispara a rodada
// PROPOSE/ACCEPT/COMMIT imediatamente ao atingir SKEEN_BFT_BATCH_SIZE, ou
// após SKEEN_BFT_BATCH_TIMEOUT_MS se o lote ficar incompleto (mesma ideia do
// batching cross-shard em chain.go, aplicada à replicação intra-shard: uma
// rodada BFT completa — 1 assinatura + 1 fsync de WAL por broadcast — passa a
// amortizar até batchSize transações em vez de custar 1 rodada por tx).
func (c *chain) bftEnqueueBatch(item deliveryItem, envB []byte) {
	c.bft.batchMu.Lock()
	c.bft.batchItems = append(c.bft.batchItems, item)
	c.bft.batchEnvBs = append(c.bft.batchEnvBs, envB)

	if len(c.bft.batchItems) >= c.bft.batchSize {
		items, envBs := c.bft.batchItems, c.bft.batchEnvBs
		c.bft.batchItems, c.bft.batchEnvBs = nil, nil
		if c.bft.batchTimer != nil {
			c.bft.batchTimer.Stop()
			c.bft.batchTimer = nil
		}
		c.bft.batchMu.Unlock()
		c.bftFlushBatch(items, envBs)
		return
	}

	if c.bft.batchTimer == nil {
		c.bft.batchTimer = time.AfterFunc(c.bft.batchTimeout, func() {
			c.bft.batchMu.Lock()
			items, envBs := c.bft.batchItems, c.bft.batchEnvBs
			c.bft.batchItems, c.bft.batchEnvBs = nil, nil
			c.bft.batchTimer = nil
			c.bft.batchMu.Unlock()
			if len(items) > 0 {
				c.bftFlushBatch(items, envBs)
			}
		})
	}
	c.bft.batchMu.Unlock()
}

// bftFlushBatch abre uma rodada PROPOSE/ACCEPT/COMMIT para o lote acumulado.
func (c *chain) bftFlushBatch(items []deliveryItem, envBs [][]byte) {
	txIDs := make([]string, len(items))
	for i, it := range items {
		txIDs[i] = it.txID
	}

	seq := bftSeqCounter.Add(1)
	pend := &bftPend{
		seqID:   seq,
		accepts: map[uint64]bool{c.bft.myID: true}, // self-accept do coordenador
		items:   items,
		envBs:   envBs,
	}

	c.bft.pendMu.Lock()
	c.bft.pending[seq] = pend
	c.bft.pendMu.Unlock()

	// Broadcast PROPOSE a todas as réplicas (exceto self)
	prop := bftNetMsg{MsgType: "PROPOSE", SeqID: seq, TxIDs: txIDs, EnvBs: envBs}
	c.bftBroadcast(prop)

	// Verifica quorum imediato: pode ocorrer se n=1 (f=0, quorum=1)
	pend.mu.Lock()
	if len(pend.accepts) >= c.bft.quorum() && !pend.done {
		pend.done = true
		pend.mu.Unlock()
		c.bftCommit(pend)
	} else {
		pend.mu.Unlock()
	}
}

// bftCommit envia COMMIT a todas as réplicas e entrega o lote localmente.
// Chamado somente pelo coordenador após quorum de ACCEPTs.
func (c *chain) bftCommit(pend *bftPend) {
	txIDs := make([]string, len(pend.items))
	for i, it := range pend.items {
		txIDs[i] = it.txID
	}
	commit := bftNetMsg{
		MsgType: "COMMIT",
		SeqID:   pend.seqID,
		TxIDs:   txIDs,
		EnvBs:   pend.envBs,
	}
	c.bftBroadcast(commit)

	// Entrega local no coordenador (réplicas entregam ao receber COMMIT)
	for _, item := range pend.items {
		c.deliveryCh <- item
	}
}

// =============================================================================
// LOOP DE PROCESSAMENTO BFT
// =============================================================================

// startBFT inicia o transporte TCP BFT e o loop de processamento de mensagens.
func (c *chain) startBFT() {
	go c.startBFTTransport()
	go c.runBFTLoop()
	role := "follower"
	if c.bft.isCoordinator() {
		role = "coordenador"
	}
	fabLogger.Infof("🟢 [SKEEN-BFT] Partição %s iniciada (%s ID=%d/%d f=%d quorum=%d)",
		c.channelID, role, c.bft.myID, len(c.bft.peers), c.bft.f, c.bft.quorum())
}

// runBFTLoop processa mensagens BFT recebidas da rede.
func (c *chain) runBFTLoop() {
	for {
		select {
		case msg := <-c.bft.msgC:
			c.handleBFTMsg(msg)
		case <-c.haltCh:
			return
		}
	}
}

// handleBFTMsg despacha a mensagem BFT para o handler correto.
func (c *chain) handleBFTMsg(msg bftNetMsg) {
	switch msg.MsgType {

	case "PROPOSE":
		// Réplica recebe PROPOSE (lote) do coordenador → responde com ACCEPT
		// referenciando o SeqID do lote (não precisa reenviar os TxIDs).
		// Análogo a: réplica recebe FINAL_LOCAL e envia ACK_LOCAL (Alg. 3, linhas 19-24).
		acc := bftNetMsg{
			MsgType: "ACCEPT",
			SeqID:   msg.SeqID,
			FromID:  c.bft.myID,
		}
		// ACCEPT vai apenas ao coordenador (peers[0] = ID 1)
		coordAddr := c.bft.peers[0]
		go func() {
			for k := 0; k < 5; k++ {
				if err := sendBFTMsg(coordAddr, acc); err == nil {
					return
				}
				time.Sleep(20 * time.Millisecond)
			}
		}()

	case "ACCEPT":
		// Coordenador recebe ACCEPT de uma réplica → conta quorum do lote (seqID).
		// Análogo a: coordenador coleta ACK_LOCAL (Alg. 3, linhas 25-27).
		if !c.bft.isCoordinator() {
			return
		}
		c.bft.pendMu.Lock()
		pend, ok := c.bft.pending[msg.SeqID]
		c.bft.pendMu.Unlock()
		if !ok {
			return
		}

		pend.mu.Lock()
		pend.accepts[msg.FromID] = true
		fire := len(pend.accepts) >= c.bft.quorum() && !pend.done
		if fire {
			pend.done = true
		}
		pend.mu.Unlock()

		if fire {
			c.bft.pendMu.Lock()
			delete(c.bft.pending, msg.SeqID)
			c.bft.pendMu.Unlock()
			c.bftCommit(pend)
		}

	case "COMMIT":
		// Réplica recebe COMMIT (lote) do coordenador → entrega cada bloco ao
		// ledger, na ordem do lote. Análogo a: réplica recebe DELIVER_LOCAL
		// (Alg. 3, linhas 31-33), aplicado a todo o lote de uma vez.
		if c.bft.isCoordinator() {
			return // coordenador já entregou em bftCommit
		}
		for i, txID := range msg.TxIDs {
			var env *common.Envelope
			if i < len(msg.EnvBs) && len(msg.EnvBs[i]) > 0 {
				env = &common.Envelope{}
				if err := googleproto.Unmarshal(msg.EnvBs[i], env); err != nil {
					fabLogger.Warnf("[BFT] COMMIT unmarshal txID=%s: %v", txID, err)
					continue
				}
			}
			c.deliveryCh <- deliveryItem{txID: txID, env: env}
		}
	}
}

// =============================================================================
// TRANSPORTE TCP BFT
// =============================================================================

// ── Autenticação de mensagens (HMAC-SHA256) ──────────────────────────────────
// Habilitada quando SKEEN_BFT_HMAC_KEY está definida. Cada mensagem BFT leva
// um MAC de 32 bytes sobre o payload msgpack; o receptor verifica e descarta
// mensagens inválidas. Modelo de canais autenticados do PBFT com chave
// simétrica compartilhada — cobre o custo criptográfico por mensagem
// (1 HMAC no envio + 1 na recepção). Nota: para tolerância bizantina plena
// seriam necessárias chaves par-a-par ou assinaturas; o custo por mensagem
// medido é equivalente.

var (
	bftHMACOnce sync.Once
	bftHMACKeyB []byte
)

func bftHMACKey() []byte {
	bftHMACOnce.Do(func() {
		if k := os.Getenv("SKEEN_BFT_HMAC_KEY"); k != "" {
			bftHMACKeyB = []byte(k)
		}
	})
	return bftHMACKeyB
}

const bftMACSize = sha256.Size

// ── Modo REAL (SKEEN_BFT_REAL=1) ─────────────────────────────────────────────
// Paga a pilha de um BFT de produção (paridade de custo com o SmartBFT):
//   1. assinatura ECDSA P-256 em cada mensagem de consenso (assina no envio,
//      verifica na recepção) — substitui o HMAC;
//   2. WAL em disco com fsync antes de cada envio de mensagem de consenso;
//   3. TLS nas conexões persistentes entre réplicas.
// Chave/certificado reaproveitados de ORDERER_GENERAL_TLS_* (nas baterias,
// todas as réplicas de um shard usam o mesmo par — a identidade fica moot,
// mas o CUSTO criptográfico por mensagem é idêntico ao de chaves distintas).

var (
	bftRealOnce sync.Once
	bftRealOn   bool
	bftSignKey  *ecdsa.PrivateKey
	bftVerifyPK *ecdsa.PublicKey
	bftWALMu    sync.Mutex
	bftWALF     *os.File
)

func bftReal() bool {
	bftRealOnce.Do(func() {
		if os.Getenv("SKEEN_BFT_REAL") != "1" {
			return
		}
		keyPEM, err := os.ReadFile(os.Getenv("ORDERER_GENERAL_TLS_PRIVATEKEY"))
		if err != nil {
			fabLogger.Warnf("[BFT real] chave: %v", err)
			return
		}
		blk, _ := pem.Decode(keyPEM)
		var key any
		if key, err = x509.ParsePKCS8PrivateKey(blk.Bytes); err != nil {
			if key, err = x509.ParseECPrivateKey(blk.Bytes); err != nil {
				fabLogger.Warnf("[BFT real] parse chave: %v", err)
				return
			}
		}
		ec, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			fabLogger.Warnf("[BFT real] chave não é ECDSA")
			return
		}
		bftSignKey = ec
		bftVerifyPK = &ec.PublicKey

		walDir := os.Getenv("ORDERER_FILELEDGER_LOCATION")
		if walDir == "" {
			walDir = os.TempDir()
		}
		os.MkdirAll(walDir, 0o750) //nolint:errcheck
		f, err := os.OpenFile(filepath.Join(walDir, "skeen_bft.wal"),
			os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			fabLogger.Warnf("[BFT real] WAL: %v", err)
			return
		}
		bftWALF = f
		bftRealOn = true
		fabLogger.Infof("[BFT real] ECDSA por mensagem + WAL fsync + TLS de cluster ativos")
	})
	return bftRealOn
}

// bftWALWrite persiste uma mensagem de consenso com fsync antes do envio.
func bftWALWrite(data []byte) {
	if bftWALF == nil {
		return
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
	bftWALMu.Lock()
	bftWALF.Write(hdr[:]) //nolint:errcheck
	bftWALF.Write(data)   //nolint:errcheck
	bftWALF.Sync()        //nolint:errcheck
	bftWALMu.Unlock()
}

// bftPoolConn é uma conexão TCP reutilizável para mensagens BFT.
type bftPoolConn struct {
	mu  sync.Mutex
	raw net.Conn
}

var bftConnPool sync.Map // addr(string) → *bftPoolConn

// prepareBFTPayload serializa, assina (ou aplica HMAC) e grava no WAL (modo
// real) uma mensagem BFT UMA ÚNICA VEZ, retornando os bytes prontos para
// escrita em qualquer conexão TCP. Antes desta otimização, sendBFTMsg fazia
// esse trabalho (marshal + fsync de WAL + assinatura ECDSA) uma vez POR
// DESTINATÁRIO dentro de bftBroadcast — ou seja, um PROPOSE/COMMIT para 3
// followers pagava 3 fsyncs e 3 assinaturas do mesmo conteúdo. Como o
// conteúdo assinado é idêntico para todos os destinatários (broadcast), o
// custo de preparo agora é pago uma vez e os mesmos bytes são reenviados a
// cada peer — reduz fsync/assinatura por rodada BFT de (n-1)x para 1x.
func prepareBFTPayload(msg bftNetMsg) ([]byte, error) {
	data, err := msgpack.Marshal(msg)
	if err != nil {
		return nil, err
	}
	if bftReal() {
		// Modo real: WAL fsync antes do envio + assinatura ECDSA da mensagem.
		bftWALWrite(data)
		h := sha256.Sum256(data)
		sig, err := ecdsa.SignASN1(rand.Reader, bftSignKey, h[:])
		if err != nil {
			return nil, err
		}
		data = append(data, sig...)
		data = append(data, byte(len(sig))) // último byte = tamanho da assinatura
	} else if key := bftHMACKey(); key != nil {
		mac := hmac.New(sha256.New, key)
		mac.Write(data)
		data = mac.Sum(data) // payload ∥ MAC(32B)
	}
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(data)))
	return append(hdr, data...), nil
}

// sendPreparedBFTMsg envia um payload já preparado (ver prepareBFTPayload)
// via TCP com connection pooling. Se SKEEN_SIMULATE_RTT_MS estiver definido,
// dorme RTT/2 ms antes de enviar para simular latência de rede.
func sendPreparedBFTMsg(addr string, payload []byte) error {
	if rttStr := os.Getenv("SKEEN_SIMULATE_RTT_MS"); rttStr != "" {
		if rtt, err := strconv.ParseFloat(rttStr, 64); err == nil && rtt > 0 {
			time.Sleep(time.Duration(rtt / 2 * float64(time.Millisecond)))
		}
	}

	if v, ok := bftConnPool.Load(addr); ok {
		pc := v.(*bftPoolConn)
		pc.mu.Lock()
		_, err := pc.raw.Write(payload)
		pc.mu.Unlock()
		if err == nil {
			return nil
		}
		pc.raw.Close()
		bftConnPool.Delete(addr)
	}

	var conn net.Conn
	var err error
	if bftReal() {
		_, clientCfg, errTLS := cftClusterTLSConfigs()
		if errTLS != nil {
			return errTLS
		}
		conn, err = tls.DialWithDialer(skeenDialer(2*time.Second), "tcp", addr, clientCfg)
	} else {
		conn, err = skeenDialer(500*time.Millisecond).Dial("tcp", addr)
	}
	if err != nil {
		return err
	}
	pc := &bftPoolConn{raw: conn}
	bftConnPool.Store(addr, pc)
	pc.mu.Lock()
	_, err = conn.Write(payload)
	pc.mu.Unlock()
	return err
}

// sendBFTMsg prepara e envia uma mensagem a um único destinatário (usado
// para ACCEPT, que só vai ao coordenador — sem redundância de broadcast).
func sendBFTMsg(addr string, msg bftNetMsg) error {
	payload, err := prepareBFTPayload(msg)
	if err != nil {
		return err
	}
	return sendPreparedBFTMsg(addr, payload)
}

// bftBroadcast envia msg a todas as réplicas exceto self. Prepara (marshal +
// WAL fsync + assinatura) UMA VEZ e reenvia os mesmos bytes a cada peer.
//
// O preparo roda em goroutine própria — NÃO bloqueia o chamador (bftFlushBatch/
// bftCommit, chamados a partir de replicateLoop, o único consumidor serial de
// c.replicateCh). Isso espelha de propósito o mesmo desenho do walWriter em
// chain_cft.go: lá o comentário explica que serializar "persistir-antes-de-
// enviar" no caminho crítico é o que derrubava o throughput do CFT antes do
// fsync assíncrono em goroutine própria (group commit). O código BFT
// ORIGINAL (antes do batching) já tinha essa propriedade por acidente — o
// fsync+assinatura aconteciam dentro do `go func` por peer em bftBroadcast.
// Uma primeira versão deste fix moveu o preparo para FORA do laço de peers
// para prepará-lo uma única vez (matando a redundância de 3 fsyncs/assinaturas
// por rodada), mas isso o tornou síncrono, bloqueando replicateLoop até o
// fsync+assinatura terminar — uma regressão real em relação ao design
// original. Aqui o preparo continua sendo feito 1 vez só (mantém o ganho),
// mas despachado em goroutine, preservando a assincronia do caminho crítico.
func (c *chain) bftBroadcast(msg bftNetMsg) {
	go func() {
		payload, err := prepareBFTPayload(msg)
		if err != nil {
			fabLogger.Warnf("[BFT] bftBroadcast prepare: %v", err)
			return
		}
		for i, addr := range c.bft.peers {
			if uint64(i+1) == c.bft.myID {
				continue
			}
			go func(a string) {
				for k := 0; k < 5; k++ {
					if err := sendPreparedBFTMsg(a, payload); err == nil {
						return
					}
					time.Sleep(20 * time.Millisecond)
				}
			}(addr)
		}
	}()
}

// startBFTTransport abre o servidor TCP para mensagens BFT intra-shard.
// Porta = ORDERER_GENERAL_LISTENPORT + 30000
func (c *chain) startBFTTransport() {
	fabricPortStr := os.Getenv("ORDERER_GENERAL_LISTENPORT")
	fabricPort, _ := strconv.Atoi(fabricPortStr)
	if fabricPort == 0 {
		fabricPort = 7050
	}
	bftPort := fabricPort + 30000
	var ln net.Listener
	var err error
	if bftReal() {
		serverCfg, _, errTLS := cftClusterTLSConfigs()
		if errTLS != nil {
			fabLogger.Warnf("[BFT real] TLS server config: %v", errTLS)
			return
		}
		ln, err = tls.Listen("tcp", fmt.Sprintf(":%d", bftPort), serverCfg)
	} else {
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", bftPort))
	}
	if err != nil {
		fabLogger.Warnf("[BFT] falha ao ouvir porta %d: %v", bftPort, err)
		return
	}
	fabLogger.Infof("[BFT] transport porta %d (réplica %d/%d)",
		bftPort, c.bft.myID, len(c.bft.peers))
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-c.haltCh:
				ln.Close()
				return
			default:
				continue
			}
		}
		go c.handleBFTConn(conn)
	}
}

// readFramedMsg lê um frame [4 bytes tamanho][payload] de uma conexão TCP,
// com deadline por leitura. Compartilhado entre o transporte PROPOSE/ACCEPT/
// COMMIT (handleBFTConn) e o de coordenação de grupo (chain_cft_coord.go).
func readFramedMsg(conn net.Conn, deadline time.Duration) ([]byte, error) {
	hdr := make([]byte, 4)
	conn.SetDeadline(time.Now().Add(deadline)) //nolint:errcheck
	if _, err := io.ReadFull(conn, hdr); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(hdr)
	if size == 0 || size > 16*1024*1024 {
		return nil, fmt.Errorf("skeen: frame size inválido (%d)", size)
	}
	data := make([]byte, size)
	if _, err := io.ReadFull(conn, data); err != nil {
		return nil, err
	}
	return data, nil
}

// verifyAndUnwrapBFTMsg valida a assinatura ECDSA (modo SKEEN_BFT_REAL=1) ou
// o MAC HMAC (SKEEN_BFT_HMAC_KEY) de um payload recebido, retornando o corpo
// sem o selo criptográfico. Sem nenhum dos dois configurados, retorna o
// payload como veio (mesmo comportamento — opt-in — de sempre). Compartilhado
// entre handleBFTConn e o transporte de coordenação de grupo (modo BFT).
func verifyAndUnwrapBFTMsg(data []byte) ([]byte, bool) {
	if bftReal() {
		if len(data) < 2 {
			return nil, false
		}
		sigLen := int(data[len(data)-1])
		if len(data) < sigLen+1 {
			return nil, false
		}
		body := data[:len(data)-1-sigLen]
		sig := data[len(data)-1-sigLen : len(data)-1]
		h := sha256.Sum256(body)
		if !ecdsa.VerifyASN1(bftVerifyPK, h[:], sig) {
			return nil, false
		}
		return body, true
	}
	if key := bftHMACKey(); key != nil {
		if len(data) <= bftMACSize {
			return nil, false
		}
		body, gotMAC := data[:len(data)-bftMACSize], data[len(data)-bftMACSize:]
		mac := hmac.New(sha256.New, key)
		mac.Write(body)
		if !hmac.Equal(gotMAC, mac.Sum(nil)) {
			return nil, false
		}
		return body, true
	}
	return data, true
}

// handleBFTConn lê mensagens BFT de uma conexão TCP e as enfileira para processamento.
func (c *chain) handleBFTConn(conn net.Conn) {
	defer conn.Close()
	for {
		data, err := readFramedMsg(conn, 30*time.Second)
		if err != nil {
			return
		}
		body, ok := verifyAndUnwrapBFTMsg(data)
		if !ok {
			return // assinatura/MAC inválido: encerra a conexão
		}
		var msg bftNetMsg
		if err := msgpack.Unmarshal(body, &msg); err != nil {
			return
		}
		select {
		case c.bft.msgC <- msg:
		case <-c.haltCh:
			return
		}
	}
}
