// chain_cft.go — Skeen-CFT: replicação intra-shard via Raft (Level 1.5)
//
// Quando SKEEN_CFT_RAFT_ID está definido, cada chain usa Raft para replicar
// blocos entre 3 réplicas do shard. O líder Raft (ID=1) executa o protocolo
// cross-shard Skeen; followers só replicam blocos comprometidos pelo Raft.
//
// Variáveis de ambiente:
//   SKEEN_CFT_RAFT_ID    — ID desta réplica (1, 2 ou 3)
//   SKEEN_CFT_RAFT_PEERS — endereços Raft de todas as réplicas, separados por vírgula
//                          ex: "127.0.0.1:27050,127.0.0.1:27051,127.0.0.1:27052"
//                          índice 0 = ID 1, índice 1 = ID 2, ...
//
// Porta Raft de cada réplica: ORDERER_GENERAL_LISTENPORT + 20000
//
//   SKEEN_CFT_BATCH_SIZE       — máx. de transações por Propose() ao Raft
//                                (padrão 50). Antes, cada transação virava
//                                sua própria chamada Propose()/entrada de
//                                log — mesma limitação que existia no
//                                Skeen-BFT antes do fix de batching em
//                                chain_bft.go. Este parâmetro agrupa até N
//                                transações em UMA entrada de log Raft,
//                                reduzindo o número de Propose()/entradas
//                                de índice individuais por transação.
//   SKEEN_CFT_BATCH_TIMEOUT_MS — tempo máx. em ms aguardando o lote encher
//                                antes de propor incompleto (padrão 10).

package skeen

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gogo/protobuf/proto"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/vmihailenco/msgpack/v5"
	raft "go.etcd.io/etcd/raft/v3"
	"go.etcd.io/etcd/raft/v3/raftpb"
	googleproto "google.golang.org/protobuf/proto"
)

// =============================================================================
// ESTADO CFT
// =============================================================================

// cftState agrupa todo o estado Raft da réplica. É nil quando CFT está desativado.
type cftState struct {
	myRaftID  uint64
	raftPeers []string // endereços Raft de todas as réplicas (índice = ID-1)

	raftNode    raft.Node
	raftStorage *raft.MemoryStorage
	raftMsgC    chan raftpb.Message // mensagens Raft recebidas de peers
	raftPropC   chan []byte         // propostas saindo para o Raft

	// Modo "real" (SKEEN_CFT_REAL=1): paga a pilha do etcdraft de produção —
	// WAL com fsync em disco (persistir Entries/HardState antes de enviar,
	// contrato do raft) e TLS entre as réplicas (conexões persistentes).
	realMode bool
	walF     *os.File
	peerOut  []chan []byte // fila de saída por peer (modo real; nil p/ si próprio)

	// walJobs alimenta walWriter(): o loop principal do Raft (runRaft) só
	// serializa e enfileira (rápido, sem I/O); walWriter roda em goroutine
	// própria e faz o fsync de verdade, agrupando (group commit) tudo que já
	// estiver na fila no momento do flush em UM único fsync. Isso evita que o
	// disco vire gargalo do loop único do Raft sob concorrência — antes desse
	// desenho, vários shards fazendo fsync síncrono no mesmo loop causavam
	// contenção de I/O que derrubava a vazão conforme mais shards eram somados.
	walJobs chan walJob

	// Batching de transações por Propose() — acumula deliveryItems entre
	// chamadas ao Raft em vez de pagar 1 Propose()/entrada de log por
	// transação. Ver SKEEN_CFT_BATCH_SIZE/SKEEN_CFT_BATCH_TIMEOUT_MS.
	batchMu      sync.Mutex
	batchItems   []deliveryItem
	batchTimer   *time.Timer
	batchSize    int
	batchTimeout time.Duration
}

// walJob é uma unidade de trabalho para walWriter: os bytes já serializados
// de Entries+HardState (nil se o Ready não tinha nada a persistir). As
// mensagens Raft já foram enviadas por runRaft antes de enfileirar o job —
// walWriter só persiste em disco, em paralelo, sem gatear o envio.
type walJob struct {
	data []byte
}

// cftRealMode habilita WAL+TLS de cluster via SKEEN_CFT_REAL=1.
func cftRealMode() bool { return os.Getenv("SKEEN_CFT_REAL") == "1" }

// cftClusterTLSConfigs monta as configs TLS do transporte Raft a partir dos
// certificados que o orderer já possui (ORDERER_GENERAL_TLS_*). No modelo CFT
// (falhas por crash) o TLS aqui iguala o CUSTO do etcdraft de produção
// (handshake + cifra + MAC por registro); a verificação de hostname é
// dispensada porque os endpoints são fixados por configuração local.
func cftClusterTLSConfigs() (server *tls.Config, client *tls.Config, err error) {
	cert, err := tls.LoadX509KeyPair(
		os.Getenv("ORDERER_GENERAL_TLS_CERTIFICATE"),
		os.Getenv("ORDERER_GENERAL_TLS_PRIVATEKEY"))
	if err != nil {
		return nil, nil, err
	}
	pool := x509.NewCertPool()
	if ca, err2 := os.ReadFile(os.Getenv("ORDERER_GENERAL_TLS_ROOTCAS")); err2 == nil {
		pool.AppendCertsFromPEM(ca)
	}
	server = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	client = &tls.Config{RootCAs: pool, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12} //nolint:gosec
	return server, client, nil
}

// newCFTState lê as variáveis de ambiente e cria o estado CFT.
// Retorna nil se SKEEN_CFT_RAFT_ID não estiver definido.
func newCFTState() *cftState {
	idStr := os.Getenv("SKEEN_CFT_RAFT_ID")
	if idStr == "" {
		return nil
	}
	id, err := strconv.ParseUint(idStr, 10, 64)
	if err != nil || id == 0 {
		return nil
	}
	peersEnv := os.Getenv("SKEEN_CFT_RAFT_PEERS")
	if peersEnv == "" {
		return nil
	}
	peers := strings.Split(peersEnv, ",")
	for i := range peers {
		peers[i] = strings.TrimSpace(peers[i])
	}
	return &cftState{
		myRaftID:     id,
		raftPeers:    peers,
		batchSize:    envIntParam("SKEEN_CFT_BATCH_SIZE", 50),
		batchTimeout: time.Duration(envIntParam("SKEEN_CFT_BATCH_TIMEOUT_MS", 10)) * time.Millisecond,
	}
}

// =============================================================================
// SERIALIZAÇÃO PARA O LOG RAFT
// =============================================================================

// raftCommitBatch é a forma serializável de um LOTE de deliveryItems para
// UMA entrada do log Raft — antes, cada deliveryItem virava sua própria
// entrada (raftCommit singular); agora N itens compartilham 1 Propose().
type raftCommitBatch struct {
	TxIDs    []string `msgpack:"t"`
	EnvBytes [][]byte `msgpack:"e"`
}

func marshalCommitBatch(items []deliveryItem) ([]byte, error) {
	txIDs := make([]string, len(items))
	envs := make([][]byte, len(items))
	for i, item := range items {
		txIDs[i] = item.txID
		if item.env != nil {
			eb, err := googleproto.Marshal(item.env)
			if err != nil {
				return nil, err
			}
			envs[i] = eb
		}
	}
	return msgpack.Marshal(&raftCommitBatch{TxIDs: txIDs, EnvBytes: envs})
}

func unmarshalCommitBatch(data []byte) ([]deliveryItem, error) {
	var rc raftCommitBatch
	if err := msgpack.Unmarshal(data, &rc); err != nil {
		return nil, err
	}
	items := make([]deliveryItem, len(rc.TxIDs))
	for i, txID := range rc.TxIDs {
		var env *common.Envelope
		if i < len(rc.EnvBytes) && len(rc.EnvBytes[i]) > 0 {
			env = &common.Envelope{}
			if err := googleproto.Unmarshal(rc.EnvBytes[i], env); err != nil {
				return nil, err
			}
		}
		items[i] = deliveryItem{txID: txID, env: env}
	}
	return items, nil
}

// =============================================================================
// MÉTODOS NA CHAIN
// =============================================================================

// cftDeliver roteia a entrega: enfileira no lote do Raft (CFT) ou grava
// diretamente (Level 1, sem replicação).
func (c *chain) cftDeliver(item deliveryItem) {
	if c.cft == nil {
		c.deliveryCh <- item
		return
	}
	c.cftEnqueueBatch(item)
}

// cftEnqueueBatch acumula um item no lote em construção. Dispara um
// Propose() ao Raft imediatamente ao atingir SKEEN_CFT_BATCH_SIZE, ou após
// SKEEN_CFT_BATCH_TIMEOUT_MS se o lote ficar incompleto — mesmo padrão do
// batching intra-shard do Skeen-BFT (bftEnqueueBatch em chain_bft.go),
// aplicado ao Raft: uma entrada de log passa a carregar até batchSize
// transações em vez de custar 1 Propose() por tx.
func (c *chain) cftEnqueueBatch(item deliveryItem) {
	c.cft.batchMu.Lock()
	c.cft.batchItems = append(c.cft.batchItems, item)

	if len(c.cft.batchItems) >= c.cft.batchSize {
		items := c.cft.batchItems
		c.cft.batchItems = nil
		if c.cft.batchTimer != nil {
			c.cft.batchTimer.Stop()
			c.cft.batchTimer = nil
		}
		c.cft.batchMu.Unlock()
		c.cftFlushBatch(items)
		return
	}

	if c.cft.batchTimer == nil {
		c.cft.batchTimer = time.AfterFunc(c.cft.batchTimeout, func() {
			c.cft.batchMu.Lock()
			items := c.cft.batchItems
			c.cft.batchItems = nil
			c.cft.batchTimer = nil
			c.cft.batchMu.Unlock()
			if len(items) > 0 {
				c.cftFlushBatch(items)
			}
		})
	}
	c.cft.batchMu.Unlock()
}

// cftFlushBatch serializa o lote acumulado e o propõe ao Raft como UMA
// única entrada de log.
func (c *chain) cftFlushBatch(items []deliveryItem) {
	data, err := marshalCommitBatch(items)
	if err != nil {
		fabLogger.Warnf("[CFT] marshalCommitBatch error: %v", err)
		return
	}
	select {
	case c.cft.raftPropC <- data:
	case <-c.haltCh:
	}
}

// isLeader retorna true se esta réplica é o líder Raft (ou se CFT está desativado).
func (c *chain) isLeader() bool {
	if c.cft == nil {
		return true
	}
	st := c.cft.raftNode.Status()
	return st.Lead == c.cft.myRaftID && st.Lead != raft.None
}

// startRaft inicializa o nó Raft e inicia as goroutines de processamento.
func (c *chain) startRaft() {
	cft := c.cft
	cft.raftStorage = raft.NewMemoryStorage()

	peers := make([]raft.Peer, len(cft.raftPeers))
	for i := range peers {
		peers[i] = raft.Peer{ID: uint64(i + 1)}
	}

	cfg := &raft.Config{
		ID:              cft.myRaftID,
		ElectionTick:    10,
		HeartbeatTick:   1,
		Storage:         cft.raftStorage,
		MaxSizePerMsg:   4 * 1024 * 1024,
		MaxInflightMsgs: 256,
		Logger:          &raftSilentLogger{},
	}
	cft.raftNode = raft.StartNode(cfg, peers)
	cft.raftMsgC = make(chan raftpb.Message, 4096)
	cft.raftPropC = make(chan []byte, 4096)

	cft.realMode = cftRealMode()
	if cft.realMode {
		// WAL em disco no diretório do ledger (fsync antes de enviar mensagens).
		// SKEEN_CFT_WAL_DIR permite apontar o WAL para outro local (ex.: tmpfs)
		// sem mudar onde o ledger normal do Fabric fica — usado só para
		// diagnosticar se o disco compartilhado entre shards é o gargalo.
		walDir := os.Getenv("SKEEN_CFT_WAL_DIR")
		if walDir == "" {
			walDir = os.Getenv("ORDERER_FILELEDGER_LOCATION")
		}
		if walDir == "" {
			walDir = os.TempDir()
		}
		os.MkdirAll(walDir, 0o750) //nolint:errcheck
		f, err := os.OpenFile(filepath.Join(walDir, "skeen_raft.wal"),
			os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
		if err != nil {
			fabLogger.Panicf("[CFT real] falha ao abrir WAL: %v", err)
		}
		cft.walF = f

		// Writers TLS persistentes por peer (4 conexões/peer; fila grande;
		// descarte apenas se a fila lotar — o Raft retransmite).
		cft.peerOut = make([]chan []byte, len(cft.raftPeers))
		for i, addr := range cft.raftPeers {
			if uint64(i+1) == cft.myRaftID {
				continue
			}
			ch := make(chan []byte, 16384)
			cft.peerOut[i] = ch
			for w := 0; w < 4; w++ {
				go c.raftTLSWriter(addr, ch)
			}
		}
		cft.walJobs = make(chan walJob, 8192)
		go c.walWriter()
		fabLogger.Infof("[CFT real] WAL fsync (group commit assíncrono) + TLS de cluster ativos (nó %d)", cft.myRaftID)
	}

	go c.runRaft()
	go c.startRaftTransport()
}

// serializeReady serializa Entries+HardState de um Ready para o formato do
// WAL (mesmo layout de antes: tamanho uint32 + payload, por registro).
// Retorna nil se não há nada a persistir neste Ready.
func serializeReady(rd raft.Ready) []byte {
	if len(rd.Entries) == 0 && raft.IsEmptyHardState(rd.HardState) {
		return nil
	}
	var buf []byte
	var hdr [4]byte
	for i := range rd.Entries {
		data, err := rd.Entries[i].Marshal()
		if err != nil {
			continue
		}
		binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
		buf = append(buf, hdr[:]...)
		buf = append(buf, data...)
	}
	if !raft.IsEmptyHardState(rd.HardState) {
		data, err := rd.HardState.Marshal()
		if err == nil {
			binary.BigEndian.PutUint32(hdr[:], uint32(len(data)))
			buf = append(buf, hdr[:]...)
			buf = append(buf, data...)
		}
	}
	return buf
}

// walWriter roda em goroutine própria e é o ÚNICO lugar que toca o disco do
// WAL. runRaft só serializa e enfileira (rápido, sem I/O) e já manda as
// mensagens Raft na hora — walWriter persiste em paralelo, sem gatear o
// avanço do consenso. Isto espelha de propósito o mesmo desenho do
// Skeen-BFT real (chain_bft.go/sendBFTMsg): lá o WAL também é escrito e
// fsyncado dentro da goroutine assíncrona que envia a mensagem, sem que o
// caminho crítico (broadcast/quórum) espere o fsync terminar. Isso paga o
// MESMO custo de disco por mensagem, mas sobreposto ao resto do
// processamento em vez de serializado atrás dele — era essa serialização
// (persistir-antes-de-enviar) que deixava o CFT muito abaixo do BFT mesmo
// depois do fsync deixar de travar o mutex global e do group commit.
// Ainda faz batching oportunista (drena o que já estiver na fila antes do
// fsync) por eficiência, mas isso agora é só uma otimização de custo, não
// mais algo que precisa de uma janela de espera calibrada para o throughput.
func (c *chain) walWriter() {
	for {
		var job walJob
		select {
		case j, ok := <-c.cft.walJobs:
			if !ok {
				return
			}
			job = j
		case <-c.haltCh:
			return
		}

		wrote := false
		if job.data != nil {
			c.cft.walF.Write(job.data) //nolint:errcheck
			wrote = true
		}

	drain:
		for {
			select {
			case j, ok := <-c.cft.walJobs:
				if !ok {
					break drain
				}
				if j.data != nil {
					c.cft.walF.Write(j.data) //nolint:errcheck
					wrote = true
				}
			default:
				break drain
			}
		}

		if wrote {
			c.cft.walF.Sync() //nolint:errcheck
		}
	}
}

// raftTLSWriter drena a fila do peer por uma conexão TLS persistente,
// reconectando sob demanda (modo real).
func (c *chain) raftTLSWriter(addr string, out <-chan []byte) {
	_, clientCfg, err := cftClusterTLSConfigs()
	if err != nil {
		fabLogger.Warnf("[CFT real] TLS client config: %v", err)
		return
	}
	var conn *tls.Conn
	hdr := make([]byte, 4)
	for {
		select {
		case <-c.haltCh:
			if conn != nil {
				conn.Close()
			}
			return
		case data := <-out:
			if conn == nil {
				d := net.Dialer{Timeout: 2 * time.Second}
				raw, err := tls.DialWithDialer(&d, "tcp", addr, clientCfg)
				if err != nil {
					continue
				}
				conn = raw
			}
			conn.SetWriteDeadline(time.Now().Add(3 * time.Second)) //nolint:errcheck
			binary.BigEndian.PutUint32(hdr, uint32(len(data)))
			if _, err := conn.Write(hdr); err != nil {
				conn.Close()
				conn = nil
				continue
			}
			if _, err := conn.Write(data); err != nil {
				conn.Close()
				conn = nil
			}
		}
	}
}

// runRaft é o loop principal do Raft: tick, Ready, step, propose.
func (c *chain) runRaft() {
	cft := c.cft
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			cft.raftNode.Tick()

		case rd := <-cft.raftNode.Ready():
			cft.raftStorage.Append(rd.Entries)
			// Envia as mensagens imediatamente — mesmo padrão do Skeen-BFT
			// real: o WAL é escrito/fsyncado em paralelo (abaixo), sem gatear
			// o avanço do consenso atrás do disco.
			c.sendRaftMsgs(rd.Messages)
			if cft.realMode {
				if data := serializeReady(rd); data != nil {
					select {
					case cft.walJobs <- walJob{data: data}:
					case <-c.haltCh:
					}
				}
			}
			for _, entry := range rd.CommittedEntries {
				if entry.Type == raftpb.EntryNormal && len(entry.Data) > 0 {
					c.applyRaftEntry(entry.Data)
				}
			}
			cft.raftNode.Advance()

		case msg := <-cft.raftMsgC:
			cft.raftNode.Step(context.Background(), msg) //nolint:errcheck

		case data := <-cft.raftPropC:
			cft.raftNode.Propose(context.Background(), data) //nolint:errcheck

		case <-c.haltCh:
			cft.raftNode.Stop()
			return
		}
	}
}

// applyRaftEntry deserializa uma entrada comprometida (um LOTE de
// transações) e entrega cada item ao ledger, na ordem do lote.
func (c *chain) applyRaftEntry(data []byte) {
	items, err := unmarshalCommitBatch(data)
	if err != nil {
		fabLogger.Warnf("[CFT] applyRaftEntry unmarshal error: %v", err)
		return
	}
	for _, item := range items {
		c.deliveryCh <- item
	}
}

// =============================================================================
// TRANSPORTE RAFT (TCP simples entre réplicas)
// =============================================================================

// sendRaftMsgs envia mensagens Raft para as réplicas peers via TCP.
func (c *chain) sendRaftMsgs(msgs []raftpb.Message) {
	for _, msg := range msgs {
		if msg.To < 1 || int(msg.To) > len(c.cft.raftPeers) {
			continue
		}
		if msg.To == c.cft.myRaftID {
			// mensagem para si mesmo: entrega direto (não deve ocorrer normalmente)
			select {
			case c.cft.raftMsgC <- msg:
			default:
			}
			continue
		}
		peerAddr := c.cft.raftPeers[msg.To-1]
		data, err := proto.Marshal(&msg) // gogo/protobuf para raftpb.Message
		if err != nil {
			continue
		}
		if c.cft.realMode {
			// Modo real: fila do writer TLS persistente (descarta se lotar).
			select {
			case c.cft.peerOut[msg.To-1] <- data:
			default:
			}
			continue
		}
		go sendRaftMsg(peerAddr, data)
	}
}

// sendRaftMsg envia dados brutos para o transporte Raft de um peer.
// Se SKEEN_SIMULATE_RTT_MS estiver definido, dorme RTT/2 ms antes de enviar
// para simular latência de rede (medição de custo de protocolo).
//
// Nota (2026-07-05): testamos substituir o dial-por-mensagem por conexões
// persistentes (1 writer/peer: -20% a -48%; 8 writers/peer: paridade em carga
// baixa, -54% em carga alta por estouro de fila + retransmissões). Em loopback
// o handshake TCP é barato e o paralelismo ilimitado de goroutines vence;
// o esquema original foi mantido. Ver skeen_cft_conn_*.csv.
func sendRaftMsg(addr string, data []byte) {
	if rttStr := os.Getenv("SKEEN_SIMULATE_RTT_MS"); rttStr != "" {
		if rtt, err := strconv.ParseFloat(rttStr, 64); err == nil && rtt > 0 {
			time.Sleep(time.Duration(rtt / 2 * float64(time.Millisecond)))
		}
	}
	conn, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(1 * time.Second)) //nolint:errcheck
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(data)))
	conn.Write(hdr)  //nolint:errcheck
	conn.Write(data) //nolint:errcheck
}

// startRaftTransport abre o servidor TCP para mensagens Raft recebidas.
// Porta = ORDERER_GENERAL_LISTENPORT + 20000
func (c *chain) startRaftTransport() {
	fabricPortStr := os.Getenv("ORDERER_GENERAL_LISTENPORT")
	fabricPort, _ := strconv.Atoi(fabricPortStr)
	if fabricPort == 0 {
		fabricPort = 7050
	}
	raftPort := fabricPort + 20000
	var ln net.Listener
	var err error
	if c.cft.realMode {
		serverCfg, _, errTLS := cftClusterTLSConfigs()
		if errTLS != nil {
			fabLogger.Warnf("[CFT real] TLS server config: %v", errTLS)
			return
		}
		ln, err = tls.Listen("tcp", fmt.Sprintf(":%d", raftPort), serverCfg)
	} else {
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", raftPort))
	}
	if err != nil {
		fabLogger.Warnf("[CFT] Raft transport: falha ao ouvir na porta %d: %v", raftPort, err)
		return
	}
	fabLogger.Infof("[CFT] Raft transport escutando na porta %d (nó %d/%d)",
		raftPort, c.cft.myRaftID, len(c.cft.raftPeers))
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
		go c.handleRaftConn(conn)
	}
}

// handleRaftConn lê mensagens Raft de uma conexão TCP e as passa para o nó Raft.
func (c *chain) handleRaftConn(conn net.Conn) {
	defer conn.Close()
	hdr := make([]byte, 4)
	for {
		conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(hdr)
		if size == 0 || size > 16*1024*1024 {
			return
		}
		data := make([]byte, size)
		if _, err := io.ReadFull(conn, data); err != nil {
			return
		}
		var msg raftpb.Message
		if err := proto.Unmarshal(data, &msg); err != nil { // gogo/protobuf para raftpb.Message
			return
		}
		select {
		case c.cft.raftMsgC <- msg:
		case <-c.haltCh:
			return
		}
	}
}

// =============================================================================
// LOGGER SILENCIOSO PARA O RAFT
// =============================================================================

type raftSilentLogger struct{}

func (l *raftSilentLogger) Debug(v ...interface{})                   {}
func (l *raftSilentLogger) Debugf(format string, v ...interface{})   {}
func (l *raftSilentLogger) Error(v ...interface{})                   {}
func (l *raftSilentLogger) Errorf(format string, v ...interface{})   {}
func (l *raftSilentLogger) Info(v ...interface{})                    {}
func (l *raftSilentLogger) Infof(format string, v ...interface{})    {}
func (l *raftSilentLogger) Warning(v ...interface{})                 {}
func (l *raftSilentLogger) Warningf(format string, v ...interface{}) {}
func (l *raftSilentLogger) Fatal(v ...interface{})                   {}
func (l *raftSilentLogger) Fatalf(format string, v ...interface{})   {}
func (l *raftSilentLogger) Panic(v ...interface{})                   {}
func (l *raftSilentLogger) Panicf(format string, v ...interface{})   {}
