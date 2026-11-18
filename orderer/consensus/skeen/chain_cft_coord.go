// chain_cft_coord.go — coordenador dinâmico do Skeen-CFT (motor etcdraft real,
// SKEEN_CFT_ENGINE=etcdraft). Complementa chain_cft.go/innerChain: enquanto
// o etcdraft real replica os BLOCOS já decididos entre as réplicas do shard,
// este arquivo replica o estado EFÊMERO da coordenação cross-shard do Skeen
// (quais transações estão em andamento, seu timestamp local, se já fecharam
// ACK) entre as mesmas réplicas, via um protocolo leve de quorum majoritário
// — não é Raft completo, só mensagens de controle pequenas, replicadas para
// maioria antes de serem anunciadas às outras shards.
//
// Isso resolve a lacuna do Algoritmo 3 (Seção "View-Change" do paper): hoje,
// sem isto, o handshake cross-shard vive só na memória de um único processo
// (quem quer que o cliente tenha alcançado), e cai junto se esse processo
// cair. Com isto, o papel de "coordenador" segue a liderança REAL do Raft
// (ver isCoordinator/etcdraft.Chain.IsLeader), e uma réplica que assume a
// coordenação recupera o estado necessário para retomar transações em voo —
// exatamente o "a new coordinator can safely reconstruct the state of
// ongoing cross-chain operations" descrito no paper.
//
// Ativação: opt-in via SKEEN_CFT_REPLICA_ID (1..N) e SKEEN_CFT_REPLICA_COUNT
// (padrão 3). Deployments que não definem essas env vars mantêm o
// comportamento anterior (c.groupCoord fica nil, nenhum destes caminhos é
// exercitado).
//
// Convenção de portas (mesma já usada pelos scripts de bateria): réplica r
// do shard s usa grpc 7050+(s-1)*1000+(r-1); a porta deste protocolo é
// grpc+40000 (não colide com Skeen cross-shard +10000, Raft caseiro +20000,
// nem BFT +30000).
package skeen

import (
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/vmihailenco/msgpack/v5"
	googleproto "google.golang.org/protobuf/proto"
)

// =============================================================================
// ESTADO
// =============================================================================

// groupTxEntry é o estado replicado de uma transação em andamento, conhecido
// por todas as réplicas do grupo (não só a coordenadora atual).
type groupTxEntry struct {
	dest    []string
	envB    []byte     // envelope serializado (protobuf)
	localTS *Timestamp // nil até esta shard certificar seu timestamp local
}

// groupCoordState agrupa o estado do coordenador dinâmico desta réplica.
// nil quando a feature não está configurada (ver newGroupCoordState).
type groupCoordState struct {
	mode         string // "cft" (maioria simples) ou "bft" (2f+1, assinado)
	myReplicaID  int
	replicaCount int
	peerAddrs    []string // índice = réplica-1; "" para a própria réplica

	// quorumTotal é o nº TOTAL de votos (incluindo o self-vote desta réplica)
	// necessário pra considerar {tx, dest, env, timestamp local} certificado
	// pelo grupo. CFT: maioria simples (replicaCount/2+1) — modelo crash-only,
	// não precisa tolerar réplica maliciosa. BFT: 2f+1 (mesmo quorum já usado
	// pelas ACCEPTs de PROPOSE/ACCEPT/COMMIT em chain_bft.go, mais
	// conservador que o f+1 do texto do Algoritmo 3 — ver comentário em
	// newGroupCoordState) e as mensagens são assinadas (ECDSA/HMAC, mesma
	// infraestrutura de chain_bft.go) quando SKEEN_BFT_REAL/HMAC_KEY ativos.
	quorumTotal int

	mu      sync.Mutex
	pending map[string]*groupTxEntry

	// clockWM (CORREÇÃO 2, 2026-09-25): maior relógio Skeen que esta réplica
	// já viu o coordenador usar (timestamps locais atribuídos e finals
	// adotados). Sobe com SYNC/ACK/DONE. Seguidoras nunca mexem em c.clock,
	// então sem isto uma nova coordenadora recomeçava do relógio antigo dela
	// e podia atribuir timestamps locais MENORES que finals já entregues —
	// quebra a ordem entre shards (ciclo). resumeAsCoordinator restaura
	// c.clock = max(c.clock, clockWM) antes de retomar qualquer tx.
	clockWM uint64
}

// groupMsg é o envelope de transporte do protocolo de replicação de grupo.
//
//	SYNC — {dest, env, timestamp local} de um lote de txIDs, certificado
//	       ANTES de ser anunciado cross-shard (ver replicateSync).
//	ACK  — informativo (best-effort): txIDs cujo ACK cross-shard já fechou.
//	DONE — txIDs já entregues; pares podem esquecer o estado.
type groupMsg struct {
	Type   string    `msgpack:"t"`
	TxIDs  []string  `msgpack:"i"`
	Dest   []string  `msgpack:"d,omitempty"`
	EnvBs  [][]byte  `msgpack:"e,omitempty"`
	TS     Timestamp `msgpack:"ts,omitempty"`
	FromID int       `msgpack:"f"`
	// Clocks[i]: relógio do timestamp local de TxIDs[i] (Node = TS.Node) —
	// um por tx desde a correção 1. WM: relógio do coordenador no envio.
	Clocks []uint64 `msgpack:"cs,omitempty"`
	WM     uint64   `msgpack:"wm,omitempty"`
}

// newGroupCoordState lê as variáveis de ambiente e calcula os endereços dos
// pares do grupo a partir da mesma convenção determinística de portas já
// usada pelos scripts de bateria (réplica r do shard s = grpc
// 7050+(s-1)*1000+(r-1); porta deste protocolo = grpc+40000). Retorna nil se
// nem SKEEN_CFT_REPLICA_ID nem SKEEN_BFT_REPLICA_ID estiverem definidas
// (feature opt-in — deployments antigos mantêm o comportamento anterior).
func newGroupCoordState() *groupCoordState {
	mode := "cft"
	idStr := os.Getenv("SKEEN_CFT_REPLICA_ID")
	if idStr == "" {
		mode = "bft"
		idStr = os.Getenv("SKEEN_BFT_REPLICA_ID")
	}
	if idStr == "" {
		return nil
	}
	id, err := strconv.Atoi(idStr)
	if err != nil || id < 1 {
		return nil
	}
	countKey := "SKEEN_CFT_REPLICA_COUNT"
	if mode == "bft" {
		countKey = "SKEEN_BFT_REPLICA_COUNT"
	}
	defaultCount := 3
	if mode == "bft" {
		defaultCount = 4 // n=3f+1, f=1 — mesmo padrão já usado pelo BFT real (4 réplicas)
	}
	count := envIntParam(countKey, defaultCount)
	if id > count {
		return nil
	}

	var quorumTotal int
	if mode == "cft" {
		quorumTotal = count/2 + 1
	} else {
		f := (count - 1) / 3
		quorumTotal = 2*f + 1
	}

	fabricPortStr := os.Getenv("ORDERER_GENERAL_LISTENPORT")
	fabricPort, _ := strconv.Atoi(fabricPortStr)
	if fabricPort == 0 {
		fabricPort = 7050
	}
	shardBase := fabricPort - (id - 1)

	shard := 0 // porta fora da convenção 7050+(s-1)*1000: host padrão, como antes
	if d := shardBase - 7050; d >= 0 && d%1000 == 0 {
		shard = d/1000 + 1
	}
	hostIP := skeenHostOf(shard)

	peerAddrs := make([]string, count)
	for r := 1; r <= count; r++ {
		if r == id {
			continue
		}
		peerAddrs[r-1] = fmt.Sprintf("%s:%d", hostIP, shardBase+(r-1)+40000)
	}

	return &groupCoordState{
		mode:         mode,
		myReplicaID:  id,
		replicaCount: count,
		quorumTotal:  quorumTotal,
		peerAddrs:    peerAddrs,
		pending:      make(map[string]*groupTxEntry),
	}
}

// =============================================================================
// REPLICAÇÃO
// =============================================================================

// replicateSync replica SINCRONAMENTE {txIDs, dest, env, timestamp local}
// para maioria do grupo (o self-vote desta réplica já conta como 1). Bloqueia
// até obter maioria ou um timeout curto — ponto de segurança que garante que,
// uma vez que um timestamp local é anunciado cross-shard, qualquer réplica
// sobrevivente do grupo já o conhece e pode reanunciar o MESMO valor (nunca
// recalcular um diferente) se assumir a coordenação depois de uma queda.
//
// Sob timeout (partição/lentidão do par), segue mesmo sem confirmar maioria
// — bloquear indefinidamente feriria liveness; a janela de perda em caso de
// queda simultânea fica documentada como limitação conhecida.
func (g *groupCoordState) replicateSync(txIDs []string, dest []string, envs map[string]*common.Envelope, tss []Timestamp, wm uint64) bool {
	if g == nil {
		return true
	}
	envBs := make([][]byte, len(txIDs))
	for i, txID := range txIDs {
		if env := envs[txID]; env != nil {
			if b, err := googleproto.Marshal(env); err == nil {
				envBs[i] = b
			}
		}
	}

	clocks := make([]uint64, len(txIDs))
	g.mu.Lock()
	for i, txID := range txIDs {
		e, ok := g.pending[txID]
		if !ok {
			e = &groupTxEntry{dest: dest, envB: envBs[i]}
			g.pending[txID] = e
		}
		tsCopy := tss[i]
		e.localTS = &tsCopy
		clocks[i] = tss[i].Clock
	}
	g.raiseWM(wm)
	g.mu.Unlock()

	needed := g.quorumTotal - 1 // além do self-vote já aplicado acima
	if needed <= 0 {
		return true
	}

	msg := groupMsg{Type: "SYNC", TxIDs: txIDs, Dest: dest, EnvBs: envBs, TS: tss[0], Clocks: clocks, WM: wm, FromID: g.myReplicaID}
	acks := make(chan bool, len(g.peerAddrs))
	sent := 0
	for _, addr := range g.peerAddrs {
		if addr == "" {
			continue
		}
		sent++
		go func(a string) {
			acks <- g.sendGroupMsgAwaitAck(a, msg, 300*time.Millisecond)
		}(addr)
	}

	got := 0
	timeout := time.After(500 * time.Millisecond)
	for i := 0; i < sent; i++ {
		select {
		case ok := <-acks:
			if ok {
				got++
				if got >= needed {
					return true
				}
			}
		case <-timeout:
			return got >= needed
		}
	}
	return got >= needed
}

// replicateAckAsync informa o grupo, em melhor esforço (não bloqueia o
// caminho crítico), que os txIDs fecharam ACK. Não é necessário para
// correção — sem essa informação, um resume após troca de coordenador
// apenas reenvia o ACK cross-shard, o que é idempotente do lado remoto.
func (g *groupCoordState) replicateAckAsync(txIDs []string, wm uint64) {
	if g == nil {
		return
	}
	msg := groupMsg{Type: "ACK", TxIDs: txIDs, WM: wm, FromID: g.myReplicaID}
	for _, addr := range g.peerAddrs {
		if addr == "" {
			continue
		}
		go g.sendGroupMsgAwaitAck(addr, msg, 300*time.Millisecond)
	}
}

// replicateDoneAsync marca o txID como entregue (remove do estado local e
// informa os pares para que também esqueçam), em melhor esforço.
func (g *groupCoordState) replicateDoneAsync(txID string, wm uint64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	delete(g.pending, txID)
	g.raiseWM(wm)
	g.mu.Unlock()
	msg := groupMsg{Type: "DONE", TxIDs: []string{txID}, WM: wm, FromID: g.myReplicaID}
	for _, addr := range g.peerAddrs {
		if addr == "" {
			continue
		}
		go g.sendGroupMsgAwaitAck(addr, msg, 300*time.Millisecond)
	}
}

// raiseWM sobe clockWM para wm se for maior. Chamar com g.mu segurado.
func (g *groupCoordState) raiseWM(wm uint64) {
	if wm > g.clockWM {
		g.clockWM = wm
	}
}

// applyMsg aplica uma mensagem recebida de um par ao estado local replicado.
func (g *groupCoordState) applyMsg(msg groupMsg) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.raiseWM(msg.WM)
	g.raiseWM(msg.TS.Clock)
	for _, k := range msg.Clocks {
		g.raiseWM(k)
	}
	switch msg.Type {
	case "SYNC":
		for i, txID := range msg.TxIDs {
			var envB []byte
			if i < len(msg.EnvBs) {
				envB = msg.EnvBs[i]
			}
			e, ok := g.pending[txID]
			if !ok {
				e = &groupTxEntry{dest: msg.Dest}
				g.pending[txID] = e
			}
			if len(envB) > 0 {
				e.envB = envB
			}
			if len(msg.Dest) > 0 {
				e.dest = msg.Dest
			}
			tsCopy := msg.TS
			if i < len(msg.Clocks) {
				tsCopy.Clock = msg.Clocks[i]
			}
			e.localTS = &tsCopy
		}
	case "DONE":
		for _, txID := range msg.TxIDs {
			delete(g.pending, txID)
		}
	case "ACK":
		// Só informativo — nada a persistir para correção do resume.
	}
}

// =============================================================================
// TRANSPORTE TCP (um envio + um ACK por conexão — baixa frequência: no
// máximo uma vez por lote/batch, não por transação individual)
//
// Modo CFT: msgpack simples, sem selo criptográfico (modelo crash-only).
// Modo BFT: reaproveita o MESMO wire format/assinatura/verificação de
// PROPOSE/ACCEPT/COMMIT (bftNetMsg + prepareBFTPayload/verifyAndUnwrapBFTMsg,
// chain_bft.go) — assina com ECDSA quando SKEEN_BFT_REAL=1, ou aplica HMAC
// quando SKEEN_BFT_HMAC_KEY está definida; sem nenhum dos dois, trafega sem
// selo (mesmo default "opt-in" já usado pelo restante do transporte BFT).
// =============================================================================

func groupMsgToBFTNet(m groupMsg) bftNetMsg {
	return bftNetMsg{MsgType: "G" + m.Type, TxIDs: m.TxIDs, Dest: m.Dest, EnvBs: m.EnvBs, TS: m.TS, Clocks: m.Clocks, WM: m.WM, FromID: uint64(m.FromID)}
}

func bftNetToGroupMsg(m bftNetMsg) groupMsg {
	return groupMsg{Type: strings.TrimPrefix(m.MsgType, "G"), TxIDs: m.TxIDs, Dest: m.Dest, EnvBs: m.EnvBs, TS: m.TS, Clocks: m.Clocks, WM: m.WM, FromID: int(m.FromID)}
}

func (g *groupCoordState) sendGroupMsgAwaitAck(addr string, m groupMsg, timeout time.Duration) bool {
	if g.mode == "bft" {
		return sendGroupMsgAwaitAckBFT(addr, m, timeout)
	}
	return sendGroupMsgAwaitAckCFT(addr, m, timeout)
}

// groupConnPool: pequeno pool de conexões TCP persistentes por endereço de
// peer, usado pelo protocolo síncrono SYNC/ACK de replicateSync().
//
// Achado em 2026-09-03 (investigação de por que Skeen-CFT/BFT ficam tão
// abaixo do Raft/SmartBFT nativos mesmo sem cross-shard nenhum): cada
// chamada de replicateSync() — uma por lote — pagava um handshake TCP
// completo (net.DialTimeout) por peer do grupo, porque nem o cliente
// reaproveitava conexão nem o servidor (handleGroupConn) continuava
// escutando na mesma conexão depois de responder. Isso empilha uma segunda
// rodada de round-trips de rede em cima da já paga pelo consenso real
// (etcdraft/SmartBFT) — ver project_skeen_trydeliver_on2_bug.md e a
// memória do projeto sobre a decomposição de custo estrutural. Este pool
// elimina o handshake repetido sem mudar o protocolo (mesma mensagem, mesmo
// ACK de 1 byte) — só a conexão passa a ser reaproveitada entre chamadas.
type groupConnPool struct {
	mu    sync.Mutex
	conns map[string][]net.Conn
}

const groupConnPoolMaxPerAddr = 8

var globalGroupConnPool = &groupConnPool{conns: make(map[string][]net.Conn)}

func (p *groupConnPool) get(addr string, dialTimeout time.Duration) (net.Conn, error) {
	p.mu.Lock()
	if lst := p.conns[addr]; len(lst) > 0 {
		c := lst[len(lst)-1]
		p.conns[addr] = lst[:len(lst)-1]
		p.mu.Unlock()
		return c, nil
	}
	p.mu.Unlock()
	return skeenDialer(dialTimeout).Dial("tcp", addr)
}

// put devolve uma conexão saudável ao pool para reuso; chamar só após um
// ciclo de request/response bem-sucedido. Em caso de erro, o chamador deve
// fechar a conexão diretamente em vez de chamar put.
func (p *groupConnPool) put(addr string, c net.Conn) {
	p.mu.Lock()
	if len(p.conns[addr]) < groupConnPoolMaxPerAddr {
		p.conns[addr] = append(p.conns[addr], c)
		p.mu.Unlock()
		return
	}
	p.mu.Unlock()
	c.Close()
}

func sendGroupMsgAwaitAckCFT(addr string, m groupMsg, timeout time.Duration) bool {
	conn, err := globalGroupConnPool.get(addr, timeout)
	if err != nil {
		return false
	}
	conn.SetDeadline(time.Now().Add(timeout)) //nolint:errcheck
	if err := msgpack.NewEncoder(conn).Encode(m); err != nil {
		conn.Close()
		return false
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		conn.Close()
		return false
	}
	globalGroupConnPool.put(addr, conn)
	return buf[0] == 1
}

func sendGroupMsgAwaitAckBFT(addr string, m groupMsg, timeout time.Duration) bool {
	payload, err := prepareBFTPayload(groupMsgToBFTNet(m))
	if err != nil {
		return false
	}
	conn, err := globalGroupConnPool.get(addr, timeout)
	if err != nil {
		return false
	}
	conn.SetDeadline(time.Now().Add(timeout)) //nolint:errcheck
	if _, err := conn.Write(payload); err != nil {
		conn.Close()
		return false
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(conn, buf); err != nil {
		conn.Close()
		return false
	}
	globalGroupConnPool.put(addr, conn)
	return buf[0] == 1
}

// startGroupCoordServer abre o listener deste protocolo (porta grpc+40000)
// e despacha mensagens recebidas para groupCoordState.applyMsg.
func (c *chain) startGroupCoordServer() {
	fabricPortStr := os.Getenv("ORDERER_GENERAL_LISTENPORT")
	fabricPort, _ := strconv.Atoi(fabricPortStr)
	if fabricPort == 0 {
		fabricPort = 7050
	}
	port := fabricPort + 40000
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		fabLogger.Warnf("[SKEEN-%s] coordenador dinâmico: falha ao ouvir porta %d: %v", strings.ToUpper(c.groupCoord.mode), port, err)
		return
	}
	fabLogger.Infof("[SKEEN-%s] coordenador dinâmico escutando na porta %d (réplica %d/%d)", strings.ToUpper(c.groupCoord.mode),
		port, c.groupCoord.myReplicaID, c.groupCoord.replicaCount)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				select {
				case <-c.haltCh:
					return
				default:
					continue
				}
			}
			go c.handleGroupConn(conn)
		}
	}()
}

// handleGroupConn atende UMA conexão pelo tempo que ela ficar aberta,
// processando várias mensagens em sequência (não uma-e-fecha) — o lado
// cliente (sendGroupMsgAwaitAckCFT/BFT) reaproveita a mesma conexão entre
// chamadas de replicateSync() via groupConnPool, então o servidor precisa
// continuar lendo em vez de fechar após a primeira mensagem. Sem isso, o
// pool do lado cliente ficaria devolvendo conexões que o servidor já
// fechou, tornando o pooling inútil (achado em 2026-09-03: cada
// replicateSync() pagava um handshake TCP completo — ver comentário em
// groupConnPool).
func (c *chain) handleGroupConn(conn net.Conn) {
	defer conn.Close()
	if c.groupCoord.mode == "bft" {
		for {
			data, err := readFramedMsg(conn, 5*time.Second)
			if err != nil {
				return // EOF ou timeout — cliente fechou/reciclou a conexão
			}
			body, ok := verifyAndUnwrapBFTMsg(data)
			if !ok {
				return // assinatura/MAC inválido: encerra a conexão
			}
			var bm bftNetMsg
			if err := msgpack.Unmarshal(body, &bm); err != nil {
				return
			}
			c.groupCoord.applyMsg(bftNetToGroupMsg(bm))
			if _, err := conn.Write([]byte{1}); err != nil {
				return
			}
		}
	}
	dec := msgpack.NewDecoder(conn)
	for {
		conn.SetDeadline(time.Now().Add(5 * time.Second)) //nolint:errcheck
		var msg groupMsg
		if err := dec.Decode(&msg); err != nil {
			return // EOF ou timeout — cliente fechou/reciclou a conexão
		}
		c.groupCoord.applyMsg(msg)
		if _, err := conn.Write([]byte{1}); err != nil {
			return
		}
	}
}

// =============================================================================
// TRANSIÇÃO DE COORDENADOR (watcher + resume)
// =============================================================================

// watchCoordinatorTransition observa isCoordinator() e, ao detectar que esta
// réplica acabou de assumir o papel (transição false→true, tipicamente após
// uma eleição de líder Raft real), dispara resumeAsCoordinator().
func (c *chain) watchCoordinatorTransition() {
	wasCoordinator := false
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			now := c.isCoordinator()
			if now && !wasCoordinator {
				fabLogger.Infof("🔁 [SKEEN-%s] réplica %d assumindo coordenação de %s (resume de estado replicado)",
					strings.ToUpper(c.groupCoord.mode), c.groupCoord.myReplicaID, c.channelID)
				c.resumeAsCoordinator()
			}
			wasCoordinator = now
		case <-c.haltCh:
			return
		}
	}
}

// resumeAsCoordinator varre o estado de coordenação replicado localmente por
// transações ainda não entregues (groupCoordState.pending) e retoma o
// protocolo Skeen para elas:
//   - sem timestamp local certificado ainda: reentra no pipeline normal
//     (enqueueCrossBatch), como se fosse uma submissão nova.
//   - com timestamp local já certificado pelo grupo: reanuncia cross-shard
//     com o MESMO valor (nunca recalculado) — preserva Global Total Order
//     mesmo com troca de coordenador; idempotente do lado remoto.
func (c *chain) resumeAsCoordinator() {
	g := c.groupCoord
	g.mu.Lock()
	snapshot := make(map[string]*groupTxEntry, len(g.pending))
	wm := g.clockWM
	for txID, e := range g.pending {
		snapshot[txID] = e
		if e.localTS != nil && e.localTS.Clock > wm {
			wm = e.localTS.Clock
		}
	}
	g.mu.Unlock()

	// CORREÇÃO 2: restaura o relógio ANTES de retomar qualquer tx — as que
	// voltam ao pipeline (enqueueCrossBatch) ganham timestamp novo, que tem
	// de ficar acima de tudo que o coordenador anterior já atribuiu/adotou.
	c.mutex.Lock()
	if c.clock < wm {
		c.clock = wm
	}
	c.mutex.Unlock()
	fabLogger.Infof("🔁 [SKEEN-%s] relógio restaurado para %d (marca d'água do grupo) antes do resume",
		strings.ToUpper(g.mode), wm)

	for txID, e := range snapshot {
		var env *common.Envelope
		if len(e.envB) > 0 {
			env = &common.Envelope{}
			if err := googleproto.Unmarshal(e.envB, env); err != nil {
				fabLogger.Warnf("[SKEEN-CFT] resume: falha ao decodificar envelope de %s: %v", txID, err)
				continue
			}
		}

		if e.localTS == nil {
			if env == nil {
				continue
			}
			if _, already := c.loadOrStoreEnvelope(txID, env); !already {
				c.inFlight.Add(1)
			}
			c.enqueueCrossBatch(txID, e.dest, env)
			continue
		}

		c.getOrCreateTxState(txID, e.dest)
		if env != nil {
			if _, already := c.loadOrStoreEnvelope(txID, env); !already {
				c.inFlight.Add(1)
			}
		}
		c.mutex.Lock()
		c.local[txID] = *e.localTS
		c.pendN.Store(int64(len(c.local)))
		c.addLocalBound(txID, *e.localTS, e.dest)
		c.mutex.Unlock()

		readyFinal, finalByTx := c.registerLocalTS([]string{txID}, e.dest, c.channelID, []Timestamp{*e.localTS})
		remote := remotePeers(e.dest, c.channelID)
		if len(remote) > 0 {
			go c.broadcast(remote, SkeenMsg{
				Type:   "LOCAL-TS",
				TxID:   txID,
				TxIDs:  []string{txID},
				Dest:   e.dest,
				Sender: c.channelID,
				TS:     *e.localTS,
			})
		}
		if len(readyFinal) == 0 {
			continue
		}

		c.mutex.Lock()
		for _, tid := range readyFinal {
			maxTS := finalByTx[tid]
			c.final[tid] = maxTS
			c.addFinalBound(tid, maxTS, e.dest)
			if c.clock < maxTS.Clock {
				c.clock = maxTS.Clock
			}
		}
		c.mutex.Unlock()

		if len(remote) == 0 {
			c.mutex.Lock()
			for _, tid := range readyFinal {
				c.acked[tid] = true
				c.markAcked(tid, e.dest)
			}
			c.tryDeliver()
			c.mutex.Unlock()
			continue
		}
		c.selfAckAndPropagate(readyFinal, e.dest)
	}
}
