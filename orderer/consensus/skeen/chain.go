package skeen

import (
	"bufio"
	"container/heap"
	"fmt"
	"net"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyperledger/fabric-lib-go/common/flogging"
	"github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/orderer/common/txtiming"
	"github.com/hyperledger/fabric/orderer/consensus"
	"github.com/hyperledger/fabric/orderer/consensus/etcdraft"
	"github.com/hyperledger/fabric/orderer/consensus/smartbft"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/vmihailenco/msgpack/v5"
)

// =============================================================================
// 1. ESTRUTURAS DE DADOS
// =============================================================================

type Timestamp struct {
	Clock uint64 `msgpack:"c"`
	Node  string `msgpack:"n"`
}

func (t1 Timestamp) LessThan(t2 Timestamp) bool {
	if t1.Clock == t2.Clock {
		return t1.Node < t2.Node
	}
	return t1.Clock < t2.Clock
}

// SkeenMsg é a mensagem de protocolo trocada entre shards.
// BatchID identifica o lote; TxIDs lista todas as transações do lote.
// Para intra-shard, BatchID == TxID e TxIDs tem comprimento 1.
type SkeenMsg struct {
	Type   string    `msgpack:"t"`
	TxID   string    `msgpack:"i"`   // ID do lote (batch leader)
	TxIDs  []string  `msgpack:"ids"` // todos os txIDs do lote
	Dest   []string  `msgpack:"d"`
	Sender string    `msgpack:"s"`
	TS     Timestamp `msgpack:"ts"`
	// Clocks[i] é o relógio do timestamp local de TxIDs[i] (Node = TS.Node).
	// Cada transação do lote recebe um relógio próprio (clock++ por tx, ver
	// flushGroup); sem Clocks (mensagem de um só tx, ex. resume) vale TS.
	Clocks []uint64 `msgpack:"cs,omitempty"`
}

// tsOf devolve o timestamp local de msg.TxIDs[i].
func (m *SkeenMsg) tsOf(i int) Timestamp {
	if i < len(m.Clocks) {
		return Timestamp{Clock: m.Clocks[i], Node: m.TS.Node}
	}
	return m.TS
}

type deliveryItem struct {
	txID string
	env  *common.Envelope
}

// itemQueue é uma fila FIFO de deliveryItem SEM capacidade fixa — hoje usada
// só por replicateQ (ponte entre tryDeliver e replicateLoop, cross-shard).
// deliveryQ (intra-shard) foi substituída por um chan deliveryItem com
// buffer fixo em 2026-09-18 (ver deliveryCh na struct chain e o comentário
// em deliveryLoop) — nesse caso um buffer FIXO é seguro porque o consumidor
// (deliveryLoop) e o produtor (Order(), fast-path intra-shard) nunca disputam
// c.mutex entre si, e o tamanho do buffer (skeenRequestPoolSize) já é o
// mesmo limite que o admission control de Order() impõe, então o canal nunca
// pode encher mais do que o pool de admissão já permite.
//
// Motivo de replicateQ continuar sem capacidade fixa (achado em 2026-09-01,
// investigação do colapso catastrófico do Skeen puro sob 3+ shards):
// tryDeliver roda com c.mutex SEGURADO e enfileirava com
// `case ch <- item: case <-haltCh:` — um chan buffered ainda BLOQUEIA quando
// o buffer enche. Sob 3 shards competindo por CPU, o consumidor único e
// sequencial de replicateLoop (replicatedDeliver, que pode fazer I/O de
// disco/rede) não acompanhava o ritmo de admissão; o backlog enchia os
// 32768 slots do buffer e, quando enchia, o envio de tryDeliver bloqueava
// SEGURANDO c.mutex — travando toda a admissão do processo (Order(),
// flushGroup, handleMessage) de uma vez, exatamente o padrão observado
// (funciona bem, depois colapsa para TPS≈0 com milhões de erros de
// admissão). Isso foi confirmado por um teste A/B que isolou a causa: trocar
// a estrutura de dados de `envelopes` (sync.Map vs map+mutex) NÃO mudou o
// resultado — o problema nunca esteve ali. Por isso replicateQ continua sem
// capacidade fixa: o produtor (tryDeliver) SEGURA c.mutex ao enfileirar, e
// não há admission control equivalente ao skeenRequestPoolSize que limite
// o backlog cross-shard do mesmo jeito.
type itemQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []deliveryItem
	closed bool
}

func newItemQueue() *itemQueue {
	q := &itemQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

// push enfileira um item. Nunca bloqueia — seguro para ser chamado com
// qualquer outro lock (ex.: c.mutex) segurado pelo chamador.
func (q *itemQueue) push(item deliveryItem) {
	q.mu.Lock()
	q.items = append(q.items, item)
	q.mu.Unlock()
	q.cond.Signal()
}

// pop bloqueia até haver um item ou a fila ser fechada (segundo retorno
// false). Deve ser chamado só pela goroutine consumidora dedicada da fila.
func (q *itemQueue) pop() (deliveryItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.items) == 0 && q.closed {
		return deliveryItem{}, false
	}
	item := q.items[0]
	q.items = q.items[1:]
	return item, true
}

// closeQueue marca a fila como fechada e acorda a goroutine consumidora
// bloqueada em pop(), que passa a retornar (deliveryItem{}, false).
func (q *itemQueue) closeQueue() {
	q.mu.Lock()
	q.closed = true
	q.mu.Unlock()
	q.cond.Broadcast()
}

// boundEntry/boundHeap: min-heap de (Timestamp, txID) usado pelo índice
// auxiliar de tryDeliver() — ver comentário detalhado junto a tryDeliver()
// sobre por que isso existe (tornar a checagem de entrega sub-quadrática).
type boundEntry struct {
	ts   Timestamp
	txID string
}
type boundHeap []boundEntry

func (h boundHeap) Len() int { return len(h) }
func (h boundHeap) Less(i, j int) bool {
	if h[i].ts == h[j].ts {
		return h[i].txID < h[j].txID // desempate determinístico (o mesmo do sort antigo do tryDeliver)
	}
	return h[i].ts.LessThan(h[j].ts)
}
func (h boundHeap) Swap(i, j int)       { h[i], h[j] = h[j], h[i] }
func (h *boundHeap) Push(x interface{}) { *h = append(*h, x.(boundEntry)) }
func (h *boundHeap) Pop() interface{} {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// =============================================================================
// 2. LOGGER
// =============================================================================

var fabLogger = flogging.MustGetLogger("SKEEN-BFT")

type fabricLoggerWrapper struct{}

func (l *fabricLoggerWrapper) log(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	msg = strings.TrimSuffix(msg, "\n")
	fabLogger.Debug(msg)
}

func (l *fabricLoggerWrapper) close() {}

var logger = &fabricLoggerWrapper{}

// =============================================================================
// 3. ESTADO POR TXID
// =============================================================================

type txState struct {
	mu          sync.Mutex
	localTSRecv map[string]Timestamp
	ackRecv     map[string]bool
	dest        []string
}

// =============================================================================
// 4. WORKER POOL PARA RECEPÇÃO TCP
// =============================================================================

const workerPoolSize = 32
const msgQueueDepth = 4096

type msgDispatcher struct {
	queue chan SkeenMsg
}

func newMsgDispatcher() *msgDispatcher {
	d := &msgDispatcher{
		queue: make(chan SkeenMsg, msgQueueDepth),
	}
	for i := 0; i < workerPoolSize; i++ {
		go d.worker()
	}
	return d
}

func (d *msgDispatcher) dispatch(msg SkeenMsg) {
	select {
	case d.queue <- msg:
	default:
		d.processMsg(msg)
	}
}

func (d *msgDispatcher) worker() {
	for msg := range d.queue {
		d.processMsg(msg)
	}
}

func (d *msgDispatcher) processMsg(msg SkeenMsg) {
	globalRegistry.mutex.RLock()
	for chID, ch := range globalRegistry.chains {
		for _, dest := range msg.Dest {
			if dest == chID {
				ch.handleMessage(msg)
				break
			}
		}
	}
	globalRegistry.mutex.RUnlock()
}

var globalDispatcher = newMsgDispatcher()

// =============================================================================
// 5. VARIÁVEIS GLOBAIS
// =============================================================================

var (
	startTime             time.Time
	txCount               int
	metricsMutex          sync.Mutex
	serverOnce            sync.Once
	replicaMessageCounter atomic.Uint64
	tcpPool               sync.Map
)

// Parâmetros de batching cross-shard configuráveis por variável de ambiente.
//
//	SKEEN_BATCH_SIZE       — máximo de transações por lote (padrão 500)
//	SKEEN_BATCH_TIMEOUT_MS — timeout em ms antes de disparar lote incompleto
//	                         (padrão 50 — ver nota abaixo)
//	SKEEN_REQUEST_POOL_SIZE — nº máx. de transações aceitas em Order() aguardando
//	                          entrega (commit ao ledger) antes de rejeitar novas
//	                          submissões. Equivalente ao RequestPoolSize do
//	                          SmartBFT — sem este limite, Order() nunca recusa
//	                          trabalho e o backlog cresce sem visibilidade para
//	                          o cliente, tornando a métrica de erros incomparável
//	                          com a de protocolos que têm admissão limitada
//	                          (SmartBFT). Padrão 100000, igual ao default do
//	                          Fabric para SmartBFT (sampleconfig/configtx.yaml).
//
// Nota sobre SKEEN_BATCH_TIMEOUT_MS (2026-09-01): o default já foi 2000ms
// ("equiparado" ao BatchTimeout=2s do Raft, para comparação de parâmetros de
// lote). Isso causava um colapso catastrófico sob 3+ shards concorrentes:
// tryDeliver() varre TODAS as transações em voo a cada lote/ACK (O(N²) no
// backlog N, sem atalho quando todas compartilham destino, ex. cross=0) sob
// c.mutex. Sob carga leve o gatilho por tamanho (crossBatchSize) dispara
// antes do timeout e N fica pequeno — mas sob contenção de CPU entre shards,
// quando o ritmo de chegada cai mesmo que momentaneamente, o timeout de 2s
// passa a valer de verdade: lotes maiores se acumulam, tryDeliver fica mais
// caro, segura c.mutex por mais tempo, mais transações se acumulam antes do
// próximo flush — um ciclo vicioso. Reduzir o default para 50ms (o valor
// "prático" que a Opção A/batch-equiparado-ao-Raft já assumia ocorrer na
// prática) bloqueia esse ciclo sem tocar no gatilho por tamanho (500 tx,
// ainda igual ao MaxMessageCount do Raft). A correção definitiva (tornar
// tryDeliver sub-quadrático) fica para depois — ver memória
// project_skeen_cft_dynamic_coordinator.md.
var (
	crossBatchSize       = envIntParam("SKEEN_BATCH_SIZE", 500)
	crossBatchTimeout    = time.Duration(envIntParam("SKEEN_BATCH_TIMEOUT_MS", 50)) * time.Millisecond
	skeenRequestPoolSize = int64(envIntParam("SKEEN_REQUEST_POOL_SIZE", 100000))
)

func envIntParam(key string, def int) int {
	if v := os.Getenv(key); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// =============================================================================
// 6. REGISTRY E CONSENTER
// =============================================================================

type SkeenRegistry struct {
	mutex  sync.RWMutex
	chains map[string]*chain
}

var globalRegistry = &SkeenRegistry{
	chains: make(map[string]*chain),
}

// skeenConsenter guarda referências aos consenters SmartBFT e etcdraft reais
// do Fabric para permitir que shards configurados com SKEEN_BFT_ENGINE=smartbft
// ou SKEEN_CFT_ENGINE=etcdraft deleguem a eles a replicação intra-shard (ver
// chain.innerChain). Quando o canal não tem ConsenterMapping/SmartBFT nem
// EtcdRaft no config (skeen puro / motores simplificados), nenhum é usado.
type skeenConsenter struct {
	inner     *smartbft.Consenter
	innerRaft *etcdraft.Consenter
}

func New(inner *smartbft.Consenter, innerRaft *etcdraft.Consenter) consensus.Consenter {
	serverOnce.Do(func() {
		// B2 (revisor, 03/12/2026): a porta do protocolo anterior ao Algoritmo 3 (gRPC+10000) não tem autenticação; no
		// modo Algoritmo 3 com consenso ela não é aberta (o protocolo usa só a porta gRPC+20000, com certificados f+1).
		// Mesma condição que cria c.a3 em HandleChain; o Skeen-puro (sem motor) continua usando esta porta.
		if !(alg3Enabled() && (os.Getenv("SKEEN_BFT_ENGINE") == "smartbft" || os.Getenv("SKEEN_CFT_ENGINE") == "etcdraft")) {
			go startNetworkServer()
		}
		// Profiling de contenção de mutex/lock — desligado por padrão (custo
		// de runtime não-zero mesmo sem contenção real). Habilitado só para
		// investigação pontual via SKEEN_PROFILE_MUTEX=1 (usar junto com
		// ORDERER_GENERAL_PROFILE_ENABLED=true, que expõe /debug/pprof/mutex
		// e /debug/pprof/block via o servidor pprof nativo do Fabric).
		if os.Getenv("SKEEN_PROFILE_MUTEX") == "1" {
			runtime.SetMutexProfileFraction(1)
			runtime.SetBlockProfileRate(1)
			fabLogger.Info("[SKEEN-PROFILE] mutex/block profiling habilitado (SKEEN_PROFILE_MUTEX=1)")
		}
	})
	return &skeenConsenter{inner: inner, innerRaft: innerRaft}
}

func (s *skeenConsenter) HandleChain(support consensus.ConsenterSupport, metadata *common.Metadata) (consensus.Chain, error) {
	c := &chain{
		support:           support,
		channelID:         support.ChannelID(),
		clock:             0,
		local:             make(map[string]Timestamp),
		final:             make(map[string]Timestamp),
		acked:             make(map[string]bool),
		localBoundH:       make(map[string]*boundHeap),
		finalBoundH:       make(map[string]*boundHeap),
		unackedFinalCount: make(map[string]map[Timestamp]int),
		envelopes:         make(map[string]*common.Envelope),
		aborted:           make(map[string]time.Time),
		deliveryCh:        make(chan deliveryItem, int(skeenRequestPoolSize)),
		replicateQ:        newItemQueue(),
		haltCh:            make(chan struct{}),
		cft:               newCFTState(), // nil se CFT não configurado
		bft:               newBFTState(), // nil se BFT não configurado (exclusivo com CFT)
	}

	// Motor real: quando SKEEN_BFT_ENGINE=smartbft, delega a replicação
	// intra-shard ao consenter SmartBFT real do Fabric (Algoritmo 3 do
	// paper: A-broadcast local = protocolo BFT subjacente real). Exige que
	// o config do canal tenha ConsenterMapping/SmartBFT (ver perfis
	// SkeenBFTRealGenesis* em configtx.yaml e encoder.go case "skeen").
	// Algoritmo 3: o motor real recebe um support embrulhado, para que todo bloco comprometido (em
	// todas as réplicas) passe por alg3OnBlock — é o A-deliver do grupo.
	innerSupport := support
	if alg3Enabled() && (os.Getenv("SKEEN_BFT_ENGINE") == "smartbft" || os.Getenv("SKEEN_CFT_ENGINE") == "etcdraft") {
		c.a3 = newAlg3State(support.ChannelID())
		innerSupport = &alg3Support{ConsenterSupport: support, c: c}
		txtiming.SetBlockFilter(alg3BlockFilter)
	}

	if os.Getenv("SKEEN_BFT_ENGINE") == "smartbft" && s.inner != nil {
		innerChain, err := s.inner.HandleChain(innerSupport, metadata)
		if err != nil {
			return nil, err
		}
		c.innerChain = innerChain
	}

	// Motor real: quando SKEEN_CFT_ENGINE=etcdraft, delega a replicação
	// intra-shard ao consenter etcdraft real do Fabric. Exige que o config
	// do canal tenha um bloco EtcdRaft (ver perfis SkeenCFTRealGenesis* em
	// configtx.yaml e encoder.go case "skeen"). Mutuamente exclusivo com o
	// modo BFT real acima (mesmo campo c.innerChain, gating por env var).
	if os.Getenv("SKEEN_CFT_ENGINE") == "etcdraft" && s.innerRaft != nil {
		innerChain, err := s.innerRaft.HandleChain(innerSupport, metadata)
		if err != nil {
			return nil, err
		}
		c.innerChain = innerChain
	}

	// Coordenador dinâmico do Skeen-CFT (opt-in, ver chain_cft_coord.go):
	// só ativa se SKEEN_CFT_REPLICA_ID estiver definida — deployments antigos
	// que não setam essa env var mantêm o comportamento anterior inalterado.
	if c.a3 == nil {
		c.groupCoord = newGroupCoordState()
	}

	globalRegistry.mutex.Lock()
	globalRegistry.chains[support.ChannelID()] = c
	globalRegistry.mutex.Unlock()
	return c, nil
}

func (s *skeenConsenter) IsChannelMember(joinBlock *common.Block) (bool, error) { return true, nil }

// =============================================================================
// 7. STRUCT CHAIN
// =============================================================================

// batchEntry guarda uma transação cross-shard aguardando ser agrupada em lote.
type batchEntry struct {
	txID string
	dest []string
	env  *common.Envelope
}

type chain struct {
	support   consensus.ConsenterSupport
	channelID string

	mutex sync.Mutex // protege clock, local, final, acked
	clock uint64
	local map[string]Timestamp
	final map[string]Timestamp
	acked map[string]bool

	// localBoundH/finalBoundH/unackedFinalCount são o índice auxiliar que
	// torna tryDeliver() sub-quadrático — ver comentário detalhado junto a
	// tryDeliver(). Protegidos pelo MESMO c.mutex que local/final/acked
	// (mesma seção crítica, sem lock adicional).
	localBoundH       map[string]*boundHeap        // shard destino -> heap de (local[m'], txID) p/ pendentes SEM final
	finalBoundH       map[string]*boundHeap        // shard destino -> heap de (final[m''], txID) p/ pendentes COM final
	unackedFinalCount map[string]map[Timestamp]int // shard destino -> final -> quantos m'' com esse final ainda não acked
	// readyH: candidatas à entrega (final E acked), em ordem de (final, txID) — o tryDeliver só olha o topo (06/10/2026,
	// ver tryDeliver). Entradas obsoletas saem de forma preguiçosa.
	readyH boundHeap

	// envelopes fica FORA de c.mutex DE PROPÓSITO: Order() toca aqui a cada
	// transação individual (taxa cheia de submissão), bem mais frequente que
	// flushGroup/tryDeliver (uma vez por lote). Até 2026-08-31 isso vivia sob
	// c.mutex — profiling (SKEEN_PROFILE_MUTEX=1, ver bateria_profile_puro.sh)
	// mostrou 99,9% de toda a contenção de lock do processo concentrada
	// nesse mutex, com Order() e flushGroup/tryDeliver disputando o MESMO
	// lock em taxas de chamada muito diferentes. Separar essa
	// responsabilidade elimina a disputa sem mudar nenhuma regra de
	// ordenação (Global Total Order/Uniform Prefix Order continuam
	// exatamente como antes, protegidas por c.mutex).
	//
	// Usamos map comum + mutex PRÓPRIO (envelopesMu), não sync.Map: chegamos
	// a testar sync.Map (2026-08-31) e um teste A/B decisivo (binário antigo
	// vs novo, mesma config isolada 3 shards/cross=0) mostrou uma regressão
	// catastrófica sob carga sustentada (pool de admissão do shard 3 nunca
	// esvaziava, TPS caindo a ~30-50 com milhões de erros em execuções
	// repetidas). sync.Map é documentado como inadequado para o padrão de
	// acesso daqui — inserir e remover a MESMA chave repetidamente, em alto
	// volume, no mesmo mapa de vida longa — porque acumula "lápides"
	// internas de entradas deletadas; um mapa comum com mutex dedicado não
	// tem essa característica e ainda assim isola Order() do c.mutex
	// principal, que era o objetivo original.
	envelopesMu sync.Mutex
	envelopes   map[string]*common.Envelope // txID -> *common.Envelope

	// inFlight conta transações aceitas em Order() ainda não entregues ao
	// ledger (doDeliverToFabric). Order() rejeita novas submissões quando
	// inFlight >= skeenRequestPoolSize — ver comentário no var block acima.
	inFlight atomic.Int64

	// pendN = len(c.local): txs com timestamp ainda não entregues neste shard. Atualizado sob c.mutex a cada
	// inclusão/remoção; lido sem lock no caminho da tx local do Skeen-puro (C10): com nada pendente, a tx local
	// é entregue sem tocar c.mutex. Desatualizado "para mais" só manda a tx pelo caminho com lock (seguro).
	pendN atomic.Int64

	txStates      sync.Map
	candidatesBuf []string
	// deliveryCh substitui o antigo deliveryQ (mutex+cond+slice) — canal
	// nativo com buffer = skeenRequestPoolSize, consumido só por
	// deliveryLoop() (REFATOR 2026-09-18, ver comentário completo lá).
	deliveryCh chan deliveryItem
	replicateQ *itemQueue // fila sem capacidade fixa p/ replicatedDeliver, drenada fora de c.mutex
	haltCh     chan struct{}

	// pendingSince é tocado SÓ por deliveryLoop() (goroutine única que
	// também trata o corte por timeout — REFATOR 2026-09-18 fundiu o que
	// antes eram deliveryLoop + batchTimeoutLoop separadas). Sem mais de uma
	// goroutine acessando support.BlockCutter()/CreateNextBlock/WriteBlock,
	// não precisa de mutex nenhum (mesmo padrão do run() do etcdraft: estado
	// possuído por uma goroutine só, share-memory-by-communicating).
	pendingSince time.Time

	// aborted: txIDs cross-shard abortados (recusados pela admissão num dos
	// shards de destino) → instante do aborto. Mutex próprio, nunca pego
	// junto com c.mutex (ordem: c.mutex pode ser pego DEPOIS de soltar abortMu).
	abortMu sync.Mutex
	aborted map[string]time.Time

	// Batching cross-shard
	batchMu    sync.Mutex
	batchBuf   []batchEntry
	batchTimer *time.Timer

	// CFT: replicação intra-shard via Raft (nil = Level 1, sem replicação)
	cft *cftState

	// BFT: replicação intra-shard via protocolo BFT (Algoritmo 3 do paper)
	// Mutuamente exclusivo com cft. nil = sem replicação BFT.
	bft *bftState

	// innerChain, quando não-nil, é uma cadeia SmartBFT real (Fabric nativo)
	// que substitui totalmente o motor intra-shard simplificado (bft/cft)
	// para este canal — ver skeenConsenter.HandleChain e tryDeliver.
	innerChain consensus.Chain

	// groupCoord, quando não-nil (SKEEN_CFT_REPLICA_ID configurado), ativa o
	// coordenador dinâmico do Skeen-CFT: o papel de coordenador cross-shard
	// segue a liderança REAL do etcdraft (isCoordinator/innerChain.IsLeader),
	// em vez de ficar fixo numa réplica — ver chain_cft_coord.go.
	groupCoord *groupCoordState

	// a3, quando não-nil (SKEEN_ALG3=1 com motor real), ativa o Algoritmo 3 do artigo — ver
	// chain_alg3.go. Nesse modo groupCoord fica nil: o estado Skeen é replicado pelo próprio
	// consenso do shard (A-broadcast START_LOCAL/FINAL_LOCAL), não por SYNC.
	a3 *alg3State
}

// InnerBFTChain expõe a cadeia SmartBFT real interna (quando presente) para
// que orderer/consensus/smartbft.Consenter.ReceiverByChain consiga rotear
// mensagens de cluster (Step/ConsensusRequest) vindas de outras réplicas até
// ela — sem isso, seguidoras descartam as mensagens porque o canal está
// registrado no registrar como *skeen.chain, não como *smartbft.BFTChain.
func (c *chain) InnerBFTChain() consensus.Chain { return c.innerChain }

// InnerCFTChain expõe a cadeia etcdraft real interna (quando presente) para
// que orderer/consensus/etcdraft.Consenter.ReceiverByChain consiga rotear
// mensagens de cluster (Step) vindas de outras réplicas até ela — mesmo
// motivo/mecanismo de InnerBFTChain acima, mas para o serviço de cluster
// legado do etcdraft (orderer.Cluster), que é separado do ClusterNodeService
// usado pelo smartbft.
func (c *chain) InnerCFTChain() consensus.Chain { return c.innerChain }

func (c *chain) Configure(env *common.Envelope, configSeq uint64) error { return nil }
func (c *chain) WaitReady() error                                       { return nil }
func (c *chain) Errored() <-chan struct{}                               { return nil }

func (c *chain) Start() {
	go c.deliveryLoop()
	go c.replicateLoop()
	switch {
	case c.innerChain != nil:
		c.innerChain.Start()
		fabLogger.Infof("🟢 [SKEEN-BFT-REAL] Partição %s iniciada (motor SmartBFT real)", c.channelID)
	case c.bft != nil:
		c.startBFT()
	case c.cft != nil:
		c.startRaft()
		fabLogger.Infof("🟢 [SKEEN-CFT] Partição %s iniciada (nó Raft %d/%d)",
			c.channelID, c.cft.myRaftID, len(c.cft.raftPeers))
	default:
		fabLogger.Info("🟢 [SKEEN] Partição " + c.channelID + " iniciada")
	}
	if c.a3 != nil {
		go c.alg3StartNet() // insiste na porta sem travar a partida do canal
	}
	if c.groupCoord != nil {
		c.startGroupCoordServer()
		go c.watchCoordinatorTransition()
		fabLogger.Infof("🟢 [SKEEN-%s] Coordenador dinâmico ativo (réplica %d/%d, quorum=%d)",
			strings.ToUpper(c.groupCoord.mode), c.groupCoord.myReplicaID, c.groupCoord.replicaCount, c.groupCoord.quorumTotal)
	}
}

// isCoordinator reporta se ESTA réplica deve atuar como coordenador Skeen
// cross-shard neste instante. Para o motor real (innerChain), delega à
// liderança Raft/BFT real quando exposta (ver etcdraft.Chain.IsLeader);
// para o Raft caseiro legado (c.cft), usa isLeader(); nos demais casos
// (skeen puro, ou motor real sem introspecção de liderança) sempre true —
// preserva o comportamento anterior.
func (c *chain) isCoordinator() bool {
	if c.innerChain != nil {
		if lc, ok := c.innerChain.(interface{ IsLeader() bool }); ok {
			return lc.IsLeader()
		}
		return true
	}
	if c.cft != nil {
		return c.isLeader()
	}
	return true
}

func (c *chain) Halt() {
	if c.innerChain != nil {
		c.innerChain.Halt()
	}
	close(c.haltCh)
	c.replicateQ.closeQueue()
}

// =============================================================================
// 8. DELIVERY LOOP
// =============================================================================

// deliveryLoop é a ÚNICA goroutine que possui support.BlockCutter()/
// CreateNextBlock/WriteBlock/pendingSince — igual ao padrão do run() do
// etcdraft (um select só, tratando tanto chegada de item quanto o timer de
// corte por timeout na mesma goroutine, share-memory-by-communicating, sem
// nenhum mutex). Antes (até 2026-09-18) isso era deliveryLoop (consumia
// deliveryQ, um mutex+cond+slice caseiro) + batchTimeoutLoop (goroutine
// separada, ticker de 200ms) coordenadas por commitMu — a fusão elimina o
// mutex por completo em vez de só trocar a estrutura de dados da fila,
// porque a fonte real da necessidade de lock nunca foi "mutex vs channel na
// entrada", foi ter DUAS goroutines tocando o mesmo estado.
//
// O corte por timeout continua necessário: sem ele, um canal Skeen com
// tráfego baixo (poucas transações espaçadas) nunca corta bloco nenhum —
// BlockCutter().Ordered() só devolve um lote pronto quando enche por
// contagem/tamanho (achado em 2026-09-14, investigando por que uma
// transação isolada nunca aparecia via Deliver apesar de aceita no
// Broadcast).
func (c *chain) deliveryLoop() {
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-c.haltCh:
			return
		case item := <-c.deliveryCh:
			c.doDeliverToFabric(item.txID, item.env)
		case <-ticker.C:
			if !c.pendingSince.IsZero() && time.Since(c.pendingSince) >= c.support.SharedConfig().BatchTimeout() {
				if batch := c.support.BlockCutter().Cut(); len(batch) > 0 {
					block := c.support.CreateNextBlock(batch)
					c.support.WriteBlock(block, nil)
				}
				c.pendingSince = time.Time{}
			}
		}
	}
}

// replicateLoop chama replicatedDeliver sequencialmente para cada item pronto
// para entrega, na ordem em que tryDeliver os enfileirou em c.replicateQ.
// Roda FORA de c.mutex — mesmo que a réplica CFT/BFT esteja lenta para
// consumir (ex.: fsync do WAL em modo real), isso não trava a admissão de
// novas transações em Order(), que só precisa de c.mutex por um instante.
func (c *chain) replicateLoop() {
	for {
		item, ok := c.replicateQ.pop()
		if !ok {
			return
		}
		c.replicatedDeliver(item)
	}
}

func (c *chain) doDeliverToFabric(txID string, env *common.Envelope) {
	// Ponto único de commit real (WriteBlock) para todo txID aceito em
	// Order() — decrementa aqui, não em tryDeliver, porque tryDeliver só
	// move a tx da fila de destinos para o pipeline de replicação; o commit
	// efetivo (e portanto a liberação de uma vaga no pool) só acontece aqui.
	c.inFlight.Add(-1)
	if env == nil {
		return
	}
	batches, pending := c.support.BlockCutter().Ordered(env)
	for _, batch := range batches {
		block := c.support.CreateNextBlock(batch)
		c.support.WriteBlock(block, nil)
	}
	if pending {
		if c.pendingSince.IsZero() {
			c.pendingSince = time.Now()
		}
	} else {
		c.pendingSince = time.Time{}
	}
	c.txStates.Delete(txID)
	// Para TXs intra (bypass), o envelope não foi removido por tryDeliver.
	// Para TXs cross, tryDeliver já deletou — esta chamada é no-op.
	c.envelopesMu.Lock()
	delete(c.envelopes, txID)
	c.envelopesMu.Unlock()
}

// loadEnvelope lê c.envelopes[txID] sob envelopesMu (nunca sob c.mutex —
// ver comentário no campo `envelopes` da struct chain).
func (c *chain) loadEnvelope(txID string) (*common.Envelope, bool) {
	c.envelopesMu.Lock()
	env, ok := c.envelopes[txID]
	c.envelopesMu.Unlock()
	return env, ok
}

// deleteEnvelope remove c.envelopes[txID] sob envelopesMu.
func (c *chain) deleteEnvelope(txID string) {
	c.envelopesMu.Lock()
	delete(c.envelopes, txID)
	c.envelopesMu.Unlock()
}

// loadOrStoreEnvelope insere env sob txID se ainda não existir, sob
// envelopesMu; retorna (valor existente ou o recém-inserido, true se já
// existia antes desta chamada) — mesma semântica de sync.Map.LoadOrStore.
func (c *chain) loadOrStoreEnvelope(txID string, env *common.Envelope) (*common.Envelope, bool) {
	c.envelopesMu.Lock()
	defer c.envelopesMu.Unlock()
	if existing, ok := c.envelopes[txID]; ok {
		return existing, true
	}
	c.envelopes[txID] = env
	return env, false
}

// =============================================================================
// 9. HELPERS DE TXSTATE
// =============================================================================

func (c *chain) getOrCreateTxState(txID string, dest []string) *txState {
	if v, ok := c.txStates.Load(txID); ok {
		return v.(*txState)
	}
	ts := &txState{localTSRecv: make(map[string]Timestamp), ackRecv: make(map[string]bool), dest: dest}
	actual, _ := c.txStates.LoadOrStore(txID, ts)
	return actual.(*txState)
}

// =============================================================================
// 10. ORDER
// =============================================================================

func (c *chain) Order(env *common.Envelope, configSeq uint64) error {
	payload, _ := protoutil.UnmarshalPayload(env.Payload)
	chdr, _ := protoutil.UnmarshalChannelHeader(payload.Header.ChannelHeader)
	txID := chdr.TxId
	if txID == "" {
		txID = fmt.Sprintf("tx-%d", time.Now().UnixNano())
	}
	// C5: os prefixos de controle do Algoritmo 3 só podem nascer dentro do orderer (FINAL_LOCAL e relay de
	// START vão direto ao consenso); vindos do Broadcast, seriam interpretados como mensagens do protocolo.
	if strings.HasPrefix(txID, "SKFINAL_") || strings.HasPrefix(txID, "SKSTART_") {
		return fmt.Errorf("skeen: txID %q usa prefixo reservado do protocolo", txID)
	}
	// C4: destino repetido ou de canal inexistente travaria o shard (ninguém produziria o TS que falta), e uma
	// tx que não inclui este canal não deveria ter chegado aqui.
	dest, okDest := parseDest(txID, c.channelID)
	if !okDest || !contains(dest, c.channelID) {
		return fmt.Errorf("skeen: destino inválido em %q (repetido, canal inexistente ou sem %s)", txID, c.channelID)
	}

	// Admissão limitada (paridade com RequestPoolSize do SmartBFT): rejeita
	// a submissão se o número de transações aceitas-e-ainda-não-entregues
	// já atingiu o limite, em vez de aceitar sempre e deixar o backlog
	// crescer sem que o cliente saiba.
	if c.a3 != nil && c.innerChain != nil {
		return c.alg3Order(env, dest, configSeq)
	}

	cross := len(dest) > 1
	if cross && c.isAborted(txID) {
		return fmt.Errorf("skeen: cross-shard tx %s was aborted (rejected by another destination shard)", txID)
	}
	if c.inFlight.Load() >= skeenRequestPoolSize {
		// Transação cross aceita só em parte: se ESTE shard recusa por pool
		// cheio e outro destino aceita, o outro fica esperando para sempre o
		// LOCAL-TS daqui — e o local[] dela bloqueia a entrega de tudo que
		// vem depois naquele shard (mesmo sem falha nenhuma). Por isso a
		// recusa vira aborto definitivo: marca o txID e avisa os demais
		// destinos (ABORT), que descartam o estado dela. Não aborta se a tx
		// já foi aceita aqui antes (reenvio do cliente) nem numa réplica que
		// não é a coordenadora (ela não participa do protocolo).
		if cross && (c.groupCoord == nil || c.isCoordinator()) {
			if _, aceita := c.loadEnvelope(txID); !aceita {
				c.abortLocal(txID, dest)
			}
		}
		return fmt.Errorf("skeen: request pool full (>= %d in flight)", skeenRequestPoolSize)
	}

	// Coordenador dinâmico (opt-in, ver chain_cft_coord.go): só a réplica que
	// é atualmente o líder Raft real processa a submissão. Rejeitar aqui
	// evita que uma réplica seguidora rode o protocolo Skeen cross-shard em
	// paralelo/desincronizada do líder (split-brain do estado local/final).
	// Só ativa quando SKEEN_CFT_REPLICA_ID está configurada — deployments
	// antigos sem essa env var mantêm o comportamento anterior.
	if c.groupCoord != nil && !c.isCoordinator() {
		return fmt.Errorf("skeen: not coordinator (replica %d of shard %s); retry against another replica",
			c.groupCoord.myReplicaID, c.channelID)
	}

	// -------------------------------------------------------------------------
	// Fast-path intra-shard (só no modo motor real, innerChain != nil).
	//
	// Quando a transação NÃO é cross-shard, nenhum outro shard participa da
	// ordem dela: o handshake Skeen (batching de crossBatchTimeout, atribuição
	// de Timestamp, LOCAL-TS/ACK consigo mesmo, tryDeliver, e a serialização
	// de TODAS as entregas pelo replicateLoop de goroutina única) é puro
	// overhead — custo de CPU por transação e +crossBatchTimeout de latência,
	// sem nenhum ganho de ordenação. Entregar direto ao etcdraft/SmartBFT real
	// reproduz exatamente o caminho do orderer nativo do Fabric, que é o
	// comportamento esperado para uma tx single-shard (e o que faz um shard
	// Skeen-CFT/BFT com cross=0 colar no Raft/BFT-SMaRt nativo).
	//
	// O pipeline cross-shard (enqueueCrossBatch em diante) só engata para
	// transações "CROSS_...". Skeen puro (innerChain == nil) continua passando
	// tudo pelo pipeline — lá ele também É o mecanismo de corte de bloco.
	if c.innerChain != nil && len(dest) == 1 && dest[0] == c.channelID {
		return c.innerChain.Order(env, configSeq)
	}

	// Fast-path intra-shard pro Skeen puro (innerChain == nil): sem motor
	// real pra delegar, mas também sem necessidade do pipeline cross-shard
	// (timestamp, handshake LOCAL-TS/ACK mesmo que "consigo mesmo", boundHeap,
	// tryDeliver) já que não há outro shard envolvido nessa transação — esse
	// pipeline só existe pra coordenar shards DIFERENTES. Envia direto pro
	// deliveryCh, o canal que deliveryLoop() consome sequencialmente via
	// doDeliverToFabric — preserva a serialização de BlockCutter/WriteBlock
	// (não thread-safe, por isso só chamado por aquele consumidor único), só
	// pula o handshake que não faz sentido sem cross-shard.
	//
	// REVERT 2026-09-18 (histórico): uma tentativa anterior chamou
	// doDeliverToFabric() DIRETO daqui (sem fila/canal nenhum), assumindo que
	// bastava commitMu pra serializar BlockCutter/WriteBlock. Bateria real
	// mostrou oscilação forte e inexplicada (+11% a -34%) — revertida na
	// hora. Hipótese confirmada depois: o problema nunca foi "temos uma fila
	// de mais" — foi commitMu sendo disputado por até centenas de goroutines
	// concorrentes (uma por Order() em voo) em vez de só 2 (deliveryLoop +
	// batchTimeoutLoop).
	//
	// REFATOR 2026-09-18 (este): deliveryQ (mutex+cond+slice) virou
	// deliveryCh (chan nativo, buffer=skeenRequestPoolSize — nunca bloqueia
	// o send aqui porque inFlight já limita transitivamente quantos itens
	// cabem no canal, ver comentário em skeenRequestPoolSize), E
	// deliveryLoop/batchTimeoutLoop foram fundidas numa goroutine só (ver
	// deliveryLoop). Isso SIM elimina commitMu por completo — sem reintroduzir
	// a disputa de muitas goroutines que causou a oscilação do revert acima,
	// porque continua havendo exatamente 1 consumidor sequencial do lado de
	// dentro (só trocou a implementação da fila que alimenta esse consumidor).
	//
	// C10 (05/10/2026): a tx local também recebe timestamp do Skeen — um único grupo, então local = final =
	// ⟨clock, Gi⟩ sem troca de LOCAL-TS/ACK —, e só é entregue depois das tx cross pendentes neste shard com
	// timestamp menor. Sem isso uma tx local podia ser entregue antes de uma cross mais antiga ainda pendente
	// aqui (fere a ordem de tempo real). Se nada está pendente, nenhuma tx anterior falta e nenhuma futura terá
	// timestamp menor: entrega na hora, pela mesma fila do tryDeliver (preserva a ordem de entrega no ledger).
	if c.innerChain == nil && len(dest) == 1 && dest[0] == c.channelID {
		if _, jaSei := c.loadOrStoreEnvelope(txID, env); jaSei {
			return nil
		}
		c.inFlight.Add(1)
		if c.pendN.Load() == 0 {
			// Nada pendente: nenhuma tx anterior falta e toda tx futura vem depois desta — entrega já, sem
			// c.mutex (o lock por tx custou ~40% da vazão do Skeen-puro sem cross no teste local de 05/10). O
			// bloco pode ficar à frente de uma cross já entregue que ainda está na replicateQ: a ordem no ledger
			// não é a ordem de entrega (item C8 do plano); a marca D, sim.
			txtiming.RecordDelivered(c.channelID, txID)
			c.deliveryCh <- deliveryItem{txID: txID, env: env}
			return nil
		}
		c.mutex.Lock()
		c.clock++
		ts := Timestamp{Clock: c.clock, Node: c.channelID}
		if len(c.local) == 0 && len(c.final) == 0 {
			// Alg. 1: depois da linha 24, antes da 25 (marca D)
			txtiming.RecordDelivered(c.channelID, txID)
			c.replicateQ.push(deliveryItem{txID: txID, env: env})
		} else {
			c.local[txID] = ts
			c.final[txID] = ts
			c.acked[txID] = true
			c.getOrCreateTxState(txID, dest)
			c.addFinalBound(txID, ts, dest)
			c.pendN.Store(int64(len(c.local)))
			// sem tryDeliver aqui: com algo pendente, esta tx (timestamp maior que todos) espera; o tryDeliver
			// chamado quando as cross pendentes andarem a entrega (chamá-lo a cada tx local reintroduziria o
			// custo O(N²) corrigido em 2026-09-02)
		}
		c.mutex.Unlock()
		return nil
	}

	// Cross-shard: acumula no buffer de lote. LoadOrStore mantém o
	// check-and-insert atômico (evita enfileirar a mesma txID duas vezes
	// sob retry do cliente) sem precisar de c.mutex — ver comentário no
	// campo `envelopes` da struct chain sobre por que isso foi separado.
	if _, jaSei := c.loadOrStoreEnvelope(txID, env); jaSei {
		return nil
	}
	c.inFlight.Add(1)

	c.enqueueCrossBatch(txID, dest, env)
	return nil
}

// =============================================================================
// 11. BATCHING CROSS-SHARD
// =============================================================================

// enqueueCrossBatch acumula a transação no buffer. Quando o buffer atinge
// crossBatchSize ou o timer expira, dispara flushBatch().
func (c *chain) enqueueCrossBatch(txID string, dest []string, env *common.Envelope) {
	c.batchMu.Lock()
	c.batchBuf = append(c.batchBuf, batchEntry{txID: txID, dest: dest, env: env})
	size := len(c.batchBuf)

	if size == 1 {
		// Primeiro item do lote — arma o timer de timeout.
		c.batchTimer = time.AfterFunc(crossBatchTimeout, func() {
			c.batchMu.Lock()
			if len(c.batchBuf) > 0 {
				c.batchMu.Unlock()
				c.flushBatch()
			} else {
				c.batchMu.Unlock()
			}
		})
	}

	if size >= crossBatchSize {
		// Lote cheio — cancela timer e dispara imediatamente.
		if c.batchTimer != nil {
			c.batchTimer.Stop()
			c.batchTimer = nil
		}
		c.batchMu.Unlock()
		c.flushBatch()
		return
	}
	c.batchMu.Unlock()
}

// flushBatch drena o buffer atual e particiona por conjunto de destinos
// antes de disparar as rodadas Skeen. Um lote misturando destinos diferentes
// (ex.: transações single-chain acumuladas junto com cross-shard no mesmo
// intervalo de tempo) forçaria as single-chain a esperar um round-trip
// cross-shard desnecessário e corromperia a semântica de destino usada por
// sharesDestination/tryDeliver (todo txID do lote herdava o allDest da união,
// mesmo quando seu próprio destino original era só o shard local). Cada
// grupo de mesmo destino roda sua própria rodada Skeen independente.
func (c *chain) flushBatch() {
	c.batchMu.Lock()
	if len(c.batchBuf) == 0 {
		c.batchMu.Unlock()
		return
	}
	entries := c.batchBuf
	c.batchBuf = nil
	c.batchMu.Unlock()

	groups := make(map[string][]batchEntry)
	var order []string
	for _, e := range entries {
		destCopy := append([]string(nil), e.dest...)
		sort.Strings(destCopy)
		key := strings.Join(destCopy, ",")
		if _, ok := groups[key]; !ok {
			order = append(order, key)
		}
		groups[key] = append(groups[key], e)
	}
	for _, key := range order {
		c.flushGroup(groups[key])
	}
}

// flushGroup inicia UMA rodada Skeen para um lote de transações que
// compartilham exatamente o mesmo conjunto de destinos.
func (c *chain) flushGroup(entries []batchEntry) {
	allDest := append([]string(nil), entries[0].dest...)
	sort.Strings(allDest)

	// batchLeader só identifica esta rodada na mensagem de rede (log/depuração
	// e como TxID "representante" do SkeenMsg) — NÃO é mais usado como chave
	// de rendezvous (ver registerLocalTS/registerAck): cada shard bateia de
	// forma independente, então o líder que ESTE lado escolhe quase nunca
	// coincide com o que o outro lado escolheu para as mesmas transações.
	// Rastrear o handshake por TxID individual (chave real e estável nos dois
	// lados) é o que corrige o bug de rendezvous sob carga cross-shard.
	batchLeader := entries[0].txID
	txIDs := make([]string, len(entries))
	for i, e := range entries {
		txIDs[i] = e.txID
	}
	for _, txID := range txIDs {
		c.getOrCreateTxState(txID, allDest)
	}

	// Leitura dos envelopes fica FORA de c.mutex (protegida por
	// envelopesMu, independente desse lock) — encurta a seção crítica que
	// outras goroutines em Order()/flushGroup/tryDeliver disputam.
	envs := make(map[string]*common.Envelope, len(txIDs))
	for _, txID := range txIDs {
		if env, ok := c.loadEnvelope(txID); ok {
			envs[txID] = env
		}
	}

	// Transações abortadas (ABORT de outro shard de destino, ver handleAbort)
	// saem do lote antes de ganhar timestamp.
	txIDs = c.dropAborted(txIDs)
	if len(txIDs) == 0 {
		return
	}
	batchLeader = txIDs[0]

	// CORREÇÃO 1 (2026-09-25): um relógio POR TRANSAÇÃO (clock++ por tx), não
	// um único timestamp para o lote inteiro. Com timestamp de lote, duas txs
	// do mesmo lote aqui podiam terminar com o MESMO final (o max escolhia o
	// timestamp deste shard para as duas) e o desempate em tryDeliver
	// dependia da ordem de iteração do map — shards diferentes podiam entregar
	// o par em ordens opostas (violação de ordem total global). Com relógio
	// por tx, (Clock, Node) é único por tx e o final nunca empata entre txs.
	c.mutex.Lock()
	tss := make([]Timestamp, len(txIDs))
	clocks := make([]uint64, len(txIDs))
	for i, txID := range txIDs {
		c.clock++
		tss[i] = Timestamp{Clock: c.clock, Node: c.channelID}
		clocks[i] = c.clock
		c.local[txID] = tss[i]
		c.addLocalBound(txID, tss[i], allDest)
	}
	c.pendN.Store(int64(len(c.local)))
	wm := c.clock
	c.mutex.Unlock()
	meuTS := tss[0]

	// Coordenador dinâmico (opt-in): replica {tx, dest, env, timestamp
	// local} para maioria do grupo Raft. A garantia que isso protege é
	// específica: "se este processo cair logo em seguida, outra réplica do
	// grupo já conhece o MESMO local[m], em vez de ter que recalcular um
	// valor potencialmente divergente do que já foi ANUNCIADO CROSS-SHARD"
	// — violaria Global Total Order. Essa garantia só importa quando existe
	// de fato um anúncio cross-shard a proteger (remote não-vazio); por
	// isso computamos remotePeers ANTES, e só bloqueamos flushGroup
	// esperando o quorum do replicateSync no caso com destino remoto.
	//
	// Achado em 2026-09-04 (investigação de por que até 1 shard, cross=0,
	// já fica ~3x mais lento que o Raft nativo): no caso degenerado (sem
	// shard remoto, cross=0 ou destino é só o próprio shard) não existe
	// broadcast LOCAL-TS nenhum para proteger — replicateSync() aí serve
	// só para o resume de failover DESTE shard, não para consistência entre
	// shards. Esperar por ele antes de seguir empilha uma segunda rodada de
	// rede inteira (o quorum SYNC) em série com a rodada real de consenso
	// (etcdraft/SmartBFT) que vem depois, sem necessidade — dispará-lo em
	// goroutine deixa as duas rodadas correrem em paralelo, cortando essa
	// cauda quase pela metade. O retorno de replicateSync já era ignorado
	// mesmo no caminho síncrono (nenhum código depende dele), então não há
	// mudança de contrato aqui, só de quando o resultado fica disponível.
	remote := remotePeers(allDest, c.channelID)
	if c.groupCoord != nil {
		if len(remote) > 0 {
			c.groupCoord.replicateSync(txIDs, allDest, envs, tss, wm)
		} else {
			go c.groupCoord.replicateSync(txIDs, allDest, envs, tss, wm)
		}
	}

	logger.log("📦 [BATCH] Lote de %d txs (leader=%s) ts=%d..%d → broadcast LOCAL-TS\n",
		len(txIDs), batchLeader, meuTS.Clock, wm)

	// Otimização self-send: registra o próprio LOCAL-TS diretamente no estado
	// de CADA txID (não só do batchLeader) — ver registerLocalTS.
	readyFinal, finalByTx := c.registerLocalTS(txIDs, allDest, c.channelID, tss)

	if len(remote) > 0 {
		go c.broadcast(remote, SkeenMsg{
			Type:   "LOCAL-TS",
			TxID:   batchLeader,
			TxIDs:  txIDs,
			Dest:   allDest,
			Sender: c.channelID,
			TS:     meuTS,
			Clocks: clocks,
		})
	}

	if len(readyFinal) == 0 {
		return
	}

	c.mutex.Lock()
	for _, txID := range readyFinal {
		maxTS := finalByTx[txID]
		c.final[txID] = maxTS
		c.addFinalBound(txID, maxTS, allDest)
		if c.clock < maxTS.Clock {
			c.clock = maxTS.Clock
		}
	}
	c.mutex.Unlock()

	if len(remote) == 0 {
		// Caso degenerado (destino é só o próprio shard): não há round de
		// ACK a fazer com ninguém, entrega direto.
		c.mutex.Lock()
		for _, txID := range readyFinal {
			c.acked[txID] = true
			c.markAcked(txID, allDest)
		}
		c.tryDeliver()
		c.mutex.Unlock()
		return
	}

	c.selfAckAndPropagate(readyFinal, allDest)
}

// registerLocalTS registra o timestamp local `ts` (vindo de `sender`) para
// cada txID em txIDs, na txState daquele txID especificamente (não numa
// txState compartilhada por "líder de lote"). Retorna os txIDs cujo
// localTSRecv acabou de ficar completo (todos os destinos já reportaram)
// junto com o timestamp final (máximo) calculado para cada um. Chamado tanto
// pelo self-send (flushGroup) quanto pela recepção de LOCAL-TS remoto
// (handleMessage) — é essa chave por TxID, e não por batchLeader, que corrige
// o bug de rendezvous: os dois lados podem batear as MESMAS transações em
// lotes diferentes (líderes diferentes) e ainda assim convergir, porque cada
// lado sempre escreve/lê pelo TxID real, não por um identificador sintético
// escolhido de forma independente por cada shard.
func (c *chain) registerLocalTS(txIDs []string, dest []string, sender string, tss []Timestamp) ([]string, map[string]Timestamp) {
	var ready []string
	final := make(map[string]Timestamp)
	for i, txID := range txIDs {
		st := c.getOrCreateTxState(txID, dest)
		st.mu.Lock()
		st.localTSRecv[sender] = tss[i]
		if len(st.localTSRecv) == len(dest) {
			var maxTS Timestamp
			for _, v := range st.localTSRecv {
				if maxTS.LessThan(v) {
					maxTS = v
				}
			}
			final[txID] = maxTS
			ready = append(ready, txID)
		}
		st.mu.Unlock()
	}
	return ready, final
}

// registerAck registra o ACK de `sender` para cada txID em txIDs (na txState
// individual de cada um — mesmo motivo do registerLocalTS). Retorna os txIDs
// cujo ackRecv acabou de ficar completo.
func (c *chain) registerAck(txIDs []string, dest []string, sender string) []string {
	var ready []string
	for _, txID := range txIDs {
		v, ok := c.txStates.Load(txID)
		if !ok {
			continue
		}
		st := v.(*txState)
		st.mu.Lock()
		st.ackRecv[sender] = true
		if len(st.ackRecv) == len(dest) {
			ready = append(ready, txID)
		}
		st.mu.Unlock()
	}
	return ready
}

// selfAckAndPropagate registra o ACK deste shard para os txIDs recém-prontos
// (final[txID] já definido), entrega os que já fecharem quorum de ACK
// sozinhos (caso o ACK remoto já tenha chegado antes, corrida benigna), e
// encaminha um ACK para os destinos remotos com o conjunto inteiro.
func (c *chain) selfAckAndPropagate(txIDs []string, dest []string) {
	ackReady := c.registerAck(txIDs, dest, c.channelID)
	if len(ackReady) > 0 {
		c.mutex.Lock()
		for _, txID := range ackReady {
			c.acked[txID] = true
			c.markAcked(txID, dest)
		}
		c.tryDeliver()
		wm := c.clock
		c.mutex.Unlock()
		// Best-effort (não bloqueia o caminho crítico): informa o grupo que
		// estes txIDs fecharam ACK, só para acelerar um eventual resume após
		// troca de coordenador. Não é necessário para correção — um resume
		// sem essa informação apenas reenvia o ACK cross-shard (idempotente).
		if c.groupCoord != nil {
			c.groupCoord.replicateAckAsync(ackReady, wm)
		}
	}
	if remote := remotePeers(dest, c.channelID); len(remote) > 0 {
		go c.broadcast(remote, SkeenMsg{
			Type:   "ACK",
			TxID:   txIDs[0],
			TxIDs:  txIDs,
			Dest:   dest,
			Sender: c.channelID,
		})
	}
}

// =============================================================================
// 12. HANDLE MESSAGE
// =============================================================================

func (c *chain) handleMessage(msg SkeenMsg) {
	// B2: no modo Algoritmo 3 nenhuma mensagem do protocolo anterior é aceita (não têm prova; uma LOCAL-TS forjada
	// fixava final[m] e acked e fazia a réplica entregar sem consenso nem certificado).
	if c.a3 != nil {
		return
	}
	// Coordenador dinâmico (opt-in): como toda mensagem cross-shard agora é
	// enviada a TODAS as réplicas candidatas do shard destino (ver
	// destReplicaCount/broadcast), só a réplica que É atualmente a
	// coordenadora real deve processá-la — as demais descartam. Sem isso,
	// múltiplas réplicas rodariam o protocolo Skeen em paralelo (split-brain).
	if c.groupCoord != nil && !c.isCoordinator() {
		return
	}
	// Normaliza: mensagens sem TxIDs (intra-shard legado) usam TxID singular.
	if len(msg.TxIDs) == 0 {
		msg.TxIDs = []string{msg.TxID}
	}

	switch msg.Type {
	case "ABORT":
		c.handleAbort(msg.TxIDs)

	case "LOCAL-TS":
		tss := make([]Timestamp, 0, len(msg.TxIDs))
		ids := make([]string, 0, len(msg.TxIDs))
		for i, txID := range msg.TxIDs {
			if c.isAborted(txID) {
				continue // abortada aqui: não recria estado para ela
			}
			ids = append(ids, txID)
			tss = append(tss, msg.tsOf(i))
		}
		if len(ids) == 0 {
			return
		}
		msg.TxIDs = ids
		readyFinal, finalByTx := c.registerLocalTS(msg.TxIDs, msg.Dest, msg.Sender, tss)
		if len(readyFinal) == 0 {
			return
		}

		c.mutex.Lock()
		for _, txID := range readyFinal {
			maxTS := finalByTx[txID]
			c.final[txID] = maxTS
			c.addFinalBound(txID, maxTS, msg.Dest)
			if c.clock < maxTS.Clock {
				c.clock = maxTS.Clock
			}
		}
		c.tryDeliver()
		c.mutex.Unlock()

		logger.log("✅ [ACK-BATCH] %d/%d txs do lote de %s prontos\n",
			len(readyFinal), len(msg.TxIDs), msg.Sender)

		c.selfAckAndPropagate(readyFinal, msg.Dest)

	case "ACK":
		ackReady := c.registerAck(msg.TxIDs, msg.Dest, msg.Sender)
		if len(ackReady) == 0 {
			return
		}

		c.mutex.Lock()
		for _, txID := range ackReady {
			c.acked[txID] = true
			c.markAcked(txID, msg.Dest)
		}
		c.tryDeliver()
		c.mutex.Unlock()
	}
}

// =============================================================================
// 13. TRY DELIVER
// =============================================================================

// ---------------------------------------------------------------------------
// Índice auxiliar de tryDeliver (2026-09-02)
//
// A checagem original de "m pode entregar?" comparava cada candidato contra
// TODOS os outros txIDs pendentes (for mPrime := range c.local) — O(N²) no
// tamanho do backlog N. Isso ficou escondido enquanto N ficava pequeno, mas
// sob 3+ shards concorrentes competindo por CPU o backlog cresce o
// suficiente para o custo por chamada explodir, segurando c.mutex por cada
// vez mais tempo e causando um ciclo vicioso (mais goroutines esperando o
// lock → mais lotes acumulados → tryDeliver ainda mais caro). Confirmado por
// dump de goroutines (go tool pprof): 85% delas presas em flushGroup
// esperando c.mutex.Lock(), com N crescendo sem limite. Duas correções
// anteriores (sync.Map→map em envelopes, canal→fila sem capacidade fixa) e
// uma mitigação (reduzir o timeout de lote) NÃO tocavam esse algoritmo e por
// isso não resolveram nada — o gargalo sempre foi este.
//
// A regra original, por par (m, mPrime) que compartilham destino:
//   - se mPrime já tem final: seguro se final[m] < final[mPrime] (ou empate
//     exato E mPrime já acked — mesmo lote, entregam juntos);
//   - se mPrime ainda NÃO tem final: seguro se final[m] < local[mPrime]
//     (cota inferior — o final futuro de mPrime só pode ser >= local[mPrime]).
//
// Como Timestamp é ordem total (LessThan, ver linha ~33), comparar contra o
// MÍNIMO de cada grupo é equivalente a comparar contra todos os elementos do
// grupo — droduzindo exatamente o mesmo resultado em O(log N) por destino em
// vez de O(N). Mantemos, por shard de destino s:
//   - localBoundH[s]  : heap dos local[mPrime] de pendentes SEM final;
//   - finalBoundH[s]  : heap dos final[mPrime] de pendentes COM final;
//   - unackedFinalCount[s][ts] : quantos pendentes com final==ts em s ainda
//     não estão acked — substitui a checagem "mPrime também está acked?" do
//     caso de empate, sem precisar inspecionar cada um individualmente.
// Entradas obsoletas (já entregues) são descartadas de forma preguiçosa —
// comparando contra c.local/c.final, a fonte de verdade — na hora de ler o
// mínimo, então nenhuma remoção explícita é necessária nesses heaps.
// ---------------------------------------------------------------------------

func (c *chain) boundHeapFor(m map[string]*boundHeap, s string) *boundHeap {
	h, ok := m[s]
	if !ok {
		h = &boundHeap{}
		heap.Init(h)
		m[s] = h
	}
	return h
}

// addLocalBound registra (ts, txID) no índice de local por shard de destino.
// Chamar logo após c.local[txID] = ts, sob c.mutex.
func (c *chain) addLocalBound(txID string, ts Timestamp, dest []string) {
	for _, s := range dest {
		heap.Push(c.boundHeapFor(c.localBoundH, s), boundEntry{ts: ts, txID: txID})
	}
}

// addFinalBound registra (ts, txID) no índice de final por shard de destino,
// e conta como "não-acked" ali SALVO se txID já estiver acked neste instante
// (cobre a corrida em que o ACK chega antes do LOCAL-TS ser processado
// localmente — ver markAcked). Chamar logo após c.final[txID] = ts, sob
// c.mutex.
func (c *chain) addFinalBound(txID string, ts Timestamp, dest []string) {
	alreadyAcked := c.acked[txID]
	if alreadyAcked {
		heap.Push(&c.readyH, boundEntry{ts: ts, txID: txID})
	}
	for _, s := range dest {
		heap.Push(c.boundHeapFor(c.finalBoundH, s), boundEntry{ts: ts, txID: txID})
		if !alreadyAcked {
			bucket, ok := c.unackedFinalCount[s]
			if !ok {
				bucket = make(map[Timestamp]int)
				c.unackedFinalCount[s] = bucket
			}
			bucket[ts]++
		}
	}
}

// markAcked decrementa o contador de não-acked para txID, se o final dele já
// for conhecido (senão não há nada a decrementar ainda — addFinalBound, ao
// rodar depois, vai ver acked[txID]==true e simplesmente não incrementa,
// chegando ao mesmo resultado independente da ordem de chegada entre os
// rounds de LOCAL-TS e ACK). Chamar logo após c.acked[txID] = true, sob
// c.mutex.
func (c *chain) markAcked(txID string, dest []string) {
	ts, has := c.final[txID]
	if !has {
		return
	}
	heap.Push(&c.readyH, boundEntry{ts: ts, txID: txID})
	for _, s := range dest {
		bucket, ok := c.unackedFinalCount[s]
		if !ok {
			continue
		}
		if bucket[ts] > 0 {
			bucket[ts]--
			if bucket[ts] == 0 {
				delete(bucket, ts)
			}
		}
	}
}

// minLocalBound retorna o menor Timestamp entre pendentes-sem-final que
// compartilham o shard de destino s, descartando de forma preguiçosa (e
// permanente) entradas obsoletas — já finalizadas ou já entregues. Chamar
// sob c.mutex.
func (c *chain) minLocalBound(s string) (Timestamp, bool) {
	h, ok := c.localBoundH[s]
	if !ok {
		return Timestamp{}, false
	}
	for h.Len() > 0 {
		top := (*h)[0]
		if ts, has := c.local[top.txID]; has && ts == top.ts {
			if _, hasFinal := c.final[top.txID]; !hasFinal {
				return top.ts, true
			}
		}
		heap.Pop(h)
	}
	return Timestamp{}, false
}

// minFinalBoundExcluding retorna o menor Timestamp entre pendentes-com-final
// que compartilham o shard de destino s, IGNORANDO a própria txID `self`
// (usado ao checar a elegibilidade de `self` contra os demais — sem isso,
// `self` apareceria como "bloqueado por si mesmo"). É só uma consulta: os
// itens permanecem no heap para futuras chamadas. Chamar sob c.mutex.
func (c *chain) minFinalBoundExcluding(s, self string) (Timestamp, bool) {
	h, ok := c.finalBoundH[s]
	if !ok {
		return Timestamp{}, false
	}
	var stash []boundEntry
	var result boundEntry
	found := false
	for h.Len() > 0 {
		top := heap.Pop(h).(boundEntry)
		ts, has := c.final[top.txID]
		if !has || ts != top.ts {
			continue // obsoleto (já entregue) — descarta de vez
		}
		if top.txID == self {
			stash = append(stash, top)
			continue
		}
		result = top
		found = true
		break
	}
	for _, e := range stash {
		heap.Push(h, e)
	}
	if found {
		heap.Push(h, result) // devolve — isto é só consulta, não remoção
	}
	return result.ts, found
}

func (c *chain) destOf(txID string) []string {
	if v, ok := c.txStates.Load(txID); ok {
		return v.(*txState).dest
	}
	return nil
}

// tryDeliver deve ser chamada com c.mutex segurado. Enfileira os itens
// prontos em c.replicateQ (itemQueue — push nunca bloqueia, ver comentário
// no tipo) em vez de chamar replicatedDeliver diretamente — replicateLoop()
// entrega cada item, em ordem, FORA de c.mutex. Isso evita que uma entrega
// lenta (ex.: WriteBlock em disco, ou fsync do WAL em modo CFT/BFT real)
// prenda o mutex global e trave a admissão de novas transações (Order) no
// sistema inteiro — o bug que causava TPS=0 sob carga moderada (visto
// originalmente no CFT real, e depois — antes de replicateCh/deliveryCh
// virarem itemQueue — reencontrado no Skeen puro sob 3+ shards, porque um
// chan COM buffer fixo ainda bloqueia quando o buffer enche).
//
// A checagem de elegibilidade em si usa o índice auxiliar acima (O(log N)
// por shard de destino em vez de O(N) por candidato) — ver o comentário
// grande logo antes de boundHeapFor sobre por que isso é equivalente à
// checagem par-a-par original.
func (c *chain) tryDeliver() {
	// 06/10/2026: as candidatas (final E acked) ficam num heap por (final, txID), alimentado por addFinalBound/markAcked.
	// Antes, cada chamada varria c.final inteiro e REORDENAVA todas as candidatas — com a C10 (tx locais também
	// esperam as cross pendentes) a fila chegava a dezenas de milhares sob carga com 2 shards, e esse custo sob c.mutex
	// travava o processamento de certificados (colapso por realimentação, servidor 06/10 16–20h). A ordem é idêntica:
	// o laço antigo andava pelas candidatas em ordem de (final, txID) e parava na primeira não entregável; aqui se
	// olha sempre o topo, que é essa mesma candidata.
	for c.readyH.Len() > 0 {
		top := c.readyH[0]
		if ts, ok := c.final[top.txID]; !ok || ts != top.ts || !c.acked[top.txID] {
			heap.Pop(&c.readyH) // obsoleta (já entregue, ou final/acked desfeitos)
			continue
		}
		m := top.txID
		finalM := top.ts
		canDeliver := true
		for _, s := range c.destOf(m) {
			if lb, ok := c.minLocalBound(s); ok {
				if !finalM.LessThan(lb) {
					canDeliver = false
					break
				}
			}
			if fb, ok := c.minFinalBoundExcluding(s, m); ok {
				switch {
				case finalM.LessThan(fb):
					// seguro em relação a este shard
				case fb.LessThan(finalM):
					canDeliver = false
				default: // empate exato
					if bucket, ok2 := c.unackedFinalCount[s]; ok2 && bucket[finalM] > 0 {
						canDeliver = false
					}
				}
				if !canDeliver {
					break
				}
			}
		}

		if canDeliver {
			heap.Pop(&c.readyH)
			env, _ := c.loadEnvelope(m)
			delete(c.local, m)
			delete(c.final, m)
			delete(c.acked, m)
			c.deleteEnvelope(m)
			// Alg. 1: depois da linha 24 (delivered ← delivered ∪ {m}), antes da 25 (deliver(m))
			txtiming.RecordDelivered(c.channelID, txOrig(m))
			if c.a3 != nil {
				c.alg3Delivered(m)
				continue
			}
			if c.groupCoord != nil {
				c.groupCoord.replicateDoneAsync(m, c.clock)
			}
			c.replicateQ.push(deliveryItem{txID: m, env: env})
		} else {
			break
		}
	}
	c.pendN.Store(int64(len(c.local)))
}

// =============================================================================
// 14. BROADCAST TCP
// =============================================================================

// remotePeers retorna os destinos excluindo o próprio shard, evitando self-send.
func remotePeers(dest []string, self string) []string {
	remote := make([]string, 0, len(dest))
	for _, d := range dest {
		if d != self {
			remote = append(remote, d)
		}
	}
	return remote
}

// destReplicaCount decide quantas réplicas candidatas tentar por shard de
// destino ao enviar uma mensagem cross-shard. Com coordenador dinâmico
// (groupCoord configurado), não há como saber de antemão qual réplica da
// OUTRA shard é a coordenadora atual — então a mensagem é enviada a TODAS
// as réplicas candidatas; cada uma decide localmente (isCoordinator, ver
// handleMessage) se deve processá-la ou descartá-la. Sem groupCoord
// (deployments antigos/skeen puro), mantém o comportamento de sempre: só a
// porta base (réplica única conhecida).
func (c *chain) destReplicaCount() int {
	if c.groupCoord != nil {
		return c.groupCoord.replicaCount
	}
	return 1
}

func (c *chain) broadcast(dest []string, msg SkeenMsg) {
	for _, ch := range dest {
		if ch == c.channelID {
			localMsg := msg
			c.handleMessage(localMsg)
			continue
		}
		ports := getPortsForChannel(ch, c.destReplicaCount())
		if len(ports) == 0 {
			continue
		}

		hostIP := skeenHostOf(shardIndex(ch))

		logger.log("📤 [NET-SEND] %s de %s -> %s (lote=%d txs, %d réplicas candidatas)\n",
			msg.Type, c.channelID, ch, len(msg.TxIDs), len(ports))

		for _, port := range ports {
			address := fmt.Sprintf("%s:%d", hostIP, port)
			go func(addr string, m SkeenMsg) {
				for i := 0; i < 10; i++ {
					if err := sendViaTCP(addr, m); err == nil {
						return
					}
					time.Sleep(50 * time.Millisecond)
				}
			}(address, msg)
		}
	}
}

// =============================================================================
// 15. TCP POOL
// =============================================================================

type pooledConn struct {
	mu   sync.Mutex
	conn net.Conn
	bw   *bufio.Writer // escrita buferizada (06/10/2026): sem ele, o msgpack fazia um write() por campo
	enc  *msgpack.Encoder
}

func sendViaTCP(address string, m SkeenMsg) error {
	if val, ok := tcpPool.Load(address); ok {
		pc := val.(*pooledConn)
		pc.mu.Lock()
		err := pc.enc.Encode(m)
		if err == nil {
			err = pc.bw.Flush()
		}
		pc.mu.Unlock()
		if err == nil {
			return nil
		}
		pc.conn.Close()
		tcpPool.Delete(address)
	}
	conn, err := skeenDialer(2*time.Second).Dial("tcp", address)
	if err != nil {
		return err
	}
	bw := bufio.NewWriterSize(conn, 64<<10)
	pc := &pooledConn{conn: conn, bw: bw, enc: msgpack.NewEncoder(bw)}
	tcpPool.Store(address, pc)
	pc.mu.Lock()
	err = pc.enc.Encode(m)
	if err == nil {
		err = pc.bw.Flush()
	}
	pc.mu.Unlock()
	return err
}

// =============================================================================
// 16. SERVIDOR TCP
// =============================================================================

func startNetworkServer() {
	// CFT (Raft caseiro legado, chain_cft.go): apenas o líder (ID=1) abre a
	// porta Skeen inter-shard. Motor CFT real (SKEEN_CFT_ENGINE=etcdraft, ver
	// chain_cft_coord.go) NÃO usa este gate — todas as réplicas abrem a
	// porta sempre, e handleMessage descarta mensagens quando esta réplica
	// não é a coordenadora atual (coordenador dinâmico, segue liderança real).
	if raftID := os.Getenv("SKEEN_CFT_RAFT_ID"); raftID != "" && raftID != "1" {
		fabLogger.Infof("[SKEEN-CFT] Nó %s: servidor inter-shard não iniciado (apenas líder ID=1)", raftID)
		return
	}
	// Em modo BFT, apenas o coordenador (ID=1) abre a porta Skeen inter-shard.
	if bftID := os.Getenv("SKEEN_BFT_ID"); bftID != "" && bftID != "1" {
		fabLogger.Infof("[SKEEN-BFT] Réplica %s: servidor inter-shard não iniciado (apenas coordenador ID=1)", bftID)
		return
	}

	fabricPortStr := os.Getenv("ORDERER_GENERAL_LISTENPORT")
	if fabricPortStr == "" {
		fabricPortStr = "7050"
	}
	fabricPort, _ := strconv.Atoi(fabricPortStr)
	skeenPort := fabricPort + 10000

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", skeenPort))
	if err != nil {
		panic(err)
	}
	for {
		conn, err := listener.Accept()
		if err != nil {
			continue
		}
		go handleTCPConnection(conn)
	}
}

func handleTCPConnection(conn net.Conn) {
	defer conn.Close()
	dec := msgpack.NewDecoder(conn)
	for {
		var msg SkeenMsg
		if err := dec.Decode(&msg); err != nil {
			break
		}
		replicaMessageCounter.Add(1)
		globalDispatcher.dispatch(msg)
	}
}

// skeenMaxShards: canais aceitos são canal1..canal<skeenMaxShards> (08/10: de 4 fixos para os shards implantados, para os
// testes com 6 shards). SKEEN_NUM_SHARDS (o script de bateria passa o nº de shards implantados, igual em todas as réplicas)
// amarra a C4 aos shards que existem de fato: um destino válido mas não implantado deixaria a tx esperando para sempre o
// TS de um grupo ausente. Teto 6: com o deslocamento +20000 do Algoritmo 3, o canal7 cairia em 33050, dentro da faixa de
// portas efêmeras do Linux (32768–60999) — o mesmo problema que motivou trocar +50000 por +20000 (C12).
// Porta Skeen do canal n = 17050 + (n-1)*1000 (convenção grpc+10000 dos scripts); qualquer outro nome devolve 0 e o
// parseDest (C4) recusa a tx — inclusive grafias alternativas como "canal01".
var skeenMaxShards = func() int {
	n := envIntParam("SKEEN_NUM_SHARDS", 6)
	if n < 1 || n > 6 {
		n = 6
	}
	return n
}()

func getPortForChannel(channelID string) int {
	n, err := strconv.Atoi(strings.TrimPrefix(channelID, "canal"))
	if err != nil || n < 1 || n > skeenMaxShards || channelID != "canal"+strconv.Itoa(n) {
		return 0
	}
	return 17050 + (n-1)*1000
}

// hostMap: IP das réplicas de cada canal (SKEEN_HOSTS, posição i = canal i); sem entrada, vale o fallback de sempre.
type hostMap struct {
	byShard  []string
	fallback string
}

func parseSkeenHosts(list, fallback string) hostMap {
	if fallback = strings.TrimSpace(fallback); fallback == "" {
		fallback = "127.0.0.1"
	}
	m := hostMap{fallback: fallback}
	if strings.TrimSpace(list) != "" {
		for _, h := range strings.Split(list, ",") {
			m.byShard = append(m.byShard, strings.TrimSpace(h))
		}
	}
	return m
}

func (m hostMap) of(shard int) string {
	if shard >= 1 && shard <= len(m.byShard) && m.byShard[shard-1] != "" {
		return m.byShard[shard-1]
	}
	return m.fallback
}

// validate: com SKEEN_HOSTS definida, cada canal implantado precisa de um IPv4 — cair em 127.0.0.1 deixaria tx paradas sem erro.
func (m hostMap) validate(nShards int) error {
	if len(m.byShard) == 0 {
		return nil
	}
	if len(m.byShard) < nShards {
		return fmt.Errorf("%d entradas para %d canais", len(m.byShard), nShards)
	}
	for i, h := range m.byShard[:nShards] {
		if ip := net.ParseIP(h); ip == nil || ip.To4() == nil {
			return fmt.Errorf("canal%d: %q não é um IPv4", i+1, h)
		}
	}
	return nil
}

var skeenHosts = func() hostMap {
	m := parseSkeenHosts(os.Getenv("SKEEN_HOSTS"), os.Getenv("SKEEN_HOST_IP"))
	if err := m.validate(skeenMaxShards); err != nil {
		panic("SKEEN_HOSTS inválida: " + err.Error())
	}
	if len(m.byShard) > 0 {
		fmt.Fprintf(os.Stderr, "skeen: SKEEN_HOSTS = %s\n", strings.Join(m.byShard[:skeenMaxShards], ","))
	}
	return m
}()

func skeenHostOf(shard int) string { return skeenHosts.of(shard) }

// skeenBindAddr: com SKEEN_HOSTS, as conexões de saída saem pelo IP do próprio canal, para o filtro de latência por
// origem (teste de WAN) saber de que local vem o pacote; o canal sai da porta gRPC, 7050+(s-1)*1000+(r-1).
var skeenBindAddr = func() net.Addr {
	if len(skeenHosts.byShard) == 0 {
		return nil
	}
	port, _ := strconv.Atoi(os.Getenv("ORDERER_GENERAL_LISTENPORT"))
	s := (port-7050)/1000 + 1
	if port < 7050 || s > skeenMaxShards {
		panic(fmt.Sprintf("SKEEN_HOSTS definida, mas ORDERER_GENERAL_LISTENPORT=%d não é de nenhum canal implantado", port))
	}
	ip := skeenHosts.of(s)
	// IP que não é desta máquina faria toda discagem falhar em silêncio (os laços de envio engolem o erro)
	l, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		panic(fmt.Sprintf("SKEEN_HOSTS: canal%d em %s, que não é um IP desta máquina: %v", s, ip, err))
	}
	l.Close()
	return &net.TCPAddr{IP: net.ParseIP(ip)}
}()

func skeenDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, LocalAddr: skeenBindAddr}
}

// getPortsForChannel retorna as portas Skeen inter-shard candidatas das até
// `count` réplicas do shard `channelID`, seguindo a mesma convenção
// determinística já usada pelos scripts de bateria (réplica r do shard s usa
// grpc 7050+(s-1)*1000+(r-1); porta Skeen = grpc+10000). count=1 preserva o
// comportamento antigo (só a porta base, réplica única conhecida).
func getPortsForChannel(channelID string, count int) []int {
	base := getPortForChannel(channelID)
	if base == 0 {
		return nil
	}
	if count < 1 {
		count = 1
	}
	ports := make([]int, count)
	for i := 0; i < count; i++ {
		ports[i] = base + i
	}
	return ports
}
