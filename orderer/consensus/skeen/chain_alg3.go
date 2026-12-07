// chain_alg3.go — Algoritmo 3 do artigo ("Group-coordinated Skeen atomic multicast at group Gi"),
// ativado com SKEEN_ALG3=1 junto de um motor de consenso real (SKEEN_CFT_ENGINE=etcdraft ou
// SKEEN_BFT_ENGINE=smartbft).
//
// Diferença essencial em relação ao modo antigo (coordenador que decide sozinho): aqui o coordenador
// NÃO atribui timestamp nenhum. Todo o estado Skeen (clock, local[], final[]) muda só ao A-deliver de
// mensagens ordenadas pelo consenso do próprio shard, e por isso é idêntico em todas as réplicas
// corretas. O coordenador apenas junta provas e as repassa (relay), como no artigo.
//
// Mapeamento, linha a linha do Algoritmo 3:
//
//	5  R-multicast START           cliente envia a tx a cada shard de destino (Broadcast); se um shard
//	                               não a recebeu (ex.: recusa por admissão), o coordenador de outro
//	                               destino a reenvia (relay de START) — garante Agreement do R-multicast.
//	7  A-broadcast START_LOCAL     innerChain.Order(tx) — a própria tx cross entra no consenso do shard.
//	8  A-deliver START_LOCAL       alg3OnBlock: clock++, local[m] (determinístico, em todas as réplicas).
//	11 createProof TS_LOCAL        cada réplica assina o resumo do lote (tx, local) e envia ao coordenador.
//	13 f+1 TS_LOCAL iguais         certificado = f+1 assinaturas distintas e válidas sobre o mesmo resumo.
//	15 R-multicast TS              o coordenador envia o certificado aos coordenadores dos outros destinos
//	                               (um certificado por conjunto de destinos: genuíno).
//	18 A-broadcast FINAL_LOCAL     o coordenador ordena, pelo consenso, um envelope com os certificados.
//	19 A-deliver FINAL_LOCAL       cada réplica verifica os certificados e calcula final[m] = máximo.
//	23 createProof ACK_LOCAL       cada réplica assina o resumo do lote de ACK (com o final[m]) e envia ao
//	                               coordenador.
//	27 R-multicast ACK             certificado de ACK com f+1 assinaturas para os shards de destino.
//	30 R-broadcast DELIVER_LOCAL   o coordenador repassa ao grupo os certificados de ACK de todos.
//	31 R-deliver DELIVER_LOCAL     acked ∪= {m}; tryDeliver (igual ao Algoritmo 1).
//
// Troca de coordenador: o coordenador é o líder real do consenso (IsLeader). Toda réplica guarda os próprios
// votos e os certificados TS que chegam no FINAL_LOCAL; quem assume a coordenação pede (NEED) às réplicas os
// votos que faltam e aos outros grupos os certificados que faltam, e continua a partir deles, sem recalcular
// nada — o "retrieves the protocol state from the local replicas" da seção View-Change (§3.2). Correções de
// 05/10/2026 (P1–P3, C1–C5, C10, C11): ver docs/PLANO_CORRECAO_ALG3.md.
//
// Provas: SKEEN_ALG3_PROOF=sig assina com a identidade MSP da réplica (ECDSA) e verifica pelo MSP do
// canal; =none (modelo só de parada, CFT) conta votos de réplicas distintas sem assinatura. Padrão:
// sig com SmartBFT, none com etcdraft.
//
// Limitações conhecidas deste protótipo (documentar no texto):
//   - Os scripts usam a mesma PKI de teste para todos os shards (orderer, orderer2, ... são as mesmas
//     identidades em todo shard). A verificação exige f+1 identidades distintas e válidas do OrdererMSP,
//     mas não consegue amarrar a identidade ao shard de origem.
//   - A pista de quem coordena cada grupo vem de mensagens sem autenticação do remetente (o transporte é TCP
//     simples); falsificada, só atrasa (recuperação por NEED). Sem pista, envia a todas as réplicas do grupo.
//   - Certificados de txs entregues ficam disponíveis para retransmissão por alg3DoneTTL (1 min); um grupo que
//     precise deles depois disso (partição longa) não é atendido.
//   - Deduplicação de START_LOCAL por janela determinística de altura de bloco.
//   - Réplica que se recupera por transferência de estado (sem passar por WriteBlock) não reprocessa
//     os blocos perdidos.
package skeen

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	mspproto "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric/common/channelconfig"
	"github.com/hyperledger/fabric/msp"
	"github.com/hyperledger/fabric/orderer/common/txtiming"
	"github.com/hyperledger/fabric/orderer/consensus"
	"github.com/hyperledger/fabric/protoutil"
	"github.com/vmihailenco/msgpack/v5"
	"google.golang.org/protobuf/proto"
)

const (
	// Porta do protocolo = gRPC + 20000 (27050–30053). Até 05/10/2026 era +50000 (57050–60053), DENTRO da faixa
	// de portas efêmeras do Linux (32768–60999): uma conexão de saída qualquer podia pegar a porta antes de a
	// réplica abri-la, e a réplica ficava sem o Algoritmo 3 (visto no teste local: o coordenador nunca propôs
	// FINAL_LOCAL e o shard parou). Os scripts aplicam o netem nesta porta (gport+20000).
	alg3PortOffset    = 20000
	alg3FinalPrefix   = "SKFINAL_"
	alg3StartPrefix   = "SKSTART_" // START reenviado por outro destino (relay), com a tx original dentro
	alg3SeenWindow    = 50000      // blocos: janela determinística de deduplicação de START_LOCAL
	alg3Tick          = 5 * time.Millisecond
	alg3RetryEvery    = 250 * time.Millisecond
	alg3ReproposeWait = 2 * time.Second
	alg3DoneTTL       = time.Minute
	alg3MaxFinalItems = 500
)

// Prazos de recuperação (variáveis para os testes encurtarem).
var (
	// o coordenador pede (NEED) o que falta de uma tx pendente há mais que isto: votos do próprio grupo,
	// certificados dos outros destinos
	// (11/10: configuráveis por variável de ambiente só para diagnóstico; os padrões são os mesmos de antes)
	alg3RelayAfter = time.Duration(envIntParam("SKEEN_ALG3_RELAY_AFTER_MS", 1000)) * time.Millisecond
	// relay de START só depois disto sem TS do destino
	alg3RelayStartAfter = time.Duration(envIntParam("SKEEN_ALG3_RELAYSTART_AFTER_MS", 3000)) * time.Millisecond
	// contadores de diagnóstico (só aparecem no log de SKEEN_ALG3_STATS): itens de NEED e STARTs reenviados (relay)
	alg3NeedSent, alg3RelaySent atomic.Int64
	// uma réplica que não é coordenadora e já aplicou o FINAL_LOCAL pede ao coordenador o DELIVER_LOCAL
	// (certificados de ACK) se ele não chegou depois disto
	alg3DlvPullAfter = 3 * time.Second
	// Prazos adaptativos (25/11/2026). Sob fila funda, a latência normal passa dos prazos fixos acima e cada réplica
	// reenviava START/NEED de txs que só estavam na fila (medido: 112 mil relays de START para 10 mil globais com
	// admissão 4000), o que alongava a fila ainda mais. Agora o prazo da k-ésima tentativa por tx é
	// max(prazo fixo, alg3AdaptMult × latência típica) × 2^k, limitado a alg3BackoffMax. A latência típica é a média
	// móvel do tempo START→entrega nesta réplica. Só temporiza recuperação; não entra em decisão do protocolo.
	alg3AdaptMult  = time.Duration(envIntParam("SKEEN_ALG3_ADAPT_MULT", 2))
	alg3AdaptOn    = os.Getenv("SKEEN_ALG3_ADAPT") != "0"
	alg3BackoffMax = time.Duration(envIntParam("SKEEN_ALG3_BACKOFF_MAX_MS", 20000)) * time.Millisecond
)

// alg3Wait: prazo da tentativa k (0 = a primeira) de uma recuperação cujo prazo fixo é base. Chamada com c.mutex.
func (a *alg3State) alg3Wait(base time.Duration, k uint8) time.Duration {
	if !alg3AdaptOn {
		return base
	}
	d := base
	if ad := alg3AdaptMult * a.latEWMA; ad > d {
		d = ad
	}
	lim := alg3BackoffMax
	if base > lim {
		lim = base
	}
	for i := uint8(0); i < k && d < lim; i++ {
		d *= 2
	}
	if d > lim {
		d = lim
	}
	return d
}

// alg3Retry: tentativas de recuperação já feitas para uma tx (NEED do coordenador, relay de START, NEED DLV).
type alg3Retry struct{ need, relay, dlv uint8 }

func inc8(x *uint8) {
	if *x < 30 {
		*x++
	}
}

func alg3Enabled() bool { return os.Getenv("SKEEN_ALG3") == "1" }

// Controle de fluxo (2026-09-27): no máximo alg3MaxInflight txs cross admitidas por esta réplica e
// ainda não entregues. Com o limite atingido, Order ESPERA (até alg3AdmitWait) em vez de aceitar sem
// freio — sem isso o cliente recebe o ack na aceitação e injeta muito acima do que o pipeline cross
// consegue entregar, e a fila cresce até o colapso (medido no servidor em 26-27/09).
var (
	alg3MaxInflight = envIntParam("SKEEN_ALG3_MAX_INFLIGHT", 1000)
	alg3AdmitWait   = 25 * time.Second
)

// =============================================================================
// Mensagens
// =============================================================================

// alg3Item: uma tx dentro de um lote certificado. Em TS, Clock é o relógio de local[m] no grupo. Em ACK,
// (Clock, Node) é o final[m] que o grupo calculou (artigo, l.23: o ACK vincula o timestamp final).
type alg3Item struct {
	TxID  string   `msgpack:"x"`
	Clock uint64   `msgpack:"c,omitempty"`
	Node  string   `msgpack:"n,omitempty"`
	Dest  []string `msgpack:"d"`
}

type alg3Sig struct {
	ID  []byte `msgpack:"i"` // identidade serializada (proof=sig) ou id da réplica (proof=none)
	Sig []byte `msgpack:"s,omitempty"`
}

// alg3Cert: TS_LOCAL/ACK_LOCAL de um lote. Com 1 assinatura é um voto; com f+1, um certificado.
type alg3Cert struct {
	Kind  string     `msgpack:"k"` // "TS" ou "ACK"
	Group string     `msgpack:"g"`
	Seq   uint64     `msgpack:"q"` // altura do bloco que originou o lote (distingue lotes iguais)
	Items []alg3Item `msgpack:"it"`
	Sigs  []alg3Sig  `msgpack:"s"`

	// resumo em cache: calculado uma vez (seal) quando o certificado nasce ou chega, antes de ser
	// compartilhado entre goroutines — recalculá-lo a cada uso (msgpack + SHA-256 sobre centenas de
	// itens) sob c.mutex foi o que travou o coordenador no teste local de 26/09.
	dig    [32]byte
	sealed bool
}

// seal fixa o resumo em cache. Chamar só enquanto o certificado ainda não foi compartilhado.
func (ct *alg3Cert) seal() *alg3Cert {
	if !ct.sealed {
		ct.dig = ct.computeDigest()
		ct.sealed = true
	}
	return ct
}

func (ct *alg3Cert) digest() [32]byte {
	if ct.sealed {
		return ct.dig
	}
	return ct.computeDigest()
}

func (ct *alg3Cert) computeDigest() [32]byte {
	b, _ := msgpack.Marshal(struct {
		K string
		G string
		Q uint64
		I []alg3Item
	}{ct.Kind, ct.Group, ct.Seq, ct.Items})
	return sha256.Sum256(b)
}

type alg3Msg struct {
	Type  string     `msgpack:"t"` // VOTE, CERT, REPLY, DLV, START, NEED
	From  string     `msgpack:"f"`
	Certs []alg3Cert `msgpack:"c,omitempty"`
	Env   []byte     `msgpack:"e,omitempty"`
	Kind  string     `msgpack:"k,omitempty"` // NEED: "TS", "ACK" (votos/certificados) ou "DLV" (DELIVER_LOCAL)
	TxIDs []string   `msgpack:"x,omitempty"` // NEED: txs cujo voto/certificado falta
	Rep   int        `msgpack:"r,omitempty"` // NEED: réplica que pediu (a resposta vai só para ela)
	Src   int        `msgpack:"o,omitempty"` // réplica que enviou (CERT e DLV saem do coordenador: o destino aprende quem é)
}

// alg3Final: conteúdo do envelope FINAL_LOCAL ordenado pelo consenso.
type alg3Final struct {
	TxIDs []string   `msgpack:"x"`
	Certs []alg3Cert `msgpack:"c"`
}

// =============================================================================
// Estado
// =============================================================================

type alg3Tx struct {
	dest      []string
	env       *cb.Envelope
	block     uint64
	startedAt time.Time // relógio local (só para temporizar retransmissões, não entra no protocolo)
	finalDone bool
	finalAt   time.Time // relógio local de quando o FINAL_LOCAL foi aplicado aqui (só temporização)
	proposed  time.Time
}

type alg3Done struct {
	at    time.Time
	certs []*alg3Cert // certificados próprios (TS e ACK) para responder retransmissões
	acks  []*alg3Cert // certificados de ACK de todos os destinos (DELIVER_LOCAL pedido por uma réplica atrasada)
}

type alg3State struct {
	myID, n, f int
	shardIdx   int
	mode       string // "cft" | "bft"
	proofSig   bool

	// Tudo abaixo é protegido por c.mutex (o mesmo lock do estado Skeen).
	seen      map[string]*alg3Tx // toda tx cross já A-entregue (dedup determinística)
	seenOrder []string
	pending   map[string]*alg3Tx              // subconjunto ainda não entregue aqui (só para retransmissões)
	tsCerts   map[string]map[string]*alg3Cert // txID -> grupo -> certificado TS
	ackCerts  map[string]map[string]*alg3Cert // txID -> grupo -> certificado ACK
	ownCerts  map[[32]byte]*alg3Cert          // certificados do próprio grupo já formados
	ready     map[string]bool                 // txs com TS de todos os destinos, à espera de FINAL
	done      map[string]*alg3Done
	relayedAt map[string]time.Time
	sentAt    map[[32]byte]time.Time // (reservado)
	neededAt  map[string]time.Time   // último NEED pedido por tx (limita a 1/s)
	clientAt  map[string]time.Time   // txs cross que o cliente submeteu a ESTA réplica (relay delas é dispensável)
	admit     chan struct{}          // semáforo do controle de fluxo (capacidade alg3MaxInflight)
	admitted  map[string]time.Time   // txs que ocupam uma vaga do semáforo nesta réplica
	waiting   map[string]int         // txs cujo START do cliente espera vaga aqui (relay delas é ignorado)
	ackFin    map[string]Timestamp   // final[m] declarado pelo 1º certificado de ACK aceito (C3: os demais têm de bater)
	dlvQ      []string               // txs que ficaram acked aqui desde o último DELIVER_LOCAL em lote (alg3FlushDLV)
	latEWMA   time.Duration          // latência típica START→entrega aqui (média móvel, só para os prazos: alg3Wait)
	retry     map[string]*alg3Retry  // tentativas de recuperação por tx pendente

	// Votos desta réplica (TS_LOCAL/ACK_LOCAL), guardados para reenviar ao coordenador que os pedir — o voto
	// vai só ao coordenador (artigo, l.12 e l.24); se ele mudar, o novo pede de novo (NEED do próprio grupo).
	myVotes   map[[32]byte]*alg3Cert
	myTSVote  map[string][32]byte // txID -> voto TS que a contém
	myACKVote map[string][32]byte // txID -> voto ACK que a contém

	hintMu  sync.Mutex
	coordOf map[string]int // grupo -> réplica que age como coordenadora (aprendida do FINAL_LOCAL, CERT, DLV e NEED)

	votesMu sync.Mutex
	votes   map[[32]byte]*alg3VoteSet
	formed  map[[32]byte]time.Time // certificados já formados aqui: votos atrasados para eles são ignorados

	idMu    sync.Mutex
	mspMgr  msp.MSPManager
	idCache map[string]msp.Identity
	// consenterIDs (B1/C6, 03/12/2026): identidades canônicas (MSP + hash do certificado) dos consenters do canal
	// (ConsenterMapping do bloco 0). Só elas assinam votos e certificados. Vazio (configuração sem consenters) = nenhuma;
	// nil só nos testes que montam o mspMgr à mão.
	consenterIDs map[string]bool
	okCerts      sync.Map // digest+assinaturas já verificados -> true

	inbox chan alg3Msg

	// hash acumulado da sequência entregue (FNV-1a) — só diagnóstico: réplicas que entregaram o
	// mesmo número de txs têm de ter o mesmo hash se a ordem global for a mesma.
	orderHash uint64
	orderN    int
	// seqW (só teste local, SKEEN_ALG3_SEQDIR): grava o txID de cada entrega na ordem exata, para o verificador
	// comparar sequências sem depender do relógio (as marcas D só têm o instante, e o relógio do WSL salta).
	seqW *bufio.Writer
}

type alg3VoteSet struct {
	cert    alg3Cert
	signers map[string]alg3Sig // chave = identidade canônica do signatário (alg3SignerKey, B1)
	at      time.Time
}

func newAlg3State(channelID string) *alg3State {
	mode := "cft"
	if os.Getenv("SKEEN_BFT_ENGINE") == "smartbft" {
		mode = "bft"
	}
	id := envIntParam("SKEEN_ALG3_REPLICA_ID", 0)
	if id == 0 {
		id = envIntParam("SKEEN_CFT_REPLICA_ID", 0)
	}
	if id == 0 {
		id = envIntParam("SKEEN_BFT_REPLICA_ID", 1)
	}
	def := 3
	if mode == "bft" {
		def = 4
	}
	n := envIntParam("SKEEN_ALG3_REPLICAS", 0)
	if n == 0 {
		if mode == "bft" {
			n = envIntParam("SKEEN_BFT_REPLICA_COUNT", def)
		} else {
			n = envIntParam("SKEEN_CFT_REPLICA_COUNT", def)
		}
	}
	f := (n - 1) / 2 // CFT: tolera f paradas com n = 2f+1
	if mode == "bft" {
		f = (n - 1) / 3 // BFT: n > 3f
	}
	proof := os.Getenv("SKEEN_ALG3_PROOF")
	if proof == "" {
		proof = map[string]string{"bft": "sig", "cft": "none"}[mode]
	}
	st := &alg3State{
		myID: id, n: n, f: f, shardIdx: shardIndex(channelID), mode: mode, proofSig: proof == "sig",
		seen: map[string]*alg3Tx{}, pending: map[string]*alg3Tx{}, tsCerts: map[string]map[string]*alg3Cert{},
		ackCerts: map[string]map[string]*alg3Cert{}, ownCerts: map[[32]byte]*alg3Cert{},
		ready: map[string]bool{}, done: map[string]*alg3Done{}, relayedAt: map[string]time.Time{}, sentAt: map[[32]byte]time.Time{}, neededAt: map[string]time.Time{}, clientAt: map[string]time.Time{},
		admit: make(chan struct{}, alg3MaxInflight), admitted: map[string]time.Time{}, waiting: map[string]int{},
		retry:  map[string]*alg3Retry{},
		ackFin: map[string]Timestamp{}, myVotes: map[[32]byte]*alg3Cert{}, myTSVote: map[string][32]byte{},
		myACKVote: map[string][32]byte{}, coordOf: map[string]int{}, formed: map[[32]byte]time.Time{},
		votes: map[[32]byte]*alg3VoteSet{}, idCache: map[string]msp.Identity{},
		inbox: make(chan alg3Msg, 8192),
	}
	if dir := os.Getenv("SKEEN_ALG3_SEQDIR"); dir != "" {
		if f, err := os.Create(fmt.Sprintf("%s/seq_%s_r%d.txt", dir, channelID, id)); err == nil {
			st.seqW = bufio.NewWriterSize(f, 1<<16)
		}
	}
	return st
}

func shardIndex(channelID string) int {
	i, _ := strconv.Atoi(strings.TrimPrefix(channelID, "canal"))
	return i
}

func (a *alg3State) quorum() int { return a.f + 1 }

// addrOf: réplica r do shard s escuta o protocolo do Algoritmo 3 em grpc(s,r) + alg3PortOffset.
func alg3Addr(shard, replica int) string {
	return fmt.Sprintf("%s:%d", skeenHostOf(shard), 7050+(shard-1)*1000+(replica-1)+alg3PortOffset)
}

// =============================================================================
// Integração com o consenso: A-deliver = bloco comprometido em cada réplica
// =============================================================================

// alg3Support embrulha o ConsenterSupport entregue ao etcdraft/SmartBFT: todo bloco que o motor
// compromete passa por aqui, em todas as réplicas e na mesma ordem.
type alg3Support struct {
	consensus.ConsenterSupport
	c *chain
}

func (s *alg3Support) WriteBlock(block *cb.Block, md []byte) {
	s.ConsenterSupport.WriteBlock(block, md)
	s.c.alg3OnBlock(block)
}

func (s *alg3Support) WriteBlockSync(block *cb.Block, md []byte) {
	s.ConsenterSupport.WriteBlockSync(block, md)
	s.c.alg3OnBlock(block)
}

// parseDest lê os destinos do txID ("CROSS_canal1-canal3_..."). Tx sem o prefixo CROSS_ (ou com um só
// destino) é local ao canal. ok=false para destino malformado (C4): repetido ou de canal inexistente — sem
// isso uma tx "CROSS_canal1-canal9" ficaria para sempre esperando o TS de um grupo que não existe e
// bloquearia toda entrega posterior no shard.
func parseDest(txID, self string) (dest []string, ok bool) {
	if !strings.HasPrefix(txID, "CROSS_") {
		return []string{self}, true
	}
	p := strings.Split(txID, "_")
	if len(p) < 2 || p[1] == "" {
		return []string{self}, true
	}
	// paridade com o CometBFT (achado 2 do revisor, 17/11/2026): lá a tx é texto "S|<id>|<destinos>" e o id não pode
	// ter '|' nem '@' (separador do gid), nem espaço (registro de entrega). Uma cross que um destino aceita e o outro
	// recusa travaria o que aceitou; então esses ids são recusados aqui também (C4), em todas as réplicas igualmente.
	if strings.ContainsAny(txID, "|@ \t\r\n") {
		return nil, false
	}
	dest = strings.Split(p[1], "-")
	vistos := make(map[string]bool, len(dest))
	for _, d := range dest {
		if vistos[d] || getPortForChannel(d) == 0 || (alg3Groups != nil && !alg3Groups[d]) {
			return nil, false
		}
		vistos[d] = true
	}
	return dest, true
}

// alg3Groups (SKEEN_ALG3_GROUPS="canal1,canal2"): conjunto exato de grupos existentes, igual ao da configuração
// do CometBFT no teste entre plataformas. Sem a variável vale só a regra do nome (canal1..canalN).
var alg3Groups = func() map[string]bool {
	v := strings.TrimSpace(os.Getenv("SKEEN_ALG3_GROUPS"))
	if v == "" {
		return nil
	}
	g := map[string]bool{}
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			g[x] = true
		}
	}
	return g
}()

// alg3CertKey: chave do cache de certificados verificados. Resumo + cada (ID, Sig) com prefixo de tamanho: sem ele,
// passar um byte do fim do ID para o começo da Sig dava a mesma chave, e uma réplica que já tinha verificado o
// original aceitava o adulterado enquanto as outras o recusavam (decisão não determinística no bloco; achado 1).
func alg3CertKey(d [32]byte, sigs []alg3Sig) string {
	b := append(make([]byte, 0, 32+len(sigs)*120), d[:]...)
	for _, s := range sigs {
		b = binary.AppendUvarint(b, uint64(len(s.ID)))
		b = append(b, s.ID...)
		b = binary.AppendUvarint(b, uint64(len(s.Sig)))
		b = append(b, s.Sig...)
	}
	return string(b)
}

// crossDest devolve os destinos (ordenados) de uma tx cross válida, ou nil (tx local ou malformada).
func crossDest(txID string) []string {
	if !strings.HasPrefix(txID, "CROSS_") {
		return nil
	}
	d, ok := parseDest(txID, "")
	if !ok || len(d) < 2 {
		return nil
	}
	d = append([]string(nil), d...)
	sort.Strings(d)
	return d
}

// malformedCross: tx com prefixo CROSS_ cujo destino é inválido (repetido ou canal inexistente).
func malformedCross(txID string) bool {
	if !strings.HasPrefix(txID, "CROSS_") {
		return false
	}
	_, ok := parseDest(txID, "")
	return !ok
}

func contains(xs []string, x string) bool {
	for _, v := range xs {
		if v == x {
			return true
		}
	}
	return false
}

func destKey(d []string) string { return strings.Join(d, "-") }

// alg3OnBlock processa, na ordem do bloco, os START_LOCAL (txs cross), os FINAL_LOCAL e as txs locais.
// Determinístico: só depende do conteúdo dos blocos já comprometidos.
func (c *chain) alg3OnBlock(block *cb.Block) {
	a := c.a3
	if block == nil || block.Data == nil || block.Header == nil {
		return
	}
	num := block.Header.Number
	type blockTx struct {
		kind int // 0 = START_LOCAL, 1 = FINAL_LOCAL, 2 = tx local
		id   string
		dest []string
		env  *cb.Envelope
		fin  *alg3Final
	}
	var txs []blockTx
	var finals []*alg3Final
	for _, data := range block.Data.Data {
		env, err := protoutil.UnmarshalEnvelope(data)
		if err != nil {
			continue
		}
		pl, err := protoutil.UnmarshalPayload(env.Payload)
		if err != nil || pl.Header == nil {
			continue
		}
		chdr, err := protoutil.UnmarshalChannelHeader(pl.Header.ChannelHeader)
		if err != nil {
			continue
		}
		switch {
		case strings.HasPrefix(chdr.TxId, alg3FinalPrefix):
			var fm alg3Final
			if msgpack.Unmarshal(pl.Data, &fm) == nil {
				finals = append(finals, &fm)
				txs = append(txs, blockTx{kind: 1, fin: &fm})
			}
			// SKFINAL_<canal>_<réplica>_<ns>: quem propôs é o coordenador atual do grupo
			if p := strings.Split(strings.TrimPrefix(chdr.TxId, alg3FinalPrefix), "_"); len(p) >= 2 && p[0] == c.channelID {
				if r, e := strconv.Atoi(p[1]); e == nil {
					c.alg3SetCoord(c.channelID, r)
				}
			}
		case strings.HasPrefix(chdr.TxId, alg3StartPrefix):
			// relay: a tx original (assinada pelo cliente para outro canal) vem dentro do envelope
			if inner, id, ok := c.alg3InnerStart(pl.Data); ok {
				txs = append(txs, blockTx{kind: 0, id: id, dest: crossDest(id), env: inner})
			}
		case malformedCross(chdr.TxId):
			// destino inválido (C4): ignorada de forma determinística por todas as réplicas
		default:
			if d := crossDest(chdr.TxId); d != nil {
				// global com cliente fora do formato comum aos dois lados (alg3ClientIDOK): ignorada de forma
				// determinística por todas as réplicas, como um destino inválido (C4)
				if contains(d, c.channelID) && (!a.proofSig || alg3ClientIDOK(env)) &&
					!(alg3HasForeign(d) && len(data) > alg3MaxForeignEnv) { // R1: determinístico, pelo tamanho no bloco
					txs = append(txs, blockTx{kind: 0, id: chdr.TxId, dest: d, env: env})
				}
			} else if chdr.TxId != "" {
				txs = append(txs, blockTx{kind: 2, id: chdr.TxId})
			}
		}
	}
	if len(txs) == 0 {
		return
	}
	// A verificação dos certificados de FINAL_LOCAL é feita fora do lock (custa ECDSA); o resultado
	// só depende dos bytes, então é o mesmo em todas as réplicas corretas.
	validFinal := make(map[*alg3Final]map[string]map[string]*alg3Cert, len(finals))
	for _, fm := range finals {
		validFinal[fm] = c.alg3ValidFinalItems(fm)
	}

	var tsItems, ackItems []alg3Item
	tentar := false
	c.mutex.Lock()
	for i, bt := range txs {
		switch bt.kind {
		case 2: // tx local (C10): um único consenso dá o timestamp; local = final = ⟨clock, Gi⟩
			// O relógio avança em TODA ocorrência, sem olhar o estado local (c.local esvazia no ritmo dos ACK
			// que chegam pela rede, diferente em cada réplica): decidir o clock++ por ele divergiria o relógio
			// do grupo (achado do revisor, 05/10). Uma tx reenviada pelo cliente é entregue de novo, como no
			// Fabric nativo, que ordena a duplicata e a invalida na validação.
			c.clock++
			ts := Timestamp{Clock: c.clock, Node: c.channelID}
			if len(c.local) == 0 && len(c.final) == 0 {
				// nenhuma tx pendente no shard: todas as anteriores já foram entregues, e nenhuma futura terá
				// timestamp menor — entrega já (sem passar pelos índices do tryDeliver). Réplicas que ainda
				// têm pendências entregam depois delas, na mesma ordem: elas já aplicaram os mesmos FINAL_LOCAL
				// (blocos anteriores), então ts > final de toda tx que esta réplica já entregou.
				c.alg3DeliverNow(bt.id)
				continue
			}
			key := bt.id
			if _, dup := c.local[key]; dup { // ocorrência repetida ainda pendente: só o nome interno muda
				key = fmt.Sprintf("%s\x00%d.%d", bt.id, num, i)
			}
			self := []string{c.channelID}
			c.local[key] = ts
			c.final[key] = ts
			c.acked[key] = true
			c.getOrCreateTxState(key, self)
			c.addFinalBound(key, ts, self)
			tentar = true
		case 0: // A-deliver START_LOCAL (linhas 8-10)
			if _, dup := a.seen[bt.id]; dup {
				continue
			}
			c.clock++
			ts := Timestamp{Clock: c.clock, Node: c.channelID}
			c.local[bt.id] = ts
			c.getOrCreateTxState(bt.id, bt.dest)
			c.addLocalBound(bt.id, ts, bt.dest)
			tx := &alg3Tx{dest: bt.dest, env: bt.env, block: num, startedAt: time.Now()}
			a.seen[bt.id] = tx
			a.pending[bt.id] = tx
			a.seenOrder = append(a.seenOrder, bt.id)
			c.inFlight.Add(1)
			// C11: os TS de todos os destinos podem ter chegado ANTES deste START_LOCAL ser aplicado aqui (o
			// certificado do próprio grupo se forma com os votos das outras réplicas enquanto esta está
			// atrasada); alg3OnCert não marcou ready porque seen[m] ainda não existia — marca agora.
			if len(a.tsCerts[bt.id]) >= len(bt.dest) {
				a.ready[bt.id] = true
			}
			tsItems = append(tsItems, alg3Item{TxID: bt.id, Clock: ts.Clock, Dest: bt.dest})
		case 1: // A-deliver FINAL_LOCAL (linhas 19-22)
			ok := validFinal[bt.fin]
			for _, m := range bt.fin.TxIDs {
				tx := a.seen[m]
				certs, valido := ok[m]
				if tx == nil || tx.finalDone || !valido {
					continue
				}
				var fin Timestamp
				for _, g := range tx.dest {
					ts := Timestamp{Clock: tsClock(certs[g], m), Node: g}
					if fin.LessThan(ts) {
						fin = ts
					}
				}
				// F1.4: os certificados TS verificados do FINAL_LOCAL ficam com TODA réplica (estão no ledger) —
				// um coordenador novo responde com eles a quem ainda não os tem ("retrieves ... quorum
				// certificates previously generated by the group", §3.2)
				if a.tsCerts[m] == nil {
					a.tsCerts[m] = map[string]*alg3Cert{}
				}
				for g, ct := range certs {
					if a.tsCerts[m][g] == nil {
						a.tsCerts[m][g] = ct
					}
				}
				if af, tem := a.ackFin[m]; tem && af != fin {
					// C3: ACKs aceitos antes do FINAL declaravam outro final (prova forjada): descarta-os
					fabLogger.Errorf("[SKEEN-ALG3] %s: ACK certificado declara final %v, FINAL_LOCAL dá %v — ACKs descartados", m, af, fin)
					delete(a.ackCerts, m)
					delete(a.ackFin, m)
					delete(c.acked, m)
				}
				tx.finalDone = true
				tx.finalAt = time.Now()
				if rt := a.retry[m]; rt != nil {
					rt.need = 0 // fase do ACK: tentativas contadas de novo
				}
				delete(a.ready, m)
				c.final[m] = fin
				c.addFinalBound(m, fin, tx.dest)
				if c.clock < fin.Clock {
					c.clock = fin.Clock
				}
				ackItems = append(ackItems, alg3Item{TxID: m, Clock: fin.Clock, Node: fin.Node, Dest: tx.dest})
			}
		}
	}
	if len(ackItems) > 0 || tentar {
		c.tryDeliver()
	}
	// janela determinística de deduplicação
	for len(a.seenOrder) > 0 {
		old := a.seen[a.seenOrder[0]]
		if old == nil || num-old.block <= alg3SeenWindow || !old.finalDone {
			break
		}
		delete(a.seen, a.seenOrder[0])
		a.seenOrder = a.seenOrder[1:]
	}
	c.mutex.Unlock()

	// createProof + send ao coordenador (linhas 11-12 e 23-24). Um certificado por conjunto de destinos
	// (P3, genuinidade): um grupo só recebe certificados de txs que são suas.
	for _, kind := range []string{"TS", "ACK"} {
		items := tsItems
		if kind == "ACK" {
			items = ackItems
		}
		porDest := map[string][]alg3Item{}
		var ordem []string
		for _, it := range items {
			k := destKey(it.Dest)
			if _, tem := porDest[k]; !tem {
				ordem = append(ordem, k)
			}
			porDest[k] = append(porDest[k], it)
		}
		for _, k := range ordem {
			c.alg3Vote(&alg3Cert{Kind: kind, Group: c.channelID, Seq: num, Items: porDest[k]})
		}
	}
}

// alg3ValidFinalItems devolve, para cada tx do FINAL_LOCAL cujos TS de TODOS os destinos vêm de certificados
// válidos presentes no próprio envelope ("with valid proofs", linha 19), o relógio de cada destino. C1: só
// certificados verificados, de grupos que são destino da tx, contam; dois certificados válidos com relógios
// diferentes para o mesmo (tx, grupo) invalidam a tx (prova contraditória).
func (c *chain) alg3ValidFinalItems(fm *alg3Final) map[string]map[string]*alg3Cert {
	clk := map[string]map[string]uint64{}
	porGrupo := map[string]map[string]*alg3Cert{}
	ruim := map[string]bool{}
	for i := range fm.Certs {
		ct := fm.Certs[i].seal()
		if ct.Kind != "TS" || !c.alg3VerifyCert(ct) {
			continue
		}
		for _, it := range ct.Items {
			d := crossDest(it.TxID)
			if d == nil || !contains(d, ct.Group) {
				continue
			}
			if clk[it.TxID] == nil {
				clk[it.TxID] = map[string]uint64{}
			}
			if prev, tem := clk[it.TxID][ct.Group]; tem && prev != it.Clock {
				ruim[it.TxID] = true
			}
			clk[it.TxID][ct.Group] = it.Clock
			if porGrupo[it.TxID] == nil {
				porGrupo[it.TxID] = map[string]*alg3Cert{}
			}
			porGrupo[it.TxID][ct.Group] = ct
		}
	}
	out := map[string]map[string]*alg3Cert{}
	for _, m := range fm.TxIDs {
		d := crossDest(m)
		okAll := d != nil && !ruim[m]
		for _, g := range d {
			if _, tem := clk[m][g]; !tem {
				okAll = false
				break
			}
		}
		if okAll {
			out[m] = porGrupo[m]
		}
	}
	return out
}

// tsClock: relógio de m no certificado TS ct.
func tsClock(ct *alg3Cert, m string) uint64 {
	for _, it := range ct.Items {
		if it.TxID == m {
			return it.Clock
		}
	}
	return 0
}

// txOrig: txID original de uma chave interna (ocorrência repetida de tx local recebe "\x00<bloco>.<pos>"; o byte
// nulo não aparece em txID de cliente, que é texto).
func txOrig(m string) string {
	if i := strings.IndexByte(m, 0); i >= 0 {
		return m[:i]
	}
	return m
}

// =============================================================================
// Provas (createProof / verificação)
// =============================================================================

func (c *chain) alg3SignerID() []byte {
	if !c.a3.proofSig {
		return []byte(strconv.Itoa(c.a3.myID))
	}
	b, err := c.support.Serialize()
	if err != nil {
		return nil
	}
	return b
}

func (c *chain) alg3Sign(d [32]byte) []byte {
	if !c.a3.proofSig {
		return nil
	}
	s, err := c.support.Sign(d[:])
	if err != nil {
		return nil
	}
	return s
}

func (c *chain) alg3Identity(raw []byte) msp.Identity {
	a := c.a3
	a.idMu.Lock()
	defer a.idMu.Unlock()
	if id, ok := a.idCache[string(raw)]; ok {
		return id
	}
	if a.mspMgr == nil {
		blk := c.support.Block(0)
		if blk == nil || blk.Data == nil || len(blk.Data.Data) == 0 {
			return nil
		}
		env, err := protoutil.UnmarshalEnvelope(blk.Data.Data[0])
		if err != nil {
			return nil
		}
		bundle, err := channelconfig.NewBundleFromEnvelope(env, factory.GetDefault())
		if err != nil {
			return nil
		}
		a.mspMgr = bundle.MSPManager()
		a.consenterIDs = map[string]bool{} // sem OrdererConfig ou sem consenters: ninguém assina (falha fechada)
		if oc, ok := bundle.OrdererConfig(); ok {
			for _, cs := range oc.Consenters() {
				raw, err := proto.Marshal(&mspproto.SerializedIdentity{Mspid: cs.MspId, IdBytes: cs.Identity})
				if err != nil {
					continue
				}
				if id, err := a.mspMgr.DeserializeIdentity(raw); err == nil {
					ii := id.GetIdentifier()
					a.consenterIDs[ii.Mspid+"\x00"+ii.Id] = true
				}
			}
		}
	}
	// B1 (revisor, 03/12/2026): o DeserializeIdentity aceita o mesmo certificado com bytes a mais depois do PEM; uma
	// réplica mandava o mesmo voto com duas serializações e contava como dois signatários. Só vale a serialização bem
	// formada (IsWellFormed, a mesma regra da validação de transações do Fabric).
	sid := &mspproto.SerializedIdentity{}
	if proto.Unmarshal(raw, sid) != nil || a.mspMgr.IsWellFormed(sid) != nil {
		a.idCache[string(raw)] = nil
		return nil
	}
	id, err := a.mspMgr.DeserializeIdentity(raw)
	if err != nil || id.Validate() != nil {
		a.idCache[string(raw)] = nil
		return nil
	}
	a.idCache[string(raw)] = id
	return id
}

// alg3ClientIDOK (revisão 3 do revisor, 03/12/2026): formato da identidade do cliente de uma tx global, o MESMO critério
// do CometBFT (verifyClientEnvelope, cometbft/skeenabci/fabricwire.go): id_bytes é exatamente um bloco PEM CERTIFICATE,
// começando por "-----BEGIN" e sem nada depois. O Broadcast do Fabric só chama DeserializeIdentity, que aceita bytes
// depois do PEM; uma global aceita aqui e recusada pelo outro grupo travaria este canal. Determinístico (só os bytes).
// Aplicado com provas assinadas (SKEEN_ALG3_PROOF=sig, o modo entre plataformas); sem provas, todos os grupos usam este
// mesmo código e aceitam o mesmo conjunto.
func alg3ClientIDOK(env *cb.Envelope) bool {
	if env == nil {
		return false
	}
	pl, err := protoutil.UnmarshalPayload(env.Payload)
	if err != nil || pl.Header == nil {
		return false
	}
	shdr, err := protoutil.UnmarshalSignatureHeader(pl.Header.SignatureHeader)
	if err != nil {
		return false
	}
	sid := &mspproto.SerializedIdentity{}
	if proto.Unmarshal(shdr.Creator, sid) != nil || !bytes.HasPrefix(sid.IdBytes, []byte("-----BEGIN")) {
		return false
	}
	blk, rest := pem.Decode(sid.IdBytes)
	return blk != nil && blk.Type == "CERTIFICATE" && len(rest) == 0
}

// alg3OrdererIdentity (B1/C6, 03/12/2026): identidade válida de um consenter do canal — a única que assina votos e
// certificados do protocolo. Antes bastava ser do MSP dos orderers, e o cliente (Admin@example.com, também do
// OrdererMSP) contava como signatário. A identidade do cliente (relay de START, alg3InnerStart) continua com
// alg3Identity.
func (c *chain) alg3OrdererIdentity(raw []byte) msp.Identity {
	// Revisão 2 (03/12): o pem.Decode (e o IsWellFormed) pula bytes ANTES do PEM; a serialização de um signatário tem de
	// começar pelo PEM (forma canônica). Só para signatários: o cliente segue alg3ClientIDOK, igual ao CometBFT.
	sid := &mspproto.SerializedIdentity{}
	if proto.Unmarshal(raw, sid) != nil || !bytes.HasPrefix(sid.IdBytes, []byte("-----BEGIN")) {
		return nil
	}
	id := c.alg3Identity(raw)
	if id == nil {
		return nil
	}
	c.a3.idMu.Lock()
	cs := c.a3.consenterIDs
	c.a3.idMu.Unlock()
	ii := id.GetIdentifier()
	if cs != nil && !cs[ii.Mspid+"\x00"+ii.Id] {
		return nil
	}
	return id
}

// alg3SignerKey (B1, 03/12/2026): quem assinou, de forma canônica: MSP + hash do certificado (GetIdentifier), e não os
// bytes da serialização. Sem provas (Skeen-puro) é o próprio ID. ok=false: identidade inválida.
func (c *chain) alg3SignerKey(raw []byte) (string, bool) {
	if !c.a3.proofSig {
		return string(raw), len(raw) > 0
	}
	id := c.alg3OrdererIdentity(raw)
	if id == nil {
		return "", false
	}
	ii := id.GetIdentifier()
	return ii.Mspid + "\x00" + ii.Id, true
}

func (c *chain) alg3VerifySig(d [32]byte, s alg3Sig) bool {
	if !c.a3.proofSig {
		return len(s.ID) > 0
	}
	id := c.alg3OrdererIdentity(s.ID)
	return id != nil && id.Verify(d[:], s.Sig) == nil
}

// alg3Foreign (16/11/2026, Skeen entre plataformas: Fabric × CometBFT; cometbft/PLANO_HETERO.md): grupos de outra
// plataforma, cujas réplicas assinam com ed25519 em vez de identidade MSP. SKEEN_FOREIGN="canal2=<b64>,<b64>,...;canal3=..."
// lista as chaves públicas dos validadores de cada grupo estrangeiro, na ordem dos índices usados em Sig.ID
// ("ed25519:<i>"). Sem a variável (o caso de todas as baterias do Fabric), nada muda.
var alg3Foreign = parseAlg3Foreign(os.Getenv("SKEEN_FOREIGN"))

func parseAlg3Foreign(s string) map[string][]ed25519.PublicKey {
	out := map[string][]ed25519.PublicKey{}
	for _, grp := range strings.Split(s, ";") {
		p := strings.SplitN(strings.TrimSpace(grp), "=", 2)
		if len(p) != 2 || getPortForChannel(p[0]) == 0 {
			continue
		}
		for _, k := range strings.Split(p[1], ",") {
			b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(k))
			if err != nil || len(b) != ed25519.PublicKeySize {
				panic("SKEEN_FOREIGN: chave inválida em " + p[0])
			}
			out[p[0]] = append(out[p[0]], ed25519.PublicKey(b))
		}
	}
	return out
}

// alg3MaxForeignEnv (R1, revisor 04/12/2026): tamanho máximo (bytes) do envelope do cliente de uma global que tem destino
// em outra plataforma (grupo em SKEEN_FOREIGN). O CometBFT recusa tx acima de 1 MiB no mempool e 1 MB no corpo da RPC, e
// o START leva o envelope em base64 (no relay, duas vezes): um envelope aceito aqui e grande demais lá ganhava timestamp
// neste canal e nunca no outro. O mesmo limite (mesma variável e o mesmo padrão) vale no CometBFT (startOK).
var alg3MaxForeignEnv = envIntParam("SKEEN_FOREIGN_MAX_ENV_BYTES", 256<<10)

// alg3HasForeign: algum destino é grupo de outra plataforma?
func alg3HasForeign(dest []string) bool {
	for _, g := range dest {
		if _, ok := alg3Foreign[g]; ok {
			return true
		}
	}
	return false
}

// alg3VerifyForeign: certificado de um grupo estrangeiro: f+1 assinaturas ed25519 válidas e distintas sobre o mesmo
// resumo, com f do próprio grupo estrangeiro (n = 3f+1).
func alg3VerifyForeign(ct *alg3Cert, keys []ed25519.PublicKey) bool {
	d := ct.digest()
	distinct := map[int]bool{}
	for _, s := range ct.Sigs {
		i, err := strconv.Atoi(strings.TrimPrefix(string(s.ID), "ed25519:"))
		if err != nil || !strings.HasPrefix(string(s.ID), "ed25519:") || i < 0 || i >= len(keys) || distinct[i] {
			continue
		}
		if !ed25519.Verify(keys[i], d[:], s.Sig) {
			return false
		}
		distinct[i] = true
	}
	return len(distinct) >= (len(keys)-1)/3+1
}

// alg3VerifyCert: f+1 assinaturas de signatários distintos, todas válidas sobre o mesmo resumo.
func (c *chain) alg3VerifyCert(ct *alg3Cert) bool {
	if keys, ok := alg3Foreign[ct.Group]; ok && ct.Group != c.channelID { // a lista estrangeira nunca vale para o próprio canal
		return alg3VerifyForeign(ct, keys)
	}
	d := ct.digest()
	key := alg3CertKey(d, ct.Sigs)
	if _, ok := c.a3.okCerts.Load(key); ok {
		return true
	}
	distinct := map[string]bool{} // por identidade canônica (B1), não pelos bytes de Sig.ID
	for _, s := range ct.Sigs {
		k, ok := c.alg3SignerKey(s.ID)
		if !ok {
			return false
		}
		if distinct[k] {
			continue
		}
		if !c.alg3VerifySig(d, s) {
			return false
		}
		distinct[k] = true
	}
	if len(distinct) < c.a3.quorum() {
		return false
	}
	c.a3.okCerts.Store(key, true)
	return true
}

// =============================================================================
// Votos do grupo -> certificado (linhas 11-15 e 23-27)
// =============================================================================

// alg3SetCoord / alg3CoordOf: quem age como coordenador de cada grupo — do próprio grupo, pelo FINAL_LOCAL
// ordenado pelo consenso; de outro grupo, por CERT com certificado válido daquele grupo. Só orienta para onde
// enviar; desatualizada (ou falsificada por uma réplica bizantina que reenvie um certificado válido), custa só
// tempo: o coordenador pede de novo o que faltar (NEED, resposta direta a quem pediu) e a pista se corrige.
func (c *chain) alg3SetCoord(group string, rep int) {
	if rep <= 0 {
		return
	}
	c.a3.hintMu.Lock()
	c.a3.coordOf[group] = rep
	c.a3.hintMu.Unlock()
}

func (c *chain) alg3CoordOf(group string) int {
	c.a3.hintMu.Lock()
	defer c.a3.hintMu.Unlock()
	return c.a3.coordOf[group]
}

// alg3SendCoord envia ao coordenador do grupo (P1/P2: votos e certificados vão só ao coordenador, como no
// artigo). Sem pista — ou com a pista apontando para esta mesma réplica, que não é coordenadora — envia a
// todas as réplicas do grupo (menos a própria).
func (c *chain) alg3SendCoord(group string, m alg3Msg) {
	a := c.a3
	m.Src = a.myID
	s := shardIndex(group)
	if r := c.alg3CoordOf(group); r > 0 && !(group == c.channelID && r == a.myID) {
		c.alg3Send(alg3Addr(s, r), m)
		return
	}
	for r := 1; r <= a.n; r++ {
		if !(group == c.channelID && r == a.myID) {
			c.alg3Send(alg3Addr(s, r), m)
		}
	}
}

func (c *chain) alg3Vote(ct *alg3Cert) {
	a := c.a3
	d := ct.seal().digest()
	v := *ct
	v.Sigs = []alg3Sig{{ID: c.alg3SignerID(), Sig: c.alg3Sign(d)}}
	c.mutex.Lock()
	a.myVotes[d] = &v
	idx := a.myTSVote
	if ct.Kind == "ACK" {
		idx = a.myACKVote
	}
	for _, it := range ct.Items {
		idx[it.TxID] = d
	}
	c.mutex.Unlock()
	if c.isCoordinator() {
		c.alg3OnVote(v)
		return
	}
	c.alg3SendCoord(c.channelID, alg3Msg{Type: "VOTE", From: c.channelID, Certs: []alg3Cert{v}})
}

func (c *chain) alg3OnVote(v alg3Cert) {
	if v.Group != c.channelID || len(v.Sigs) != 1 {
		return
	}
	d := v.digest()
	if !c.alg3VerifySig(d, v.Sigs[0]) {
		return
	}
	a := c.a3
	a.votesMu.Lock()
	if _, ja := a.formed[d]; ja {
		a.votesMu.Unlock()
		return
	}
	vs := a.votes[d]
	if vs == nil {
		vs = &alg3VoteSet{cert: v, signers: map[string]alg3Sig{}, at: time.Now()}
		vs.cert.Sigs = nil
		a.votes[d] = vs
	}
	k, _ := c.alg3SignerKey(v.Sigs[0].ID) // válida: alg3VerifySig acabou de aceitá-la
	vs.signers[k] = v.Sigs[0]             // B1: uma entrada por signatário real, qualquer que seja a serialização
	if len(vs.signers) < a.quorum() {
		a.votesMu.Unlock()
		return
	}
	a.formed[d] = time.Now()
	cert := vs.cert
	cert.sealed = false
	for _, s := range vs.signers {
		cert.Sigs = append(cert.Sigs, s)
	}
	sort.Slice(cert.Sigs, func(i, j int) bool { return string(cert.Sigs[i].ID) < string(cert.Sigs[j].ID) })
	cert.seal()
	delete(a.votes, d)
	a.votesMu.Unlock()

	c.mutex.Lock()
	a.ownCerts[d] = &cert
	c.mutex.Unlock()
	c.alg3OnCert(&cert, true, false) // o próprio grupo também é destino
	if c.isCoordinator() {
		c.alg3Multicast(&cert)
	}
}

// alg3Multicast: R-multicast do certificado aos coordenadores dos outros grupos de destino (P2). Como os
// certificados são por conjunto de destinos (P3), cada um só vai aos grupos das suas próprias txs.
func (c *chain) alg3Multicast(certs ...*alg3Cert) {
	porGrupo := map[string][]alg3Cert{}
	for _, ct := range certs {
		gs := map[string]bool{}
		for _, it := range ct.Items {
			for _, g := range crossDest(it.TxID) {
				if g != c.channelID {
					gs[g] = true
				}
			}
		}
		for g := range gs {
			porGrupo[g] = append(porGrupo[g], *ct)
		}
	}
	for g, list := range porGrupo {
		c.alg3SendCoord(g, alg3Msg{Type: "CERT", From: c.channelID, Certs: list})
	}
}

// alg3OnCert guarda um certificado TS/ACK (de qualquer grupo) e avança o protocolo. allowReply:
// se a tx já foi entregue aqui, devolve nossos certificados ao remetente (ele ainda não terminou).
// Respostas (REPLY) e DELIVER_LOCAL nunca geram nova resposta — senão dois grupos que já
// entregaram ficariam trocando certificados para sempre.
func (c *chain) alg3OnCert(ct *alg3Cert, verified, allowReply bool) {
	if !verified && !c.alg3VerifyCert(ct) {
		return
	}
	a := c.a3
	var replyTo []*alg3Cert
	ackedNow := false
	c.mutex.Lock()
	for _, it := range ct.Items {
		// C2: o destino vem do próprio txID, nunca do campo Dest do certificado; só conta certificado de
		// grupo que é destino da tx
		d := crossDest(it.TxID)
		if d == nil || !contains(d, c.channelID) || !contains(d, ct.Group) {
			continue
		}
		if dn := a.done[it.TxID]; dn != nil {
			// já entregue aqui: o remetente ainda não terminou — reenvia nossos certificados
			if allowReply && ct.Group != c.channelID {
				replyTo = append(replyTo, dn.certs...)
			}
			continue
		}
		store := a.tsCerts
		if ct.Kind == "ACK" {
			// C3: o ACK vincula o final[m]; certificados de ACK que declaram finais diferentes não se misturam
			fin := Timestamp{Clock: it.Clock, Node: it.Node}
			if f, tem := c.final[it.TxID]; tem && f != fin {
				fabLogger.Errorf("[SKEEN-ALG3] %s: ACK de %s declara final %v, aqui final=%v — certificado ignorado", it.TxID, ct.Group, fin, f)
				continue
			}
			if af, tem := a.ackFin[it.TxID]; tem && af != fin {
				fabLogger.Errorf("[SKEEN-ALG3] %s: ACK de %s declara final %v, outro ACK declarou %v — certificado ignorado", it.TxID, ct.Group, fin, af)
				continue
			}
			a.ackFin[it.TxID] = fin
			store = a.ackCerts
		}
		if store[it.TxID] == nil {
			store[it.TxID] = map[string]*alg3Cert{}
		}
		store[it.TxID][ct.Group] = ct
		if len(store[it.TxID]) < len(d) {
			continue
		}
		if ct.Kind == "TS" {
			// TS de todos os destinos (linha 16): pronto para o FINAL_LOCAL
			if tx := a.seen[it.TxID]; tx != nil && !tx.finalDone {
				a.ready[it.TxID] = true
			}
		} else if !c.acked[it.TxID] {
			// ACK certificado de todos os destinos (linhas 28-32): acked
			c.acked[it.TxID] = true
			c.markAcked(it.TxID, d)
			ackedNow = true
			a.dlvQ = append(a.dlvQ, it.TxID) // DELIVER_LOCAL em lote (alg3FlushDLV), se esta réplica coordena
		}
	}
	if ackedNow {
		c.tryDeliver()
	}
	c.mutex.Unlock()
	if len(replyTo) > 0 {
		c.alg3SendCoord(ct.Group, alg3Msg{Type: "REPLY", From: c.channelID, Certs: derefCerts(replyTo)})
	}
	// DELIVER_LOCAL (linha 30): o coordenador repassa ao grupo os certificados de ACK — em lote, a cada volta do
	// alg3Loop (alg3FlushDLV)
}

func derefCerts(cs []*alg3Cert) []alg3Cert {
	out := make([]alg3Cert, 0, len(cs))
	seen := map[[32]byte]bool{}
	for _, ct := range cs {
		d := ct.digest()
		if !seen[d] {
			seen[d] = true
			out = append(out, *ct)
		}
	}
	return out
}

// alg3AckCertsOf: certificados de ACK (de todos os destinos) que esta réplica tem para as txs — pendentes ou
// entregues há pouco. Chamar com c.mutex.
func (c *chain) alg3AckCertsOf(ids []string) []*alg3Cert {
	var certs []*alg3Cert
	for _, m := range ids {
		for _, x := range c.a3.ackCerts[m] {
			certs = append(certs, x)
		}
		if dn := c.a3.done[m]; dn != nil {
			certs = append(certs, dn.acks...)
		}
	}
	return certs
}

// alg3FlushDLV (linha 30, R-broadcast do DELIVER_LOCAL no grupo): o coordenador envia, numa mensagem por lote de até
// alg3NeedChunk txs, os certificados de ACK (de todos os destinos) das txs que ficaram acked desde a volta anterior,
// cada certificado uma vez só. 25/11/2026: antes era uma mensagem por certificado de ACK que chegava; os do CometBFT
// chegam um por tx, e cada mensagem levava de novo o certificado inteiro do próprio grupo (k itens), que cada réplica
// voltava a selar e percorrer — O(k²) por lote, o teto de ~400 globais/s entre Fabric e CometBFT.
func (c *chain) alg3FlushDLV() {
	a := c.a3
	c.mutex.Lock()
	ids := a.dlvQ
	a.dlvQ = nil
	c.mutex.Unlock()
	if len(ids) == 0 || !c.isCoordinator() {
		return
	}
	for i := 0; i < len(ids); i += alg3NeedChunk {
		k := i + alg3NeedChunk
		if k > len(ids) {
			k = len(ids)
		}
		c.mutex.Lock()
		certs := c.alg3AckCertsOf(ids[i:k])
		c.mutex.Unlock()
		msg := alg3Msg{Type: "DLV", From: c.channelID, Certs: derefCerts(certs), Src: a.myID}
		for r := 1; r <= a.n; r++ {
			if r != a.myID {
				c.alg3Send(alg3Addr(a.shardIdx, r), msg)
			}
		}
	}
}

// alg3DeliverNow: entrega imediata de uma tx local quando não há nada pendente no shard (C10). Chamar com
// c.mutex. Mesmo evento do tryDeliver: marca D (Alg. 1, entre as linhas 24 e 25) e alg3Delivered.
func (c *chain) alg3DeliverNow(m string) {
	txtiming.RecordDelivered(c.channelID, m)
	c.alg3Delivered(m)
}

// alg3Delivered é chamado por tryDeliver (com c.mutex) no lugar da fila de replicação: no
// Algoritmo 3 a tx já está no ledger do shard (START_LOCAL, ou o próprio bloco no caso local); a entrega
// é o evento lógico deliver(m) — é aí que ela passa a valer na ordem global.
func (c *chain) alg3Delivered(m string) {
	a := c.a3
	o := txOrig(m)
	txtiming.RecordDeliver(c.channelID, o)
	if a.orderHash == 0 {
		a.orderHash = 14695981039346656037
	}
	for i := 0; i < len(o); i++ {
		a.orderHash ^= uint64(o[i])
		a.orderHash *= 1099511628211
	}
	a.orderN++
	if a.seqW != nil {
		a.seqW.WriteString(o)
		a.seqW.WriteByte('\n')
	}
	if alg3DeliverHook != nil {
		alg3DeliverHook(c, o)
	}
	if crossDest(m) == nil { // tx local (C10): não ocupa vaga do controle de fluxo nem tem certificados
		c.txStates.Delete(m)
		return
	}
	if _, ok := a.admitted[m]; ok {
		delete(a.admitted, m)
		select {
		case <-a.admit:
		default:
		}
	}
	c.inFlight.Add(-1)
	var own, acks []*alg3Cert
	for _, st := range []map[string]map[string]*alg3Cert{a.tsCerts, a.ackCerts} {
		if x := st[m][c.channelID]; x != nil {
			own = append(own, x)
		}
	}
	for _, x := range a.ackCerts[m] {
		acks = append(acks, x)
	}
	delete(a.tsCerts, m)
	delete(a.ackCerts, m)
	delete(a.ackFin, m)
	delete(a.myTSVote, m)
	delete(a.myACKVote, m)
	a.done[m] = &alg3Done{at: time.Now(), certs: own, acks: acks}
	if tx := a.pending[m]; tx != nil {
		if !tx.startedAt.IsZero() { // média móvel com peso 1/32 por amostra
			a.latEWMA += (time.Since(tx.startedAt) - a.latEWMA) / 32
		}
		tx.env = nil
		delete(a.pending, m)
	}
	delete(a.ready, m)
	delete(a.relayedAt, m)
	delete(a.retry, m)
	c.txStates.Delete(m)
}

// =============================================================================
// Coordenador: FINAL_LOCAL, retransmissões e relay de START
// =============================================================================

func (c *chain) alg3Loop() {
	tick := time.NewTicker(alg3Tick)
	defer tick.Stop()
	lastRetry := time.Now()
	stats := os.Getenv("SKEEN_ALG3_STATS") == "1"
	lastStats := time.Now()
	for {
		select {
		case <-c.haltCh:
			return
		case <-tick.C:
		}
		if c.a3.seqW != nil {
			c.mutex.Lock()
			c.a3.seqW.Flush()
			c.mutex.Unlock()
		}
		if stats && time.Since(lastStats) >= 2*time.Second {
			lastStats = time.Now()
			c.alg3LogStats()
		}
		if time.Since(lastRetry) >= alg3RetryEvery {
			lastRetry = time.Now()
			c.alg3Retransmit() // todas as réplicas (pull do que falta)
		}
		if c.isCoordinator() {
			c.alg3ProposeFinal()
		}
		c.alg3FlushDLV()
	}
}

// alg3LogStats (SKEEN_ALG3_STATS=1): em que fase as txs pendentes estão.
func (c *chain) alg3LogStats() {
	a := c.a3
	var semTSproprio, semTSoutro, prontas, semFinal, semAck, finalSemAck, semAckProprio int
	exemplo := ""
	c.mutex.Lock()
	for m, tx := range a.pending {
		ts := a.tsCerts[m]
		switch {
		case ts[c.channelID] == nil:
			semTSproprio++
		case len(ts) < len(tx.dest):
			semTSoutro++
		case !tx.finalDone:
			semFinal++
			if a.ready[m] {
				prontas++
			}
		case len(a.ackCerts[m]) < len(tx.dest):
			semAck++
			if a.ackCerts[m][c.channelID] == nil {
				semAckProprio++
			}
			if exemplo == "" {
				var tem []string
				for g := range a.ackCerts[m] {
					tem = append(tem, g)
				}
				exemplo = fmt.Sprintf("%s(ack de %v, final=%v)", m, tem, c.final[m])
			}
		default:
			finalSemAck++
		}
	}
	pend, done, inflight := len(a.pending), len(a.done), c.inFlight.Load()
	oh, on := a.orderHash, a.orderN
	c.mutex.Unlock()
	a.votesMu.Lock()
	nv := len(a.votes)
	a.votesMu.Unlock()
	fabLogger.Infof("[SKEEN-ALG3-STATS] %s r%d coord=%v pend=%d semTSproprio=%d semTSoutro=%d semFinal=%d(prontas=%d) semAck=%d(sem o próprio=%d) ackSemEntrega=%d entregues=%d votosAbertos=%d inFlight=%d clock=%d ordem=%d/%016x needEnviados=%d relayEnviados=%d ex=%s",
		c.channelID, a.myID, c.isCoordinator(), pend, semTSproprio, semTSoutro, semFinal, prontas, semAck, semAckProprio, finalSemAck, done, nv, inflight, c.clock, on, oh, alg3NeedSent.Load(), alg3RelaySent.Load(), exemplo)
}

// alg3ProposeFinal: A-broadcast(FINAL_LOCAL, m, provas) para as txs com TS de todos os destinos.
func (c *chain) alg3ProposeFinal() {
	a := c.a3
	now := time.Now()
	var ids []string
	certSet := map[[32]byte]*alg3Cert{}
	c.mutex.Lock()
	for m := range a.ready {
		tx := a.seen[m]
		if tx == nil || tx.finalDone {
			delete(a.ready, m)
			continue
		}
		if !tx.proposed.IsZero() && now.Sub(tx.proposed) < alg3ReproposeWait {
			continue
		}
		tx.proposed = now
		ids = append(ids, m)
		for _, ct := range a.tsCerts[m] {
			certSet[ct.digest()] = ct
		}
		if len(ids) >= alg3MaxFinalItems {
			break
		}
	}
	c.mutex.Unlock()
	if len(ids) == 0 {
		return
	}
	sort.Strings(ids)
	fm := alg3Final{TxIDs: ids}
	for _, ct := range certSet {
		fm.Certs = append(fm.Certs, *ct)
	}
	sort.Slice(fm.Certs, func(i, j int) bool {
		di, dj := fm.Certs[i].digest(), fm.Certs[j].digest()
		return string(di[:]) < string(dj[:])
	})
	env, err := c.alg3Envelope(fm)
	if err == nil {
		err = c.innerChain.Order(env, c.support.Sequence())
	}
	if err != nil {
		fabLogger.Warnf("[SKEEN-ALG3] FINAL_LOCAL não submetido (%d txs): %v", len(ids), err)
		// mantém tx.proposed = agora: nova tentativa só depois de alg3ReproposeWait (sem martelar o
		// pool do consenso a cada tick quando ele está cheio)
	}
}

func (c *chain) alg3Envelope(fm alg3Final) (*cb.Envelope, error) {
	data, err := msgpack.Marshal(fm)
	if err != nil {
		return nil, err
	}
	return c.alg3ControlEnvelope(alg3FinalPrefix, data)
}

// alg3ControlEnvelope: envelope do próprio protocolo (FINAL_LOCAL ou START de relay), assinado pela
// identidade da réplica, para ser ordenado pelo consenso do shard.
func (c *chain) alg3ControlEnvelope(prefix string, data []byte) (*cb.Envelope, error) {
	creator, err := c.support.Serialize()
	if err != nil {
		return nil, err
	}
	nonce, err := protoutil.CreateNonce()
	if err != nil {
		return nil, err
	}
	chdr := protoutil.MakeChannelHeader(cb.HeaderType_ENDORSER_TRANSACTION, 0, c.channelID, 0)
	chdr.TxId = fmt.Sprintf("%s%s_%d_%d", prefix, c.channelID, c.a3.myID, time.Now().UnixNano())
	chdr.Timestamp = nil
	pl := &cb.Payload{
		Header: protoutil.MakePayloadHeader(chdr, &cb.SignatureHeader{Creator: creator, Nonce: nonce}),
		Data:   data,
	}
	pb, err := protoutil.Marshal(pl)
	if err != nil {
		return nil, err
	}
	sig, err := c.support.Sign(pb)
	if err != nil {
		return nil, err
	}
	return &cb.Envelope{Payload: pb, Signature: sig}, nil
}

const alg3NeedChunk = 500

// alg3Retransmit: recuperação por PULL, sem tráfego no caso normal.
//   - Coordenador: para cada tx pendente há mais de alg3RelayAfter, pede (NEED) o que falta na fase atual
//     (TS antes do FINAL, ACK depois): aos outros grupos de destino, o certificado deles; ao próprio grupo, os
//     votos das réplicas (que respondem só a ele). É assim que um coordenador novo retoma o estado das
//     réplicas (artigo §3.2, "retrieves the protocol state from the local replicas"). Também reenvia o START a
//     um destino que ainda não produziu TS (relay do R-multicast).
//   - Demais réplicas: os TS chegam pelo FINAL_LOCAL (consenso); se o DELIVER_LOCAL não chegou alg3DlvPullAfter
//     depois do FINAL, pedem os certificados de ACK ao coordenador.
func (c *chain) alg3Retransmit() {
	a := c.a3
	now := time.Now()
	coord := c.isCoordinator()
	need := map[string]map[string][]string{} // grupo -> tipo -> txs
	var dlv, dlvTodos []string
	refeed := map[[32]byte]*alg3Cert{} // votos próprios que o coordenador (re)coloca no próprio conjunto
	relays := map[int][]*cb.Envelope{}
	c.mutex.Lock()
	for m, tx := range a.pending {
		if tx.env == nil {
			continue
		}
		rt := a.retry[m]
		if rt == nil {
			rt = &alg3Retry{}
			a.retry[m] = rt
		}
		if !coord {
			if tx.finalDone && !c.acked[m] && now.Sub(tx.finalAt) >= a.alg3Wait(alg3DlvPullAfter, 0) &&
				now.Sub(a.neededAt[m]) >= a.alg3Wait(alg3DlvPullAfter, rt.dlv) {
				if a.neededAt[m].IsZero() {
					dlv = append(dlv, m) // 1ª vez: ao coordenador
				} else {
					dlvTodos = append(dlvTodos, m) // de novo: a todas (o coordenador pode ter caído)
				}
				a.neededAt[m] = now
				inc8(&rt.dlv)
			}
			continue
		}
		desde := tx.startedAt // fase do ACK: o prazo conta do FINAL_LOCAL aplicado aqui
		if tx.finalDone {
			desde = tx.finalAt
		}
		if now.Sub(desde) < a.alg3Wait(alg3RelayAfter, 0) || now.Sub(a.neededAt[m]) < a.alg3Wait(alg3RelayAfter, rt.need) {
			continue
		}
		kind, store, idx := "TS", a.tsCerts[m], a.myTSVote
		if tx.finalDone {
			kind, store, idx = "ACK", a.ackCerts[m], a.myACKVote
		}
		pediu := false
		for _, g := range tx.dest {
			if store[g] != nil {
				continue
			}
			if need[g] == nil {
				need[g] = map[string][]string{}
			}
			need[g][kind] = append(need[g][kind], m)
			alg3NeedSent.Add(1)
			a.neededAt[m] = now
			pediu = true
			if g == c.channelID {
				if d, ok := idx[m]; ok && a.myVotes[d] != nil {
					refeed[d] = a.myVotes[d]
				}
			}
			if kind == "TS" && g != c.channelID && now.Sub(tx.startedAt) >= a.alg3Wait(alg3RelayStartAfter, 0) &&
				now.Sub(a.relayedAt[m]) >= a.alg3Wait(alg3RelayStartAfter, rt.relay) {
				relays[shardIndex(g)] = append(relays[shardIndex(g)], tx.env)
				alg3RelaySent.Add(1)
				a.relayedAt[m] = now
				inc8(&rt.relay)
			}
		}
		if pediu {
			inc8(&rt.need)
		}
	}
	for m, t := range a.neededAt {
		if now.Sub(t) > alg3DoneTTL {
			delete(a.neededAt, m)
		}
	}
	for m, t := range a.clientAt {
		if now.Sub(t) > alg3DoneTTL {
			delete(a.clientAt, m)
		}
	}
	for m, t := range a.admitted { // vaga de tx que nunca foi entregue aqui: devolve depois de 2 min
		if now.Sub(t) > 2*alg3DoneTTL {
			delete(a.admitted, m)
			select {
			case <-a.admit:
			default:
			}
		}
	}
	for m, dn := range a.done {
		if now.Sub(dn.at) > alg3DoneTTL {
			delete(a.done, m)
		}
	}
	usados := map[[32]byte]bool{}
	for _, d := range a.myTSVote {
		usados[d] = true
	}
	for _, d := range a.myACKVote {
		usados[d] = true
	}
	for d := range a.myVotes {
		if !usados[d] {
			delete(a.myVotes, d)
		}
	}
	c.mutex.Unlock()
	a.votesMu.Lock()
	for d, vs := range a.votes {
		if now.Sub(vs.at) > alg3DoneTTL {
			delete(a.votes, d)
		}
	}
	for d, t := range a.formed {
		if now.Sub(t) > alg3DoneTTL {
			delete(a.formed, d)
		}
	}
	a.votesMu.Unlock()

	for _, v := range refeed {
		c.alg3OnVote(*v)
	}
	for g, porTipo := range need {
		for kind, ids := range porTipo {
			for i := 0; i < len(ids); i += alg3NeedChunk {
				k := i + alg3NeedChunk
				if k > len(ids) {
					k = len(ids)
				}
				msg := alg3Msg{Type: "NEED", From: c.channelID, Kind: kind, TxIDs: ids[i:k], Rep: a.myID, Src: a.myID}
				if g == c.channelID {
					for r := 1; r <= a.n; r++ {
						if r != a.myID {
							c.alg3Send(alg3Addr(a.shardIdx, r), msg)
						}
					}
				} else {
					c.alg3SendGroup(shardIndex(g), msg) // recuperação: o coordenador de lá pode ter mudado
				}
			}
		}
	}
	for i := 0; i < len(dlv); i += alg3NeedChunk {
		k := i + alg3NeedChunk
		if k > len(dlv) {
			k = len(dlv)
		}
		c.alg3SendCoord(c.channelID, alg3Msg{Type: "NEED", From: c.channelID, Kind: "DLV", TxIDs: dlv[i:k], Rep: a.myID})
	}
	for i := 0; i < len(dlvTodos); i += alg3NeedChunk {
		k := i + alg3NeedChunk
		if k > len(dlvTodos) {
			k = len(dlvTodos)
		}
		msg := alg3Msg{Type: "NEED", From: c.channelID, Kind: "DLV", TxIDs: dlvTodos[i:k], Rep: a.myID, Src: a.myID}
		for r := 1; r <= a.n; r++ {
			if r != a.myID {
				c.alg3Send(alg3Addr(a.shardIdx, r), msg)
			}
		}
	}
	for s, envs := range relays {
		for _, env := range envs {
			b, err := protoutil.Marshal(env)
			if err == nil {
				c.alg3SendGroup(s, alg3Msg{Type: "START", From: c.channelID, Env: b, Src: a.myID})
			}
		}
	}
}

// alg3OnNeed responde a um NEED.
//   - Do coordenador do próprio grupo, tipo TS/ACK: esta réplica reenvia a ele os SEUS votos das txs pedidas.
//   - De uma réplica do próprio grupo, tipo DLV: qualquer réplica que já os tenha reenvia a ela os certificados de
//     ACK das txs que já fecharam (DELIVER_LOCAL perdido ou atrasado).
//   - De outro grupo: só o coordenador responde, só a quem pediu, com os certificados do PRÓPRIO grupo (a fonte
//     autêntica) — pendentes ou já entregues (cache de alg3DoneTTL).
func (c *chain) alg3OnNeed(m alg3Msg) {
	a := c.a3
	var certs []alg3Cert
	tipo := "REPLY"
	if m.From == c.channelID {
		switch m.Kind {
		case "TS", "ACK":
			idx := a.myTSVote
			if m.Kind == "ACK" {
				idx = a.myACKVote
			}
			vistos := map[[32]byte]bool{}
			c.mutex.Lock()
			for _, id := range m.TxIDs {
				if d, ok := idx[id]; ok && !vistos[d] && a.myVotes[d] != nil {
					vistos[d] = true
					certs = append(certs, *a.myVotes[d])
				}
			}
			c.mutex.Unlock()
			tipo = "VOTE"
		case "DLV": // qualquer réplica que já tenha os ACKs responde (os certificados são verificáveis)
			var prontos []string
			c.mutex.Lock()
			for _, id := range m.TxIDs {
				if c.acked[id] || a.done[id] != nil {
					prontos = append(prontos, id)
				}
			}
			certs = derefCerts(c.alg3AckCertsOf(prontos))
			c.mutex.Unlock()
			tipo = "DLV"
		default:
			return
		}
	} else {
		if !c.isCoordinator() {
			return
		}
		var own []*alg3Cert
		c.mutex.Lock()
		for _, id := range m.TxIDs {
			if !contains(crossDest(id), m.From) { // genuinidade: só um destino da própria tx recebe o certificado
				continue
			}
			store := a.tsCerts
			if m.Kind == "ACK" {
				store = a.ackCerts
			}
			if x := store[id][c.channelID]; x != nil {
				own = append(own, x)
				continue
			}
			if dn := a.done[id]; dn != nil {
				for _, x := range dn.certs {
					if x.Kind == m.Kind {
						own = append(own, x)
					}
				}
			}
		}
		c.mutex.Unlock()
		certs = derefCerts(own)
	}
	if len(certs) == 0 || m.Rep <= 0 {
		return
	}
	dst := alg3Addr(shardIndex(m.From), m.Rep)
	for i := 0; i < len(certs); i += 32 {
		k := i + 32
		if k > len(certs) {
			k = len(certs)
		}
		c.alg3Send(dst, alg3Msg{Type: tipo, From: c.channelID, Certs: certs[i:k], Src: a.myID})
	}
}

// alg3OnStart: R-deliver START vindo de outro coordenador (relay). Só o coordenador ordena.
func (c *chain) alg3OnStart(raw []byte) {
	if !c.isCoordinator() {
		return
	}
	env, err := protoutil.UnmarshalEnvelope(raw)
	if err != nil {
		return
	}
	pl, err := protoutil.UnmarshalPayload(env.Payload)
	if err != nil || pl.Header == nil {
		return
	}
	chdr, err := protoutil.UnmarshalChannelHeader(pl.Header.ChannelHeader)
	if err != nil {
		return
	}
	d := crossDest(chdr.TxId)
	if d == nil || !contains(d, c.channelID) {
		return
	}
	c.mutex.Lock()
	_, known := c.a3.seen[chdr.TxId]
	if c.a3.waiting[chdr.TxId] > 0 {
		known = true // o START do cliente está esperando vaga aqui: o relay furaria o controle de fluxo
	}
	if _, doCliente := c.a3.clientAt[chdr.TxId]; doCliente {
		// o cliente já entregou o START a esta réplica: ele está na fila do consenso daqui, e
		// reordená-lo só duplicaria carga (sob sobrecarga, encheu o pool do SmartBFT)
		known = true
	}
	recent := time.Since(c.a3.relayedAt["in:"+chdr.TxId]) < alg3RelayAfter
	if !known && !recent {
		c.a3.relayedAt["in:"+chdr.TxId] = time.Now()
	}
	c.mutex.Unlock()
	if known || recent {
		return
	}
	// relay não passa pela admissão: o START já foi aceito por outro destino e precisa chegar aqui.
	// A tx vem assinada pelo cliente para o canal de origem; vai dentro de um envelope de controle
	// deste canal, e cada réplica confere a assinatura do cliente ao A-entregar (alg3InnerStart).
	wrapped, err := c.alg3ControlEnvelope(alg3StartPrefix, raw)
	if err == nil {
		err = c.innerChain.Order(wrapped, c.support.Sequence())
	}
	if err != nil {
		fabLogger.Warnf("[SKEEN-ALG3] relay de START %s não ordenado: %v", chdr.TxId, err)
	}
}

// alg3InnerStart extrai e valida a tx original de um START de relay. Com provas (sig), a
// assinatura do cliente sobre a tx precisa ser válida — um coordenador bizantino não consegue
// injetar uma tx que o cliente não enviou. O resultado só depende dos bytes (determinístico).
func (c *chain) alg3InnerStart(raw []byte) (*cb.Envelope, string, bool) {
	inner, err := protoutil.UnmarshalEnvelope(raw)
	if err != nil {
		return nil, "", false
	}
	pl, err := protoutil.UnmarshalPayload(inner.Payload)
	if err != nil || pl.Header == nil {
		return nil, "", false
	}
	chdr, err := protoutil.UnmarshalChannelHeader(pl.Header.ChannelHeader)
	if err != nil {
		return nil, "", false
	}
	d := crossDest(chdr.TxId)
	if d == nil || !contains(d, c.channelID) || !contains(d, chdr.ChannelId) {
		return nil, "", false
	}
	if alg3HasForeign(d) && len(raw) > alg3MaxForeignEnv { // R1: o mesmo limite do START direto e do CometBFT
		return nil, "", false
	}
	if c.a3.proofSig {
		shdr, err := protoutil.UnmarshalSignatureHeader(pl.Header.SignatureHeader)
		if err != nil {
			return nil, "", false
		}
		id := c.alg3Identity(shdr.Creator)
		if id == nil || id.Verify(inner.Payload, inner.Signature) != nil {
			return nil, "", false
		}
	}
	if c.a3.proofSig && !alg3ClientIDOK(inner) { // revisão 3: mesmo critério do START direto e do CometBFT
		return nil, "", false
	}
	return inner, chdr.TxId, true
}

// alg3Order: entrada de uma tx pelo Broadcast no modo Algoritmo 3. Tx cross ocupa uma vaga do
// controle de fluxo até ser entregue (ver alg3MaxInflight); tx intra-shard vai direto ao consenso.
func (c *chain) alg3Order(env *cb.Envelope, dest []string, configSeq uint64) error {
	if len(dest) <= 1 {
		return c.innerChain.Order(env, configSeq)
	}
	if alg3HasForeign(dest) && proto.Size(env) > alg3MaxForeignEnv { // R1: seria ignorada no bloco
		return fmt.Errorf("skeen: envelope de %d bytes acima do limite de %d para destino em outra plataforma", proto.Size(env), alg3MaxForeignEnv)
	}
	if c.a3.proofSig && !alg3ClientIDOK(env) { // antes da vaga do controle de fluxo: seria ignorada no bloco (revisão 3)
		return fmt.Errorf("skeen: identidade do cliente fora do formato (um único bloco PEM CERTIFICATE)")
	}
	txID := ""
	if pl, e := protoutil.UnmarshalPayload(env.Payload); e == nil && pl.Header != nil {
		if chdr, e := protoutil.UnmarshalChannelHeader(pl.Header.ChannelHeader); e == nil {
			txID = chdr.TxId
		}
	}
	a := c.a3
	// Só o shard de ORIGEM da tx (o primeiro destino, em ordem) aplica o limite; os demais aceitam
	// na hora. Com vaga em todos os destinos, dois shards cheios de txs esperando um pelo outro
	// formam espera circular (deadlock distribuído, visto no teste local de 27/09). Com uma vaga por
	// tx, o total em andamento continua limitado (soma dos limites) e não há ciclo possível.
	if d := crossDest(txID); len(d) == 0 || d[0] != c.channelID {
		err := c.innerChain.Order(env, configSeq)
		if err == nil {
			c.mutex.Lock()
			a.clientAt[txID] = time.Now()
			c.mutex.Unlock()
		}
		return err
	}
	c.mutex.Lock()
	_, jaAdmitida := a.admitted[txID]
	if !jaAdmitida {
		a.waiting[txID]++
	}
	c.mutex.Unlock()
	if !jaAdmitida {
		t := time.NewTimer(alg3AdmitWait)
		var err error
		select {
		case a.admit <- struct{}{}:
			t.Stop()
		case <-t.C:
			err = fmt.Errorf("skeen: %d txs cross em andamento há mais de %v (controle de fluxo)", alg3MaxInflight, alg3AdmitWait)
		case <-c.haltCh:
			t.Stop()
			err = fmt.Errorf("skeen: canal parado")
		}
		c.mutex.Lock()
		if a.waiting[txID]--; a.waiting[txID] <= 0 {
			delete(a.waiting, txID)
		}
		_, jaVista := a.seen[txID]
		if err == nil && (jaVista || a.done[txID] != nil) {
			// o START já chegou ao consenso por outro caminho (reenvio do cliente ou relay): devolve a
			// vaga e não reordena
			<-a.admit
			c.mutex.Unlock()
			return nil
		}
		c.mutex.Unlock()
		if err != nil {
			return err
		}
	}
	err := c.innerChain.Order(env, configSeq) // A-broadcast START_LOCAL
	c.mutex.Lock()
	if err != nil {
		if !jaAdmitida {
			<-a.admit
		}
	} else {
		if !jaAdmitida {
			if a.done[txID] != nil {
				<-a.admit // já entregue antes de registrarmos a vaga: devolve na hora
			} else {
				a.admitted[txID] = time.Now()
			}
		}
		a.clientAt[txID] = time.Now()
	}
	c.mutex.Unlock()
	return err
}

// =============================================================================
// Transporte
// =============================================================================

// Ganchos de teste (nil em produção): rede e entrega em memória.
var (
	alg3SendHook    func(addr string, m alg3Msg)
	alg3DeliverHook func(c *chain, m string)
)

// Um remetente por endereço, com fila limitada: se o destino não acompanha, a mensagem é descartada
// e a retransmissão do protocolo a repõe (R-multicast sobre canal com perdas). Evita milhares de
// goroutines disputando a mesma conexão quando o receptor atrasa.
const alg3SendQueue = 4096

var (
	alg3SendersMu sync.Mutex
	alg3Senders   = map[string]chan alg3Msg{}
)

func (c *chain) alg3Send(addr string, m alg3Msg) {
	if alg3SendHook != nil {
		alg3SendHook(addr, m)
		return
	}
	alg3SendersMu.Lock()
	q, ok := alg3Senders[addr]
	if !ok {
		q = make(chan alg3Msg, alg3SendQueue)
		alg3Senders[addr] = q
		go alg3SenderLoop(addr, q)
	}
	alg3SendersMu.Unlock()
	select {
	case q <- m:
	default: // fila cheia: descarta (a retransmissão cobre)
	}
}

func (c *chain) alg3SendGroup(shard int, m alg3Msg) {
	for r := 1; r <= c.a3.n; r++ {
		c.alg3Send(alg3Addr(shard, r), m)
	}
}

func alg3SenderLoop(addr string, q chan alg3Msg) {
	// Escrita BUFERIZADA (06/10/2026): o msgpack.Encoder escrevia direto no socket, um write() por campo — um certificado
	// com centenas de itens virava milhares de syscalls. O perfil de CPU do coordenador com 2 shards mostrou 83% do tempo
	// em syscalls (e 25% em Encoder.writeString), o que travava o protocolo sob carga. Agora codifica num bufio.Writer e
	// só dá Flush quando a fila esvazia (várias mensagens por write).
	var conn net.Conn
	var bw *bufio.Writer
	var enc *msgpack.Encoder
	for m := range q {
		for try := 0; try < 2; try++ {
			if conn == nil {
				cn, err := skeenDialer(time.Second).Dial("tcp", addr)
				if err != nil {
					time.Sleep(50 * time.Millisecond)
					continue
				}
				conn, bw = cn, bufio.NewWriterSize(cn, 256<<10)
				enc = msgpack.NewEncoder(bw)
			}
			conn.SetWriteDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
			err := enc.Encode(m)
			if err == nil && len(q) == 0 {
				err = bw.Flush()
			}
			if err != nil {
				conn.Close()
				conn, bw, enc = nil, nil, nil
				continue
			}
			break
		}
	}
}

func (c *chain) alg3StartNet() {
	port := 7050 + (c.a3.shardIdx-1)*1000 + (c.a3.myID - 1) + alg3PortOffset
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	for tentativa := 1; err != nil; tentativa++ {
		// sem a porta a réplica não recebe votos nem certificados: insiste (e avisa), em vez de seguir calada
		if tentativa == 1 || tentativa%50 == 0 {
			fabLogger.Errorf("[SKEEN-ALG3] %s r%d: porta %d indisponível (%v); tentando de novo", c.channelID, c.a3.myID, port, err)
		}
		select {
		case <-c.haltCh:
			return
		case <-time.After(200 * time.Millisecond):
		}
		ln, err = net.Listen("tcp", fmt.Sprintf(":%d", port))
	}
	fabLogger.Infof("[SKEEN-ALG3] %s réplica %d/%d (f=%d, prova=%v) escutando em %d",
		c.channelID, c.a3.myID, c.a3.n, c.a3.f, c.a3.proofSig, port)
	for i := 0; i < 8; i++ {
		go func() {
			for {
				select {
				case <-c.haltCh:
					return
				case m := <-c.a3.inbox:
					c.alg3Handle(m)
				}
			}
		}()
	}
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
			go func(cn net.Conn) {
				defer cn.Close()
				dec := msgpack.NewDecoder(cn)
				for {
					var m alg3Msg
					if dec.Decode(&m) != nil {
						return
					}
					select {
					case c.a3.inbox <- m:
					case <-c.haltCh:
						return
					}
				}
			}(conn)
		}
	}()
	go c.alg3Loop()
}

func (c *chain) alg3Handle(m alg3Msg) {
	switch m.Type {
	case "VOTE":
		for _, v := range m.Certs {
			v.seal()
			c.alg3OnVote(v)
		}
	case "CERT", "REPLY", "DLV":
		// CERT só sai do coordenador do grupo de origem: a pista é aprendida só se o certificado é válido e do
		// próprio grupo remetente (Src/From não são autenticados; um certificado válido de G não se forja)
		if m.Type == "CERT" && len(m.Certs) > 0 && m.Certs[0].Group == m.From && m.From != c.channelID &&
			c.alg3VerifyCert(m.Certs[0].seal()) {
			c.alg3SetCoord(m.From, m.Src)
		}
		for i := range m.Certs {
			ct := m.Certs[i]
			c.alg3OnCert(ct.seal(), false, m.Type == "CERT")
		}
	case "START":
		c.alg3OnStart(m.Env)
	case "NEED":
		c.alg3OnNeed(m)
	}
}

// alg3BlockFilter: no modo Algoritmo 3 o commit de uma tx cross é a entrega Skeen (RecordDeliver),
// não o bloco do START_LOCAL; FINAL_LOCAL não é transação de cliente.
func alg3BlockFilter(txID string) bool {
	return strings.HasPrefix(txID, alg3FinalPrefix) || strings.HasPrefix(txID, alg3StartPrefix) || crossDest(txID) != nil
}
