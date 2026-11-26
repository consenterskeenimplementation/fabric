package skeen

import (
	"fmt"
	"math/rand"
	"sync"
	"testing"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/orderer/consensus"
	"github.com/hyperledger/fabric/protoutil"
)

// Simulação em memória do Algoritmo 3: 2 shards × 3 réplicas, "consenso" que entrega os mesmos
// blocos, na mesma ordem, a todas as réplicas do grupo, e rede em memória (fila única).

type a3Grupo struct {
	nome   string
	idx    int
	reps   []*chain
	log    []*cb.Envelope
	lider  int
	altura uint64
	mu     sync.Mutex
}

type a3Motor struct {
	g   *a3Grupo
	idx int
}

func (f *a3Motor) Order(env *cb.Envelope, _ uint64) error {
	f.g.mu.Lock()
	f.g.log = append(f.g.log, env)
	f.g.mu.Unlock()
	return nil
}
func (f *a3Motor) Configure(*cb.Envelope, uint64) error { return nil }
func (f *a3Motor) WaitReady() error                     { return nil }
func (f *a3Motor) Errored() <-chan struct{}             { return nil }
func (f *a3Motor) Start()                               {}
func (f *a3Motor) Halt()                                {}
func (f *a3Motor) IsLeader() bool                       { return f.g.lider == f.idx }

type a3Support struct {
	consensus.ConsenterSupport
	canal string
	id    int
}

func (s *a3Support) Serialize() ([]byte, error)    { return []byte(fmt.Sprintf("rep%d", s.id)), nil }
func (s *a3Support) Sign(b []byte) ([]byte, error) { return []byte("x"), nil }
func (s *a3Support) Sequence() uint64              { return 0 }
func (s *a3Support) ChannelID() string             { return s.canal }

type a3Rede struct {
	mu     sync.Mutex
	fila   []a3Envio
	porEnd map[string]*chain
}

type a3Envio struct {
	addr string
	m    alg3Msg
}

func novoAlg3(t *testing.T, n int) ([]*a3Grupo, *a3Rede, map[*chain][]string) {
	t.Setenv("SKEEN_ALG3_PROOF", "none")
	t.Setenv("SKEEN_ALG3_REPLICAS", fmt.Sprint(n))
	rede := &a3Rede{porEnd: map[string]*chain{}}
	entregas := map[*chain][]string{}
	var mu sync.Mutex
	alg3SendHook = func(addr string, m alg3Msg) {
		rede.mu.Lock()
		rede.fila = append(rede.fila, a3Envio{addr, m})
		rede.mu.Unlock()
	}
	alg3DeliverHook = func(c *chain, m string) {
		mu.Lock()
		entregas[c] = append(entregas[c], m)
		mu.Unlock()
	}
	t.Cleanup(func() { alg3SendHook, alg3DeliverHook = nil, nil })
	var gs []*a3Grupo
	for s := 1; s <= 2; s++ {
		g := &a3Grupo{nome: fmt.Sprintf("canal%d", s), idx: s}
		for r := 1; r <= n; r++ {
			c := novaChainTeste()
			c.channelID = g.nome
			c.support = &a3Support{canal: g.nome, id: r}
			c.innerChain = &a3Motor{g: g, idx: r - 1}
			c.a3 = newAlg3State(g.nome)
			c.a3.myID = r
			g.reps = append(g.reps, c)
			rede.porEnd[alg3Addr(s, r)] = c
		}
		gs = append(gs, g)
	}
	return gs, rede, entregas
}

func txCross(t *testing.T, canal, id string) *cb.Envelope {
	chdr := protoutil.MakeChannelHeader(cb.HeaderType_ENDORSER_TRANSACTION, 0, canal, 0)
	chdr.TxId = id
	pl := &cb.Payload{Header: protoutil.MakePayloadHeader(chdr, &cb.SignatureHeader{}), Data: []byte("x")}
	b, err := protoutil.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	return &cb.Envelope{Payload: b}
}

// corta até k envelopes do log do grupo num bloco e o entrega a todas as réplicas (A-deliver)
func (g *a3Grupo) corta(k int) {
	g.mu.Lock()
	if len(g.log) == 0 {
		g.mu.Unlock()
		return
	}
	if k > len(g.log) {
		k = len(g.log)
	}
	envs := g.log[:k]
	g.log = g.log[k:]
	blk := &cb.Block{Header: &cb.BlockHeader{Number: g.altura}, Data: &cb.BlockData{}}
	g.altura++
	g.mu.Unlock()
	for _, e := range envs {
		b, _ := protoutil.Marshal(e)
		blk.Data.Data = append(blk.Data.Data, b)
	}
	for _, r := range g.reps {
		r.alg3OnBlock(blk)
	}
}

func (r *a3Rede) bombeia(rng *rand.Rand) int {
	n := 0
	for {
		r.mu.Lock()
		if len(r.fila) == 0 {
			r.mu.Unlock()
			return n
		}
		i := rng.Intn(len(r.fila)) // reordena mensagens de propósito
		e := r.fila[i]
		r.fila = append(r.fila[:i], r.fila[i+1:]...)
		r.mu.Unlock()
		if c := r.porEnd[e.addr]; c != nil {
			c.alg3Handle(e.m)
		}
		n++
	}
}

func rodaAte(t *testing.T, gs []*a3Grupo, rede *a3Rede, rng *rand.Rand, fim func() bool, antes func(it int)) {
	for it := 0; it < 5000 && !fim(); it++ {
		if antes != nil {
			antes(it)
		}
		for _, g := range gs {
			g.corta(1 + rng.Intn(6))
		}
		rede.bombeia(rng)
		for _, g := range gs {
			g.reps[g.lider].alg3ProposeFinal()
		}
		for _, g := range gs { // como o alg3Loop: DELIVER_LOCAL em lote
			for _, r := range g.reps {
				r.alg3FlushDLV()
			}
		}
		rede.bombeia(rng)
		for _, g := range gs { // como o alg3Loop: toda réplica roda a recuperação (só age passado o prazo)
			for _, r := range g.reps {
				r.alg3Retransmit()
			}
		}
		rede.bombeia(rng)
	}
	if !fim() {
		t.Fatal("não convergiu")
	}
}

func todosEntregaram(gs []*a3Grupo, entregas map[*chain][]string, n int) func() bool {
	return func() bool {
		for _, g := range gs {
			for _, r := range g.reps {
				if len(entregas[r]) < n {
					return false
				}
			}
		}
		return true
	}
}

func mesmaOrdem(t *testing.T, gs []*a3Grupo, entregas map[*chain][]string) {
	ref := entregas[gs[0].reps[0]]
	for _, g := range gs {
		for i, r := range g.reps {
			got := entregas[r]
			if len(got) != len(ref) {
				t.Fatalf("%s r%d entregou %d, ref %d", g.nome, i+1, len(got), len(ref))
			}
			for k := range ref {
				if got[k] != ref[k] {
					t.Fatalf("ordem diverge em %s r%d posição %d: %s vs %s", g.nome, i+1, k, got[k], ref[k])
				}
			}
		}
	}
}

// Txs chegam aos dois shards em ordens diferentes e em blocos de tamanhos aleatórios; todas as 6
// réplicas precisam entregar tudo na MESMA ordem (ordem global atômica) e com o mesmo estado.
func TestAlg3OrdemGlobal(t *testing.T) {
	for semente := int64(1); semente <= 20; semente++ {
		rng := rand.New(rand.NewSource(semente))
		gs, rede, entregas := novoAlg3(t, 3)
		const N = 60
		ids := make([]string, N)
		for i := range ids {
			ids[i] = fmt.Sprintf("CROSS_canal1-canal2_%d_%d", semente, i)
		}
		perm := rng.Perm(N)
		for i := 0; i < N; i++ {
			gs[0].log = append(gs[0].log, txCross(t, "canal1", ids[i]))
			gs[1].log = append(gs[1].log, txCross(t, "canal2", ids[perm[i]]))
		}
		gs[0].log = append(gs[0].log, txCross(t, "canal1", ids[3])) // reenvio do cliente: deduplicado
		rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, N), nil)
		mesmaOrdem(t, gs, entregas)
		for _, g := range gs {
			c0 := g.reps[0]
			for _, r := range g.reps[1:] {
				if r.clock != c0.clock {
					t.Fatalf("semente %d: relógio diverge em %s: %d vs %d", semente, g.nome, r.clock, c0.clock)
				}
			}
			if c0.inFlight.Load() != 0 {
				t.Fatalf("inFlight %d != 0 em %s", c0.inFlight.Load(), g.nome)
			}
		}
	}
}

// prazosCurtos zera os prazos de recuperação durante o teste (a simulação roda em milissegundos).
func prazosCurtos(t *testing.T) {
	ra, dp, bm := alg3RelayAfter, alg3DlvPullAfter, alg3BackoffMax
	// prazos adaptativos limitados a 2 ms: o recuo exponencial é exercitado, mas cabe no laço do teste
	alg3RelayAfter, alg3DlvPullAfter, alg3BackoffMax = 0, 0, 2*time.Millisecond
	t.Cleanup(func() { alg3RelayAfter, alg3DlvPullAfter, alg3BackoffMax = ra, dp, bm })
}

// Troca de coordenador no meio: os votos foram só ao coordenador antigo; o novo pede às réplicas os votos
// (NEED do próprio grupo) e aos outros grupos os certificados que faltam, e continua daí.
func TestAlg3TrocaCoordenador(t *testing.T) {
	prazosCurtos(t)
	rng := rand.New(rand.NewSource(7))
	gs, rede, entregas := novoAlg3(t, 3)
	const N = 40
	for i := 0; i < N; i++ {
		id := fmt.Sprintf("CROSS_canal1-canal2_tc_%d", i)
		gs[0].log = append(gs[0].log, txCross(t, "canal1", id))
		gs[1].log = append([]*cb.Envelope{txCross(t, "canal2", id)}, gs[1].log...)
	}
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, N), func(it int) {
		if it == 3 {
			gs[0].lider = 2 // réplica 3 do canal1 assume
		}
		if it == 5 {
			gs[1].lider = 1
		}
	})
	mesmaOrdem(t, gs, entregas)
}

// START recusado por um shard (ex.: admissão cheia): o coordenador do outro destino reenvia o START
// (relay) e a tx termina nos dois — sem ABORT e sem travar o shard.
func TestAlg3RelayStart(t *testing.T) {
	rng := rand.New(rand.NewSource(3))
	gs, rede, entregas := novoAlg3(t, 3)
	id := "CROSS_canal1-canal2_relay"
	gs[0].log = append(gs[0].log, txCross(t, "canal1", id)) // só o canal1 recebeu
	for it := 0; it < 5; it++ {
		gs[0].corta(5)
		rede.bombeia(rng)
	}
	if len(entregas[gs[0].reps[0]]) != 0 {
		t.Fatal("não podia entregar sem o TS do canal2")
	}
	lider := gs[0].reps[gs[0].lider]
	lider.mutex.Lock()
	for _, tx := range lider.a3.pending {
		tx.startedAt = time.Now().Add(-2 * alg3RelayStartAfter)
	}
	lider.mutex.Unlock()
	lider.alg3Retransmit()
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, 1), nil)
	mesmaOrdem(t, gs, entregas)
}

// Certificado com menos de f+1 signatários distintos não vale.
func TestAlg3CertificadoInsuficiente(t *testing.T) {
	gs, _, _ := novoAlg3(t, 3)
	c := gs[0].reps[0]
	ct := &alg3Cert{Kind: "TS", Group: "canal2", Items: []alg3Item{{TxID: "CROSS_canal1-canal2_z", Clock: 1, Dest: dest12}},
		Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("1")}}}
	if c.alg3VerifyCert(ct) {
		t.Fatal("aceitou certificado com um só signatário")
	}
	ct.Sigs = append(ct.Sigs, alg3Sig{ID: []byte("2")})
	if !c.alg3VerifyCert(ct) {
		t.Fatal("recusou certificado com f+1 signatários")
	}
}

// Coordenador bizantino: FINAL_LOCAL com certificado forjado (um só signatário, timestamp
// inventado) é ignorado por todas as réplicas — final[m] só sai de provas válidas.
func TestAlg3FinalForjado(t *testing.T) {
	gs, _, _ := novoAlg3(t, 3)
	g := gs[0]
	id := "CROSS_canal1-canal2_byz"
	g.log = append(g.log, txCross(t, "canal1", id))
	g.corta(1) // START_LOCAL A-entregue: local[m] em todas as réplicas
	falso := alg3Final{TxIDs: []string{id}, Certs: []alg3Cert{
		{Kind: "TS", Group: "canal1", Items: []alg3Item{{TxID: id, Clock: 1, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}},
		{Kind: "TS", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 999, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("3")}}},
	}}
	env, err := g.reps[0].alg3Envelope(falso)
	if err != nil {
		t.Fatal(err)
	}
	g.log = append(g.log, env)
	g.corta(1)
	for i, r := range g.reps {
		if _, ok := r.final[id]; ok {
			t.Fatalf("réplica %d aceitou final de certificado forjado", i+1)
		}
		if r.clock != 1 {
			t.Fatalf("réplica %d mudou o relógio para %d", i+1, r.clock)
		}
	}
}

// Controle de fluxo: com o limite cheio, Order espera; a entrega de uma tx libera a vaga.
func TestAlg3ControleDeFluxo(t *testing.T) {
	rng := rand.New(rand.NewSource(11))
	gs, rede, entregas := novoAlg3(t, 3)
	for _, g := range gs {
		for _, r := range g.reps {
			r.a3.admit = make(chan struct{}, 2)
		}
	}
	lider1, lider2 := gs[0].reps[0], gs[1].reps[0] // canal1 é a origem (primeiro destino): é ele que limita
	ids := []string{"CROSS_canal1-canal2_fc0", "CROSS_canal1-canal2_fc1", "CROSS_canal1-canal2_fc2"}
	for _, id := range ids[:2] {
		if err := lider1.alg3Order(txCross(t, "canal1", id), dest12, 0); err != nil {
			t.Fatal(err)
		}
		gs[1].log = append(gs[1].log, txCross(t, "canal2", id))
	}
	feito := make(chan error, 1)
	go func() { feito <- lider1.alg3Order(txCross(t, "canal1", ids[2]), dest12, 0) }()
	select {
	case <-feito:
		t.Fatal("a 3ª tx cross não devia ser admitida com o limite (2) cheio")
	case <-time.After(150 * time.Millisecond):
	}
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, 1), nil)
	select {
	case err := <-feito:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("a entrega não liberou a vaga")
	}
	gs[1].log = append(gs[1].log, txCross(t, "canal2", ids[2]))
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, 3), nil)
	mesmaOrdem(t, gs, entregas)
	_ = lider2
}

// Prazos adaptativos (25/11/2026): max(fixo, 2 × latência típica) × 2^k, limitado; desligados, o fixo de sempre.
func TestAlg3PrazoAdaptativo(t *testing.T) {
	a := &alg3State{}
	if d := a.alg3Wait(3*time.Second, 0); d != 3*time.Second {
		t.Fatalf("sem latência medida, 1ª tentativa = prazo fixo; veio %v", d)
	}
	a.latEWMA = 4 * time.Second
	if d := a.alg3Wait(3*time.Second, 0); d != 8*time.Second {
		t.Fatalf("latência típica 4 s: 1ª tentativa = 8 s; veio %v", d)
	}
	if d := a.alg3Wait(3*time.Second, 1); d != 16*time.Second {
		t.Fatalf("2ª tentativa = 16 s; veio %v", d)
	}
	if d := a.alg3Wait(3*time.Second, 10); d != alg3BackoffMax {
		t.Fatalf("limite = %v; veio %v", alg3BackoffMax, d)
	}
	a.latEWMA = 0
	if d := a.alg3Wait(time.Second, 3); d != 8*time.Second {
		t.Fatalf("recuo sem latência: 1 s × 2^3 = 8 s; veio %v", d)
	}
	velho := alg3AdaptOn
	alg3AdaptOn = false
	defer func() { alg3AdaptOn = velho }()
	a.latEWMA = 4 * time.Second
	if d := a.alg3Wait(3*time.Second, 5); d != 3*time.Second {
		t.Fatalf("desligado: prazo fixo; veio %v", d)
	}
}
