package skeen

import (
	"testing"
	"time"

	"github.com/hyperledger/fabric-protos-go-apiv2/common"
)

// novaChainTeste monta um chain de canal1 sem support/motor (só o estado do
// protocolo Skeen), suficiente para exercitar flushGroup/handleMessage/tryDeliver.
func novaChainTeste() *chain {
	return &chain{
		channelID:         "canal1",
		local:             make(map[string]Timestamp),
		final:             make(map[string]Timestamp),
		acked:             make(map[string]bool),
		localBoundH:       make(map[string]*boundHeap),
		finalBoundH:       make(map[string]*boundHeap),
		unackedFinalCount: make(map[string]map[Timestamp]int),
		envelopes:         make(map[string]*common.Envelope),
		aborted:           make(map[string]time.Time),
		replicateQ:        newItemQueue(),
		haltCh:            make(chan struct{}),
	}
}

func aceita(c *chain, ids ...string) []batchEntry {
	var es []batchEntry
	for _, id := range ids {
		env := &common.Envelope{}
		c.loadOrStoreEnvelope(id, env)
		c.inFlight.Add(1)
		es = append(es, batchEntry{txID: id, dest: []string{"canal1", "canal2"}, env: env})
	}
	return es
}

func entregues(c *chain, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		c.replicateQ.mu.Lock()
		vazio := len(c.replicateQ.items) == 0
		c.replicateQ.mu.Unlock()
		if vazio {
			break
		}
		it, _ := c.replicateQ.pop()
		out = append(out, it.txID)
	}
	return out
}

var dest12 = []string{"canal1", "canal2"}

// Correção 1: cada tx do lote ganha relógio próprio.
func TestRelogioPorTx(t *testing.T) {
	c := novaChainTeste()
	c.flushGroup(aceita(c, "CROSS_canal1-canal2_a", "CROSS_canal1-canal2_b", "CROSS_canal1-canal2_c"))
	vistos := map[Timestamp]bool{}
	for _, id := range []string{"CROSS_canal1-canal2_a", "CROSS_canal1-canal2_b", "CROSS_canal1-canal2_c"} {
		ts := c.local[id]
		if vistos[ts] {
			t.Fatalf("timestamp local repetido no lote: %v", ts)
		}
		vistos[ts] = true
	}
	if c.clock != 3 {
		t.Fatalf("clock esperado 3, veio %d", c.clock)
	}
}

// Correção 1: a ordem de entrega segue os finals por tx (relógios do outro
// shard vêm por tx em Clocks) e é a mesma em todas as execuções.
func TestOrdemDeterministica(t *testing.T) {
	var primeira []string
	for rodada := 0; rodada < 200; rodada++ {
		c := novaChainTeste()
		x, y := "CROSS_canal1-canal2_x", "CROSS_canal1-canal2_y"
		c.flushGroup(aceita(c, x, y)) // local canal1: x=1, y=2
		// canal2 viu y antes de x: y=6, x=7
		c.handleMessage(SkeenMsg{Type: "LOCAL-TS", TxIDs: []string{x, y}, Dest: dest12, Sender: "canal2",
			TS: Timestamp{Clock: 7, Node: "canal2"}, Clocks: []uint64{7, 6}})
		c.handleMessage(SkeenMsg{Type: "ACK", TxIDs: []string{x, y}, Dest: dest12, Sender: "canal2"})
		got := entregues(c, 5)
		if len(got) != 2 || got[0] != y || got[1] != x {
			t.Fatalf("ordem errada: %v (esperado y, x)", got)
		}
		// formato antigo (TS único para o lote nos dois lados → finals empatados)
		c2 := novaChainTeste()
		c2.handleMessage(SkeenMsg{Type: "LOCAL-TS", TxIDs: []string{x, y}, Dest: dest12, Sender: "canal2",
			TS: Timestamp{Clock: 50, Node: "canal2"}})
		c2.flushGroup(aceita(c2, y, x))
		c2.handleMessage(SkeenMsg{Type: "ACK", TxIDs: []string{x, y}, Dest: dest12, Sender: "canal2"})
		got2 := entregues(c2, 5)
		if primeira == nil {
			primeira = got2
		}
		if len(got2) != 2 || got2[0] != primeira[0] || got2[1] != primeira[1] {
			t.Fatalf("empate resolvido de forma diferente: %v vs %v", got2, primeira)
		}
	}
}

// Transação aceita só em parte: P foi recusada no canal2 (pool cheio) e
// bloqueia Q no canal1 até o ABORT chegar; depois dele Q é entregue, a vaga de
// P é liberada e um reenvio de P é recusado.
func TestAbortDestrava(t *testing.T) {
	c := novaChainTeste()
	p, q := "CROSS_canal1-canal2_p", "CROSS_canal1-canal2_q"
	c.flushGroup(aceita(c, p))
	c.flushGroup(aceita(c, q))
	c.handleMessage(SkeenMsg{Type: "LOCAL-TS", TxIDs: []string{q}, Dest: dest12, Sender: "canal2",
		TS: Timestamp{Clock: 3, Node: "canal2"}})
	c.handleMessage(SkeenMsg{Type: "ACK", TxIDs: []string{q}, Dest: dest12, Sender: "canal2"})
	if got := entregues(c, 5); len(got) != 0 {
		t.Fatalf("q não deveria sair antes do aborto de p: %v", got)
	}
	if c.inFlight.Load() != 2 {
		t.Fatalf("inFlight esperado 2, veio %d", c.inFlight.Load())
	}
	c.handleMessage(SkeenMsg{Type: "ABORT", TxIDs: []string{p}, Dest: dest12, Sender: "canal2"})
	got := entregues(c, 5)
	if len(got) != 1 || got[0] != q {
		t.Fatalf("depois do ABORT esperado [q], veio %v", got)
	}
	if c.inFlight.Load() != 1 { // q ainda conta até o commit (doDeliverToFabric)
		t.Fatalf("inFlight esperado 1 (vaga de p liberada), veio %d", c.inFlight.Load())
	}
	if !c.isAborted(p) {
		t.Fatal("p deveria estar marcada como abortada")
	}
	// LOCAL-TS atrasado de p não recria estado
	c.handleMessage(SkeenMsg{Type: "LOCAL-TS", TxIDs: []string{p}, Dest: dest12, Sender: "canal2",
		TS: Timestamp{Clock: 9, Node: "canal2"}})
	if _, ok := c.txStates.Load(p); ok {
		t.Fatal("LOCAL-TS de tx abortada recriou estado")
	}
}

// ABORT que chega enquanto a tx ainda está no buffer de lote: ela sai do lote
// sem ganhar timestamp e a vaga é liberada uma vez só.
func TestAbortAntesDoFlush(t *testing.T) {
	c := novaChainTeste()
	p, q := "CROSS_canal1-canal2_p", "CROSS_canal1-canal2_q"
	es := aceita(c, p, q)
	c.handleMessage(SkeenMsg{Type: "ABORT", TxIDs: []string{p}, Dest: dest12, Sender: "canal2"})
	if c.inFlight.Load() != 1 {
		t.Fatalf("inFlight esperado 1 após ABORT, veio %d", c.inFlight.Load())
	}
	c.flushGroup(es)
	if _, ok := c.local[p]; ok {
		t.Fatal("p abortada ganhou timestamp local")
	}
	if _, ok := c.local[q]; !ok {
		t.Fatal("q deveria ter timestamp local")
	}
	if c.inFlight.Load() != 1 {
		t.Fatalf("vaga de p liberada duas vezes: inFlight=%d", c.inFlight.Load())
	}
}

// Correção 2: a marca d'água do relógio chega às seguidoras e é restaurada
// no resume, antes de qualquer tx ganhar timestamp novo.
func TestMarcaDaguaRelogio(t *testing.T) {
	g := &groupCoordState{mode: "cft", myReplicaID: 2, replicaCount: 3, quorumTotal: 2,
		peerAddrs: []string{"", "", ""}, pending: make(map[string]*groupTxEntry)}
	g.applyMsg(groupMsg{Type: "SYNC", TxIDs: []string{"CROSS_canal1-canal2_a", "CROSS_canal1-canal2_b"}, Dest: dest12,
		TS: Timestamp{Clock: 10, Node: "canal1"}, Clocks: []uint64{10, 11}, WM: 11})
	if e := g.pending["CROSS_canal1-canal2_b"]; e == nil || e.localTS.Clock != 11 {
		t.Fatalf("timestamp local por tx não replicado: %+v", e)
	}
	g.applyMsg(groupMsg{Type: "DONE", TxIDs: []string{"CROSS_canal1-canal2_a", "CROSS_canal1-canal2_b"}, WM: 40})
	if g.clockWM != 40 {
		t.Fatalf("clockWM esperado 40, veio %d", g.clockWM)
	}
	c := novaChainTeste()
	c.groupCoord = g
	c.resumeAsCoordinator()
	if c.clock != 40 {
		t.Fatalf("relógio não restaurado no resume: %d", c.clock)
	}
}
