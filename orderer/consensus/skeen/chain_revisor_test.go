// Testes de reprodução do agente revisor-fidelidade-artigo (05/10/2026): falhavam antes das correções de
// C10 (deduplicação de tx local dependente do estado da réplica) e F1.4 (troca de coordenador após o FINAL).
package skeen

import (
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"strings"
	"testing"
)

func certTS(g, id string, clk uint64) alg3Cert {
	return alg3Cert{Kind: "TS", Group: g, Items: []alg3Item{{TxID: id, Clock: clk, Dest: dest12}},
		Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
}
func certACK(g, id string, f Timestamp) *alg3Cert {
	c := &alg3Cert{Kind: "ACK", Group: g, Items: []alg3Item{{TxID: id, Clock: f.Clock, Node: f.Node, Dest: dest12}},
		Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	return c.seal()
}

// R1: tx local reenviada (mesmo txID) + estado pendente diferente entre réplicas => relógio diverge e a ordem
// de entrega diverge dentro do mesmo grupo. Todos os processos corretos; só o cliente reenvia.
func TestRevisorC10DupLocalDivergeRelogio(t *testing.T) {
	gs, _, entregas := novoAlg3(t, 3)
	g := gs[0]
	r1, r2 := g.reps[0], g.reps[1]
	X, L, M2, Y := "CROSS_canal1-canal2_X", "CROSS_canal1_L", "CROSS_canal1-canal2_M2", "CROSS_canal1-canal2_Y"
	fin := func(id string, c1, c2 uint64) {
		env, _ := r1.alg3Envelope(alg3Final{TxIDs: []string{id}, Certs: []alg3Cert{certTS("canal1", id, c1), certTS("canal2", id, c2)}})
		g.log = append(g.log, env)
		g.corta(1)
	}
	g.log = append(g.log, txCross(t, "canal1", X), txCross(t, "canal1", L))
	g.corta(2)   // X local 1, L ts 2 (espera X)
	fin(X, 1, 1) // final X = <1,canal2> < <2,canal1>: L continua presa atrás de X
	fx := Timestamp{Clock: 1, Node: "canal2"}
	r1.alg3OnCert(certACK("canal1", X, fx), false, false) // só r1 recebe o DELIVER_LOCAL de X por enquanto
	r1.alg3OnCert(certACK("canal2", X, fx), false, false)
	g.log = append(g.log, txCross(t, "canal1", M2), txCross(t, "canal1", L), txCross(t, "canal1", Y))
	g.corta(3) // M2 START, L reenviada, Y START
	r1.mutex.Lock()
	r2.mutex.Lock()
	t.Logf("clock r1=%d r2=%d; local[Y] r1=%v r2=%v", r1.clock, r2.clock, r1.local[Y], r2.local[Y])
	r2.mutex.Unlock()
	r1.mutex.Unlock()
	// certificado TS de canal1 para Y = valor da maioria (r2,r3)
	r2.mutex.Lock()
	ly := r2.local[Y].Clock
	lm := r2.local[M2].Clock
	r2.mutex.Unlock()
	fin(M2, lm, ly) // final M2 = <ly,canal2>
	fm := Timestamp{Clock: ly, Node: "canal2"}
	for _, r := range g.reps {
		r.alg3OnCert(certACK("canal1", M2, fm), false, false)
		r.alg3OnCert(certACK("canal2", M2, fm), false, false)
	}
	fin(Y, ly, 1) // final Y = <ly,canal1> < final M2
	fy := Timestamp{Clock: ly, Node: "canal1"}
	for _, r := range g.reps {
		for _, id := range []string{X} {
			r.alg3OnCert(certACK("canal1", id, fx), false, false)
			r.alg3OnCert(certACK("canal2", id, fx), false, false)
		}
		r.alg3OnCert(certACK("canal1", Y, fy), false, false)
		r.alg3OnCert(certACK("canal2", Y, fy), false, false)
	}
	for i, r := range g.reps {
		t.Logf("r%d entregou: %s", i+1, strings.Join(entregas[r], " "))
	}
	pos := func(xs []string, x string) int {
		for i, v := range xs {
			if v == x {
				return i
			}
		}
		return -1
	}
	a, b := entregas[r1], entregas[r2]
	if (pos(a, M2) < pos(a, Y)) != (pos(b, M2) < pos(b, Y)) {
		t.Errorf("VIOLAÇÃO: r1 e r2 do mesmo grupo entregam M2 e Y em ordens opostas")
	}
}

// R2: CERT TS de canal1 para canal2 se perde (fila cheia descarta), canal1 aplica o FINAL_LOCAL e o
// coordenador de canal1 muda. O novo coordenador não tem o certificado TS do próprio grupo e não o reconstrói.
func TestRevisorF14TrocaAposFinal(t *testing.T) {
	prazosCurtos(t)
	rng := rand.New(rand.NewSource(11))
	gs, rede, entregas := novoAlg3(t, 3)
	id0 := "CROSS_canal1-canal2_w"
	gs[0].log = append(gs[0].log, txCross(t, "canal1", id0))
	gs[1].log = append(gs[1].log, txCross(t, "canal2", id0))
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, 1), nil)
	orig := alg3SendHook
	drop := true
	alg3SendHook = func(addr string, m alg3Msg) {
		if drop && m.Type == "CERT" && m.From == "canal1" && strings.Contains(addr, ":28") {
			return
		}
		orig(addr, m)
	}
	X := "CROSS_canal1-canal2_X"
	gs[0].log = append(gs[0].log, txCross(t, "canal1", X))
	gs[1].log = append(gs[1].log, txCross(t, "canal2", X))
	gs[0].corta(1)
	gs[1].corta(1)
	rede.bombeia(rng)
	gs[0].reps[gs[0].lider].alg3ProposeFinal()
	gs[0].corta(1)
	rede.bombeia(rng)
	drop = false
	gs[0].lider = 2
	for it := 0; it < 300; it++ {
		for _, g := range gs {
			g.corta(10)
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
		for _, g := range gs {
			for _, r := range g.reps {
				r.alg3Retransmit()
			}
		}
		rede.bombeia(rng)
	}
	if !todosEntregaram(gs, entregas, 2)() {
		g2 := gs[1].reps[gs[1].lider]
		g2.mutex.Lock()
		t.Errorf("TRAVOU: X não foi entregue; canal2 coord tem TS de %d grupos; canal1 finalDone=%v", len(g2.a3.tsCerts[X]), gs[0].reps[2].a3.seen[X].finalDone)
		g2.mutex.Unlock()
	}
}

// Revisor, 05/11/2026 (SKEEN_HOSTS, teste de WAN): com um IP por canal, todo envio do Algoritmo 3 vai ao IP do canal
// dono da porta e só a canais de m.dest, e a ordem entregue é a mesma de sem SKEEN_HOSTS.
func rodaComHosts(t *testing.T, lista string) []string {
	antigo := skeenHosts
	skeenHosts = parseSkeenHosts(lista, "")
	defer func() { skeenHosts = antigo }()

	rng := rand.New(rand.NewSource(11))
	gs, rede, entregas := novoAlg3(t, 3)
	inner := alg3SendHook
	alg3SendHook = func(addr string, m alg3Msg) {
		h, p, err := net.SplitHostPort(addr)
		if err != nil {
			t.Errorf("endereço inválido %q", addr)
		}
		port, _ := strconv.Atoi(p)
		s := (port-7050-alg3PortOffset)/1000 + 1
		if s != 1 && s != 2 {
			t.Errorf("envio %s a shard %d fora de m.dest (%s)", m.Type, s, addr)
		}
		if want := skeenHostOf(s); h != want {
			t.Errorf("envio %s a %s: host %s, esperado %s", m.Type, addr, h, want)
		}
		inner(addr, m)
	}
	const N = 40
	ids := make([]string, N)
	for i := range ids {
		ids[i] = fmt.Sprintf("CROSS_canal1-canal2_w_%d", i)
	}
	perm := rng.Perm(N)
	for i := 0; i < N; i++ {
		gs[0].log = append(gs[0].log, txCross(t, "canal1", ids[i]))
		gs[1].log = append(gs[1].log, txCross(t, "canal2", ids[perm[i]]))
	}
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, N), nil)
	mesmaOrdem(t, gs, entregas)
	return append([]string(nil), entregas[gs[0].reps[0]]...)
}

func TestRevisorHostsPorCanal(t *testing.T) {
	a := rodaComHosts(t, "")
	b := rodaComHosts(t, "10.10.1.1,10.10.2.1")
	if fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("ordem difere com SKEEN_HOSTS:\n%v\n%v", a, b)
	}
}
