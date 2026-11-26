package skeen

import (
	"fmt"
	"math/rand"
	"testing"
)

// (1) FINAL_LOCAL com certificado TS VÁLIDO do canal2 e, depois dele, um certificado TS FORJADO
// (1 assinatura) do canal2 com relógio 999. Esperado pelo artigo: final usa só provas válidas.
func TestAudFinalValidoMaisForjado(t *testing.T) {
	gs, _, _ := novoAlg3(t, 3)
	g := gs[0]
	id := "CROSS_canal1-canal2_aud1"
	g.log = append(g.log, txCross(t, "canal1", id))
	g.corta(1)
	ok1 := alg3Cert{Kind: "TS", Group: "canal1", Items: []alg3Item{{TxID: id, Clock: 1, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	ok2 := alg3Cert{Kind: "TS", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 5, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	forj := alg3Cert{Kind: "TS", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 999, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("3")}}}
	env, err := g.reps[0].alg3Envelope(alg3Final{TxIDs: []string{id}, Certs: []alg3Cert{ok1, ok2, forj}})
	if err != nil {
		t.Fatal(err)
	}
	g.log = append(g.log, env)
	g.corta(1)
	for i, r := range g.reps {
		f, ok := r.final[id]
		t.Logf("réplica %d: final=%v (ok=%v) clock=%d", i+1, f, ok, r.clock)
		if ok && f.Clock == 999 {
			t.Errorf("réplica %d usou o relógio do certificado FORJADO: final=%v", i+1, f)
		}
	}
}

// (2) dest malformado vindo do cliente: destino duplicado e destino inexistente. Uma tx cross
// normal submetida depois fica bloqueada para sempre?
func TestAudDestMalformadoBloqueia(t *testing.T) {
	for _, ruim := range []string{"CROSS_canal1-canal1_dup", "CROSS_canal1-canal9_inexistente"} {
		t.Run(ruim, func(t *testing.T) {
			rng := rand.New(rand.NewSource(1))
			gs, rede, entregas := novoAlg3(t, 3)
			gs[0].log = append(gs[0].log, txCross(t, "canal1", ruim))
			for i := 0; i < 5; i++ {
				id := fmt.Sprintf("CROSS_canal1-canal2_boa%d", i)
				gs[0].log = append(gs[0].log, txCross(t, "canal1", id))
				gs[1].log = append(gs[1].log, txCross(t, "canal2", id))
			}
			for it := 0; it < 300; it++ {
				for _, g := range gs {
					g.corta(6)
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
			}
			n1, n2 := len(entregas[gs[0].reps[0]]), len(entregas[gs[1].reps[0]])
			t.Logf("%s: entregues canal1=%d canal2=%d (de 5 boas)", ruim, n1, n2)
			if n1 < 5 {
				t.Errorf("canal1 bloqueado pela tx %s: entregou %d de 5", ruim, n1)
			}
		})
	}
}

// (3) Certificado ACK válido (f+1 assinaturas) do PRÓPRIO grupo cujo item declara Dest só com
// canal1: basta ele para marcar acked uma tx cujo destino real é canal1+canal2?
func TestAudAckComDestForjado(t *testing.T) {
	gs, _, _ := novoAlg3(t, 3)
	g := gs[0]
	id := "CROSS_canal1-canal2_aud3"
	g.log = append(g.log, txCross(t, "canal1", id))
	g.corta(1)
	r := g.reps[0]
	ct := &alg3Cert{Kind: "ACK", Group: "canal1", Items: []alg3Item{{TxID: id, Dest: []string{"canal1"}}},
		Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	r.alg3OnCert(ct.seal(), false, false)
	r.mutex.Lock()
	acked := r.acked[id]
	r.mutex.Unlock()
	t.Logf("acked com ACK só do canal1 e Dest forjado = %v", acked)
	if acked {
		t.Errorf("tx marcada acked sem ACK certificado do canal2")
	}
}
