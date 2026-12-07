package skeen

// B2 — reprodução do revisor (03/12/2026), incorporada à suíte depois da correção: no modo Algoritmo 3 o servidor TCP LEGADO (porta gRPC+10000, startNetworkServer,
// chain.go:1639) continua aberto e o dispatcher entrega SkeenMsg sem autenticação a QUALQUER chain registrada, inclusive
// as do Algoritmo 3 (processMsg, chain.go:236-246; handleMessage, chain.go:1212 — só filtra quando groupCoord != nil, e no
// Alg. 3 groupCoord é nil, chain.go:408). Uma LOCAL-TS forjada fixa final[m] e acked e faz a réplica ENTREGAR m sem
// certificado nenhum. Aqui o teste chama processMsg diretamente (é o que handleTCPConnection faz com cada mensagem lida).

import (
	"testing"
)

func TestRevisorPortaLegadaEntregaSemCertificado(t *testing.T) {
	gs, _, entregas := novoAlg3(t, 4)
	g1 := gs[0]
	r1 := g1.reps[0]
	globalRegistry.mutex.Lock()
	antes := globalRegistry.chains["canal1"]
	globalRegistry.chains["canal1"] = r1
	globalRegistry.mutex.Unlock()
	t.Cleanup(func() {
		globalRegistry.mutex.Lock()
		if antes == nil {
			delete(globalRegistry.chains, "canal1")
		} else {
			globalRegistry.chains["canal1"] = antes
		}
		globalRegistry.mutex.Unlock()
	})

	// uma global real, com START_LOCAL aplicado no canal1 (sem TS do canal2, sem FINAL, sem ACK)
	m := "CROSS_canal1-canal2_vitima"
	g1.innerOrder(t, m)
	g1.corta(10)
	r1.mutex.Lock()
	_, pend := r1.local[m]
	r1.mutex.Unlock()
	if !pend {
		t.Fatal("START_LOCAL não aplicado")
	}

	// 1) tx fantasma: nunca passou pelo consenso
	globalDispatcher.processMsg(SkeenMsg{Type: "LOCAL-TS", TxID: "FANTASMA", TxIDs: []string{"FANTASMA"},
		Dest: []string{"canal1"}, Sender: "canal1", TS: Timestamp{Clock: 0, Node: ""}})
	// 2) a global pendente: final forjado e "acked" só com o próprio canal
	globalDispatcher.processMsg(SkeenMsg{Type: "LOCAL-TS", TxID: m, TxIDs: []string{m},
		Dest: []string{"canal1"}, Sender: "canal1", TS: Timestamp{Clock: 0, Node: ""}})

	got := entregas[r1]
	t.Logf("entregas da r1 do canal1 depois das mensagens forjadas: %v", got)
	for _, x := range got {
		if x == "FANTASMA" || x == m {
			t.Errorf("BUG: a r1 entregou %q sem START_LOCAL/FINAL_LOCAL/certificados (mensagem legada sem autenticação)", x)
		}
	}
	if len(entregas[g1.reps[1]]) != 0 {
		t.Logf("r2 entregou %v", entregas[g1.reps[1]])
	}
}

// innerOrder: põe a tx cross no "consenso" do grupo (A-broadcast START_LOCAL), como alg3Order faz.
func (g *a3Grupo) innerOrder(t *testing.T, id string) {
	env := txCross(t, g.nome, id)
	g.mu.Lock()
	g.log = append(g.log, env)
	g.mu.Unlock()
}
