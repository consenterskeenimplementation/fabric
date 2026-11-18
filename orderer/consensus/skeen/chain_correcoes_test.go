package skeen

import (
	"fmt"
	"math/rand"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/protoutil"
)

// Testes das correções de 05/10/2026 (docs/PLANO_CORRECAO_ALG3.md: C3, C4, C5, C10, C11, P1).

// bloco monta um bloco com os envelopes dados (sem tirar do log do grupo).
func bloco(num uint64, envs ...*cb.Envelope) *cb.Block {
	blk := &cb.Block{Header: &cb.BlockHeader{Number: num}, Data: &cb.BlockData{}}
	for _, e := range envs {
		b, _ := protoutil.Marshal(e)
		blk.Data.Data = append(blk.Data.Data, b)
	}
	return blk
}

func entregou(entregas map[*chain][]string, c *chain, id string) bool {
	for _, x := range entregas[c] {
		if x == id {
			return true
		}
	}
	return false
}

// C10: tx local recebe timestamp. Sem nada pendente, é entregue no próprio bloco; com uma tx cross pendente
// (timestamp menor), espera — e no fim todas as réplicas entregam tudo na mesma ordem.
func TestC10TxLocalComTimestamp(t *testing.T) {
	rng := rand.New(rand.NewSource(5))
	gs, rede, entregas := novoAlg3(t, 3)
	g := gs[0]
	g.log = append(g.log, txCross(t, "canal1", "CROSS_canal1_L0"))
	g.corta(1)
	for i, r := range g.reps {
		if !entregou(entregas, r, "CROSS_canal1_L0") {
			t.Fatalf("réplica %d: tx local sem nada pendente devia ser entregue no bloco", i+1)
		}
	}
	x := "CROSS_canal1-canal2_X"
	g.log = append(g.log, txCross(t, "canal1", x), txCross(t, "canal1", "CROSS_canal1_L1"))
	g.corta(2) // START de X e a local L1 no mesmo bloco, X antes
	for i, r := range g.reps {
		if entregou(entregas, r, "CROSS_canal1_L1") {
			t.Fatalf("réplica %d entregou a local L1 antes de a cross X (anterior, pendente) ter final", i+1)
		}
	}
	gs[1].log = append(gs[1].log, txCross(t, "canal2", x))
	rodaAte(t, gs, rede, rng, func() bool {
		for _, r := range g.reps {
			if len(entregas[r]) < 3 {
				return false
			}
		}
		return true
	}, nil)
	ref := entregas[g.reps[0]]
	for i, r := range g.reps[1:] {
		if fmt.Sprint(entregas[r]) != fmt.Sprint(ref) {
			t.Fatalf("réplica %d: ordem %v, réplica 1: %v", i+2, entregas[r], ref)
		}
	}
	if c0 := g.reps[0]; c0.inFlight.Load() != 0 {
		t.Fatalf("inFlight %d != 0", c0.inFlight.Load())
	}
}

// C11: o certificado TS do próprio grupo se forma no coordenador (votos das outras réplicas) e o TS do outro
// destino chega ANTES de o coordenador aplicar o bloco do START_LOCAL. Ao aplicar, a tx tem de ficar pronta
// para o FINAL_LOCAL (antes da correção ela ficava presa para sempre).
func TestC11CorridaDoCoordenador(t *testing.T) {
	gs, rede, _ := novoAlg3(t, 3)
	g := gs[0]
	coord := g.reps[0]
	id := "CROSS_canal1-canal2_c11"
	blk := bloco(0, txCross(t, "canal1", id))
	g.reps[1].alg3OnBlock(blk) // as seguidoras aplicam primeiro e votam (ao coordenador)
	g.reps[2].alg3OnBlock(blk)
	rede.bombeia(rand.New(rand.NewSource(1)))
	outro := &alg3Cert{Kind: "TS", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 7, Dest: dest12}},
		Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	coord.alg3OnCert(outro.seal(), false, false)
	coord.mutex.Lock()
	_, viu := coord.a3.seen[id]
	coord.mutex.Unlock()
	if viu {
		t.Fatal("cenário errado: o coordenador já tinha aplicado o START")
	}
	coord.alg3OnBlock(blk)
	coord.mutex.Lock()
	pronto := coord.a3.ready[id]
	coord.mutex.Unlock()
	if !pronto {
		t.Fatal("C11: TS completos antes do START_LOCAL e a tx não ficou pronta para o FINAL_LOCAL")
	}
}

// C3: certificado de ACK que declara um final diferente do calculado aqui não conta.
func TestC3AckVinculaFinal(t *testing.T) {
	gs, _, entregas := novoAlg3(t, 3)
	g := gs[0]
	r := g.reps[0]
	id := "CROSS_canal1-canal2_c3"
	g.log = append(g.log, txCross(t, "canal1", id))
	g.corta(1)
	ok1 := alg3Cert{Kind: "TS", Group: "canal1", Items: []alg3Item{{TxID: id, Clock: 1, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	ok2 := alg3Cert{Kind: "TS", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 5, Dest: dest12}}, Sigs: []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}}
	env, err := r.alg3Envelope(alg3Final{TxIDs: []string{id}, Certs: []alg3Cert{ok1, ok2}})
	if err != nil {
		t.Fatal(err)
	}
	g.log = append(g.log, env)
	g.corta(1) // final = ⟨5, canal2⟩
	sigs := []alg3Sig{{ID: []byte("1")}, {ID: []byte("2")}}
	propria := &alg3Cert{Kind: "ACK", Group: "canal1", Items: []alg3Item{{TxID: id, Clock: 5, Node: "canal2", Dest: dest12}}, Sigs: sigs}
	errada := &alg3Cert{Kind: "ACK", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 9, Node: "canal2", Dest: dest12}}, Sigs: sigs}
	r.alg3OnCert(propria.seal(), false, false)
	r.alg3OnCert(errada.seal(), false, false)
	r.mutex.Lock()
	acked := r.acked[id]
	r.mutex.Unlock()
	if acked {
		t.Fatal("C3: tx marcada acked com um ACK que declara outro final")
	}
	certa := &alg3Cert{Kind: "ACK", Group: "canal2", Items: []alg3Item{{TxID: id, Clock: 5, Node: "canal2", Dest: dest12}}, Sigs: sigs}
	r.alg3OnCert(certa.seal(), false, false) // fecha a tx: acked e, sem nada antes dela, entregue
	if !entregou(entregas, r, id) {
		t.Fatal("C3: ACKs com o mesmo final não fecharam a tx")
	}
}

// C4 e C5: o Broadcast recusa destino repetido, canal inexistente, tx que não inclui este canal e txID com
// prefixo de controle do protocolo.
func TestC4C5EntradaRecusada(t *testing.T) {
	gs, _, _ := novoAlg3(t, 3)
	r := gs[0].reps[0]
	for _, id := range []string{"CROSS_canal1-canal1_dup", "CROSS_canal1-canal9_x", "CROSS_canal2-canal3_x",
		"SKFINAL_canal1_1_1", "SKSTART_canal1_1_1"} {
		if err := r.Order(txCross(t, "canal1", id), 0); err == nil {
			t.Errorf("Order aceitou %s", id)
		}
	}
}

// P1: conhecido o coordenador (pelo FINAL_LOCAL que ele propôs), cada seguidora envia o voto só a ele —
// n−1 mensagens de voto por certificado, e não n·(n−1).
func TestP1VotoSoAoCoordenador(t *testing.T) {
	rng := rand.New(rand.NewSource(2))
	gs, rede, entregas := novoAlg3(t, 3)
	id0 := "CROSS_canal1-canal2_p1a"
	gs[0].log = append(gs[0].log, txCross(t, "canal1", id0))
	gs[1].log = append(gs[1].log, txCross(t, "canal2", id0))
	rodaAte(t, gs, rede, rng, todosEntregaram(gs, entregas, 1), nil) // FINAL_LOCAL ensina quem coordena
	id1 := "CROSS_canal1-canal2_p1b"
	gs[0].log = append(gs[0].log, txCross(t, "canal1", id1))
	gs[0].corta(1)
	votos := 0
	rede.mu.Lock()
	for _, e := range rede.fila {
		if e.m.Type == "VOTE" {
			votos++
			if e.addr != alg3Addr(1, gs[0].lider+1) {
				t.Errorf("voto enviado a %s, coordenador é a réplica %d", e.addr, gs[0].lider+1)
			}
		}
	}
	rede.mu.Unlock()
	if votos != 2 {
		t.Fatalf("esperado 2 votos (n−1, só ao coordenador), houve %d", votos)
	}
}

// 6 shards (08/10): canal5 e canal6 são destinos válidos (porta Skeen grpc+10000); nomes fora de canal1..canal6 (ou do
// nº de shards implantados, SKEEN_NUM_SHARDS) ou em grafia alternativa continuam recusados pela C4.
func TestCanaisAte8(t *testing.T) {
	for n, porta := range map[string]int{"canal1": 17050, "canal4": 20050, "canal5": 21050, "canal6": 22050} {
		if p := getPortForChannel(n); p != porta {
			t.Errorf("getPortForChannel(%s) = %d, quero %d", n, p, porta)
		}
	}
	for _, n := range []string{"canal0", "canal7", "canal9", "canal01", "canal", "canalx", "Canal1", ""} {
		if p := getPortForChannel(n); p != 0 {
			t.Errorf("getPortForChannel(%q) = %d, quero 0", n, p)
		}
	}
	if d, ok := parseDest("CROSS_canal5-canal2-canal6_x", "canal5"); !ok || len(d) != 3 {
		t.Errorf("parseDest recusou destinos canal5/canal6: %v %v", d, ok)
	}
	if _, ok := parseDest("CROSS_canal5-canal05_x", "canal5"); ok {
		t.Errorf("parseDest aceitou canal05")
	}
	if d := crossDest("CROSS_canal6-canal5_x"); len(d) != 2 || d[0] != "canal5" {
		t.Errorf("crossDest com canal5/canal6: %v", d)
	}
	antes := skeenMaxShards // implantação com 4 shards: canal5 e canal6 deixam de valer (A1 do revisor)
	skeenMaxShards = 4
	defer func() { skeenMaxShards = antes }()
	if _, ok := parseDest("CROSS_canal1-canal5_x", "canal1"); ok {
		t.Errorf("com 4 shards implantados, parseDest aceitou canal5")
	}
}
