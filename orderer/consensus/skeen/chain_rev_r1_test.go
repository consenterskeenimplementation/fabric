package skeen

// R1 (revisor de fidelidade, 04/12/2026): global com destino em outra plataforma (grupo em SKEEN_FOREIGN) e envelope
// acima de alg3MaxForeignEnv é recusada na entrada (alg3Order), ignorada no bloco (alg3OnBlock, determinístico pelo
// tamanho) e no relay (alg3InnerStart). Antes o Fabric aceitava até 10 MB e o CometBFT só ~1 MiB (~560 KB no relay): a
// global ganhava timestamp aqui e nunca no outro grupo, travando este canal.

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/protobuf/proto"
)

func r1Envelope(t *testing.T, txID string, tam int) *cb.Envelope {
	chdr := protoutil.MakeChannelHeader(cb.HeaderType_ENDORSER_TRANSACTION, 0, "canal1", 0)
	chdr.TxId = txID
	pl := &cb.Payload{Header: protoutil.MakePayloadHeader(chdr, &cb.SignatureHeader{}), Data: bytes.Repeat([]byte{'x'}, tam)}
	b, err := proto.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	return &cb.Envelope{Payload: b}
}

func TestRevisorR1LimiteEnvelopeEstrangeiro(t *testing.T) {
	antes := alg3Foreign
	alg3Foreign = map[string][]ed25519.PublicKey{"canal2": make([]ed25519.PublicKey, 4)}
	t.Cleanup(func() { alg3Foreign = antes })
	alg3SendHook = func(string, alg3Msg) {}
	t.Cleanup(func() { alg3SendHook = nil })

	c := novaChainTeste()
	c.channelID = "canal1"
	c.a3 = newAlg3State("canal1")
	grande := r1Envelope(t, "CROSS_canal1-canal2_grande", alg3MaxForeignEnv+1)
	pequena := r1Envelope(t, "CROSS_canal1-canal2_pequena", 1000)

	// entrada
	if err := c.alg3Order(grande, []string{"canal1", "canal2"}, 0); err == nil {
		t.Error("alg3Order aceitou envelope acima do limite para destino em outra plataforma")
	}
	// relay
	raw, _ := proto.Marshal(grande)
	if _, _, ok := c.alg3InnerStart(raw); ok {
		t.Error("relay aceitou envelope acima do limite")
	}
	// bloco: a grande é ignorada, a pequena ganha timestamp
	var dados [][]byte
	for _, e := range []*cb.Envelope{grande, pequena} {
		b, _ := proto.Marshal(e)
		dados = append(dados, b)
	}
	c.alg3OnBlock(&cb.Block{Header: &cb.BlockHeader{Number: 1}, Data: &cb.BlockData{Data: dados}})
	c.mutex.Lock()
	_, temGrande := c.local["CROSS_canal1-canal2_grande"]
	_, temPequena := c.local["CROSS_canal1-canal2_pequena"]
	c.mutex.Unlock()
	if temGrande {
		t.Error("START_LOCAL acima do limite recebeu timestamp no bloco")
	}
	if !temPequena {
		t.Error("START_LOCAL dentro do limite não recebeu timestamp")
	}
	// sem destino em outra plataforma, o limite não se aplica
	alg3Foreign = map[string][]ed25519.PublicKey{}
	c2 := novaChainTeste()
	c2.channelID = "canal1"
	c2.a3 = newAlg3State("canal1")
	b, _ := proto.Marshal(grande)
	c2.alg3OnBlock(&cb.Block{Header: &cb.BlockHeader{Number: 1}, Data: &cb.BlockData{Data: [][]byte{b}}})
	c2.mutex.Lock()
	_, tem := c2.local["CROSS_canal1-canal2_grande"]
	c2.mutex.Unlock()
	if !tem {
		t.Error("sem destino estrangeiro, o envelope grande deveria ser aceito como antes")
	}
}
