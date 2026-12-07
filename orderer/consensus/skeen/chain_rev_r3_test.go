package skeen

// Revisão 3 do revisor (03/12/2026): o formato da identidade do cliente de uma global é o mesmo nos dois lados
// (alg3ClientIDOK aqui, verifyClientEnvelope no CometBFT): um único bloco PEM CERTIFICATE, começando por "-----BEGIN" e
// sem nada depois. Antes, o Broadcast aceitava bytes depois do PEM (DeserializeIdentity os ignora) e o CometBFT os
// recusava: a global ganhava timestamp aqui e nunca no outro grupo, travando o canal.

import (
	"testing"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	mspproto "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric/protoutil"
	"google.golang.org/protobuf/proto"
)

func r3Envelope(t *testing.T, idBytes []byte) *cb.Envelope {
	creator, err := proto.Marshal(&mspproto.SerializedIdentity{Mspid: "OrdererMSP", IdBytes: idBytes})
	if err != nil {
		t.Fatal(err)
	}
	chdr := protoutil.MakeChannelHeader(cb.HeaderType_ENDORSER_TRANSACTION, 0, "canal1", 0)
	chdr.TxId = "CROSS_canal1-canal2_r3"
	pl := &cb.Payload{Header: protoutil.MakePayloadHeader(chdr, &cb.SignatureHeader{Creator: creator})}
	b, err := proto.Marshal(pl)
	if err != nil {
		t.Fatal(err)
	}
	return &cb.Envelope{Payload: b}
}

func TestRevisorR3FormatoDoCliente(t *testing.T) {
	cert := []byte("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
	casos := []struct {
		nome string
		id   []byte
		ok   bool
	}{
		{"PEM exato", cert, true},
		{"bytes depois do PEM", append(append([]byte(nil), cert...), []byte("x")...), false},
		{"bytes antes do PEM", append([]byte("lixo\n"), cert...), false},
		{"outro tipo de bloco", []byte("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n"), false},
		{"sem PEM", []byte("nada"), false},
	}
	for _, x := range casos {
		if got := alg3ClientIDOK(r3Envelope(t, x.id)); got != x.ok {
			t.Errorf("%s: alg3ClientIDOK = %v, esperado %v", x.nome, got, x.ok)
		}
	}
	if alg3ClientIDOK(nil) || alg3ClientIDOK(&cb.Envelope{Payload: []byte{0xff}}) {
		t.Error("envelope inválido aceito")
	}
}
