package skeen

// B1 — reprodução do revisor (03/12/2026), incorporada à suíte depois da correção: uma ÚNICA identidade MSP conta como f+1 signatários "distintos" porque a
// distinção é feita pelos bytes crus de Sig.ID (alg3VerifyCert, chain_alg3.go:885-893; alg3OnVote, :985), e o
// DeserializeIdentity do Fabric aceita o mesmo certificado com bytes diferentes (ex.: "\n" a mais no fim do PEM).
// Rodar com: go test -overlay <json> -run TestRevisorIdentidadeVariante ./orderer/consensus/skeen/

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/hyperledger/fabric-lib-go/bccsp/factory"
	"github.com/hyperledger/fabric-lib-go/bccsp/utils"
	mspproto "github.com/hyperledger/fabric-protos-go-apiv2/msp"
	"github.com/hyperledger/fabric/msp"
	"google.golang.org/protobuf/proto"
)

// SKEEN_TEST_CRYPTO: crypto-config gerado pelo cryptogen (ex.: o do repositório artifacts); sem ele o teste é pulado
var revCC = func() string {
	if d := os.Getenv("SKEEN_TEST_CRYPTO"); d != "" {
		return d + "/ordererOrganizations/example.com"
	}
	return ""
}()

func TestRevisorIdentidadeVariante(t *testing.T) {
	t.Setenv("SKEEN_BFT_ENGINE", "smartbft")
	t.Setenv("SKEEN_ALG3_PROOF", "sig")
	t.Setenv("SKEEN_ALG3_REPLICAS", "4") // n = 4, f = 1, quórum f+1 = 2
	conf, err := msp.GetVerifyingMspConfig(revCC+"/msp", "OrdererMSP", "bccsp")
	if err != nil {
		t.Skip("crypto-config indisponível: ", err)
	}
	m, err := msp.New(&msp.BCCSPNewOpts{NewBaseOpts: msp.NewBaseOpts{Version: msp.MSPv1_4_3}}, factory.GetDefault())
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Setup(conf); err != nil {
		t.Fatal(err)
	}
	mgr := msp.NewMSPManager()
	if err := mgr.Setup([]msp.MSP{m}); err != nil {
		t.Fatal(err)
	}

	// UMA réplica: orderer.example.com (certificado e chave privada do crypto-config)
	dir := revCC + "/orderers/orderer.example.com/msp"
	certs, _ := filepath.Glob(dir + "/signcerts/*.pem")
	certPEM, err := os.ReadFile(certs[0])
	if err != nil {
		t.Fatal(err)
	}
	keyPEM, err := os.ReadFile(dir + "/keystore/priv_sk")
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(keyPEM)
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	priv := k.(*ecdsa.PrivateKey)

	c := novaChainTeste()
	c.channelID = "canal1"
	c.a3 = newAlg3State("canal1")
	c.a3.mspMgr = mgr
	if c.a3.quorum() != 2 {
		t.Fatalf("quórum = %d", c.a3.quorum())
	}

	// certificado TS do canal1 com um timestamp FALSO (clock 1) para uma global
	ct := &alg3Cert{Kind: "TS", Group: "canal1", Seq: 7,
		Items: []alg3Item{{TxID: "CROSS_canal1-canal2_x", Clock: 1, Dest: []string{"canal1", "canal2"}}}}
	d := ct.digest()
	h := sha256.Sum256(d[:]) // a identidade MSP verifica SHA-256(mensagem)
	sig, err := priv.Sign(rand.Reader, h[:], nil)
	if err != nil {
		t.Fatal(err)
	}
	sig, err = utils.SignatureToLowS(&priv.PublicKey, sig)
	if err != nil {
		t.Fatal(err)
	}
	id1, _ := proto.Marshal(&mspproto.SerializedIdentity{Mspid: "OrdererMSP", IdBytes: certPEM})
	// a MESMA identidade, com um "\n" a mais no fim do PEM: outros bytes, mesmo certificado, mesma chave
	id2, _ := proto.Marshal(&mspproto.SerializedIdentity{Mspid: "OrdererMSP", IdBytes: append(append([]byte(nil), certPEM...), '\n')})

	one := *ct
	one.Sigs = []alg3Sig{{ID: id1, Sig: sig}}
	if c.alg3VerifyCert(one.seal()) {
		t.Fatal("1 assinatura não deveria bastar (f+1 = 2)")
	}
	two := *ct
	two.Sigs = []alg3Sig{{ID: id1, Sig: sig}, {ID: id2, Sig: sig}}
	if c.alg3VerifyCert(two.seal()) {
		t.Errorf("BUG: certificado com 1 só signatário real (orderer.example.com, duas serializações) aceito como f+1 = 2")
	}

	// o mesmo vale para a formação de certificado no coordenador (alg3OnVote): dois VOTE da mesma réplica
	formados := 0
	alg3SendHook = func(string, alg3Msg) {}
	t.Cleanup(func() { alg3SendHook = nil })
	c.innerChain = &a3Motor{g: &a3Grupo{}, idx: 0} // IsLeader() = true: esta réplica é a coordenadora
	for _, id := range [][]byte{id1, id2} {
		v := *ct
		v.Sigs = []alg3Sig{{ID: id, Sig: sig}}
		v.sealed = false
		c.alg3OnVote(*v.seal())
	}
	c.mutex.Lock()
	formados = len(c.a3.ownCerts)
	c.mutex.Unlock()
	if formados > 0 {
		t.Errorf("BUG: o coordenador formou %d certificado(s) com os votos de UMA réplica (duas serializações)", formados)
	}
}
