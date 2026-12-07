package skeen

// B1/C6, revisão 2 do revisor (03/12/2026): (a) serialização com bytes ANTES do PEM (o pem.Decode os pula, e o
// IsWellFormed também) é recusada; (b) o cliente Admin@example.com, do mesmo OrdererMSP, não conta como signatário de
// voto junto com um orderer — só os consenters do canal assinam; (c) controle: dois orderers distintos formam o
// certificado f+1.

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

func b1bChave(t *testing.T, dir string) ([]byte, *ecdsa.PrivateKey) {
	cs, _ := filepath.Glob(dir + "/signcerts/*.pem")
	if len(cs) == 0 {
		t.Skip("crypto-config indisponível: ", dir)
	}
	c, _ := os.ReadFile(cs[0])
	kp, _ := os.ReadFile(dir + "/keystore/priv_sk")
	b, _ := pem.Decode(kp)
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c, k.(*ecdsa.PrivateKey)
}

func b1bAssina(k *ecdsa.PrivateKey, d [32]byte) []byte {
	h := sha256.Sum256(d[:])
	s, _ := k.Sign(rand.Reader, h[:], nil)
	s, _ = utils.SignatureToLowS(&k.PublicKey, s)
	return s
}

func TestRevisorB1PosCorrecao(t *testing.T) {
	t.Setenv("SKEEN_BFT_ENGINE", "smartbft")
	t.Setenv("SKEEN_ALG3_PROOF", "sig")
	t.Setenv("SKEEN_ALG3_REPLICAS", "4")
	conf, err := msp.GetVerifyingMspConfig(revCC+"/msp", "OrdererMSP", "bccsp")
	if err != nil {
		t.Skip("crypto-config indisponível: ", err)
	}
	m, _ := msp.New(&msp.BCCSPNewOpts{NewBaseOpts: msp.NewBaseOpts{Version: msp.MSPv1_4_3}}, factory.GetDefault())
	if err := m.Setup(conf); err != nil {
		t.Fatal(err)
	}
	mgr := msp.NewMSPManager()
	if err := mgr.Setup([]msp.MSP{m}); err != nil {
		t.Fatal(err)
	}
	ser := func(b []byte) []byte {
		r, _ := proto.Marshal(&mspproto.SerializedIdentity{Mspid: "OrdererMSP", IdBytes: b})
		return r
	}
	c := novaChainTeste()
	c.channelID = "canal1"
	c.a3 = newAlg3State("canal1")
	c.a3.mspMgr = mgr
	// como na produção: os 4 orderers da ConsenterMapping
	c.a3.consenterIDs = map[string]bool{}
	for _, nd := range []string{"orderer", "orderer2", "orderer3", "orderer4"} {
		cert, _ := b1bChave(t, revCC+"/orderers/"+nd+".example.com/msp")
		id, err := mgr.DeserializeIdentity(ser(cert))
		if err != nil {
			t.Fatal(err)
		}
		ii := id.GetIdentifier()
		c.a3.consenterIDs[ii.Mspid+"\x00"+ii.Id] = true
	}
	o1, k1 := b1bChave(t, revCC+"/orderers/orderer.example.com/msp")
	o2, k2 := b1bChave(t, revCC+"/orderers/orderer2.example.com/msp")
	adm, ka := b1bChave(t, revCC+"/users/Admin@example.com/msp")
	ct := &alg3Cert{Kind: "TS", Group: "canal1", Seq: 7,
		Items: []alg3Item{{TxID: "CROSS_canal1-canal2_x", Clock: 1, Dest: []string{"canal1", "canal2"}}}}
	d := ct.seal().digest()

	// (a) bytes antes do PEM
	if id := c.alg3OrdererIdentity(ser(append([]byte("lixo\n"), o1...))); id != nil {
		t.Error("signatário com bytes ANTES do PEM aceito")
	}
	// (b) orderer + cliente do mesmo MSP
	mix := *ct
	mix.Sigs = []alg3Sig{{ID: ser(o1), Sig: b1bAssina(k1, d)}, {ID: ser(adm), Sig: b1bAssina(ka, d)}}
	if c.alg3VerifyCert(mix.seal()) {
		t.Error("C6: 1 orderer + o cliente Admin@example.com (OrdererMSP) formaram certificado f+1")
	}
	// (c) controle: dois consenters distintos
	ok := *ct
	ok.Sigs = []alg3Sig{{ID: ser(o1), Sig: b1bAssina(k1, d)}, {ID: ser(o2), Sig: b1bAssina(k2, d)}}
	if !c.alg3VerifyCert(ok.seal()) {
		t.Error("dois orderers distintos (consenters) não formaram o certificado f+1")
	}
	// sem consenters na configuração: ninguém assina (falha fechada)
	c2 := novaChainTeste()
	c2.channelID = "canal1"
	c2.a3 = newAlg3State("canal1")
	c2.a3.mspMgr = mgr
	c2.a3.consenterIDs = map[string]bool{}
	ok2 := *ct
	ok2.Sigs = ok.Sigs
	ok2.sealed = false
	if c2.alg3VerifyCert(ok2.seal()) {
		t.Error("sem consenters na configuração, o certificado foi aceito (falha aberta)")
	}
}
