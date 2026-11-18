package skeen

import (
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"testing"
)

func TestParseSkeenHosts(t *testing.T) {
	casos := []struct {
		nome, lista, fallback string
		shard                 int
		quer                  string
	}{
		{"sem lista nem fallback", "", "", 1, "127.0.0.1"},
		{"sem lista, com SKEEN_HOST_IP", "", "10.0.0.9", 3, "10.0.0.9"},
		{"canal mapeado", "10.10.1.1,10.10.2.1", "", 2, "10.10.2.1"},
		{"canal além da lista", "10.10.1.1,10.10.2.1", "", 3, "127.0.0.1"},
		{"posição vazia usa fallback", "10.10.1.1,,10.10.3.1", "10.0.0.9", 2, "10.0.0.9"},
		{"espaços ignorados", " 10.10.1.1 , 10.10.2.1 ", "", 1, "10.10.1.1"},
		{"shard inválido", "10.10.1.1", "", 0, "127.0.0.1"},
	}
	for _, c := range casos {
		if got := parseSkeenHosts(c.lista, c.fallback).of(c.shard); got != c.quer {
			t.Errorf("%s: of(%d) = %q, quer %q", c.nome, c.shard, got, c.quer)
		}
	}
}

func TestValidateSkeenHosts(t *testing.T) {
	casos := []struct {
		nome, lista string
		nShards     int
		ok          bool
	}{
		{"sem SKEEN_HOSTS", "", 6, true},
		{"um IP por canal", "10.10.1.1,10.10.2.1,10.10.3.1,10.10.4.1", 4, true},
		{"entradas além dos canais implantados", "10.10.1.1,10.10.2.1,x", 2, true},
		{"menos entradas que canais", "10.10.1.1,10.10.2.1", 4, false},
		{"posição vazia", "10.10.1.1,,10.10.3.1", 3, false},
		{"nome em vez de IP", "10.10.1.1,site2", 2, false},
		{"com porta", "10.10.1.1:7050", 1, false},
		{"IPv6", "::1", 1, false},
	}
	for _, c := range casos {
		err := parseSkeenHosts(c.lista, "").validate(c.nShards)
		if (err == nil) != c.ok {
			t.Errorf("%s: validate(%d) = %v, quer ok=%v", c.nome, c.nShards, err, c.ok)
		}
	}
}

// Sem SKEEN_HOSTS nem SKEEN_HOST_IP (como em todas as baterias atuais), os endereços não mudam.
func TestEnderecosPadraoInalterados(t *testing.T) {
	if os.Getenv("SKEEN_HOSTS") != "" || os.Getenv("SKEEN_HOST_IP") != "" {
		t.Skip("ambiente com SKEEN_HOSTS/SKEEN_HOST_IP definidos")
	}
	if got, quer := alg3Addr(1, 1), "127.0.0.1:27050"; got != quer {
		t.Errorf("alg3Addr(1,1) = %q, quer %q", got, quer)
	}
	if got, quer := alg3Addr(3, 2), "127.0.0.1:29051"; got != quer {
		t.Errorf("alg3Addr(3,2) = %q, quer %q", got, quer)
	}
}

// Skeen entre plataformas (16/11/2026): certificado de um grupo estrangeiro (CometBFT, ed25519) é aceito com f+1
// assinaturas válidas e distintas e recusado com f, com assinatura inválida ou com índice repetido.
func TestAlg3ForeignCert(t *testing.T) {
	var keys []ed25519.PublicKey
	var privs []ed25519.PrivateKey
	for i := 0; i < 4; i++ {
		pub, priv, _ := ed25519.GenerateKey(nil)
		keys, privs = append(keys, pub), append(privs, priv)
	}
	ct := &alg3Cert{Kind: "TS", Group: "canal2", Seq: 7, Items: []alg3Item{{TxID: "CROSS_canal1-canal2_x", Clock: 5, Dest: []string{"canal1", "canal2"}}}}
	d := ct.digest()
	sig := func(i int) alg3Sig { return alg3Sig{ID: []byte(fmt.Sprintf("ed25519:%d", i)), Sig: ed25519.Sign(privs[i], d[:])} }
	ct.Sigs = []alg3Sig{sig(0)}
	if alg3VerifyForeign(ct, keys) {
		t.Fatal("aceitou com f assinaturas")
	}
	ct.Sigs = []alg3Sig{sig(0), sig(0)}
	if alg3VerifyForeign(ct, keys) {
		t.Fatal("aceitou índice repetido")
	}
	ct.Sigs = []alg3Sig{sig(0), sig(2)}
	if !alg3VerifyForeign(ct, keys) {
		t.Fatal("recusou f+1 válidas")
	}
	ct.Sigs[1].Sig[0] ^= 1
	if alg3VerifyForeign(ct, keys) {
		t.Fatal("aceitou assinatura inválida")
	}
	m := parseAlg3Foreign("canal2=" + base64.StdEncoding.EncodeToString(keys[0]) + "," + base64.StdEncoding.EncodeToString(keys[1]))
	if len(m["canal2"]) != 2 {
		t.Fatalf("parse: %v", m)
	}
}

// Vetor de teste do resumo do certificado (16/11/2026): o lado CometBFT (cometbft/skeenabci/fabricwire_test.go) precisa
// reproduzir exatamente este resumo, senão as assinaturas de um lado não valem no outro.
func TestAlg3DigestVetor(t *testing.T) {
	ct := &alg3Cert{Kind: "ACK", Group: "canal2", Seq: 42, Items: []alg3Item{
		{TxID: "CROSS_canal1-canal2_a", Clock: 17, Node: "canal1", Dest: []string{"canal1", "canal2"}},
		{TxID: "CROSS_canal1-canal2_b", Clock: 3, Dest: []string{"canal1", "canal2"}}}}
	d := ct.digest()
	const esperado = "ee7c07cb8d13bbb409585f6152938ffb386be0e77830fc90dc147a24ab18d5b1"
	if got := fmt.Sprintf("%x", d); got != esperado {
		t.Fatalf("resumo %s, esperado %s", got, esperado)
	}
}

// Achado 1 do revisor (17/11/2026): mover um byte da fronteira ID|Sig não pode dar a mesma chave de cache.
func TestAlg3CertKeySemAmbiguidade(t *testing.T) {
	var d [32]byte
	a := alg3CertKey(d, []alg3Sig{{ID: []byte("abc"), Sig: []byte("def")}})
	b := alg3CertKey(d, []alg3Sig{{ID: []byte("ab"), Sig: []byte("cdef")}})
	c := alg3CertKey(d, []alg3Sig{{ID: []byte("ab"), Sig: []byte("c")}, {ID: []byte("de"), Sig: []byte("f")}})
	if a == b || a == c || b == c {
		t.Fatal("chaves iguais para certificados diferentes")
	}
}

// Achado 2 do revisor: paridade com o parsing do CometBFT (cometbft/skeenabci/app.go, parseTx/crossDestOf).
func TestParseDestParidadeCometBFT(t *testing.T) {
	for _, id := range []string{"CROSS_canal1-canal2_a|b", "CROSS_canal1-canal2_a@b", "CROSS_canal1-canal2_a b"} {
		if _, ok := parseDest(id, "canal1"); ok {
			t.Fatalf("%q aceito; o CometBFT o recusa", id)
		}
	}
	if d, ok := parseDest("CROSS_canal1-canal2", "canal1"); !ok || len(d) != 2 {
		t.Fatalf("sem sufixo: %v %v (o CometBFT aceita)", d, ok)
	}
	velho := alg3Groups
	defer func() { alg3Groups = velho }()
	alg3Groups = map[string]bool{"canal1": true, "canal2": true}
	if _, ok := parseDest("CROSS_canal1-canal2-canal3_x", "canal1"); ok {
		t.Fatal("canal3 fora de SKEEN_ALG3_GROUPS aceito")
	}
	if _, ok := parseDest("CROSS_canal1-canal2_x", "canal1"); !ok {
		t.Fatal("par válido recusado")
	}
}
