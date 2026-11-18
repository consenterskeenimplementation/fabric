// Package txtiming mede, do lado do servidor, o instante em que cada transação chega ao orderer
// (Broadcast) e o instante em que ela é comprometida num bloco (BlockWriter.commitBlock), para
// calcular a latência até o commit sem depender do Deliver (que não funciona com o orderer sem
// escrita) nem do ack do Broadcast (que só confirma aceitação na fila).
//
// Diagnóstico de desempenho, desligado por padrão. Variáveis de ambiente:
//
//	SKEEN_TXTIMING=1            liga a coleta
//	SKEEN_TXTIMING_SAMPLE=N     amostra 1 a cada N transações (hash do TxId; padrão 32). A amostra é
//	                            determinística, então a mesma transação é amostrada em todas as réplicas
//	                            e em todos os shards de destino.
//	SKEEN_TXTIMING_DIR=dir      onde o dump é gravado (padrão /dev/shm)
//
// Nada é escrito durante a medição: os registros ficam em memória e só são gravados quando o processo
// recebe SIGUSR1 (o script de teste envia o sinal depois que o cliente termina), num arquivo
// <dir>/txtiming_<porta>_<pid>.csv com linhas "O,<canal>,<txid>,<ns>" (chegada) e
// "C,<canal>,<txid>,<ns>" (commit). Os relógios são comuns porque tudo roda na mesma máquina.
package txtiming

import (
	"bufio"
	"fmt"
	"hash/fnv"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	cb "github.com/hyperledger/fabric-protos-go-apiv2/common"
	"github.com/hyperledger/fabric/protoutil"
)

type rec struct {
	kind    byte
	channel string
	txID    string
	ns      int64
}

type blockItem struct {
	channel string
	block   *cb.Block
	ns      int64
}

const shards = 64

var (
	enabled = os.Getenv("SKEEN_TXTIMING") == "1"
	sample  = uint64(envInt("SKEEN_TXTIMING_SAMPLE", 32))
	dir     = envStr("SKEEN_TXTIMING_DIR", "/dev/shm")

	bufs [shards]struct {
		mu   sync.Mutex
		recs []rec
	}
	blockCh = make(chan blockItem, 4096)
)

func init() {
	if !enabled {
		return
	}
	if sample == 0 {
		sample = 1
	}
	go blockWorker()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGUSR1)
	go func() {
		for range sig {
			dump()
		}
	}()
}

// Enabled informa se a coleta está ligada (permite ao chamador evitar qualquer trabalho quando não está).
func Enabled() bool { return enabled }

func sampled(txID string) (uint64, bool) {
	h := fnv.New64a()
	h.Write([]byte(txID))
	v := h.Sum64()
	return v, v%sample == 0
}

func add(h uint64, r rec) {
	b := &bufs[h%shards]
	b.mu.Lock()
	b.recs = append(b.recs, r)
	b.mu.Unlock()
}

// RecordOrder registra a chegada de uma transação ao Broadcast.
func RecordOrder(channel, txID string) {
	if !enabled || txID == "" {
		return
	}
	if h, ok := sampled(txID); ok {
		add(h, rec{kind: 'O', channel: channel, txID: txID, ns: time.Now().UnixNano()})
	}
}

// skipInBlock, quando definido, diz quais TxIds NÃO contam como comprometidos ao aparecer num bloco.
// Usado pelo Skeen no modo Algoritmo 3: lá a tx cross-shard entra no bloco como START_LOCAL (antes da
// ordem global) e só é "entregue" depois, em RecordDeliver.
var skipInBlock func(txID string) bool

// SetBlockFilter define skipInBlock (chamar na inicialização, antes de qualquer bloco).
func SetBlockFilter(f func(txID string) bool) { skipInBlock = f }

// RecordDeliver registra a entrega (commit lógico) de uma transação fora do fluxo de blocos.
func RecordDeliver(channel, txID string) {
	if !enabled || txID == "" {
		return
	}
	if h, ok := sampled(txID); ok {
		add(h, rec{kind: 'C', channel: channel, txID: txID, ns: time.Now().UnixNano()})
	}
}

// RecordDelivered registra a marca 'D' do Algoritmo 1 do artigo: logo depois da linha 24
// (delivered ← delivered ∪ {m}) e antes da linha 25 (deliver(m)); no fast-path intra-shard, o ponto
// equivalente (tx entregue à fila de blocos, antes do commit).
func RecordDelivered(channel, txID string) {
	if !enabled || txID == "" {
		return
	}
	if h, ok := sampled(txID); ok {
		add(h, rec{kind: 'D', channel: channel, txID: txID, ns: time.Now().UnixNano()})
	}
}

// RecordBlock registra o commit de um bloco. O instante é tomado aqui; a extração dos TxIds é feita
// por uma goroutine à parte para não atrasar o caminho de commit.
func RecordBlock(channel string, block *cb.Block) {
	if !enabled || block == nil || block.Data == nil {
		return
	}
	item := blockItem{channel: channel, block: block, ns: time.Now().UnixNano()}
	select {
	case blockCh <- item:
	default:
		// fila cheia: processa na hora em vez de perder o bloco
		recordBlockTxs(item)
	}
}

func blockWorker() {
	for item := range blockCh {
		recordBlockTxs(item)
	}
}

func recordBlockTxs(item blockItem) {
	for _, data := range item.block.Data.Data {
		env, err := protoutil.UnmarshalEnvelope(data)
		if err != nil {
			continue
		}
		payload, err := protoutil.UnmarshalPayload(env.Payload)
		if err != nil || payload.Header == nil {
			continue
		}
		chdr, err := protoutil.UnmarshalChannelHeader(payload.Header.ChannelHeader)
		if err != nil || chdr.TxId == "" {
			continue
		}
		if skipInBlock != nil && skipInBlock(chdr.TxId) {
			continue
		}
		if h, ok := sampled(chdr.TxId); ok {
			add(h, rec{kind: 'C', channel: item.channel, txID: chdr.TxId, ns: item.ns})
		}
	}
}

// dump grava os registros acumulados e zera os buffers. Só é chamado ao receber SIGUSR1.
func dump() {
	// espera a fila de blocos esvaziar (no máximo 2 s) para não perder commits recentes
	for i := 0; i < 200 && len(blockCh) > 0; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	var all []rec
	for i := range bufs {
		bufs[i].mu.Lock()
		all = append(all, bufs[i].recs...)
		bufs[i].recs = nil
		bufs[i].mu.Unlock()
	}
	port := envStr("ORDERER_GENERAL_LISTENPORT", "0")
	final := filepath.Join(dir, fmt.Sprintf("txtiming_%s_%d.csv", port, os.Getpid()))
	tmp := final + ".tmp"
	f, err := os.Create(tmp)
	if err != nil {
		return
	}
	w := bufio.NewWriterSize(f, 1<<20)
	for _, r := range all {
		fmt.Fprintf(w, "%c,%s,%s,%d\n", r.kind, r.channel, r.txID, r.ns)
	}
	w.Flush()
	f.Close()
	os.Rename(tmp, final)
}

func envInt(k string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(k)); err == nil && v > 0 {
		return v
	}
	return def
}

func envStr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
