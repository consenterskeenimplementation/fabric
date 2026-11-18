// chain_abort.go — tratamento da transação cross-shard aceita só em parte.
//
// Uma tx CROSS_a-b é submetida a cada shard de destino separadamente. Se o
// shard a recusa pela admissão (pool cheio) e o shard b aceita, b atribui um
// timestamp local, anuncia LOCAL-TS e espera o LOCAL-TS de a, que nunca vem.
// Enquanto isso o local[] dela em b é cota inferior para tudo que compartilha
// o shard b (ver minLocalBound em tryDeliver): o shard b para de entregar,
// mesmo sem falha nenhuma.
//
// Correção: a recusa por pool cheio de uma tx cross vira aborto definitivo. O
// shard que recusou marca o txID como abortado (e passa a recusar reenvios
// dele) e manda ABORT aos demais destinos. Quem recebe o ABORT marca o txID e,
// se o final dele ainda não foi calculado (o que é garantido quando o
// remetente nunca a aceitou, porque sem o LOCAL-TS dele o final não fecha),
// descarta o estado: local[], txState, envelope, vaga no pool e o estado
// replicado no grupo; em seguida roda tryDeliver, que destrava o shard.
//
// Limitações conhecidas (correção 3, completa, fica para depois): o ABORT usa
// o mesmo broadcast não confiável do LOCAL-TS/ACK (10 tentativas de 50 ms), e
// uma réplica não coordenadora descarta a mensagem (como qualquer outra
// mensagem cross-shard) — após uma troca de coordenador o aborto só é
// conhecido se o DONE correspondente tiver chegado ao grupo.
package skeen

import (
	"time"
)

const (
	abortedGCThreshold = 50000
	abortedTTL         = 5 * time.Minute
)

func (c *chain) isAborted(txID string) bool {
	c.abortMu.Lock()
	_, ok := c.aborted[txID]
	c.abortMu.Unlock()
	return ok
}

func (c *chain) markAborted(txIDs []string) {
	now := time.Now()
	c.abortMu.Lock()
	for _, txID := range txIDs {
		c.aborted[txID] = now
	}
	if len(c.aborted) > abortedGCThreshold {
		for id, t := range c.aborted {
			if now.Sub(t) > abortedTTL {
				delete(c.aborted, id)
			}
		}
	}
	c.abortMu.Unlock()
}

// takeEnvelope remove o envelope de txID e diz se ele existia — quem o remove
// libera a vaga correspondente no pool de admissão (uma vez só).
func (c *chain) takeEnvelope(txID string) bool {
	c.envelopesMu.Lock()
	_, ok := c.envelopes[txID]
	delete(c.envelopes, txID)
	c.envelopesMu.Unlock()
	return ok
}

// abortLocal é chamado pelo shard que recusou a tx: marca, descarta o que
// houver dela aqui (ex.: LOCAL-TS de outro destino que já chegou) e avisa os
// demais destinos.
func (c *chain) abortLocal(txID string, dest []string) {
	c.handleAbort([]string{txID})
	if remote := remotePeers(dest, c.channelID); len(remote) > 0 {
		go c.broadcast(remote, SkeenMsg{
			Type:   "ABORT",
			TxID:   txID,
			TxIDs:  []string{txID},
			Dest:   dest,
			Sender: c.channelID,
		})
	}
}

// handleAbort marca os txIDs como abortados e descarta o estado de cada um
// que ainda não tem final calculado; depois tenta entregar o que estava preso
// atrás deles.
func (c *chain) handleAbort(txIDs []string) {
	c.markAborted(txIDs)
	var dropped []string
	c.mutex.Lock()
	for _, txID := range txIDs {
		if _, hasFinal := c.final[txID]; hasFinal {
			// Final já fechou: todos os destinos mandaram LOCAL-TS, então
			// ninguém recusou esta tx de fato — ignora o aborto tardio.
			fabLogger.Warnf("[SKEEN] ABORT ignorado para %s: final já calculado", txID)
			continue
		}
		delete(c.local, txID) // a entrada no localBoundH sai de forma preguiçosa
		c.pendN.Store(int64(len(c.local)))
		delete(c.acked, txID)
		dropped = append(dropped, txID)
	}
	if len(dropped) > 0 {
		c.tryDeliver()
	}
	wm := c.clock
	c.mutex.Unlock()

	for _, txID := range dropped {
		c.txStates.Delete(txID)
		if c.takeEnvelope(txID) {
			c.inFlight.Add(-1)
		}
		if c.groupCoord != nil {
			c.groupCoord.replicateDoneAsync(txID, wm)
		}
	}
}

// dropAborted tira de um lote (antes de ele ganhar timestamp) as txs
// abortadas enquanto esperavam no buffer, liberando a vaga delas.
func (c *chain) dropAborted(txIDs []string) []string {
	c.abortMu.Lock()
	if len(c.aborted) == 0 {
		c.abortMu.Unlock()
		return txIDs
	}
	keep := txIDs[:0:0]
	var dropped []string
	for _, txID := range txIDs {
		if _, ok := c.aborted[txID]; ok {
			dropped = append(dropped, txID)
		} else {
			keep = append(keep, txID)
		}
	}
	c.abortMu.Unlock()
	for _, txID := range dropped {
		c.txStates.Delete(txID)
		if c.takeEnvelope(txID) {
			c.inFlight.Add(-1)
		}
	}
	return keep
}
