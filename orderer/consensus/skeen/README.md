# `skeen` consenter: ordering-based atomic cross-channel transactions

This directory adds a consenter named `skeen` to Hyperledger Fabric (base: upstream `main` right after the v3.1.4
release, commit `46810ca0f`). Each Fabric channel is a shard replicated by its own group of orderers. A transaction whose
TxID names several channels (`CROSS_<ch1>-<ch2>[-...]_<suffix>`) is delivered atomically and in the same relative
order by every destination channel, using Skeen's atomic multicast in the three-phase variant (Algorithm 3 of the
paper): `START_LOCAL` and `FINAL_LOCAL` are ordered by each channel's own consensus, local timestamps and final
timestamps are certified by quorum certificates of f+1 signatures, and only the coordinators of the destination
channels exchange messages. Fabric's consensus protocols are not modified: intra-channel ordering is delegated to the
unmodified etcd/raft (CFT) or SmartBFT (BFT) chains, through read-only accessors (`IsLeader`) and a wrapper around
block writing.

## Files

| File | Content |
|---|---|
| `chain.go` | Consenter, channel chain, Algorithm 1 (`tryDeliver`, O(N log N)), intra-channel fast path, admission control |
| `chain_alg3.go` | Algorithm 3: `START_LOCAL`/`FINAL_LOCAL`, TS/ACK votes, f+1 certificates, coordinator messages, NEED-based recovery, START relay, view change (coordinator = consensus leader) |
| `chain_bft.go` | Delegation to Fabric's SmartBFT chain (Skeen-BFT) |
| `chain_cft.go`, `chain_cft_coord.go` | Delegation to Fabric's etcd/raft chain (Skeen-CFT) |
| `chain_abort.go` | Earlier variant only (without `SKEEN_ALG3`): aborts a cross-channel transaction refused by the admission control of one destination; not used by Algorithm 3 |
| `*_test.go` | Unit and regression tests (`go test -race ./orderer/consensus/skeen/`) |
| `../../common/txtiming/` | Latency instrumentation: O (Broadcast), C (commit), D (delivery between lines 24 and 25 of Algorithm 1) |

Other changes outside this directory: `orderer/common/server/main.go` registers the consenter;
`internal/configtxgen` accepts the `skeen` orderer type; `ORDERER_CLUSTER_NOTLS=1` (off by default) disables TLS between orderers of a channel; `etcdraft` and `smartbft` expose `IsLeader`; `go.mod`/`vendor`
add msgpack v5.4.1.

## Build

```
go build -o build/bin/orderer ./cmd/orderer
go build -o build/bin/configtxgen ./cmd/configtxgen
go build -o build/bin/osnadmin ./cmd/osnadmin
go test -race ./orderer/consensus/skeen/
```

Go 1.26.1 (as required by `go.mod`).

## Main environment variables

| Variable | Meaning |
|---|---|
| `SKEEN_ALG3=1` | Use Algorithm 3 (the protocol of the paper) |
| `SKEEN_ALG3_PROOF=sig` | Certificates with real signatures (ECDSA, MSP identities); `none` only for the crash-fault "pure" variant |
| `SKEEN_BFT_ENGINE=smartbft`, `SKEEN_BFT_REPLICA_ID`, `SKEEN_BFT_REPLICA_COUNT` | Skeen-BFT: intra-channel ordering by SmartBFT |
| `SKEEN_CFT_ENGINE`, `SKEEN_CFT_REPLICA_ID`, `SKEEN_CFT_REPLICA_COUNT` | Skeen-CFT: intra-channel ordering by etcd/raft |
| `SKEEN_NUM_SHARDS` | Number of channels (`canal1` ... `canalN`) |
| `SKEEN_ALG3_GROUPS` | Exact set of existing groups (used when channels live on another platform) |
| `SKEEN_HOSTS`, `SKEEN_HOST_IP` | Address of the replicas of each channel (one site per channel in the WAN runs) |
| `SKEEN_FOREIGN` | Ed25519 keys of a foreign group (CometBFT validators) for the cross-platform prototype |
| `SKEEN_FOREIGN_MAX_ENV_BYTES` | Maximum client envelope size of a cross-platform transaction (default 256 KiB; must match the CometBFT side) |
| `SKEEN_ALG3_MAX_INFLIGHT`, `SKEEN_REQUEST_POOL_SIZE` | Admission control (same limit as SmartBFT's request pool) |
| `SKEEN_BATCH_SIZE`, `SKEEN_BATCH_TIMEOUT_MS`, `SKEEN_CFT_BATCH_*`, `SKEEN_BFT_BATCH_*` | Batching of the underlying consensus |
| `SKEEN_TXTIMING=1`, `SKEEN_ALG3_STATS=1`, `SKEEN_ALG3_SEQDIR` | Latency marks, protocol statistics, delivery order per replica (used by the verifiers) |

**Benchmark-only switches (no durability):** `SKEEN_NOWRITE`, `SKEEN_NOFSYNC` (ledger), `SKEEN_WAL_NO_WRITE`
(etcd/raft WAL), `SKEEN_SMARTBFT_WAL_NO_WRITE`, `SKEEN_SMARTBFT_WAL_NO_FSYNC` (SmartBFT WAL). They are off by default and
were applied equally to Skeen and to the native baselines, so that all systems are compared without disk I/O.

## License

Apache License 2.0, as the rest of Hyperledger Fabric.
