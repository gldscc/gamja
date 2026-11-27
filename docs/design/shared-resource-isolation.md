# Shared Resource Isolation and QoS

Multiple workloads—foreground Object/Table/File/Block traffic, Tier 1 quorum replication, Tier 2 erasure sealing, bit-rot scrubbing, and Online Epoch GC—share nodes, NICs, and physical disks inside a `gamja-agent` process. Gamja isolates latency-sensitive foreground work from bulk background traffic through explicit memory accounting, Micro-Store disk sharding, and wire-level QoS and credit gating.

## Memory Accounting (`volume::Budget`)

Each `volume::Store` enforces an explicit requested-memory budget via [`crates/volume/src/budget/mod.rs`](../../crates/volume/src/budget/mod.rs) (default `32 MiB`, or auto-scaled from container cgroup limits via `Limits::from_system()`):

- **Elastic S3-FIFO page cache**: ~60% of the Store budget (`~19.2 MiB` at `32 MiB`), evicting unpinned pages under memory pressure via registered `Reclaimer` hooks.
- **Write batch & transfer ceilings**: ~12.5% (`4 MiB` at `32 MiB`) for active write overlay batches and ~3.125% (`1 MiB` at `32 MiB`) per transfer buffer, with bounded `max_read_views`, `max_write_waiters`, and `max_write_operations`.
- **Cache-line isolation**: Hot atomic counters (`used_bytes`, `cache_bytes`, `peak_bytes`, `elastic_reclaims_total`, `memory_denials_total`, and device telemetry) use `model::CachePadded` to eliminate false sharing across worker threads.

`Budget` tracks requested Store allocations (including retained `MemoryLease` handles held by `Bytes` responses until the last slice drops). It is an explicit internal cap, not a guarantee of total process RSS, which also includes TLS buffers, allocator overhead, and OS page cache.

## Disk-to-Micro-Store Sharding (`MicroStoreRouter`)

[`crates/pool/src/microstore.rs`](../../crates/pool/src/microstore.rs) eliminates cross-disk mutex and writer contention by mapping physical disks to independent `MicroStoreShard` instances:

- **`MediaClass::Hdd`**: strictly `1` Micro-Store per physical disk to preserve sequential seek locality.
- **`MediaClass::Ssd` / `MediaClass::Nvme`**: configurable `shards_override` (or class default) independent Micro-Stores per disk, each owning its own COW B+Tree root, `OverlayWal`, `ApprovalJournal`, and I/O queue.
- **Consistent routing**: Keys and datasets map deterministically via BLAKE3 (`shard_for_key`, `shard_for_dataset`), supporting live hot-disk addition without halting existing shards.

If multiple logical shards share one physical SSD or NVMe namespace, they avoid software lock contention while still sharing the underlying hardware flash channels and flush bandwidth. True hardware-level latency isolation requires separate physical devices.

## Wire QoS and Credit Flow Control (`GJRPC01`)

Every `:7000` `GJRPC01` connection (QUIC TLS 1.3 primary, multiplexed TCP mTLS fallback) enforces deterministic priority scheduling and backpressure in [`crates/transport/src/rpc/qos.rs`](../../crates/transport/src/rpc/qos.rs):

| Tier | Traffic Classes | Opcodes / Routes |
| --- | --- | --- |
| **`P0`** | Quorum consensus, fencing, heartbeats, failover/promote, `k=32` tree liveness, control | `QUORUM_*`, `AGENT_STATUS`, `CONTROL`, `AGENT_ADMIN` (non-background commands) |
| **`P1`** | Foreground reads and writes across Objects, Files, Block, Table, Vector, Metadata, State | `BLOCK*`, `OBJECTS*`, `FILES*`, `TABLE_OP`, `TABLE_SPLIT`, `BLOB_*`, `STATE`, `CATALOG`, `METADATA` |
| **`P2`** | Background erasure shards, scrub, online GC, P2 telemetry rollups, vector compaction | `SHARD_*`, `AGENT_TELEMETRY`, `TABLE_ADMIN`, `CMD_TRIGGER_{ONLINE_GC,RECONCILE}`, `CMD_SEAL_SEGMENT` |

- **Strict priority queuing**: `QosScheduler` drains `P0 > P1 > P2` (and maps QUIC stream priorities `+10 / 0 / -10`), ensuring background shard healing or telemetry never starves quorum heartbeats or foreground I/O.
- **Credit gating**: `CreditGate` bounds per-connection in-flight bytes using `4 KiB` credit units (`16 MiB` default window), backed by `MemoryReserve`. Slow consumers stall at the frame window rather than buffering unbounded payloads in memory.
- **Admission credits**: [`crates/contracts/src/admission.rs`](../../crates/contracts/src/admission.rs) enforces per-protocol request and byte credits (`S3`, `Nfs`, `Block`) before decoding large bodies or spawning blocking storage work.

## Background Rate Limiting

Background engines carry explicit token-bucket throttles and adaptive backoff:

- **Online Epoch GC** ([`crates/pool/src/gc/online/`](../../crates/pool/src/gc/online/mod.rs)): scales live-ratio compaction thresholds (`< 50%` normal, `< 70%` at `>= 75%` disk usage, `< 85%` at `>= 85%` disk usage) and scales bandwidth (`50% / 75% / 100%` of `max_bytes_per_sec`, default `64 MiB/s`).
- **Tier 2 Auto-Sealer** ([`crates/pool/src/replication/auto_sealer/`](../../crates/pool/src/replication/auto_sealer/mod.rs)): streams closed `64 MiB` segments under `io::Class::Background` with token-bucket rate limiting (`64 MiB/s` default) and bounded segments per sweep (`4` default).
- **Autopilot bounds**: Autonomous Tier-1 adjustments in `crates/autopilot` are hard-clamped in Rust (`100..=50_000` scrub IOPS, `10..=1_000 MB/s` rebalance throttle).
