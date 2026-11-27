# Gamja Architecture

Gamja is a distributed multi-protocol storage engine written in Rust (`main` at `fbde16185`). It serves S3 object storage, DynamoDB-compatible tables with hybrid dense/sparse/multi-vector search, NFSv4.0, WebDAV, OCI Distribution v1.1.1 container registries, and Kubernetes Raw Block CSI volumes atop a single transactional copy-on-write (COW) storage format (`volume::Store`).

The runtime is split into **11 independent MSA binaries** (`10` core binaries plus the optional `gamja-autopilot` AI Ops daemon) across two network zones, isolating control-plane consensus (`:7443`) from multiplexed binary data-plane I/O (`:7000`), stateless protocol gateways, and outbound LLM egress.

## 1. 11-Binary MSA Topology and Network Zones

```text
Zone 1 (gamja-public)
  :443  HTTPS Ingress ──► gamja-gw-s3       (:9000)  S3 SigV4 / Objects / Multipart
                      ──► gamja-gw-table    (:8000)  DynamoDB JSON 1.0 + Vector / Hybrid RAG
                      ──► gamja-gw-registry (:5000)  OCI Distribution v1.1.1
                      ──► gamja-gw-webdav   (:8081)  WebDAV (/dav/SHARE/, shares NFS filesystems)
                      ──► gamja-console     (:8080)  Stateless internal UI + optional proxy -> :8082
  :2049 TCP (CIDR)    ──► gamja-gw-nfs      (:2049)  Stateful-lease NFSv4.0

Zone 2 (gamja-internal — never publicly exposed)
  :7443 HTTPS mTLS    ──► gamja-controller  Raft quorum HA, ECDSA P-256 CA, liveness, audit
  :7000 GJRPC01 mTLS  ──► gamja-agent       Storage owner, Micro-Stores, Tier 1/2 replication, GC
  :8082 HTTP (opt-in) ──► gamja-autopilot   Headless outbox subscriber + 3-tier Policy Gate (sole LLM egress)
  :9090 HTTP          ──► All 10 daemons    /livez, /readyz, /metrics (Prometheus/OpenMetrics)

Host / Kubernetes Worker
  CSI + kTLS          ──► gamja-csi + drivers/block (Linux blk-mq + kTLS direct to :7000)
  Operator CLI        ──► gamja             Cluster, day-2 ops, table/vector, offline storage CLI
```

**Strict failure boundary:** Data-plane I/O (`gamja-gw-*` and `gamja-agent`) never queries `gamja-controller` on the read/write hot path. Gateways connect directly to storage owners over `:7000` using cached epoch-stamped topology snapshots (`ClusterMapEpoch`). If all controllers go offline, admitted data-plane workloads continue serving uninterrupted.

## 2. Control Plane (`gamja-controller` on `:7443`)

`apps/controller` runs an embedded 3-node Raft quorum over `hyper` + `tokio-rustls` HTTPS mTLS (`:7443`):

- **Group commit Raft**: [`apps/controller/src/consensus/propose.rs`](../apps/controller/src/consensus/propose.rs) batches up to `MAX_GROUP_COMMIT_COMMANDS = 32` mutations within a `250 µs` coalesce window into one Raft log append and quorum sync.
- **Built-in PKI and enrollment**: Embedded ECDSA P-256 CA (`ca.rs`) issues SPIFFE-tagged workload certificates via one-time `GAMJA_JOIN_TOKEN` enrollment (`api_pki.rs`).
- **Wait-free read snapshot**: Metadata, topology, and partition directories serve from an `ArcSwap<ControllerReadSnapshot>` (`store/snapshot/`) on the leader and healthy quorum followers (`require_readable_quorum`), with `WatchTopologyDelta` (`/v1/ctrl/watch-delta`) streaming incremental epoch changes.
- **Volatile `LivenessLeaseTable`**: [`apps/controller/src/liveness.rs`](../apps/controller/src/liveness.rs) absorbs steady-state agent heartbeats exclusively in Leader RAM (`0` Raft WAL fsyncs and `0` revision bumps). Raft commits occur only on genuine `Alive <-> Dead/Degraded` transitions. On leadership election, `leader_grace_window = 2 * heartbeat_interval` prevents false failovers while agents re-register.
- **Bidirectional `k = 32` overlay tree**: [`apps/controller/src/tree.rs`](../apps/controller/src/tree.rs) (`contracts::controller::compute_tree_position`) fans out `ClusterMapEpoch` updates down a deterministic `k = 32` tree and aggregates `AggregatedLivenessReport` deltas upward (`/v1/ctrl/liveness-delta`) so 10,000+ agent clusters avoid `O(N)` leader fan-in bottlenecks.
- **Rolling upgrade gates**: `ClusterFeatureGate` (`crates/contracts/src/ops.rs`) coordinates mixed-version protocol capabilities (`dual_read_before_write_promote`) and pre/post-upgrade verification across nodes.
- **Transactional Outbox and Webhooks**: State mutations append `CloudEvent` records atomically into `OUTBOX_EVENTS` inside the controller store. A leader-only dispatcher (`hooks_ctrl.rs`) delivers signed webhooks via [`crates/hooks`](../crates/hooks/src/lib.rs) (Slack, Discord, PagerDuty, Opsgenie, Teams, and generic HMAC-SHA256 endpoints) with circuit breakers and dead-letter queue (DLQ) replay.
- **Immutable audit log**: Administrative mutations append to a BLAKE3 hash-chained audit log (`audit.rs`).

## 3. Data Plane Transport (`GJRPC01` on `:7000`)

All inter-node and gateway-to-agent RPCs multiplex over a single `:7000` listener per `gamja-agent` using the `GJRPC01` wire protocol ([`crates/transport/src/rpc/frame/mod.rs`](../crates/transport/src/rpc/frame/mod.rs)):

- **Wire framing**: 16-byte binary header (`GJR1` magic, QoS bits, flags, opcode, `stream_id`, `payload_len` up to `16 MiB`, `credit_window` in `4 KiB` units; `64 KiB` streaming chunks; ALPN `gamja-gjrpc01`).
- **Transport selection**: Primary transport is QUIC TLS 1.3 mTLS (`quic.rs`, mapping QoS tiers to QUIC stream priorities `+10 / 0 / -10`). If UDP/QUIC is blocked or unreachable, clients fall back automatically to persistent full-duplex multiplexed TCP mTLS (`tcp_mux/`) using `write_vectored` to avoid payload concatenation copies.
- **Deterministic 3-tier QoS (`QosScheduler`)**: [`crates/transport/src/rpc/qos.rs`](../crates/transport/src/rpc/qos.rs) strictly orders `P0 > P1 > P2`:
  - **`P0`**: Quorum replication/fencing/fetch, heartbeats, `k = 32` tree/liveness, and term-promotion/step-down admin calls.
  - **`P1`**: Foreground Block, Objects, Files, Table, Vector, Metadata, Blob, Catalog, and State operations.
  - **`P2`**: Background Tier 2 erasure shard transfers, bit-rot scrubbing, Online Epoch GC, `_gamja_ops` telemetry rollups, and vector index compaction.
- **Backpressure (`CreditGate`)**: Connections enforce a `MemoryReserve`-backed credit window (`16 MiB` default = `4096 * 4 KiB` credits) so slow receivers exert backpressure without unbounded heap queues.

## 4. Storage Engine (`volume::Store`, `OverlayWal`, and `MicroStoreRouter`)

Every `gamja-agent` persists objects, files, blocks, tables, vectors, and operational state inside [`crates/volume`](../crates/volume/src/lib.rs) and [`crates/pool`](../crates/pool/src/lib.rs):

- **Disk-to-Micro-Store sharding (`MicroStoreRouter`)**: [`crates/pool/src/microstore.rs`](../crates/pool/src/microstore.rs) maps physical devices to independent `MicroStoreShard` instances routed by consistent BLAKE3 hashing. `MediaClass::Hdd` always maps to strictly `1` Micro-Store per disk; `Ssd` and `Nvme` map to configurable independent shards per disk, each owning an isolated COW root, `OverlayWal`, `ApprovalJournal`, and I/O queue with zero cross-shard mutex locks.
- **COW B+Tree and witnesses**: `volume::Store` manages `4 KiB` checksummed pages (`PAGE_BYTES = 4096`), `64 MiB` data segments (`SEGMENT_BYTES`), packed tree pages, banked witnesses, and alternating witnessed roots. Committed pages are never overwritten in place within the same physical generation.
- **RPO=0 Write-Back `DeltaOverlay` + `OverlayWal`**: [`crates/volume/src/transaction/delta_overlay/mod.rs`](../crates/volume/src/transaction/delta_overlay/mod.rs) buffers sorted point mutations under a `MemoryLease` budget and persists them synchronously to `*.overlay.wal` ([`crates/volume/src/transaction/overlay_wal.rs`](../crates/volume/src/transaction/overlay_wal.rs), `GAMJAWAL` header + `OWAL` frames) before ACK. Reads merge lock-free `ArcSwap` base snapshots with the active delta (`2-tier` read) before periodic bulk COW B+Tree flushes.
- **Bounded memory & cache-line padding**: [`crates/volume/src/budget/mod.rs`](../crates/volume/src/budget/mod.rs) enforces an explicit requested-memory `Limits` budget (`32 MiB` default or auto-sized via `Limits::from_system()`), dedicating ~60% to an elastic S3-FIFO page cache (`crates/volume/src/transaction/cache/`). Hot atomic counters and shard arrays use `model::CachePadded` (`crates/model/src/cache_padded.rs`) to avoid false sharing.
- **1-hop physical extents (`b"\x82ext/"`)**: [`crates/volume/src/extent.rs`](../crates/volume/src/extent.rs) stores 36-byte `ExtentRef` (`GJEX`) pointers directly in the B+Tree leaf pointing to contiguous physical/journal addresses, eliminating multi-page B+Tree overflow chains for large SPFresh posting lists, raw rerank vectors, sparse buckets, and multi-vector token matrices.
- **Dual-lane `ApprovalJournal` & `Schedule`**: [`crates/volume/src/journal/approval/`](../crates/volume/src/journal/approval/mod.rs) resolves logical footprint conflicts in `O(1 + A*F)` time (`MAX_BATCH = 8` non-conflicting mutations per lane commit) and decouples payload preparation from writer locks. See [Write-Approval Domains](design/store-publication-domains.md).
- **Content-defined chunking & dedup (`pool::blob`)**: Large objects stream through FastCDC (`16/64/256 KiB`), BLAKE3 hashing, per-dataset exact chunk deduplication, Zstd/RAW compression (`crates/blob`), and short 64-bit handle manifests (`NBS1`/`NBS2`). See [Chunk Index Architecture](chunk-index.md).
- **Online Epoch GC**: [`crates/pool/src/gc/online/`](../crates/pool/src/gc/online/mod.rs) runs non-blocking 3-phase reclamation: (1) snapshot mark into disk-backed `OnlineMarks` (`O(1)` RAM), (2) CAS micro-batch compaction under adaptive disk-usage thresholds (`< 50%` live at `< 75%` disk usage, `< 70%` at `75..85%`, `< 85%` at `>= 85%`) and token-bucket rate limits, and (3) epoch-deferred segment release once `min_active_reader_gen > G_retire`.

## 5. 2-Tier Asymmetric Replication and Zero-Knob Auto EC

Gamja separates low-latency hot durability from space-efficient cold storage ([`crates/contracts/src/replication/`](../crates/contracts/src/replication/mod.rs), [`crates/pool/src/replication/`](../crates/pool/src/replication/mod.rs)):

- **Tier 1 (Hot Quorum)**: Active mutations replicate across `r` failure-domain-disjoint replicas (`q = r / 2 + 1`, default `r = 3, q = 2`) with strict `AuthorityTerm` fencing, deterministic logical-ID application, and bounded `FetchLog` catch-up.
- **Tier 2 (Cold Erasure Coding — `AutoSealer`)**: Background sealing ([`crates/pool/src/replication/auto_sealer/`](../crates/pool/src/replication/auto_sealer/mod.rs)) scans closed immutable `64 MiB` segments, erasure-codes them into `64 KiB` stripes via GF(2^8) SIMD kernels ([`crates/erasure`](../crates/erasure/src/lib.rs)), commits the BLAKE3-verified `StripeManifest` atomically to Tier 1, and reclaims redundant local copies.
- **Zero-Knob `ErasurePolicy::Auto`**: [`crates/contracts/src/replication/erasure.rs`](../crates/contracts/src/replication/erasure.rs) deterministically selects the Tier 1/Tier 2 policy from healthy cluster size without manual tuning (and blocks silent durability downgrades):
  - `1–2` nodes: `r = 1` or `r = 2` (optional `RS(2,1)` / `RS(4,2)` across local disks when `single_node_disk_ec` is enabled with `>= 4` / `>= 6` disks).
  - `3–5` nodes: Tier 1 `r = 3`, Tier 2 `RS(2,1)`.
  - `6–9` nodes: Tier 1 `r = 3`, Tier 2 `RS(4,2)`.
  - `10–15` nodes: Tier 1 `r = 3`, Tier 2 `RS(8,2)`.
  - `16+` nodes: Tier 1 `r = 3`, Tier 2 `LRC(12,2,2)` (12 data + 2 local XOR + 2 global parity shards).
- **Hierarchical placement (`ClusterMap`)**: [`crates/placement/src/hierarchy/`](../crates/placement/src/hierarchy/mod.rs) selects `Zone -> Rack -> Media/Tier -> Node -> ReplicaTarget` in `O(log N)` using AnchorHash/CRUSH-tree consistent rings and bottom-up subtree pruning.
- **Bit-rot defense (`BitRotScrubber`)**: `P2` background scrubbing (`crates/pool/src/scrub/`) verifies stored shard BLAKE3 digests and reconstructs corrupted blocks from parity shards with bounded IOPS and cascading isolation brakes (`max(1, healthy / 10)`).

## 6. Protocol Gateways, Table Engine, and Hybrid Vector Search

Stateless/lease-stateful protocol gateways translate external protocols into `:7000` `GJRPC01` RPCs:

- **S3 (`gamja-gw-s3`, `:9000`)**, **OCI Registry (`gamja-gw-registry`, `:5000`)**, **NFSv4.0 (`gamja-gw-nfs`, `:2049`)**, and **WebDAV (`gamja-gw-webdav`, `:8081`)**: S3 buckets and NFS/WebDAV shares backed by the same dataset share one `crates/filesystem` inode namespace; cross-protocol metadata uses conditional versioning and `crates/streaming` 2-slot bounded `Bytes` pools.
- **Raw Block CSI (`gamja-csi` + `drivers/block`)**: Linux `blk-mq` + kTLS direct-to-`:7000` striped block I/O with Redfish BMC power-loss fencing and online single-lane relocation. See [Distributed Block & CSI](design/distributed-block-csi.md).
- **Table + Hybrid Vector / RAG (`gamja-gw-table`, `:8000` + `crates/table` + `crates/vector`)**:
  - DynamoDB JSON 1.0 API (`CreateTable`, `PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem`, `BatchGetItem`, `Query`, `Scan`, `TransactWriteItems` via 2PC `tx_2pc.rs`, LSIs/GSIs, TTL reaper, CDC streams) persisted under `b"\x82tbl/"` keys.
  - **Dense ANN (`SPFresh` + `FWHT` + `RaBitQ4` + `FastScan32`)**: Online LIRE centroid splitting/merging (`crates/vector/src/spfresh/`), deterministic Fast Walsh-Hadamard Transform rotation (`fwht.rs`), 4-bit Extended RaBitQ quantization (`rabitq4.rs`), and 32-lane transposed SIMD lookup-table scoring (`FastScanBlock32`, AVX2/NEON in `simd/`), storing posting lists and raw rerank vectors in 1-hop `b"\x82ext/vec/"` and `b"\x82ext/vraw/"` extents with Cold Tier 2 `LRC(12,2,2)` range-read tiering (`vector_tiering/`).
  - **Sparse BM25 / SPLADE (`BlockMaxWandIndex`)**: Unicode + CJK 2-gram tokenizer (`tokenizer.rs`), 128-doc posting blocks with `Block-Max WAND` pruning (`wand/`), stored in `b"\x82ext/svec/"` extents with Cold Tier 2 `LRC(12,2,2)` range-read tiering (`sparse_tiering.rs`).
  - **Payload Pre/Post-Filter Optimizer**: Inverted `Keyword`, `Numeric`, `Bool`, and `TagSet` indexes (`payload/`) using `DocBitset` dense bitsets and selectivity-based cost optimization to switch dynamically between Pre-Filter and Post-Filter execution.
  - **Multi-Vector ColBERT (`MaxSim`) & Hybrid Fusion**: `ExactF32` and `RaBitQ4`-compressed token matrices (`multivec/`, `b"\x82ext/mv/"`) with late-interaction `MaxSim` scoring and `RRF` / weighted linear score fusion (`sparse/mod.rs`).

## 7. Telemetry, Console, and Isolated Autopilot (`gamja-autopilot`)

- **`_gamja_ops` (`b"\x82ops/"`) & `32 MiB` `telemetry.ring`**: [`crates/pool/src/telemetry_rollup.rs`](../crates/pool/src/telemetry_rollup.rs) aggregates `P2` 60-second metric rollups (`1m` 24h, `5m` 7d, `1h` 30d TTLs) into the data `volume::Store` (never `controller.img`). When the Store writer is busy, [`crates/pool/src/telemetry_ring.rs`](../crates/pool/src/telemetry_ring.rs) spills non-blockingly to a fixed `<= 32 MiB` circular `telemetry.ring` (`GJTRING1`) and drains back on the next cycle.
- **`gamja-console` (`:8080`, stateless internal UI + optional proxy)**: Serves monochrome assets (`crates/dashboard`) and enforces 4-layer guarded administrative actions (`apps/console/src/admin/`, 60s HMAC-SHA256 confirmation tokens + controller BLAKE3 audit log). `gamja-console` compiles without `crates/autopilot`, holds zero LLM API keys, and opens zero external LLM egress; when `GAMJA_AUTOPILOT_URL` is configured, it proxies `/console/api/autopilot/*` requests to `gamja-autopilot`, otherwise reporting Autopilot unconfigured.
- **`gamja-autopilot` (`:8082` HTTP API + `:9090` probes/metrics, optional standalone daemon)**: [`apps/autopilot`](../apps/autopilot/src/lib.rs) hosts [`crates/autopilot`](../crates/autopilot/src/lib.rs) and is the sole component holding `GAMJA_AI_API_KEY` and outbound LLM network egress. It operates in two modes:
  - **Headless Event Bus subscriber**: [`apps/autopilot/src/subscriber.rs`](../apps/autopilot/src/subscriber.rs) polls controller `/v1/ctrl/events/outbox` records over `:7443` mTLS and feeds `Warning`/`Critical` `CloudEvent` alerts into `AutopilotEngine` even when `gamja-console` is absent or not configured to proxy.
  - **Interactive / Console-proxied (`:8082`)**: Accepts `/v1/autopilot/tickets`, `/v1/autopilot/ask` (used by `gamja ask --autopilot-url` or proxied from `gamja-console`), `/v1/autopilot/status`, and `/v1/autopilot/approvals/{id}/{approve,reject}` behind a hard 3-tier Rust Policy Gate (`crates/autopilot/src/policy/mod.rs`):
    - **Tier 0**: Read-only cluster/node/placement/scrub/log metadata (zero user data-body reads).
    - **Tier 1**: Bounded autonomous actions (`AdjustScrubIops` `100..=50_000`, `SetRebalanceThrottle` `10..=1_000 MB/s`, standby promotion, resolved-alert ack).
    - **Tier 2**: Mutating cluster operations gated behind human-signed approval cards, 60-second incident coalescing, maintenance conflict guards, and outbound secret/PII scrubbing (`scrubber.rs`).

## Further Reading

- [Codebase & DAG Boundaries](codebase.md)
- [Chunk Index & GC](chunk-index.md)
- [Roadmap](roadmap.md)
- [Validation & Test Tiers](validation.md)
- [Design Docs](design/shared-resource-isolation.md)
