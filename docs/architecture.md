# Gamja Architecture

Gamja is a distributed multi-protocol storage platform written in pure Rust (`v0.3`). It serves S3 object storage, DynamoDB-compatible tables with hybrid dense/sparse/multi-vector search and Storage-Native Auto-RAG, NFSv4.0, WebDAV, OCI Distribution v1.1.1 container registries, and Kubernetes Raw Block CSI volumes atop a single transactional copy-on-write (COW) storage engine (`volume::Store`).

The runtime is split into **11 independent MSA binaries** (`10` core binaries plus the optional `gamja-autopilot` AI Ops daemon) across two network zones, isolating control-plane consensus (`:7443`) from multiplexed binary data-plane I/O (`:7000`), stateless protocol gateways, and outbound LLM egress.

## 1. 11-Binary MSA Topology and Network Zones

```text
Zone 1 (gamja-public)
  :443  HTTPS Ingress ──► gamja-gw-s3       (:9000)  S3 SigV4 / Objects / Multipart / Branching
                      ──► gamja-gw-table    (:8000)  DynamoDB JSON 1.0 + Vector / Hybrid RAG
                      ──► gamja-gw-registry (:5000)  OCI Distribution v1.1.1 + FastCDC / Range lazy-pull
                      ──► gamja-gw-webdav   (:8081)  WebDAV (/dav/SHARE/, shares NFS filesystems)
                      ──► gamja-console     (:8080)  React 19 + shadcn/ui UI, strict CSP, optional proxy -> :8082
  :2049 TCP (CIDR)    ──► gamja-gw-nfs      (:2049)  Stateful-lease NFSv4.0 + Unified Projections

Zone 2 (gamja-internal — never publicly exposed)
  :7443 HTTPS mTLS    ──► gamja-controller  Raft quorum HA, ECDSA P-256 CA, liveness, audit, outbox
  :7000 GJRPC01 mTLS  ──► gamja-agent       Storage owner, Micro-Stores, Tier 1/2 replication, GC
  :8082 HTTP (opt-in) ──► gamja-autopilot   2-plane AI Ops: Plane 1 Native Decision AI + Plane 2 LLM Pilot (sole LLM egress)
  :9090 HTTP          ──► All 10 daemons    /livez, /readyz, /metrics (Prometheus/OpenMetrics)

Host / Kubernetes Worker
  CSI + kTLS          ──► gamja-csi + drivers/block (Linux blk-mq + kTLS direct to :7000)
  Operator CLI        ──► gamja             Cluster, day-2 ops, table/vector, branch/mount/rag/shield, offline storage CLI
```

**Strict failure boundary:** Data-plane I/O (`gamja-gw-*` and `gamja-agent`) never queries `gamja-controller` on the read/write hot path. Gateways connect directly to storage owners over `:7000` using cached epoch-stamped topology snapshots (`ClusterMapEpoch`). If all controllers go offline, admitted data-plane workloads continue serving uninterrupted.

## 2. Control Plane (`gamja-controller` on `:7443`)

`apps/controller` runs an embedded 1-node or 3-node Raft quorum over `hyper` + `tokio-rustls` HTTPS mTLS (`:7443`) with explicit plane separation:

- **Durable vs Ephemeral Control Planes**: Control-plane state is strictly split between [`DurableControlPlane`](../apps/controller/src/planes/mod.rs) (Raft-replicated topology, partition directories, quotas, ILM, backup schedules, hooks, outbox, and audit state) and [`EphemeralControlPlane`](../apps/controller/src/planes/mod.rs) (in-memory leader leases and tree aggregation). Steady-state heartbeats never touch the Raft WAL (`0` fsyncs, `0` revision bumps); Raft commits occur only on genuine `Alive <-> Dead/Degraded` state transitions, with a `leader_grace_window = 2 * heartbeat_interval` after election to prevent false failovers.
- **Group-commit Raft**: [`apps/controller/src/consensus/propose.rs`](../apps/controller/src/consensus/propose.rs) batches up to `MAX_GROUP_COMMIT_COMMANDS = 32` mutations within a `250 µs` coalesce window into a single Raft log append and quorum sync.
- **Built-in PKI (`crates/pki`) and enrollment**: Embedded ECDSA P-256 CA issues SPIFFE-tagged workload certificates via one-time `GAMJA_JOIN_TOKEN` enrollment.
- **Wait-free read snapshot & incremental watch**: Metadata, topology, and partition directories serve from an `ArcSwap<ControllerReadSnapshot>` on the leader and healthy quorum followers (`require_readable_quorum`), with `WatchTopologyDelta` (`/v1/ctrl/watch-delta`) streaming incremental epoch changes.
- **Bidirectional `k = 32` overlay tree**: [`apps/controller/src/tree.rs`](../apps/controller/src/tree.rs) (`contracts::controller::compute_tree_position`) fans out `ClusterMapEpoch` updates down a deterministic `k = 32` tree and aggregates `AggregatedLivenessReport` deltas upward (`/v1/ctrl/liveness-delta`) so 10,000+ agent clusters avoid `O(N)` leader fan-in bottlenecks.
- **Rolling upgrade gates**: `ClusterFeatureGate` (`crates/contracts/src/ops/mod.rs`) coordinates mixed-version protocol capabilities (`dual_read_before_write_promote`) and pre/post-upgrade verification across nodes.
- **Transactional Outbox, Webhooks, and Audit Log**: State mutations atomically append `CloudEvent` records to `OUTBOX_EVENTS` (dispatched by a leader-only worker via [`crates/hooks`](../crates/hooks/src/lib.rs) with circuit breakers and DLQ replay) and append administrative mutations to a BLAKE3 hash-chained immutable audit log.

## 3. Data Plane Transport (`GJRPC01` on `:7000`)

All inter-node and gateway-to-agent RPCs multiplex over a single `:7000` listener per `gamja-agent` using the `GJRPC01` wire protocol ([`crates/transport`](../crates/transport/src/lib.rs)):

- **Wire framing**: 16-byte binary header (`GJR1` magic, QoS bits, flags, opcode, `stream_id`, `payload_len` up to `16 MiB`, `credit_window` in `4 KiB` units; `64 KiB` streaming chunks; ALPN `gamja-gjrpc01`).
- **Transport selection**: Primary transport is QUIC TLS 1.3 mTLS (mapping QoS tiers to QUIC stream priorities `+10 / 0 / -10`). If UDP/QUIC is blocked or unreachable, clients fall back automatically to persistent full-duplex multiplexed TCP mTLS using `write_vectored` to avoid payload concatenation copies.
- **Dynamic `:7000` plugin registry (`RpcServiceExtension`)**: [`crates/transport/src/server/registry/mod.rs`](../crates/transport/src/server/registry/mod.rs) exposes [`RpcServiceExtension`](../crates/transport/src/server/registry/mod.rs) and `MultiplexRouter`, enabling atomic registration of custom validated `:7000` route groups without coupling core transport code to higher-level domains.
- **Deterministic 3-tier QoS (`QosScheduler`)**: Strictly orders `P0 > P1 > P2`:
  - **`P0`**: Quorum replication/fencing/fetch, heartbeats, `k = 32` tree/liveness, and term-promotion/step-down admin calls.
  - **`P1`**: Foreground Block, Objects, Files, Table, Vector, Metadata, Blob, Catalog, and State operations.
  - **`P2`**: Background Tier 2 erasure shard transfers, bit-rot scrubbing, Online Epoch GC, `_gamja_ops` telemetry rollups, Auto-RAG indexing, and vector index compaction.
- **Backpressure (`CreditGate`)**: Connections enforce a `MemoryReserve`-backed credit window (`16 MiB` default = `4096 * 4 KiB` credits) so slow receivers exert backpressure without unbounded heap queues.

## 4. Storage Engine, Pool, and Internal Binary Codecs

Every `gamja-agent` persists objects, files, blocks, tables, vectors, and operational state inside [`crates/volume`](../crates/volume/src/lib.rs), [`crates/replication`](../crates/replication/src/lib.rs), and [`crates/pool`](../crates/pool/src/lib.rs) (which absorbs blob chunking/compression and synchronous storage coordination):

- **Disk-to-Micro-Store sharding (`MicroStoreRouter`)**: [`crates/pool/src/microstore.rs`](../crates/pool/src/microstore.rs) maps physical devices to independent `MicroStoreShard` instances routed by consistent BLAKE3 hashing. `MediaClass::Hdd` maps to strictly `1` Micro-Store per disk; `Ssd` and `Nvme` map to configurable independent shards per disk, each owning an isolated COW root, `OverlayWal`, `ApprovalJournal`, and I/O queue with zero cross-shard mutex locks.
- **`PoolStorageAccess` port**: [`crates/pool/src/lib.rs`](../crates/pool/src/lib.rs) defines [`PoolStorageAccess`](../crates/pool/src/lib.rs) so pool subsystems (`WormLockStore`, `BitRotScrubber`, `TelemetryRollupStore`, `QuotaEnforcer`, `IlmEvaluator`) depend on a narrow storage interface rather than concrete `Pool` internals.
- **COW B+Tree and witnesses**: `volume::Store` manages `4 KiB` checksummed pages (`PAGE_BYTES = 4096`), `64 MiB` data segments (`SEGMENT_BYTES`), packed tree pages, banked witnesses, and alternating witnessed roots. Committed pages are never overwritten in place within the same physical generation.
- **RPO=0 Write-Back `DeltaOverlay` + `OverlayWal`**: Buffers sorted point mutations under a `MemoryLease` budget and persists them synchronously to `*.overlay.wal` (`GAMJAWAL` header + `OWAL` frames) via `GroupCommitter` before ACK. Reads merge lock-free `ArcSwap` base snapshots with the active delta (`2-tier` read) before periodic bulk COW B+Tree flushes.
- **Bounded memory & shared core primitives (`crates/model`)**: `volume::Budget` enforces an explicit requested-memory `Limits` budget (`32 MiB` default or auto-sized via `Limits::from_system()`), dedicating ~60% to an elastic S3-FIFO page cache. [`crates/model`](../crates/model/src/lib.rs) provides shared low-level primitives (`binary` codecs, `cdc` FastCDC Gear hashing, `backoff::ExponentialBackoff`, `cache_padded::CachePadded`, `fs::atomic_write`, `time` wall-clock SSOT, `hex`, `io::Blake3Sink`, `OrderedMutex`/`LockDomain`).
- **1-hop physical extents (`b"\x82ext/"`)**: [`crates/volume/src/extent.rs`](../crates/volume/src/extent.rs) stores 36-byte `ExtentRef` (`GJEX`) pointers directly in B+Tree leaves pointing to contiguous physical/journal addresses, eliminating multi-page overflow chains for SPFresh posting lists, raw rerank vectors, sparse buckets, and multi-vector token matrices.
- **Content-defined chunking & dedup (`pool::blob`)**: Large objects stream through FastCDC (`16/64/256 KiB`), `model::io::Blake3Sink`, per-dataset exact chunk deduplication, Zstd/RAW compression, and short 64-bit handle manifests (`NBS1`/`NBS2`).
- **Online Epoch GC**: [`crates/pool/src/gc/online/`](../crates/pool/src/gc/online/mod.rs) runs non-blocking 3-phase reclamation: (1) snapshot mark into disk-backed `OnlineMarks` (`O(1)` RAM), (2) CAS micro-batch compaction under adaptive disk-usage thresholds (`< 50%` live at `< 75%` disk usage, `< 70%` at `75..85%`, `< 85%` at `>= 85%`) and token-bucket rate limits, and (3) epoch-deferred segment release once `min_active_reader_gen > G_retire`.
- **Zero-Copy COW Branching, Unified Projections, and WORM Shield**:
  - **Branching**: `O(1)` COW branches (`crates/branch` SSOT: `\x82branch/`, `\x82br/<branch_id>\0`, `\x82branch_hist/`, streaming `iter/{mod,range,overlay,history}.rs`) support `AsOfPoint::Generation`/`TimestampMs` time-travel, `BranchView::MainFast` zero-overhead `main` bypass, `O(|delta|)` diffing, 3-strategy atomic merging (`FastForward`, `SourceWins`, `FailOnConflict`), and `O(1)` COW block volume cloning.
  - **Unified Projections**: Mount S3 buckets (`S3Bucket`) and OCI image layers (`OciRepositoryTag`) into a virtual POSIX tree (`\x82proj/`, `\x82proj_inode/`, `0` bytes copied) with `O(log chunks)` `partition_point` seek, fail-closed RBAC scoping, and optional `CowBranchOverlay` write isolation.
  - **Ransomware Shield & WORM Locks**: Lock-free `<50 ns` sliding-window compression-ratio detection (`ShieldDetector`, pre-compressed extension/magic whitelisting) pairs with fail-closed `WormLockStore` (`\x82worm_lock/`, `\x82worm_pin/`, `\x82worm_rcpt/`) that blocks expiration before `retain_until_ms` and verifies BLAKE3 integrity on restore.

### Hard-Cut Binary Internal Codecs

Internal persisted records use magic-prefixed, deterministic, checksummed binary frames (no JSON on internal persistence paths):

| Magic | Owner | Record |
| --- | --- | --- |
| `RPM1` | `crates/replication/src/state/` | Replica group metadata (`ReplicaMeta`) |
| `RSM1` | `crates/replication/src/state/` | Tier 2 erasure `StripeManifest` |
| `RPD1` | `crates/replication/src/state/` | Pending segment deletion tombstones |
| `WML1` | `crates/pool/src/backup/worm/codec.rs` | WORM lock metadata record |
| `WMS1` | `crates/pool/src/backup/worm/codec.rs` | WORM snapshot manifest |
| `WMO1` | `crates/pool/src/backup/worm/codec.rs` | WORM object entry with raw 32-byte BLAKE3 digests |
| `TRB1` | `crates/pool/src/telemetry_rollup/types.rs` | `_gamja_ops` telemetry rollup bucket (`1m`/`5m`/`1h`) |
| `TRE1` | `crates/pool/src/telemetry_rollup/types.rs` | `telemetry.ring` spill envelope |
| `GJTXH1` | `crates/table/src/engine/tx_2pc.rs` | 2PC transaction idempotency request hash & state |
| `GJSCV2` | `crates/table/src/engine/vector_tiering/codec.rs` | Cold Tier 2 dense SPFresh vector segment manifest |
| `GJSCS2` | `crates/table/src/engine/hybrid/codec/sparse.rs` | Cold Tier 2 sparse BM25/SPLADE segment manifest |
| `GJBR01` | `crates/branch/src/codec.rs` | BLAKE3-sealed COW `BranchRef` catalog entry |
| `GJRAGP01`/`S01`/`I01`/`D01`/`R01` | `crates/contracts/src/auto_rag/codec/` | BLAKE3-sealed Auto-RAG policy, stats, chunk index, and DLQ records |

## 5. 2-Tier Asymmetric Replication and Zero-Knob Auto EC

Gamja separates low-latency hot durability from space-efficient cold storage via [`crates/replication`](../crates/replication/src/lib.rs), [`crates/erasure`](../crates/erasure/src/lib.rs), and [`crates/placement`](../crates/placement/src/lib.rs):

- **Tier 1 (Hot Quorum)**: Active mutations replicate across `r` failure-domain-disjoint replicas (`q = r / 2 + 1`, default `r = 3, q = 2`) with strict `AuthorityTerm` fencing, deterministic logical-ID application, and bounded `FetchLog` catch-up.
- **Tier 2 (Cold Erasure Coding — `AutoSealer`)**: Background sealing scans closed immutable `64 MiB` segments, erasure-codes them into `64 KiB` stripes via GF(2^8) SIMD kernels (`crates/erasure`), commits the BLAKE3-verified `StripeManifest` (`RSM1`) atomically to Tier 1, and reclaims redundant local copies.
- **Zero-Knob `ErasurePolicy::Auto`**: Deterministically selects Tier 1/Tier 2 policies from healthy cluster size without manual tuning (blocking silent durability downgrades):
  - `1–2` nodes: `r = 1` or `r = 2` (optional local-disk `RS(2,1)` / `RS(4,2)` when `single_node_disk_ec` is enabled with `>= 4` / `>= 6` disks).
  - `3–5` nodes: Tier 1 `r = 3`, Tier 2 `RS(2,1)`.
  - `6–9` nodes: Tier 1 `r = 3`, Tier 2 `RS(4,2)`.
  - `10–15` nodes: Tier 1 `r = 3`, Tier 2 `RS(8,2)`.
  - `16+` nodes: Tier 1 `r = 3`, Tier 2 `LRC(12,2,2)` (12 data + 2 local XOR + 2 global parity shards).
- **Hierarchical placement (`ClusterMap`)**: Selects `Zone -> Rack -> Media/Tier -> Node -> ReplicaTarget` in `O(log N)` using AnchorHash/CRUSH-tree consistent rings and bottom-up subtree pruning.
- **Bit-rot defense (`BitRotScrubber`)**: `P2` background scrubbing verifies stored shard BLAKE3 digests, emits typed `ScrubFinding` records, and reconstructs corrupted blocks from parity shards with bounded IOPS and cascading isolation brakes (`max(1, healthy / 10)`).

## 6. Protocol Gateways, Table Engine, and Hybrid Vector Search

Stateless and lease-stateful protocol gateways translate external protocols into `:7000` `GJRPC01` RPCs atop [`crates/gateway-kit`](../crates/gateway-kit/src/lib.rs) (`config/{mod,base,security,limits}.rs` SSOT and non-blocking async startup) and feature-isolated [`crates/contracts`](../crates/contracts/Cargo.toml) (`default = []`):

- **S3 (`gamja-gw-s3`, `:9000`)**, **OCI Registry (`gamja-gw-registry`, `:5000`)**, **NFSv4.0 (`gamja-gw-nfs`, `:2049`)**, and **WebDAV (`gamja-gw-webdav`, `:8081`)**: Share a unified `crates/filesystem` inode namespace, `crates/streaming` 2-slot bounded `Bytes` pools, `x-gamja-branch`/`x-gamja-as-of` COW overlays, wait-free `QuarantineSet` enforcement, FastCDC Gear layer dedup with HTTP `206` `Range` lazy-pull, and `/proj/<id>` NFS Unified Projections.
- **Raw Block CSI (`gamja-csi` + `drivers/block`)**: Linux `blk-mq` + kTLS direct-to-`:7000` striped block I/O with Redfish BMC power-loss fencing, online single-lane relocation, and `O(1)` COW block volume cloning. See [Linux Block Path](../drivers/block/README.md).
- **Table + Hybrid Vector / RAG (`gamja-gw-table`, `:8000` + `crates/table` + `crates/vector`)**:
  - DynamoDB JSON 1.0 API (`CreateTable`, `PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem`, `BatchGetItem`, `Query`, `Scan`, `TransactWriteItems` via `GJTXH1` 2PC, LSIs/GSIs, TTL reaper, CDC streams) persisted under `b"\x82tbl/"` keys with `BranchName` & `AsOfMs` time-travel.
  - **Dense ANN (`SPFresh` + `FWHT` + 1-bit -> 4-bit Cascade + `PostingListLoader` + `MicroBatchFusion`)**: Online LIRE centroid splitting/merging, deterministic FWHT rotation, 1-bit binary sign screening (`>= 64` entries) feeding 4-bit Extended RaBitQ + `FastScanBlock32`/`FastScan64` SIMD lookup-table scoring and provable error-bound early-stopping rerank. [`PostingListLoader`](../crates/vector/src/spfresh/loader.rs) unifies cached posting-list fetching across single-query and `MicroBatchFusion` (`2..=32` queries, `350 µs` window) paths.
  - **Unified Cold Tier 2 Sealer (`ColdTierSealer`)**: [`crates/table/src/engine/vector_tiering/sealer.rs`](../crates/table/src/engine/vector_tiering/sealer.rs) defines the `ColdTierSealer` Template Method shared by dense (`GJSCV2`) and sparse (`GJSCS2`) Tier 2 `LRC(12,2,2)` range-read tiering.
  - **Multi-Partition Pushdown**: `gamja-gw-table` dispatches multi-partition vector, hybrid, and multi-vector queries in parallel with `include_item=false`, merges partition-local top-K scores in `O(K)`, and selectively hydrates only the final `<= top_k` winners via `BatchGet`.
  - **Sparse BM25 / SPLADE, Payload Optimizer, Multi-Vector ColBERT (`MaxSim`), and Auto-RAG**: Unicode + CJK 2-gram `BlockMaxWandIndex`, selectivity-based Pre/Post-Filter `DocBitset` optimizer, `ExactF32`/`RaBitQ4` `MaxSim` with `RRF` fusion, and zero-hot-path-overhead S3-to-Table `AutoRagRuntime` (Mode 1 Zero-Egress BM25 or Mode 2 bounded P2 OpenAI-compatible embeddings with SSRF guards and `\x82rag_dlq/` replay).

## 7. Telemetry, React Console, and 2-Plane Autopilot (`gamja-autopilot`)

- **`_gamja_ops` (`b"\x82ops/"`) & `32 MiB` `telemetry.ring`**: Aggregates `P2` 60-second metric rollups (`TRB1`, `1m` 24h / `5m` 7d / `1h` 30d TTLs) into the data `volume::Store` (never `controller.img`), spilling non-blockingly to a fixed `<= 32 MiB` circular `telemetry.ring` (`TRE1`/`GJTRING1`) when the writer is busy.
- **`gamja-console` (`:8080`, stateless React 19 + shadcn/ui UI + OpenAPI 3.1 HTTP API)**: Serves the deterministic Vite bundle under strict CSP (`script-src 'self'; style-src 'self'`), exposing the 5-axis Admin IA (`Overview`, `Topology`, `Data`, `Automation`, `Security`) and 7-menu RBAC-scoped User Space with 4-layer guarded admin ops (60s HMAC-SHA256 confirmation + BLAKE3 audit log). Compiles without `crates/autopilot`, holds zero LLM API keys, and proxies Admin-only `/console/api/autopilot/*` routes when `GAMJA_AUTOPILOT_URL` is configured. See [Console OpenAPI 3.1 Spec](openapi/gamja-console.yaml).
- **`gamja-autopilot` (`:8082` HTTP API + `:9090` probes/metrics, optional standalone daemon)**: Sole component holding `GAMJA_AI_API_KEY` and outbound LLM egress:
  - **Plane 1 — Event-Driven Native Decision AI**: Pure-Rust, `0` steady-state overhead, `0` LLM calls; evaluates anomaly `CloudEvent`s through `IncidentCoalescer` (60s dedup) + `MaintenanceConflictGuard` -> Tier-0 preflight -> reloadable JSON `RuleSet` -> `PolicyGate` (Tier 0 read-only metadata, Tier 1 bounded autonomous remediation with post-action verify & auto-rollback, Tier 2 `Tier2EvidenceDossier` adjudication with `HourlyCircuitBreaker` and fail-closed fallback to human approval).
  - **Plane 2 — On-Demand Generative LLM Admin Pilot**: Explicit Admin operator questions (`POST /v1/autopilot/ask` or `gamja ask`) scrubbed of PII/secrets, grounded in active prescriptions, approval cards, and BLAKE3 audit state, falling back cleanly to deterministic native summaries when air-gapped.

## Further Reading

- [Codebase & DAG Boundaries](codebase.md)
- [Validation & Test Tiers](validation.md)
- [Prometheus Alert Runbooks](runbooks/alerts.md)
- [Gamja Console OpenAPI 3.1 Spec](openapi/gamja-console.yaml)
- [Linux Block Path](../drivers/block/README.md)
