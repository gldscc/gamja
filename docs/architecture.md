# Gamja Architecture

Gamja is a distributed multi-protocol storage engine written in Rust (`main` at `897e048b6`). It serves S3 object storage, DynamoDB-compatible tables with hybrid dense/sparse/multi-vector search, NFSv4.0, WebDAV, OCI Distribution v1.1.1 container registries, and Kubernetes Raw Block CSI volumes atop a single transactional copy-on-write (COW) storage format (`volume::Store`).

The runtime is split into **11 independent MSA binaries** (`10` core binaries plus the optional `gamja-autopilot` AI Ops daemon) across two network zones, isolating control-plane consensus (`:7443`) from multiplexed binary data-plane I/O (`:7000`), stateless protocol gateways, and outbound LLM egress.

## 1. 11-Binary MSA Topology and Network Zones

```text
Zone 1 (gamja-public)
  :443  HTTPS Ingress ──► gamja-gw-s3       (:9000)  S3 SigV4 / Objects / Multipart
                      ──► gamja-gw-table    (:8000)  DynamoDB JSON 1.0 + Vector / Hybrid RAG
                      ──► gamja-gw-registry (:5000)  OCI Distribution v1.1.1
                      ──► gamja-gw-webdav   (:8081)  WebDAV (/dav/SHARE/, shares NFS filesystems)
                      ──► gamja-console     (:8080)  React 19 + shadcn/ui UI, strict CSP, optional proxy -> :8082
  :2049 TCP (CIDR)    ──► gamja-gw-nfs      (:2049)  Stateful-lease NFSv4.0

Zone 2 (gamja-internal — never publicly exposed)
  :7443 HTTPS mTLS    ──► gamja-controller  Raft quorum HA, ECDSA P-256 CA, liveness, audit
  :7000 GJRPC01 mTLS  ──► gamja-agent       Storage owner, Micro-Stores, Tier 1/2 replication, GC
  :8082 HTTP (opt-in) ──► gamja-autopilot   2-plane AI Ops: Plane 1 Native Decision AI + Plane 2 LLM Pilot (sole LLM egress)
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
- **Zero-Copy COW Data Branching & Time-Travel**: [`crates/contracts/src/branch.rs`](../crates/contracts/src/branch.rs) (`BranchId`, `BranchScope`, `AsOfPoint`, `BranchRef`, `BranchDiffEntry`, `MergeStrategy`, `MergeReport`, `BranchPort`) and [`crates/pool/src/branch/`](../crates/pool/src/branch/mod.rs) create `O(1)` COW branches (`\x82branch/` catalog in `< 1 ms` with `0` bytes of data copied) backed by isolated `\x82br/<branch_id>\0` overlays + tombstones, `\x82branch_hist/` historical pre-images (`AsOfPoint::Generation` / `TimestampMs` time-travel), and `BranchView::MainFast` (`0 ns` live `main` fast-path bypass). [`crates/pool/src/roots/mod.rs`](../crates/pool/src/roots/mod.rs) and [`crates/pool/src/gc/`](../crates/pool/src/gc/trace.rs) pin active branch base generations (`\x82branch_pin/`) and retain live receipts via `visit_branch_live_receipts`. [`crates/pool/src/branch/diff_merge.rs`](../crates/pool/src/branch/diff_merge.rs) provides `O(|delta|)` key diffing and 3-strategy atomic merging (`FastForward`, `SourceWins`, `FailOnConflict`), while [`crates/pool/src/block/branch.rs`](../crates/pool/src/block/branch.rs) provides `O(1)` COW block volume cloning (`BlockBranchVolume`).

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

- **S3 (`gamja-gw-s3`, `:9000`)**, **OCI Registry (`gamja-gw-registry`, `:5000`)**, **NFSv4.0 (`gamja-gw-nfs`, `:2049`)**, and **WebDAV (`gamja-gw-webdav`, `:8081`)**: S3 buckets and NFS/WebDAV shares backed by the same dataset share one `crates/filesystem` inode namespace; cross-protocol metadata uses conditional versioning and `crates/streaming` 2-slot bounded `Bytes` pools. `gamja-gw-s3` (`apps/gw-s3/src/branch.rs` + `crates/objects/src/branch.rs`) additionally routes `x-gamja-branch` and `x-gamja-as-of` headers onto isolated COW object overlays and historical snapshots.
- **Raw Block CSI (`gamja-csi` + `drivers/block`)**: Linux `blk-mq` + kTLS direct-to-`:7000` striped block I/O with Redfish BMC power-loss fencing, online single-lane relocation, and `O(1)` COW block volume cloning (`crates/pool/src/block/branch.rs`). See [Distributed Block & CSI](design/distributed-block-csi.md).
- **Table + Hybrid Vector / RAG (`gamja-gw-table`, `:8000` + `crates/table` + `crates/vector`)**:
  - DynamoDB JSON 1.0 API (`CreateTable`, `PutItem`, `GetItem`, `UpdateItem`, `DeleteItem`, `BatchWriteItem`, `BatchGetItem`, `Query`, `Scan`, `TransactWriteItems` via 2PC `tx_2pc.rs`, LSIs/GSIs, TTL reaper, CDC streams) persisted under `b"\x82tbl/"` keys, with per-request `BranchName` & `AsOfMs` branching and time-travel across items and vector queries (`apps/gw-table/src/branch.rs`, `crates/table/src/engine/branch.rs`).
  - **Dense ANN (`SPFresh` + `FWHT` + 1-bit -> 4-bit Cascade + `MicroBatchFusion`)**: Online LIRE centroid splitting/merging (`crates/vector/src/spfresh/`), deterministic Fast Walsh-Hadamard Transform rotation (`fwht.rs`), 1-bit binary sign screening (`stage1_screen_list` via `simd::hamming_binary`, bypassing lists `< 64` entries) feeding 4-bit Extended RaBitQ (`rabitq4.rs`) + `FastScanBlock32`/`FastScan64` SIMD lookup-table scoring (`simd/batch.rs`, `neon::fastscan32_lut_blocks_batch4_neon` / `AVX2` / `AVX-512`) and provable error-bound early-stopping rerank (`rerank_with_early_stopping`, skipping raw vector fetches once `d_lower > tau`). Under concurrent load, [`crates/vector/src/spfresh/microbatch.rs`](../crates/vector/src/spfresh/microbatch.rs) coalesces `2..=32` queries within a `350 us` window (`MicroBatchFusion`, GEMV -> GEMM across shared `AlignedBlock32` posting lists) while bypassing single-query calls with `0 us` wait. Posting lists and raw rerank vectors live in 1-hop `b"\x82ext/vec/"` and `b"\x82ext/vraw/"` extents with Cold Tier 2 `LRC(12,2,2)` range-read tiering (`vector_tiering/`).
  - **Multi-Partition Agent-Side Pushdown (`gamja-gw-table` -> `GJRPC01`)**: [`apps/gw-table/src/vector_pushdown.rs`](../apps/gw-table/src/vector_pushdown.rs) dispatches multi-partition vector, hybrid, and multi-vector queries in parallel via `std::thread::scope` (`scatter_gather_partitions`) with `include_item=false`, merges partition-local top-K scores in `O(K)`, and selectively hydrates only the final `<= top_k` winners via partition-routed `BatchGet` (`hydrate_missing_items`).
  - **Sparse BM25 / SPLADE (`BlockMaxWandIndex`)**: Unicode + CJK 2-gram tokenizer (`tokenizer.rs`), 128-doc posting blocks with `Block-Max WAND` pruning (`wand/`), stored in `b"\x82ext/svec/"` extents with Cold Tier 2 `LRC(12,2,2)` range-read tiering (`sparse_tiering.rs`).
  - **Payload Pre/Post-Filter Optimizer**: Inverted `Keyword`, `Numeric`, `Bool`, and `TagSet` indexes (`payload/`) using `DocBitset` dense bitsets and selectivity-based cost optimization to switch dynamically between Pre-Filter and Post-Filter execution.
  - **Multi-Vector ColBERT (`MaxSim`) & Hybrid Fusion**: `ExactF32` and `RaBitQ4`-compressed token matrices (`multivec/`, `b"\x82ext/mv/"`) with late-interaction `MaxSim` scoring and `RRF` / weighted linear score fusion (`sparse/mod.rs`).

## 7. Telemetry, React Console, and 2-Plane Autopilot (`gamja-autopilot`)

- **`_gamja_ops` (`b"\x82ops/"`) & `32 MiB` `telemetry.ring`**: [`crates/pool/src/telemetry_rollup.rs`](../crates/pool/src/telemetry_rollup.rs) aggregates `P2` 60-second metric rollups (`1m` 24h, `5m` 7d, `1h` 30d TTLs) into the data `volume::Store` (never `controller.img`). When the Store writer is busy, [`crates/pool/src/telemetry_ring.rs`](../crates/pool/src/telemetry_ring.rs) spills non-blockingly to a fixed `<= 32 MiB` circular `telemetry.ring` (`GJTRING1`) and drains back on the next cycle.
- **`gamja-console` (`:8080`, stateless React 19 + shadcn/ui UI + optional proxy)**: Serves the deterministic Vite bundle (`crates/dashboard/ui/dist/` built from [`crates/dashboard/web/`](../crates/dashboard/web/package.json) using React 19, TypeScript, Tailwind CSS v4, and shadcn/ui Radix primitives) under a strict CSP (`default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; font-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'`). It exposes a **5-axis Admin IA** (`Overview`, `Topology`, `Data` including COW Branch & Merge management via `AdminBranchPanel`, `Automation`, `Security` — including live OIDC/SAML 2.0/SCIM 2.0 configuration, 3-band telemetry, and 4-layer guarded admin ops with 60s HMAC-SHA256 confirmation + controller BLAKE3 audit logging) and a **7-menu RBAC-scoped User Space** (`Buckets` and `Tables & Vector` with `BranchTimeTravelBar` time-travel/branching controls, `File shares`, `Registry`, `Block volumes`, `Webhooks & CDC`, `Credentials`), backed by `/v1/ctrl/ops/branches/*` controller ops and `/console/api/{admin,user}/branches*` Console APIs plus `gamja branch {create,list,diff,merge,delete}` CLI commands. `gamja-console` compiles without `crates/autopilot`, holds zero LLM API keys, and opens zero external LLM egress; when `GAMJA_AUTOPILOT_URL` is configured, it proxies Admin-RBAC-gated `/console/api/autopilot/*` requests to `gamja-autopilot` and renders the floating Admin-only `Pilot` drawer (`0` DOM nodes in User Space or non-Admin sessions).
- **`gamja-autopilot` (`:8082` HTTP API + `:9090` probes/metrics, optional standalone daemon)**: [`apps/autopilot`](../apps/autopilot/src/lib.rs) hosts [`crates/autopilot`](../crates/autopilot/src/lib.rs) and is the sole component holding `GAMJA_AI_API_KEY` and outbound LLM network egress. It strictly separates autonomous decisions from generative operator assistance across **two planes**:
  - **Plane 1 — Event-Driven Native Decision AI (`crates/autopilot/src/decision/`)**: Pure-Rust with `0` steady-state overhead and `0` LLM calls (works completely offline without `GAMJA_AI_API_KEY` or internet egress). Triggered only by cluster anomaly events (`Warning`/`Critical` `CloudEvent`s polled by [`apps/autopilot/src/subscriber.rs`](../apps/autopilot/src/subscriber.rs) from controller `/v1/ctrl/events/outbox` or posted to `/v1/autopilot/tickets`) or on-demand via `POST /v1/autopilot/decide`. Each event flows through `IncidentCoalescer` (60s dedup window) + `MaintenanceConflictGuard` -> Tier-0 preflight `EvidencePlaybook` -> deterministic `ClusterFeatureVector` extraction + hot-reloadable JSON `RuleSet` -> `DecisionPrescription` (`GET /v1/autopilot/prescriptions`), enforced by `PolicyGate` (`crates/autopilot/src/policy/mod.rs`):
    - **Tier 0**: Read-only cluster/node/placement/scrub/log metadata (`ToolRegistry::tier0_only_definitions()`; user data-body reads are forbidden at the Rust type/policy boundary).
    - **Tier 1**: Bounded autonomous remediation (`AdjustScrubIops` `100..=50_000`, `SetRebalanceThrottle` `10..=1_000 MB/s`, standby promotion, resolved-alert ack) followed by post-action verification (`ClusterBackend::verify_tier1` / `verify_post_action_snapshot`) and automatic compensatory rollback (`VerificationOutcome::RolledBack`) on regression.
    - **Tier 2**: High-impact cluster mutations (`DecommissionNode`, `ForceFailover`, `DeleteBucketOrVolume`, `ChangeErasurePolicy`, `DrainRack`, `UpgradeCommit`) gated behind `HumanApprovalCard` issuance and recorded in the BLAKE3 hash-chained `AuditLog`.
  - **Plane 2 — On-Demand Generative LLM Admin Pilot (`AutopilotEngine::ask_operator` / `POST /v1/autopilot/ask`)**: Triggered strictly by explicit Admin operator questions in the floating Admin-only `Pilot` drawer or `gamja ask` (never from background telemetry or the Event Bus subscriber). After deterministic PII/secret scrubbing (`scrubber.rs`), it grounds the LLM with active `DecisionPrescription`s, pending `HumanApprovalCard`s, and BLAKE3 audit context using Tier-0 read-only tools, explains prescriptions, and relays conversational Tier-2 approvals/rejections (`confirm <target_id>` / `승인 <target_id>`, `reject <target_id>` / `거절 <target_id>` within a 60s window). When `GAMJA_AI_API_KEY` is unset, it falls back cleanly to deterministic native prescription summaries (`native-decision-fallback`).

## Further Reading

- [Codebase & DAG Boundaries](codebase.md)
- [Chunk Index & GC](chunk-index.md)
- [Roadmap](roadmap.md)
- [Validation & Test Tiers](validation.md)
- [Design Docs](design/shared-resource-isolation.md)
