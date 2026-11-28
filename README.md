# Gamja

Gamja is a 6-in-1 distributed storage system written in Rust. A single storage engine backs six wire protocols and data models: S3-compatible object storage, Kubernetes CSI raw block storage, NFSv4.0, WebDAV, an OCI container registry, and a DynamoDB-compatible table and hybrid vector search engine.

Every persistent record lives inside Gamja's own Copy-on-Write (COW) B+Tree page store (`crates/volume`) and typed KV layer (`crates/kv`). There are no external metadata databases, external consensus daemons, or external message brokers.

## Architecture

Gamja separates the cluster into a quorum Control Plane (`:7443`), a per-disk Data Plane (`:7000`), stateless protocol gateways (`:443` via TLS edge proxy, `:2049` for NFSv4.0, `:8000` for Table/Vector, `:8080` for Console), and an optional isolated AI Ops service (`gamja-autopilot` on `:8082`).

```text
  External Clients (HTTPS / S3 / OCI / WebDAV / DynamoDB+Vector / NFSv4 / K8s Pods)
         |
         +--> [ Edge TLS Proxy :443 ] ---> stateless gateways (Zone 1: gamja-public)
         |       |- gamja-gw-s3       :9000   (SigV4, multipart, range)
         |       |- gamja-gw-registry :5000   (OCI Distribution v1.1.1)
         |       |- gamja-gw-webdav   :8081   (/dav/*, persistent locks)
         |       |- gamja-gw-table    :8000   (DynamoDB JSON + /v1/vector/{hybrid,multivec})
         |       `- gamja-console     :8080   (React 19 + shadcn/ui Web UI, OIDC/SAML/SCIM/STS, strict CSP, optional proxy -> :8082)
         |
         +--> [ gamja-gw-nfs :2049 ]          (NFSv4.0 TCP, peer-CIDR allowlisted)
         |
  =======+==================================== Zone 2: gamja-internal (mTLS ONLY) =======
         |
         +--> Control Plane (:7443 mTLS)
         |       [ gamja-controller ] (1-node or 3-node Raft quorum, r=3/q=2)
         |         |- LivenessLeaseTable (leader RAM, 0 Raft commits on steady heartbeats)
         |         |- k=32 deterministic reporting/broadcast tree
         |         |- Built-in ECDSA P-256 CA (SPIFFE URI SANs, one-time gjt1 join tokens)
         |         |- ClusterFeatureGate (staged rolling upgrades)
         |         `- Transactional Outbox (CloudEvents 1.0 + BLAKE3 audit hash chain)
         |
         +--> Optional 2-Plane AI Ops Service (:8082 HTTP API, outbound LLM egress isolated here)
         |       [ gamja-autopilot ]  (Plane 1: pure-Rust Native Decision AI; Plane 2: on-demand LLM Pilot, GAMJA_AI_API_KEY)
         |
         +--> Data Plane (:7000 GJRPC01: QUIC TLS 1.3 + TCP mTLS fallback)
                 [ gamja-agent ] (per-disk Micro-Store owners, P0/P1/P2 QoS + CreditGate)
                 [ gamja-csi ]   (K8s CSI Controller + Node -> /dev/gamja-block-control kTLS)
                 [ gamja ]       (operator CLI: status, drain, gc, branch, mount, rag, shield, table vector, hook, ask)
                 :9090           (internal lock-free /livez, /readyz, /metrics on all 10 daemons)
```

If all controllers become unreachable (`control_outage`), cluster topology changes and new join tokens fail closed with `503`, while active S3, NFS, Registry, WebDAV, Table, and Block I/O continue uninterrupted over `:7000` using cached epoch topology.

## 11 Binaries (10 Core + Optional `gamja-autopilot`)

| Binary | Role | Ports |
| --- | --- | --- |
| `gamja-controller` | Raft quorum control plane, built-in CA, discovery, audit log, outbox | `:7443` mTLS, `:9090` |
| `gamja-agent` | Physical-disk storage owner, replication, erasure coding, online GC | `:7000` `GJRPC01`, `:9090` |
| `gamja-gw-s3` | Stateless S3 gateway (SigV4, range, multipart, checksums) | `:9000` HTTP, `:9090` |
| `gamja-gw-nfs` | NFSv4.0 TCP gateway sharing filesystem state with S3/WebDAV | `:2049` TCP, `:9090` |
| `gamja-gw-registry` | OCI Distribution v1.1.1 gateway (pull, push, mount, referrers) | `:5000` HTTP, `:9090` |
| `gamja-gw-webdav` | WebDAV (`/dav/*`) gateway with persistent locks and OIDC/session auth | `:8081` HTTP, `:9090` |
| `gamja-gw-table` | DynamoDB-compatible Table and Hybrid Vector/RAG HTTP gateway | `:8000` HTTP, `:9090` |
| `gamja-console` | Stateless React 19 + shadcn/ui web console (`crates/dashboard/web/`), strict CSP, 5-axis Admin + 7-menu RBAC User Space, OIDC/SAML/SCIM/STS, optional proxy (`GAMJA_AUTOPILOT_URL`) | `:8080` HTTP, `:9090` |
| `gamja-autopilot` | Optional 2-plane AI Ops service (Plane 1 pure-Rust Native Decision AI + Plane 2 on-demand LLM Admin Pilot); sole component holding `GAMJA_AI_API_KEY` and external LLM egress | `:8082` HTTP, `:9090` |
| `gamja-csi` | Kubernetes Block CSI Controller and Node (`drivers/block` kernel driver) | Unix socket, `:9090` |
| `gamja` | Operator CLI (`status`, `node`, `branch`, `mount`, `rag`, `shield`, `table`, `hook`, `ask`, `storage`) | Client only |

## Engineering Choices and Trade-offs

- **Zero external databases**: Metadata, chunk indexes, directory trees, multipart uploads, table items, vector postings, COW branch overlays, and Raft state all run on Gamja's COW `volume::Store` and typed `kv` layer. Trade-off: operational simplicity and deterministic fsync ordering in exchange for maintaining our own B+Tree, space allocator, and online GC.
- **Memory safety with isolated unsafe leaves**: All non-SIMD/non-syscall crates enforce `#![forbid(unsafe_code)]`. `unsafe` is confined to architecture-gated SIMD kernels (`crates/erasure/src/simd`, `crates/vector/src/simd`) and Linux `O_DIRECT` + `io_uring` wrappers (`crates/volume/src/device/direct_io`). Pre-test production `.unwrap()` and `.expect()` calls are zero across workspace crates and apps.
- **Write-Back Delta Overlay (`OverlayWal`, RPO=0) + KV/Batch I/O hotpaths**: `crates/volume` stages ordered page updates through `OverlayWal` with a coalescing `GroupCommitter` pipeline (merging concurrent writer epochs into one contiguous WAL frame and single `sync_data`), `MemoizedPage` (`OnceLock` 1-shot validation) + `BranchDirectory` fixed-offset branch binary search, `PrefixFilter` split-block Bloom/LCP negative-lookup pruning, and coalesced/batched `io_uring` `read_physical_ranges_batch`; `crates/pool` shards independent physical disks into parallel Micro-Store owners (`crates/pool/src/microstore.rs`). Trade-off: slightly higher recovery replay code complexity to avoid a single global writer lock across disks.
- **Zero-Copy Data Branching & Time-Travel (`crates/contracts/src/branch.rs`, `crates/pool/src/branch/`)**: Instant `O(1)` copy-on-write branching (`\x82branch/` catalog, `< 1 ms` / `0 bytes` data copied) and `as_of` point-in-time reads (`AsOfPoint::Generation` / `TimestampMs`) across S3 (`x-gamja-branch` & `x-gamja-as-of` in `apps/gw-s3`), Table/Vector (`BranchName` & `AsOfMs` in `apps/gw-table`), and Block volumes (`crates/pool/src/block/branch.rs` COW cloning). Writes isolate in `\x82br/<branch_id>\0` overlays with tombstones, live `main` bypasses via `BranchView::MainFast` (`0 ns` overhead), `visit_branch_live_receipts` + `\x82branch_pin/` protect active branch roots from Online Epoch GC, and `O(|delta|)` diff & 3-strategy atomic merge (`FastForward`, `SourceWins`, `FailOnConflict`) reconcile branches across `gamja-controller`, `gamja-console` Admin/User APIs + React UI, and `gamja branch {create,list,diff,merge,delete}`.
- **Cross-Protocol Zero-Copy Unified View (`crates/contracts/src/unified_view/`, `crates/pool/src/projection/`)**: `ProjectionStore` mounts S3 buckets (`ProjectionSource::S3Bucket`) and OCI image layers (`ProjectionSource::OciRepositoryTag`) into a virtual POSIX hierarchy (`\x82proj/` & `\x82proj_inode/`, `copied_bytes == 0`) with `O(log chunks)` `partition_point` seek over shared FastCDC/BLAKE3 chunk spans, fail-closed `ProjectionRbacScope` enforcement, online GC pin protection (`visit_projection_live_receipts`), and `ProjectionMode::CowBranchOverlay` isolating NFS/POSIX writes to `\x82br/<branch_id>/` branch overlays while keeping S3/OCI sources immutable. `ProjectedFilesAdapter` (`crates/filesystem`) serves `/proj/<id>` over NFSv4.0 (`apps/gw-nfs`), while `crates/registry` + `apps/gw-registry` pair FastCDC v2020 Gear deduplication for large AI model layers with HTTP `Range` Lazy-Pull (`206 Partial Content`, `Accept-Ranges: bytes`, `416` validation) and zero-copy OCI projection extraction, wired through `gamja-controller`, `gamja-console` Admin/User APIs + React one-click Mount UI, and `gamja mount {create,list,delete}`.
- **Hot quorum to cold `LRC(12,2,2)` auto erasure coding**: `ErasurePolicy::Auto` writes latency-sensitive active data to quorum replicas and seals cold 64 MiB segments into `LRC(12,2,2)` (or `RS` on smaller clusters) with `FastCDC` (`16/64/256 KiB`) chunking and Zstd compression (raw fallback on incompressible chunks).
- **O(log N) hierarchical placement**: `crates/placement` compiles cluster topology into a `ClusterMap` / `HierarchicalTree` per epoch, routing shards across zones, racks, media classes, and nodes in `~95-142 ns` at `N = 10,000` nodes with zero hot-path heap allocations.
- **Hybrid vector and table search in one atomic write**: `crates/table` and `crates/vector` index dense (`SPFresh` + `FWHT` + `RaBitQ` 1-bit -> 4-bit multi-stage cascade with `FastScan32`/`FastScan64` and error-bound early-stopping rerank, plus `MicroBatchFusion` GEMV -> GEMM query coalescing with `0 us` single-query bypass), sparse (`BM25` / `SPLADE` `Block-Max WAND`), ColBERT multi-vector (`MaxSim` ExactF32 / RaBitQ4), and payload bitmaps (`PayloadPreFilterExact` vs `PostFilterIvfBitmap`) under the same item commit. `gamja-gw-table` executes parallel `std::thread::scope` multi-partition pushdown with `include_item=false`, stateless global `O(K)` merge, and selective `top_k` `BatchGet` hydration, accelerated by `SpfreshIndexGeneration` (`AtomicU64` epoch checks), lock-free `VecDeltaTracker` `0 ns` empty-delta skip, and dense `Vec<u32>` `RecordToDocMap`. Trade-off: quantized ANN (`RaBitQ4`) trades a small recall margin on non-synthetic distributions for 4-bit memory compression and SIMD lookup tables, offset by oversampling, provable error-bound early stopping, and raw vector reranking.
- **Storage-Native Auto-RAG (`crates/contracts/src/auto_rag.rs`, `crates/table/src/auto_rag/`)**: Policy-driven S3-to-Table automatic indexing (`AutoRagPolicy`, `AutoRagStats`, `DocChunkIndexRecord`, `AutoRagDlqEntry`). `apps/gw-s3` (`S3OutboxEmitter`) emits bounded non-blocking `CloudEvent`s with `0 ms` S3 `PutObject`/`DeleteObject` hot-path overhead to `apps/agent` (`AutoRagRuntime` + `gamja-tbl-rag` P2 worker). Pure-Rust streaming UTF-8/Markdown/JSON/Code/CJK chunking and incremental FastCDC/BLAKE3 chunk diffing (`skipped_unchanged_chunks`) feed Mode 1 Zero-Egress local BM25 CJK 2-gram + Payload indexing (`$0` external API cost) or Mode 2 bounded P2 OpenAI-compatible `/v1/embeddings` dense+sparse hybrid indexing (`HttpChunkEmbedder` + `EmbedEndpointConfig` with zeroized bearer key, `[REDACTED]` `Debug`, and SSRF guard rejecting metadata/private IPs unless explicit `allow_local_loopback`), backed by `\x82rag_dlq/` DLQ replay, atomic `DeleteObject` chunk cleanup, Controller CRUD, Console Admin/User ACLs (`403` cross-tenant isolation), React Console `AutoRagPanel` (`BucketsView` + `DataView`), and `gamja rag` CLI.
- **Zero-ms Ransomware Entropy Kill-Switch & Fail-Closed WORM Snapshots (`crates/contracts/src/security_shield.rs`, `crates/pool/src/shield/`, `crates/pool/src/backup/`)**: Lock-free `<50 ns` zero-alloc sliding-window `ShieldDetector` consumes `(raw_bytes, compressed_bytes)` already computed by FastCDC/Zstd with a pre-compressed format whitelist (`.jpg`, `.png`, `.mp4`, `.gz`, `.zst`, `.zip`, `.parquet`, `.safetensors`, and magic-byte signatures -> `0%` false positives) without extra payload scans. Sustained incompressible write bursts emit `RansomwareAlertPayload` (`RANSOMWARE_SUSPECTED_EVENT_TYPE` = `io.gamja.security.ransomware_suspected`), triggering Plane 1 Decision AI's `builtin-ransomware-kill-switch` rule (`crates/autopilot`, `apps/autopilot`) to fire Tier-1 `SealWormSnapshot` + `QuarantinePrincipal` and emit a Tier-2 one-click `RestoreWormSnapshot` `HumanApprovalCard`. `WormLockStore` (`crates/pool/src/backup/worm.rs`) pins pre-infection generations (`\x82worm_lock/`, `\x82worm_pin/`, `\x82worm_rcpt/`), blocks `delete_or_expire_worm_lock` fail-closed before `retain_until_ms`, protects pinned roots in `visit_live_receipts` and `gc::online`, and provides lossless BLAKE3-verified restoration. `QuarantineSet` (`ArcSwap` in `crates/auth/src/quarantine.rs`), `apps/controller`, `apps/console` (`/console/api/admin/shield/*` + `ShieldSection.tsx` in `SecurityView`), `apps/gw-s3`/`apps/gw-nfs`/`apps/agent`, and `gamja shield` enforce instant `403` / `NFS4ERR_PERM` principal containment.
- **Built-in telemetry, hooks, React Console, and 2-plane AI Autopilot**: Agents sample metrics into a `32 MiB` bounded `telemetry.ring` and `_gamja_ops` (`b"\x82ops/"`) inside the data store. Controllers emit CloudEvents 1.0 via a Transactional Outbox to HMAC-SHA256 webhooks and native presets (Slack, Discord, Teams, PagerDuty, Opsgenie). `gamja-console` (`:8080`) embeds a React 19 + TypeScript + Vite + Tailwind CSS v4 + shadcn/ui console (`crates/dashboard/web/`) under strict CSP (`script-src 'self'; style-src 'self'`), split into a 5-axis Admin IA (`Overview`, `Topology`, `Data`, `Automation`, `Security`) and a 7-menu RBAC-scoped User Space (`Buckets`, `Tables & Vector`, `File shares`, `Registry`, `Block volumes`, `Webhooks & CDC`, `Credentials`). `crates/autopilot` runs inside the optional standalone `gamja-autopilot` daemon (`:8082`, proxied by `gamja-console` via `GAMJA_AUTOPILOT_URL`) with strict **2-Plane Separation**:
  - **Plane 1 (Event-Driven Native Decision AI)**: Pure-Rust with zero steady-state overhead and zero external API keys or internet egress. Triggered only by `Warning`/`Critical` CloudEvents or `POST /v1/autopilot/decide`, running `IncidentCoalescer` + `MaintenanceConflictGuard` -> deterministic `ClusterFeatureVector` + hot-reloadable JSON `RuleSet` -> `DecisionPrescription`, with bounded Tier-1 auto-remediation (`AdjustScrubIops`, `SetRebalanceThrottle`, `PromoteHealthyStandby`, `SealWormSnapshot`, `QuarantinePrincipal`) + post-action verification & automatic rollback, and Tier-2 `HumanApprovalCard` generation (`ForceFailover`, `DrainRack`, `DecommissionNode`, `ChangeErasurePolicy`, `RestoreWormSnapshot`). For Tier-2 cards, **Decision AI** assembles a scrubbed BLAKE3-hashed `Tier2EvidenceDossier` and evaluates `Tier2ApprovalMode` (`auto_approve` default via OpenRouter structured JSON adjudication + `HourlyCircuitBreaker` cap with fail-closed `PendingApproval` fallback when air-gapped, low-confidence, JSON-invalid, or tripped, plus `advisory` and `manual_only`), recording `decision-ai:openrouter:<model>` in the BLAKE3 audit hash chain and persisting real Controller/Agent `AdminOpKind` executions (`AdjustScrubIops`, `SetRebalanceThrottle`, `PromoteTerm`, `DrainRack`).
  - **Plane 2 (On-Demand Generative LLM Admin Pilot)**: Triggered strictly by Admin operator questions in the floating Admin-only `Pilot` drawer or `gamja ask`, explaining native `DecisionPrescription`s after deterministic secret/PII scrubbing and relaying conversational approvals (`confirm <target_id>`), gracefully falling back to native prescription summaries when `GAMJA_AI_API_KEY` is unset.

## 5-Minute Quickstart

### 1. Local Docker Compose Stack

Build images from the repository root, initialize storage and controller PKI once, and start the default 2-Zone stack (`gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-s3`, `gamja-proxy`):

```sh
mise install
mise run build docker

cd deploy/docker
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password

docker compose --env-file .env --profile init run --rm init-storage
docker compose --env-file .env --profile init run --rm init-controller
docker compose --env-file .env up -d gamja-controller
```

Issue one-time join tokens for each service (`agent`, `console`, `gateway-s3`), add them to `.env` as `GAMJA_AGENT_JOIN_TOKEN`, `GAMJA_CONSOLE_JOIN_TOKEN`, and `GAMJA_GW_S3_JOIN_TOKEN`, and bring up the stack:

```sh
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki agent gamja-agent-1 900 1
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki console gamja-console-1 900 1
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki gateway-s3 gamja-gw-s3-1 900 1

docker compose --env-file .env up -d
```

Export the local Caddy CA certificate and open the console or add `--profile table` / `--profile nfs` / `--profile registry` / `--profile webdav`. To enable the optional AI Ops service, layer `deploy/docker/compose.autopilot.yaml` (`-f compose.yaml -f compose.autopilot.yaml`). See [deploy/docker/README.md](deploy/docker/README.md) for the full operational walkthrough, single-node direct mode (`compose.direct.yaml`), and 3-node HA lab (`compose.ha.yaml`).

### 2. Kubernetes Helm Charts

Install the controller chart (`deploy/controller/`) and the data-plane MSA chart (`deploy/helm/`, where `autopilot.enabled` defaults to `false`):

```sh
helm upgrade --install gamja-ctrl ./deploy/controller -n gamja-control --create-namespace --set replicas=3
helm upgrade --install gamja ./deploy/helm -n storage --create-namespace -f deploy/helm/profiles/filesystem.yaml
```

See [deploy/controller/README.md](deploy/controller/README.md), [deploy/helm/README.md](deploy/helm/README.md), and [deploy/observability/README.md](deploy/observability/README.md) for Block PVC setup, `gamja-csi`, Prometheus alerts, and Grafana dashboards.

### 3. Operator CLI and Hybrid Vector RAG

```sh
cargo build -p gamja

# Cluster diagnostics and support bundle
gamja preflight
gamja doctor
gamja diag --out /tmp/gamja-diag.tar.zst

# Zero-copy COW branching & time-travel
gamja branch create exp/rag-v2 --scope table:rag_docs --as-of latest
gamja branch diff --source exp/rag-v2 --target main
gamja branch merge --source exp/rag-v2 --target main --strategy fail-on-conflict

# Cross-protocol zero-copy unified view (S3 / OCI -> NFSv4 POSIX mount)
gamja mount create --id ml-view --source s3://ml-data/parquet --export /s3/ml-data --mode cow --branch exp/ml-view
gamja mount list
gamja mount delete ml-view

# Vector + hybrid search & Storage-Native Auto-RAG
gamja rag create --id docs-bm25 --bucket knowledge-base --table rag_chunks
gamja rag status docs-bm25
gamja table vector create rag_docs --dense dense_idx:emb:128:cosine:rabitq4 --sparse bm25_idx:body:bm25
gamja table vector hybrid rag_docs --dense-index dense_idx --dense-vector 0.9,0.1,... --sparse-index bm25_idx --text "Rust NVMe" --explain

# Zero-ms Ransomware Entropy Kill-Switch & WORM retention locks
gamja shield status
gamja shield worm-list
gamja shield worm-restore <lock_id>

# Webhooks and standalone AI Autopilot (`--autopilot-url` or proxied via `--console`)
gamja hook add --id ops-slack --name "Ops Slack" --preset slack --url https://hooks.slack.com/services/... --secret my-hmac-secret
gamja ask "Why is node-2 reporting slow writes?" --autopilot-url http://127.0.0.1:8082
gamja ask "Why is node-2 reporting slow writes?" --console https://localhost
```

For HTTP/JSON (`:8000`), Python (`LangChain` / `LlamaIndex`), and TypeScript RAG clients, see [examples/rag/README.md](examples/rag/README.md).

## Observed Validation and Benchmarks

Measurements below were observed on `main` (`fbde16185`, with Console web gates updated on `c86d65cfb`):

- **CI (`CI (Linux ARM64 on m1pro-ci)`, Run `46063414668` on `main` `c86d65cfb`, 5m 20s; prior baseline Run `46020319865` on `fbde16185`, 4m 25s)**:
  - `cargo fmt --all --check`, 11-binary Cargo DAG check (`.config/checks/dag.sh`), `cargo clippy --locked --workspace --all-targets -- -D warnings`, `nextest --profile fast` (`GAMJA_TEST_FAST_SYNC=1`), `nextest --profile durability` (`GAMJA_TEST_FAST_SYNC=0`, real OS sync on ext4), and `deploy.py` manifest validation all passed on `main` (`c86d65cfb`, Run `46063414668`; `fbde16185` Run `46020319865` recorded `669` fast tests and `136` durability tests).
  - `crates/dashboard/web`: `tsc --noEmit`, Vitest (`5` test files, `26` tests passed), deterministic `vite build` (`crates/dashboard/ui/dist/`), and headless Chromium verification under Gamja's strict CSP (`0` CSP violations, `0` inline `<style>` tags) passed on `c86d65cfb`.
- **macOS ARM64 local gates (`fbde16185`)**:
  - `nextest --profile fast`: **668 passed** (6 slow, 10 skipped).
  - `nextest --profile durability`: **136 passed** (4 slow, 196 skipped).
  - `dev/chaos/run_chaos.sh --quick --require-target`: **6/6 chaos scenarios passed** (`leader_kill`, `network_partition_minority`, `gray_failure_nvme_slow`, `bit_rot_corrupt_shard`, `disk_full_quota_pressure`, `rolling_upgrade_under_load`).
- **Release microbenchmarks, `--vector-bench`, and `--kv-bench` (`seed=1`, `queries=100`, `aarch64` release)**:
  - `FastScan32` SIMD kernel: `64.8 ns/block` (`dim=128`), `289.4 ns/block` (`dim=384`); `Placement` (`N=10,000` nodes): `~95-142 ns` single-target lookup.
  - Dense `SPFresh + RaBitQ4 + FastScan32` (`dim=128`, `2,048` seeded docs): Recall@10 `1.0`, p50 `110.1 us -> 46.0 us`, p99 `304.0 us -> 179.9 us`, `7,890 -> 17,195 QPS` (PR #38 RaBitQ 1-bit -> 4-bit cascade + early-stop rerank: `22,830.4 QPS`, `p99=49.8 us`, `87.56%` Stage-1 pruned (`102,400 -> 12,743`), `7.08%` rerank early-stopped (`283`), Recall@10 `1.0`).
  - Micro-Batched Query Fusion (`MicroBatchFusion`, 32 threads / 3,200 queries): Recall@10 `1.0`, `106` fused batches (`3,139` fused queries, avg `29.61` queries/batch across shared `AlignedBlock32` posting lists) + `0 us` single-query bypass (`bypassed_count=100`, `22,874.8 QPS`).
  - Multi-Partition Pushdown (`4` shards, `GJRPC01` `include_item=false` -> O(K) merge -> selective `top_k` hydration): Recall@10 `1.0`, `61.85%` wire byte reduction (`4,650,448 B -> 1,774,317 B`), `2,113.1 -> 4,341.4 QPS` (`2.05x`), `p99 841.8 us -> 330.8 us` (`2.55x`).
  - Hybrid Dense + BM25 RRF (`k=60`, `2,048` docs): Recall@10 `1.0`, p50 `740.4 us -> 163.5 us`, p99 `1,228.1 us -> 242.9 us` (`5.06x`), `1,278.2 -> 5,982.5 QPS` (`4.68x`).
  - `<1%` selectivity (`16/2,048 = 0.78%`) `TableEngine` Payload Pre-Filter: Recall@10 `1.0`, p50 `104.2 us -> 23.3 us` (`4.47x`), p99 `173.6 us -> 25.0 us` (`6.94x`), `9,242 -> 42,438 QPS` (`4.59x`) (micro `PreFilterExact` `2.22M QPS`, `p99=458 ns` vs `PostFilterIvfBitmap` `24,201 QPS`).
  - ColBERT `MaxSim` (`dim=64`, `256` docs, `40` tok/doc, `4` query tokens): Recall@10 `1.0`, `ExactF32` `5,632 QPS` (`p99=220.3 us`), `RaBitQ4` `9,861 QPS` (`p50=98.7 us`, `p99=162.0 us`).
  - `gamja-bench --kv-bench` (`volume::Store` hotpaths): point read p50 `1,292 ns` (`466.8k QPS`), negative lookup `125 ns` (`6.12M QPS`, `PrefixFilter`, `0` false positives), 4-thread `OverlayWal` `GroupCommitter` `526.91 ops/s` (`600` reopen-verified keys, `0` errors).

### Current Scope and Limitations

- These benchmarks run on seeded in-repo corpora and single-host/VM storage images (`ext4`/APFS). They do **not** yet qualify multi-host bare-metal NVMe long-duration soaks, physical power-loss durability across hardware caches, or external ANN/IR benchmarks (BEIR, MS MARCO, ANN-Benchmarks).
- `GAMJA_TEST_FAST_SYNC=1` is restricted to debug/test builds (`fast` profile) and triggers a compile-time error in release builds. All `durability` and `heavy` tests enforce real OS `fsync`/`fdatasync`.

## Documentation

- [Architecture](docs/architecture.md): Storage engine, COW roots, commit barriers, and ownership boundaries.
- [Codebase Map](docs/codebase.md): Crate and app responsibilities and dependency DAG rules.
- [Validation Plan](docs/validation.md): Fault-injection criteria, workload design, and measurement rules.
- [Deployment Guide](deploy/README.md): Docker Compose, Helm charts, CSI, and observability setup.
- [Vector & Hybrid RAG Quickstart](examples/rag/README.md): HTTP/JSON, Python (`LangChain` / `LlamaIndex`), and TypeScript SDKs.
- [Chaos Harness](dev/chaos/README.md): Deterministic RPO=0 fault-injection scenarios and runner.
- [Storage & Vector Benchmark](apps/bench/README.md): Running `gamja-bench` and `--vector-bench`.
