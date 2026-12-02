# Codebase and Module Boundaries

The Cargo workspace in [`Cargo.toml`](../Cargo.toml) contains **38 Rust packages** (`12` under `apps/` — 11 MSA binaries plus `gamja-bench` — and `26` libraries under `crates/`), alongside the Next.js docs site (`apps/website`), the Linux kernel block driver (`drivers/block`), deployment manifests and Helm tests (`deploy/`), CI & chaos scripts (`scripts/`), nextest profiles (`.config/nextest.toml`), supply-chain policy (`deny.toml`), and RAG client SDKs (`examples/rag/`).

## 1. Workspace Inventory

### Applications (`apps/`)

| Path | Package / Artifact | Responsibility |
| --- | --- | --- |
| [`apps/controller/`](../apps/controller/src/lib.rs) | `gamja-controller` | `:7443` 1- or 3-node Raft HA control plane, `DurableControlPlane` vs `EphemeralControlPlane`, `store/typed.rs` (`TypedStoreTable`) + `store/apply/events.rs` typed outbox payloads, group commit, ECDSA P-256 CA (`crates/pki`), `GAMJA_JOIN_TOKEN`, `LivenessLeaseTable`, `k=32` tree, `WatchTopologyDelta`, `ClusterFeatureGate`, `OUTBOX_EVENTS` + `hooks`, BLAKE3 audit log |
| [`apps/agent/`](../apps/agent/src/lib.rs) | `gamja-agent` | `:7000` `GJRPC01` storage owner hosting `MicroStoreRouter`, `pool::approval::Owner`, `runtime::admin/{cluster,storage,ops}`, `TableRuntime`, `AutoRagRuntime`, Tier 1 quorum + Tier 2 `AutoSealer`, `BitRotScrubber`, Online Epoch GC, `_gamja_ops` / `telemetry.ring` |
| [`apps/gw-s3/`](../apps/gw-s3/src/lib.rs) | `gamja-gw-s3` | `:9000` Stateless S3 SigV4 HTTP gateway over `:7000` `GJRPC01` with COW branch headers, shield detector, and async Auto-RAG outbox emitter |
| [`apps/gw-table/`](../apps/gw-table/src/lib.rs) | `gamja-gw-table` | `:8000` Stateless DynamoDB JSON 1.0 + 2PC + `/v1/vector/*` hybrid RAG HTTP gateway (`vector/codec/{request,response}`) with multi-partition pushdown |
| [`apps/gw-nfs/`](../apps/gw-nfs/src/lib.rs) | `gamja-gw-nfs` | `:2049` Stateful-lease NFSv4.0 TCP gateway with explicit `allowed_peers` CIDR checks, quarantine enforcement, and `/proj/<id>` Unified Projections |
| [`apps/gw-registry/`](../apps/gw-registry/src/lib.rs) | `gamja-gw-registry` | `:5000` Stateless OCI Distribution v1.1.1 HTTP gateway with FastCDC Gear dedup and HTTP `206` `Range` lazy-pull |
| [`apps/gw-webdav/`](../apps/gw-webdav/src/lib.rs) | `gamja-gw-webdav` | `:8081` Stateless WebDAV (`/dav/SHARE/`) HTTP gateway sharing filesystems with NFS |
| [`apps/console/`](../apps/console/src/lib.rs) | `gamja-console` | `:8080` Stateless React 19 + shadcn/ui operations & user console, 5-axis Admin + 7-menu RBAC-scoped User Space APIs ([OpenAPI 3.1](openapi/gamja-console.yaml)), live OIDC/SAML/SCIM admin auth config, 4-layer guarded admin ops, Admin-only proxy to `gamja-autopilot` via `GAMJA_AUTOPILOT_URL` (zero LLM keys or egress) |
| [`apps/autopilot/`](../apps/autopilot/src/lib.rs) | `gamja-autopilot` | `:8082` Optional 2-plane AI Ops daemon: anomaly-filtered outbox subscriber + Plane 1 Native Decision AI (`/v1/autopilot/{tickets,decide,prescriptions}`) + Plane 2 on-demand LLM Admin Pilot (`/v1/autopilot/ask`, sole `GAMJA_AI_API_KEY` & LLM egress) |
| [`apps/csi/`](../apps/csi/src/lib.rs) | `gamja-csi` | Kubernetes Raw Block CSI Controller & Node (`block.gamja.io`), Redfish fencing, online lane relocation, kernel map attachment |
| [`apps/cli/`](../apps/cli/src/lib.rs) | `gamja` | Slim operator CLI (`status`, `nodes`, `join-token`, `audit`, `node`, `repl`, `gc`, `topology`, `placement`, `table`, `branch`, `mount`, `rag`, `shield`, `doctor`, `preflight`, `diag`, `top`, `events`, `hook`, `backup`, `quota`, `ilm`, `upgrade`, `ask`, offline `storage`) |
| [`apps/bench/`](../apps/bench/README.md) | `gamja-bench` | Serial closed-loop `native-pool-image` storage benchmark + `--vector-bench` seeded ANN/Hybrid/MaxSim suite + `--kv-bench` store/WAL suite |
| [`apps/website/`](../apps/website/package.json) | Next.js site | Non-Cargo documentation & interactive architecture site |

### Workspace Libraries (`crates/` — 26 Crates)

| Path | Responsibility |
| --- | --- |
| [`crates/auth/`](../crates/auth/src/lib.rs) | OIDC/SAML (`saml/{xml,verify,assertion}`)/SCIM/RBAC claim mapping, AWS IRSA-compatible STS (`AssumeRoleWithWebIdentity`), `http/routes/{oidc,sts,session}`, `user/storage/{types,ports,bridge}`, `GJSA...` service accounts, `QuarantineSet`, recovery-only local admin |
| [`crates/autopilot/`](../crates/autopilot/src/lib.rs) | 2-plane AI Ops harness (`gamja-autopilot` only): Plane 1 pure-Rust `decision/` (`ClusterFeatureVector`, reloadable JSON `RuleSet`, `DecisionEngine`, `Tier2EvidenceDossier`, `HourlyCircuitBreaker`, Tier-1 post-action verify & rollback), Plane 2 `ask_operator` with PII/secret scrubbing, 60s coalescing, maintenance conflict guard, 3-tier `PolicyGate`, BLAKE3 audit chain |
| [`crates/branch/`](../crates/branch/src/lib.rs) | Single SSOT for COW branch storage keyspace (`\x82branch*`, `\x82br/`), `GJBR01` BLAKE3-sealed `BranchRef` codec, `as_of` time-travel resolution, `OverlayView`/`View`, and `iter/{mod,range,overlay,history}.rs` (`RangeScanner`/`HistoryIter`) |
| [`crates/contracts/`](../crates/contracts/Cargo.toml) | Feature-isolated (`default = []`: `object`, `files`, `block`, `table`, `control`, `async-admission`) pure service ports and wire-safe DTOs (`ops`, `table`, `replication`, `controller`, `block`, `admission`, `events`, `branch`, `unified_view`, `auto_rag/codec/{policy,stats,index,dlq}`, `shield`, `iam_policy`) — zero socket or transaction types |
| [`crates/dashboard/`](../crates/dashboard/src/lib.rs) | React 19 + TypeScript + Vite + Tailwind CSS v4 + shadcn/ui console source (`web/`), deterministic Vite production bundle (`ui/dist/`) under strict `script-src 'self'; style-src 'self'` CSP, bounded telemetry history, Vitest contract & CSP suite |
| [`crates/erasure/`](../crates/erasure/src/lib.rs) | GF(2^8) SIMD `RS(k,m)` and `LRC(k,l,r)` codecs (`64 KiB` stripe streaming, `unsafe` isolated to `simd/`) |
| [`crates/filesystem/`](../crates/filesystem/src/lib.rs) | Persistent inode tree, directories, hardlinks/symlinks, sparse extents, `ProjectedFilesAdapter`, crash recovery |
| [`crates/gateway-kit/`](../crates/gateway-kit/src/lib.rs) | Shared stateless gateway CLI, `config/{mod,base,security,limits}.rs` (`BaseConfig`, `OriginSecurity`, `TransferLimits`) SSOT, TLS/bootstrap harness, graceful drain, and `:9090` ops/metrics lifecycle |
| [`crates/hooks/`](../crates/hooks/src/lib.rs) | Webhook delivery, wildcard routing, Slack/Discord/PagerDuty/Opsgenie/Teams formatters, circuit breaker, DLQ, HMAC-SHA256 signing |
| [`crates/kv/`](../crates/kv/src/lib.rs) | Typed transactional tables (`KVT1`) over `volume::Store` |
| [`crates/metadata/`](../crates/metadata/src/lib.rs) | Durable namespace, conditional publication, operation decisions, and bounded outbox |
| [`crates/model/`](../crates/model/src/lib.rs) | Transport-independent IDs, receipts, `binary` codecs, `cdc` FastCDC Gear hashing, `fs::atomic_write`, `time` wall-clock SSOT, `backoff`, `cache_padded`, `hex`, `io::Blake3Sink`, `ClockCache`, `BandwidthBucket`, `OrderedMutex` / `LockDomain`, structured `log`, errors |
| [`crates/nfs/`](../crates/nfs/src/lib.rs) | ONC RPC/XDR, stateful NFSv4.0 compound/lease/lock/replay/grace and `nfs::remote` |
| [`crates/objects/`](../crates/objects/src/lib.rs) | `ObjectService` semantics and COW branch routing mapped onto shared `FileSystem` or native blob namespaces |
| [`crates/pki/`](../crates/pki/src/lib.rs) | Built-in ECDSA P-256 CA, SPIFFE workload certificate issuance/validation, join tokens, and TLS config builders (isolated from `transport`/`hyper`/`quinn`) |
| [`crates/placement/`](../crates/placement/src/lib.rs) | `O(log N)` `ClusterMap` / `HierarchicalTree` placement, Tier 1 quorum & Tier 2 erasure stripe planning |
| [`crates/pool/`](../crates/pool/src/lib.rs) | `PoolStorageAccess`, `MicroStoreRouter`, absorbed `pool::blob` (FastCDC + Zstd/RAW + `NBS1`/`NBS2` chunk index) & synchronous storage coordinator, `pool::block` (`block::cold`, `BlockBranchVolume`), `pool::branch` (catalog lifecycle, diff/merge, GC pins, receipt overlay writes over `crates/branch`), `pool::projection`, `pool::shield`, `pool::backup::worm` (`WML1`/`WMS1`/`WMO1`), `pool::approval`, `BitRotScrubber`, 3-phase `gc::online`, `telemetry_ring` + `_gamja_ops` rollups (`TRB1`/`TRE1`), quota/ILM |
| [`crates/registry/`](../crates/registry/src/lib.rs) | OCI Distribution v1.1.1 upload, manifest, tag, referrer, FastCDC blob dedup, HTTP `206` `Range` lazy-pull, and projection extraction |
| [`crates/replication/`](../crates/replication/src/lib.rs) | Tier 1 quorum coordinator/applier, `CatchupLog`, Tier 2 `SegmentSealer` / `AutoSealer`, `ErasureReader`, binary persisted state (`RPM1`/`RSM1`/`RPD1`) |
| [`crates/s3/`](../crates/s3/src/lib.rs) | SigV4 verifier, presigned URLs, S3 bucket/object/multipart/checksum protocol handlers |
| [`crates/streaming/`](../crates/streaming/src/lib.rs) | Bounded synchronous-producer / async-consumer `Bytes` frame pools (`64 KiB x 2` default) and resilient accept loops |
| [`crates/table/`](../crates/table/src/lib.rs) | Sorted NoSQL engine over `b"\x82tbl/"` and 1-hop `b"\x82ext/"`, expression AST, `GJTXH1` 2PC, `hybrid_search/legs/` dense/sparse/payload/multivec execution, `branch_view` row decoding/writes over `crates/branch`, `ColdTierSealer` (`GJSCV2`/`GJSCS2`), Storage-Native Auto-RAG, and `src/tests/{mod,auto_rag,branch,hybrid}.rs` |
| [`crates/transport/`](../crates/transport/src/lib.rs) | `:7000` `GJRPC01` QUIC TLS 1.3 (`rpc/quic/{client,server}`) + TCP Mux, `server/dispatch/{framing,handler}`, `RpcServiceExtension` dynamic plugin registry, `P0`/`P1`/`P2` QoS, `CreditGate`, `:7443` HTTPS mTLS client/server, `:9090` Prometheus metrics, `TaskSupervisor` |
| [`crates/vector/`](../crates/vector/src/lib.rs) | `SPFresh` LIRE + `PostingListLoader` + `MicroBatchFusion`, `FWHT`, 1-bit -> 4-bit `RaBitQ4` cascade, `FastScanBlock32`/`FastScan64` (`unsafe` isolated to `simd/`), `BlockMaxWandIndex`, `PayloadIndex` optimizer, `MultiVectorIndex` `MaxSim`, and `src/tests/{mod,multivec,payload,simd,sparse,spfresh_sota}.rs` |
| [`crates/volume/`](../crates/volume/src/lib.rs) | Single COW B+Tree format (`4 KiB` checked pages, banked witnesses, packed pages), `OverlayWal` (`*.overlay.wal`), `ExtentRef` (`b"\x82ext/"`), `Budget` + S3-FIFO page cache, `journal::approval` |
| [`crates/webdav/`](../crates/webdav/src/lib.rs) | `/dav/SHARE/` protocol adapter with persistent locks, typestate scopes, and inode properties |

### Kernel, Deployment, Tooling, and SDK Directories

| Path | Responsibility |
| --- | --- |
| [`drivers/block/`](../drivers/block/README.md) | Linux kernel `blk-mq` + kTLS block driver (`map_slot.c` RCU maps, `tracefs` latency stats) and `tests/map_check.c` C decoder harness |
| [`deploy/`](../deploy/README.md) | Per-component non-root Dockerfiles, 2-Zone Docker Compose (`compose*.yaml`), Helm charts (`controller`, `helm`, `charts/csi`), Helm validation suite (`deploy/helm/tests/`), Grafana dashboards & Prometheus alerts (`deploy/observability/`) |
| [`scripts/ci/`](../scripts/ci/README.md) | 3-verb task dispatcher (`run.sh`), affected-crate selector (`affected.py`), 16-check Cargo DAG proof (`dag.sh`), and Helm/Compose render + `check-config` validator (`deploy.py`) |
| [`scripts/chaos/`](../scripts/chaos/README.md) | Deterministic 6-scenario RPO=0 fault-injection harness (`run_chaos.sh`, `scenarios.json`) |
| [`.config/nextest.toml`](../.config/nextest.toml) | Nextest execution profiles (`e2e`, `fast`, `durability`, `heavy`) |
| [`deny.toml`](../deny.toml) | `cargo-deny` v0.16+ supply-chain policy (advisories, OSI licenses, bans, sources) |
| [`examples/rag/`](../examples/rag/README.md) | Zero-dependency Python (`LangChain`/`LlamaIndex` adapters) and TypeScript (`fetch`) hybrid RAG SDKs |

## 2. Strict MSA Cargo DAG Isolation (`scripts/ci/dag.sh`)

[`scripts/ci/dag.sh`](../scripts/ci/dag.sh) verifies 16 DAG invariants with `cargo tree --locked --offline` so no binary or core layer pulls forbidden storage, protocol, or control-plane crates across boundaries:

| Target | Scope | Forbidden Crates |
| --- | --- | --- |
| `gamja-controller` | `all` | `pool`, `replication`, `filesystem`, `objects`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `autopilot` |
| `gamja-agent` | `all` | `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-s3` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `nfs`, `registry`, `webdav`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-nfs` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-registry` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `webdav`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-webdav` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-table` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-console` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `nfs`, `webdav`, `objects`, `metadata`, `tonic`, `autopilot` |
| `gamja-autopilot` | `all` | `pool`, `replication`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks` |
| `gamja-csi` | `normal` | `pool`, `replication`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `hooks`, `autopilot`, `gateway-kit` |
| `gamja` | `all` | `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `gamja-controller`, `hooks`, `autopilot`, `gateway-kit` |
| `gamja` | `direct` | `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `filesystem`, `objects`, `metadata`, `kv`, `erasure`, `hooks`, `autopilot`, `gateway-kit`, `replication` |
| `pki` | `all` | `transport`, `gateway-kit`, `hyper`, `quinn` |
| `transport` | `all` | `gateway-kit` |
| `replication` | `all` | `pool`, `branch`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `branch` | `all` | `pool`, `table`, `objects`, `replication`, `filesystem`, `erasure`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks`, `autopilot`, `gateway-kit`, `kv`, `metadata`, `placement`, `pki`, `streaming` |

## 3. Code Quality and Safety Conventions

- **Modular file sizing & test layout**: Production source modules stay focused by stage/domain with dedicated test modules (`tests.rs` or `src/tests/` directories, with zero `src/tests_*.rs` root files), keeping responsibilities crisp, avoiding bloated God files/functions, and maintaining zero `#[allow(clippy::too_many_arguments)]` or `#[allow(dead_code)]` in production code.
- **Zero production `.unwrap()` / `.expect()`**: Workspace Clippy lints (`Cargo.toml`) deny `unwrap_used`, `expect_used`, `await_holding_lock`, `await_holding_refcell_ref`, `dbg_macro`, `todo`, and `unimplemented`; production paths propagate typed `model::Error` values fail-closed.
- **`unsafe` isolation**: Almost all crates forbid `unsafe` (`#![forbid(unsafe_code)]`). In `crates/vector`, `crates/erasure`, and `crates/volume`, `#![deny(unsafe_code)]` isolates architecture-specific SIMD intrinsics (`AVX-512`/`AVX2`/`FMA`/`SSE2`/`NEON`) and Linux `O_DIRECT`/`io_uring` syscalls inside dedicated modules.
- **Deadlock prevention**: Shared locks across `volume`, `pool`, and `transport` use `model::OrderedMutex` / `OrderedRwLock` with `LockDomain` ordering enforcement.
- **Release safety guard**: `crates/volume`'s `test-fast-sync` feature is permitted only in `[dev-dependencies]` and triggers a compile error in release builds (`#[cfg(all(feature = "test-fast-sync", not(debug_assertions)))] compile_error!(...)`).
