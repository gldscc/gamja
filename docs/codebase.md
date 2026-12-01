# Codebase and Module Boundaries

The Cargo workspace in [`Cargo.toml`](../Cargo.toml) contains **37 Rust packages** (`12` under `apps/` — 11 MSA binaries plus `gamja-bench` — and `25` libraries under `crates/`), alongside the Next.js docs site (`apps/website`), the Linux kernel block driver (`drivers/block`), deployment manifests (`deploy/`), verification/chaos tooling (`dev/`), and RAG client SDKs (`examples/rag/`).

## 1. Workspace Inventory

### Applications (`apps/`)

| Path | Package / Artifact | Responsibility |
| --- | --- | --- |
| [`apps/controller/`](../apps/controller/src/lib.rs) | `gamja-controller` | `:7443` 3-node Raft HA control plane, group commit, ECDSA P-256 CA, `GAMJA_JOIN_TOKEN`, `LivenessLeaseTable`, `k=32` tree, `WatchTopologyDelta`, `ClusterFeatureGate`, `OUTBOX_EVENTS` + `hooks`, BLAKE3 audit log |
| [`apps/agent/`](../apps/agent/src/lib.rs) | `gamja-agent` | `:7000` `GJRPC01` storage owner hosting `MicroStoreRouter`, `pool::approval::Owner`, `TableRuntime`, Tier 1 quorum + Tier 2 `AutoSealer`, `BitRotScrubber`, Online Epoch GC, `_gamja_ops` / `telemetry.ring` |
| [`apps/gw-s3/`](../apps/gw-s3/src/lib.rs) | `gamja-gw-s3` | `:9000` Stateless S3 SigV4 HTTP gateway over `:7000` `GJRPC01` |
| [`apps/gw-table/`](../apps/gw-table/src/lib.rs) | `gamja-gw-table` | `:8000` Stateless DynamoDB JSON 1.0 + 2PC + `/v1/vector/*` hybrid RAG HTTP gateway |
| [`apps/gw-nfs/`](../apps/gw-nfs/src/lib.rs) | `gamja-gw-nfs` | `:2049` Stateful-lease NFSv4.0 TCP gateway with explicit `allowed_peers` CIDR checks |
| [`apps/gw-registry/`](../apps/gw-registry/src/lib.rs) | `gamja-gw-registry` | `:5000` Stateless OCI Distribution v1.1.1 HTTP gateway |
| [`apps/gw-webdav/`](../apps/gw-webdav/src/lib.rs) | `gamja-gw-webdav` | `:8081` Stateless WebDAV (`/dav/SHARE/`) HTTP gateway sharing filesystems with NFS |
| [`apps/console/`](../apps/console/src/lib.rs) | `gamja-console` | `:8080` Stateless React 19 + shadcn/ui operations & user console, 5-axis Admin + 7-menu RBAC-scoped User Space APIs, live OIDC/SAML/SCIM admin auth config, 4-layer guarded admin ops, Admin-only proxy to `gamja-autopilot` via `GAMJA_AUTOPILOT_URL` (zero LLM keys or egress) |
| [`apps/autopilot/`](../apps/autopilot/src/lib.rs) | `gamja-autopilot` | `:8082` Optional 2-plane AI Ops daemon: anomaly-filtered outbox subscriber + Plane 1 Native Decision AI (`/v1/autopilot/{tickets,decide,prescriptions}`) + Plane 2 on-demand LLM Admin Pilot (`/v1/autopilot/ask`, sole `GAMJA_AI_API_KEY` & LLM egress) |
| [`apps/csi/`](../apps/csi/src/lib.rs) | `gamja-csi` | Kubernetes Raw Block CSI Controller & Node (`block.gamja.io`), Redfish fencing, online lane relocation, kernel map attachment |
| [`apps/cli/`](../apps/cli/src/lib.rs) | `gamja` | Slim operator CLI (`status`, `nodes`, `join-token`, `audit`, `node`, `repl`, `gc`, `topology`, `placement`, `table`, `doctor`, `preflight`, `diag`, `top`, `events`, `hook`, `backup`, `quota`, `ilm`, `upgrade`, `ask`, offline `storage`) |
| [`apps/bench/`](../apps/bench/README.md) | `gamja-bench` | Serial closed-loop `native-pool-image` storage benchmark + `--vector-bench` seeded ANN/Hybrid/MaxSim suite |
| [`apps/website/`](../apps/website/package.json) | Next.js site | Non-Cargo documentation & interactive architecture site |

### Libraries (`crates/`) and Kernel / Infra Directories

| Path | Responsibility |
| --- | --- |
| [`crates/model/`](../crates/model/src/lib.rs) | Transport-independent IDs, receipts, `io::Class`, `CachePadded`, `OrderedMutex` / `LockDomain` lock-order guards, errors |
| [`crates/contracts/`](../crates/contracts/src/lib.rs) | Pure service ports, wire-safe DTOs (`ops`, `table`, `replication`, `controller`, `block`, `admission`, `events`) — zero socket or transaction types |
| [`crates/volume/`](../crates/volume/src/lib.rs) | Single COW B+Tree format (`4 KiB` checked pages, banked witnesses, packed pages), `OverlayWal` (`*.overlay.wal`), `ExtentRef` (`b"\x82ext/"`), `Budget` + S3-FIFO page cache, `journal::approval` |
| [`crates/erasure/`](../crates/erasure/src/lib.rs) | GF(2^8) SIMD `RS(k,m)` and `LRC(k,l,r)` codecs (`64 KiB` stripe streaming, `unsafe` isolated to `simd/`) |
| [`crates/blob/`](../crates/blob/src/lib.rs) | Pure streaming FastCDC (`16/64/256 KiB`) chunking and bounded Zstd/RAW codec |
| [`crates/kv/`](../crates/kv/src/lib.rs) | Typed transactional tables (`KVT1`) over `volume::Store` |
| [`crates/metadata/`](../crates/metadata/src/lib.rs) | Durable namespace, conditional publication, operation decisions, and bounded outbox |
| [`crates/filesystem/`](../crates/filesystem/src/lib.rs) | Persistent inode tree, directories, hardlinks/symlinks, sparse extents, crash recovery |
| [`crates/objects/`](../crates/objects/src/lib.rs) | ObjectService semantics mapped onto shared `FileSystem` or native blob namespaces |
| [`crates/storage/`](../crates/storage/src/lib.rs) | Synchronous `prepare -> commit -> decision -> outbox` storage coordinator |
| [`crates/streaming/`](../crates/streaming/src/lib.rs) | Bounded synchronous-producer / async-consumer `Bytes` frame pools (`64 KiB x 2` default) |
| [`crates/placement/`](../crates/placement/src/lib.rs) | `O(log N)` `ClusterMap` / `HierarchicalTree` placement, Tier 1 quorum & Tier 2 erasure stripe planning |
| [`crates/pool/`](../crates/pool/src/lib.rs) | `MicroStoreRouter`, `pool::blob` Chunk Index & `NBS1`/`NBS2` manifests, `pool::block` (`block::cold`), `pool::approval`, Tier 1/2 replication + `AutoSealer`, `BitRotScrubber`, 3-phase `gc::online`, `telemetry_ring` + `_gamja_ops` rollups, backup/quota/ILM |
| [`crates/node/`](../crates/node/src/lib.rs) | Local coarse owner (`Owner`, `BlockFrontend`, `LocalObjects`) |
| [`crates/transport/`](../crates/transport/src/lib.rs) | `:7000` `GJRPC01` QUIC TLS 1.3 + TCP Mux, `P0`/`P1`/`P2` QoS, `CreditGate`, `:7443` HTTPS mTLS client/server, `:9090` Prometheus metrics, `TaskSupervisor` |
| [`crates/auth/`](../crates/auth/src/lib.rs) | OIDC/SAML/RBAC claim mapping, S3 STS credentials, single recovery-only local admin |
| [`crates/s3/`](../crates/s3/src/lib.rs) | SigV4 verifier, S3 bucket/object/multipart/checksum protocol handlers |
| [`crates/nfs/`](../crates/nfs/src/lib.rs) | ONC RPC/XDR, stateful NFSv4.0 compound/lease/lock/replay/grace and `nfs::remote` |
| [`crates/webdav/`](../crates/webdav/src/lib.rs) | `/dav/SHARE/` protocol adapter with persistent locks and inode properties |
| [`crates/registry/`](../crates/registry/src/lib.rs) | OCI Distribution v1.1.1 upload, manifest, tag, referrer, and repository grant handlers |
| [`crates/vector/`](../crates/vector/src/lib.rs) | `SPFresh` LIRE, `FWHT`, `RaBitQ4`, `FastScanBlock32` (`unsafe` isolated to `simd/`), `Sparse` BM25/SPLADE `BlockMaxWandIndex`, `PayloadIndex` + optimizer, `MultiVectorIndex` `MaxSim` |
| [`crates/table/`](../crates/table/src/lib.rs) | Sorted NoSQL engine over `b"\x82tbl/"` and 1-hop `b"\x82ext/"`, expression AST, 2PC, hybrid dense/sparse/payload/multivec execution, Cold Tier 2 `LRC(12,2,2)` vector/sparse tiering |
| [`crates/hooks/`](../crates/hooks/src/lib.rs) | Webhook delivery, wildcard routing, Slack/Discord/PagerDuty/Opsgenie/Teams formatters, circuit breaker, DLQ, HMAC-SHA256 signing |
| [`crates/autopilot/`](../crates/autopilot/src/lib.rs) | 2-plane AI Ops harness (`gamja-autopilot` only): Plane 1 pure-Rust `decision/` (`ClusterFeatureVector`, reloadable JSON `RuleSet`, `DecisionEngine`, `DecisionPrescription`, `Tier2EvidenceDossier`, `Tier2AiReview`, `HourlyCircuitBreaker`, Tier-1 post-action verify & auto-rollback, Tier-2 `Tier2ApprovalMode` `auto_approve`/`advisory`/`manual_only` OpenRouter JSON adjudication + `decision-ai:openrouter:<model>` BLAKE3 audit), Plane 2 `ask_operator` grounded with prescriptions & native fallback, outbound PII/secret scrubbing, 60s coalescing, maintenance conflict guard, 3-tier `PolicyGate`, BLAKE3 audit chain |
| [`crates/dashboard/`](../crates/dashboard/src/lib.rs) | React 19 + TypeScript + Vite + Tailwind CSS v4 + shadcn/ui console source (`web/`), deterministic Vite production bundle (`ui/dist/`) under strict `script-src 'self'; style-src 'self'` CSP, bounded telemetry history, Vitest contract & CSP suite |
| [`drivers/block/`](../drivers/block/README.md) | Linux kernel `blk-mq` + kTLS block driver (`map_slot.c` RCU maps, `tracefs` latency stats) |
| [`deploy/`](../deploy/README.md) | Per-component Dockerfiles, 2-Zone Docker Compose (`compose*.yaml`), Helm charts (`controller`, `helm`, `charts/csi`), observability dashboards |
| [`dev/`](../dev/README.md) | Checks orchestration (`checks/`), chaos harness (`chaos/`), Helm render checks (`helm/`), and block CSI map test fixture |
| [`examples/rag/`](../examples/rag/README.md) | Zero-dependency Python (`LangChain`/`LlamaIndex` adapters) and TypeScript (`fetch`) hybrid RAG SDKs |

## 2. Strict MSA Cargo DAG Isolation (`dev/checks/dag.sh`)

[`dag.sh`](../dev/checks/dag.sh) verifies with `cargo tree --locked --offline` that no MSA binary pulls forbidden storage, protocol, or control-plane crates across service boundaries:

| Binary | Scope | Forbidden Crates |
| --- | --- | --- |
| `gamja-controller` | `all` | `pool`, `filesystem`, `objects`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `autopilot` |
| `gamja-agent` | `all` | `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-s3` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `nfs`, `registry`, `webdav`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-nfs` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-registry` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `webdav`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-webdav` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-gw-table` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `dashboard`, `tonic`, `hooks`, `autopilot` |
| `gamja-console` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `nfs`, `webdav`, `objects`, `metadata`, `tonic`, `autopilot` |
| `gamja-autopilot` | `all` | `pool`, `volume`, `kv`, `filesystem`, `erasure`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `hooks` |
| `gamja-csi` | `normal` | `pool`, `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `hooks`, `autopilot` |
| `gamja` | `all` | `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `tonic`, `gamja-controller`, `hooks`, `autopilot` |
| `gamja` | `direct` | `table`, `vector`, `s3`, `nfs`, `registry`, `webdav`, `auth`, `dashboard`, `filesystem`, `objects`, `node`, `metadata`, `kv`, `erasure`, `storage`, `blob`, `hooks`, `autopilot` |

## 3. Code Quality and Safety Conventions

- **Modular file sizing (`<= 650` LOC pre-test)**: Following Phase 17 modularization, production source modules stay at or below ~650 lines before test modules (`tests.rs` / `tests_hybrid.rs`), keeping responsibilities focused by stage/domain.
- **Zero production `.unwrap()`**: Production code paths avoid `.unwrap()` and `.expect()`, propagating typed `model::Error` values (`InvalidArgument`, `Conflict`, `Corruption`, `OutcomeUnknown`, `ResourceExhausted`, `Unauthorized`) fail-closed.
- **`unsafe` isolation**: Almost all crates forbid `unsafe` (`#![forbid(unsafe_code)]`). In `crates/vector`, `crates/erasure`, and `crates/volume`, `#![deny(unsafe_code)]` isolates architecture-specific SIMD intrinsics (`AVX2`/`FMA`/`SSE2`/`NEON`) and Linux `O_DIRECT`/`io_uring` syscalls inside dedicated modules.
- **Deadlock prevention**: Shared mutexes and RwLocks across `volume`, `pool`, and `transport` use `model::OrderedMutex` / `OrderedRwLock` with compile/runtime `LockDomain` ordering checks.
- **Release safety guard**: `crates/volume`'s `test-fast-sync` feature is permitted only in `[dev-dependencies]` and triggers a compile error in release builds (`#[cfg(all(feature = "test-fast-sync", not(debug_assertions)))] compile_error!(...)`).
