# Validation and Test Tiers

Gamja enforces formatting, strict 15-check Cargo dependency DAG isolation, workspace Clippy (`-D warnings`), rustdoc (`-D warnings`), supply-chain security checks (`deny.toml`, `cargo-audit`, `npm audit`), Helm/Compose deployment validation, Console Web Vitest/typecheck gates, deterministic chaos scenarios, and multi-process durability suites via [`.mise.toml`](../.mise.toml), [`scripts/ci/`](../scripts/ci/README.md), [`.config/nextest.toml`](../.config/nextest.toml), [`.github/workflows/ci.yml`](../.github/workflows/ci.yml), and [`.github/workflows/security.yml`](../.github/workflows/security.yml).

## 1. Check and Test Matrix

| Gate / Target | Command | Sync Mode | Scope & Coverage |
| --- | --- | --- | --- |
| **Static & Deploy Checks** | `mise run check:all` | N/A | `cargo fmt --all --check` → `scripts/ci/dag.sh` (15 MSA/layer DAG checks) + `cargo clippy --locked --workspace --all-targets -- -D warnings` → `scripts/ci/deploy.py` (renders 3 Helm charts via `deploy/helm/tests/check.py` + 2-Zone Docker Compose profiles + `compose.autopilot.yaml` and runs real binary `check-config`) |
| **Rustdoc Gate** | `RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps` | N/A | Verifies zero broken intra-doc links or rustdoc warnings across all 37 workspace packages |
| **Supply-Chain Security** | `cargo deny check` / `cargo audit` / `npm --prefix crates/dashboard/web audit --audit-level=high` | N/A | Enforces [`deny.toml`](../deny.toml) advisories, OSI license allowlist, bans, and sources plus RustSec and Console Web high/critical vulnerability audits ([`.github/workflows/security.yml`](../.github/workflows/security.yml)) |
| **Gate 1 — Fast Suite** | `mise run test:fast` | `GAMJA_TEST_FAST_SYNC=1` | Full workspace unit, property/fuzz, fault-injection, integration, and 11-binary MSA E2E suite under `--profile fast` |
| **Gate 2 — Durability** | `mise run test:durability` | `GAMJA_TEST_FAST_SYNC=0` | Real OS `fsync`/`fdatasync` crash, `SIGKILL`, flush-barrier, commit-metrics, device replacement, Online GC, failover, 2-tier replication, and MSA E2E suites under `--profile durability` |
| **Gate 3 — Heavy Soak** | `mise run test:heavy` | `GAMJA_TEST_FAST_SYNC=0` | Nightly `#[ignore = "heavy: ..."]` stress tests (parallel 8 MiB budget uploads, long random B+Tree mutations) under `--profile heavy --run-ignored only` |
| **MSA E2E Smoke** | `mise run test:e2e` | `GAMJA_TEST_FAST_SYNC=1` | Real multi-process 11-binary `msa_e2e::` and `table_vector_e2e::` suites in `gamja` |
| **Console Web Gates** | `mise run check:web` | N/A | `npm --prefix crates/dashboard/web run typecheck` + Vitest (EN/KO parity, 3-band Overview, 7-menu User Space, COW branches, Unified Projections, Auto-RAG, Shield/WORM, Admin-only Autopilot drawer, strict CSP `ui/dist` gate) + deterministic `vite build` |
| **Chaos Harness** | `./scripts/chaos/run_chaos.sh` | `--quick` (`1`) / `--lab` (`0`) | `6` deterministic fault-injection scenarios with explicit recovery SLOs and RPO=0 invariants ([`scripts/chaos/README.md`](../scripts/chaos/README.md)) |
| **Benchmarks** | `cargo run --release -p bench -- ...` | Real `volume::Store` sync | Serial closed-loop `native-pool-image` I/O benchmark + `--vector-bench` seeded hybrid RAG / ANN / MaxSim suite + `--kv-bench` KV hotpath & `OverlayWal` group-commit suite ([`apps/bench/README.md`](../apps/bench/README.md)) |

### Component Inner-Loop Commands

[`scripts/ci/run.sh`](../scripts/ci/run.sh) routes `build`, `test`, and `check` across `affected` (default), `changed`, `web` (the React Console frontend in `crates/dashboard/web`), any MSA alias (`controller`, `agent`, `console`, `autopilot`, `gw-s3`, `gw-table`, `gw-nfs`, `gw-registry`, `gw-webdav`, `csi`, `cli`), or any workspace crate (`volume`, `pool`, `replication`, `vector`, `table`, etc.). See [`scripts/ci/README.md`](../scripts/ci/README.md).

## 2. Cloud CI & Supply-Chain Workflows (`ubuntu-24.04`)

1. **[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)**:
   - On PRs and `main` pushes, four jobs run using `scripts/ci/` and `.config/nextest.toml`: `fmt` (`cargo fmt --all --check`), `web` (`npm ci`, `typecheck`, `build`, `test` in `crates/dashboard/web`), `lint` (`scripts/ci/dag.sh` + workspace `cargo clippy --locked --workspace --all-targets -- -D warnings`), and `test-and-deploy` (`bash scripts/ci/run.sh build bins`, `--profile fast`, real-sync `--profile durability`, CLI/profile smoke, and `python3 scripts/ci/deploy.py`).
   - On the nightly schedule (`0 18 * * *` UTC) or manual `workflow_dispatch`, `heavy-nightly` executes `--profile heavy --run-ignored only` followed by `--profile durability` with `GAMJA_TEST_FAST_SYNC=0`.
2. **[`.github/workflows/security.yml`](../.github/workflows/security.yml)**:
   - Runs on PRs, pushes to `main`, and a weekly cron schedule: `cargo-audit` (RustSec advisory database), `cargo-deny` (`advisories licenses bans sources` via [`deny.toml`](../deny.toml)), and `npm --prefix crates/dashboard/web audit --audit-level=high`.
3. **[`.github/workflows/release.yml`](../.github/workflows/release.yml)**:
   - Builds multi-arch (`linux/amd64`, `linux/arm64`) non-root container images with `sbom: true` provenance/SBOM generation and publishes OCI Helm charts to GHCR.

## 3. Chaos Scenarios (`scripts/chaos`)

[`scripts/chaos/scenarios.json`](../scripts/chaos/scenarios.json) defines six bounded RPO=0 fault scenarios executed by `apps/cli/tests/integration/chaos_nemesis.rs`:

| Scenario | Fault Injected | Invariant Verified |
| --- | --- | --- |
| `leader_kill` | `SIGKILL` on active Raft controller leader mid-flight | Single-commit `Epoch E -> E+1`, stale leader fenced, contiguous BLAKE3 audit chain |
| `network_partition_minority` | `100%` bidirectional drop isolating `1/3` or `2/5` minority zone | Minority refuses mutations fail-closed; majority continues; rejoined minority reconciles monotonically |
| `gray_failure_nvme_slow` | `450 ms +/- 100 ms` NVMe latency spike on `3/10` disks | Isolation brake caps simultaneous isolations at `max(1, healthy / 10)`; write-approval and `FLUSH` hold |
| `bit_rot_corrupt_shard` | Silent 64-byte corruption at offset `4096` on `k=4, m=2` stripe | `P2` `BitRotScrubber` detects and parity-heals with `0` corrupted client reads |
| `disk_full_quota_pressure` | Soft (`80%`) / Hard (`95%`) tenant quota + `98%` physical fill | ILM reclaims on soft threshold; hard/`ENOSPC` fails closed; healthy tenant stays isolated |
| `rolling_upgrade_under_load` | `ClusterFeatureGate` staged rollout (`batch=1`) + conflicting maintenance op | Continuous writes complete with zero loss; concurrent maintenance guard rejects conflict |

## 4. Vector and KV Benchmarks (`--vector-bench`, `--kv-bench`)

Running `gamja-bench <new-dir> --vector-bench` ([`apps/bench/src/vector_bench.rs`](../apps/bench/src/vector_bench.rs)) constructs a deterministic seeded corpus inside a fresh `TableEngine` (`2,048` 128-d dense + BM25 docs across `16` clusters, `16` `<1%` selectivity needle docs, and `256` 64-d multi-vector docs with `40` tokens/doc) and outputs `vector_result.json` across seven workloads:

1. **Dense ANN**: `SPFresh` + `FWHT` + `RaBitQ4` + `FastScanBlock32` (`nprobe=8`, `oversample=4`, `top_k=10`).
2. **Hybrid RRF**: Dense `RaBitQ4` + Sparse BM25 `BlockMaxWandIndex` fused with `RRF(k=60)`.
3. **Payload Filter Optimizer**: `<1%` selectivity `PreFilter` vs `PostFilter` latency and QPS comparison.
4. **Multi-Vector `MaxSim`**: `ExactF32` vs `RaBitQ4` late-interaction ColBERT scoring (`4` query tokens).
5. **Cascade Early-Stopping (`cascade_early_stopping`)**: RaBitQ 1-bit binary Stage-1 screening -> 4-bit `FastScan32`/`FastScan64` Stage-2 -> provable error-bound early-stopping exact rerank (`Recall@10 = 1.0`, `87.56%` Stage-1 pruned, `22,830.4 QPS`, `p99=49.8 µs` on `aarch64`).
6. **Concurrent Micro-Batch GEMM (`concurrent_microbatch_gemm`)**: `32` threads x `100` queries through `MicroBatchFusion` across shared `PostingListLoader`-backed posting lists vs serial `0 µs` bypass (`Recall@10 = 1.0`).
7. **Multi-Partition Pushdown (`multi_partition_pushdown`)**: `4`-shard parallel scatter-gather with `include_item=false`, `O(K)` merge, and selective `<= top_k` `BatchGet` hydration (`-61.85%` wire bytes, `2.05x` QPS).

Running `gamja-bench <new-dir> --kv-bench` ([`apps/bench/src/kv_bench.rs`](../apps/bench/src/kv_bench.rs)) exercises `volume::Store` hotpaths directly (`BranchPage`/`MemoizedPage` point reads, `PrefixFilter` negative lookups, 4-thread concurrent `OverlayWal` `GroupCommitter` durability, and reopen key verification).

## 5. Explicit Validation Boundaries

- **`GAMJA_TEST_FAST_SYNC=1` vs production**: Fast-sync skips OS `fsync`/`fdatasync` calls solely during `test:fast`, `test:e2e`, and `--quick` loops. `crates/volume/src/device/direct_io/mod.rs` forbids compiling `test-fast-sync` into release builds at compile time, and `test:durability` / `test:heavy` always run with `GAMJA_TEST_FAST_SYNC=0`.
- **Simulated / VM vs bare-metal hardware**: GitHub-hosted `ubuntu-24.04` cloud runners exercise single-host Linux syscalls in ephemeral cloud VMs, and `scripts/chaos/run_chaos.sh --quick` runs local-process simulation. Multi-node bare-metal NVMe power-loss pull tests, multi-rack switch partitions, and external IR corpora (BEIR / MS MARCO / BigANN) are not covered by automated CI and require dedicated hardware qualification.
- **Process RSS vs `volume::Budget`**: Store memory limits (`32 MiB` default) meter requested Store allocations and S3-FIFO cache pages; total container/process RSS also includes TLS state, network buffers, allocator fragmentation, and OS page cache.
