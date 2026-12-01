# Validation and Test Tiers

Gamja enforces formatting, strict Cargo dependency DAG isolation, workspace clippy, Helm/Compose deployment checks, Console Web Vitest/typecheck gates, deterministic chaos scenarios, and multi-process durability suites via `.mise.toml`, `dev/checks/`, `dev/nextest.toml`, and [`.github/workflows/ci.yml`](../.github/workflows/ci.yml).

## 1. Check and Test Matrix

| Gate / Target | Command | Sync Mode | Scope & Observed Coverage |
| --- | --- | --- | --- |
| **Static & Deploy Checks** | `mise run check:all` | N/A | `cargo fmt --all --check` → `dev/checks/dag.sh` (all 11 MSA binary DAGs) + `cargo clippy --locked --workspace --all-targets -- -D warnings` → `deploy.py` (renders 3 Helm charts + 2-Zone Docker Compose profiles + `compose.autopilot.yaml` and runs real binary `check-config`) |
| **Gate 1 — Fast Suite** | `mise run test:fast` | `GAMJA_TEST_FAST_SYNC=1` | Full workspace unit, integration, and 11-binary MSA E2E suite under `--profile fast` (`669` tests across workspace packages on `main` `fbde16185`, plus `gamja-autopilot` integration tests) |
| **Gate 2 — Durability** | `mise run test:durability` | `GAMJA_TEST_FAST_SYNC=0` | Real OS `fsync`/`fdatasync` crash, `SIGKILL`, flush-barrier, commit-metrics, device replacement, Online GC, failover, 2-tier replication, and MSA E2E suites (`136` tests under `--profile durability`) |
| **Gate 3 — Heavy Soak** | `mise run test:heavy` | `GAMJA_TEST_FAST_SYNC=0` | Nightly `#[ignore = "heavy: ..."]` stress tests (parallel 8 MiB budget uploads, long random B+Tree mutations) under `--profile heavy --run-ignored only` |
| **MSA E2E Smoke** | `mise run test:e2e` | `GAMJA_TEST_FAST_SYNC=1` | Real multi-process 11-binary `msa_e2e::` and `table_vector_e2e::` suites in `gamja` |
| **Console Web Gates** | `mise run check:web` | N/A | `npm --prefix crates/dashboard/web run typecheck` + Vitest (covering EN/KO parity, 0 em-dash/`<select>`/`style={{`/`transition-all`, 3-band Overview, 7-menu User Space, COW branch & time-travel UI, Unified Projections Mount UI, Auto-RAG `AutoRagPanel`, Ransomware Shield & WORM Locks `ShieldSection`, Admin-only `PilotWidget` + `DecisionAiCardDrawer`, strict CSP `ui/dist` gate) + deterministic `vite build` |
| **Chaos Harness** | `./dev/chaos/run_chaos.sh` | `--quick` (`1`) / `--lab` (`0`) | `6` deterministic fault-injection scenarios with explicit recovery SLOs and RPO=0 invariants ([`dev/chaos/README.md`](../dev/chaos/README.md)) |
| **Cross-Arch Lint** | `cargo clippy --locked --workspace --all-targets --target x86_64-unknown-linux-gnu -- -D warnings` | N/A | Verifies `x86_64` AVX2/FMA/SSE2 SIMD intrinsics and Linux-only CSI/ioctl paths alongside ARM64 CI |
| **Benchmarks** | `cargo run --release -p bench -- ...` | Real `volume::Store` sync | Serial closed-loop `native-pool-image` I/O benchmark + `--vector-bench` seeded hybrid RAG / ANN / MaxSim suite + `--kv-bench` KV hotpath & `OverlayWal` group-commit suite ([`apps/bench/README.md`](../apps/bench/README.md)) |

### Component Inner-Loop Commands

`dev/checks/run.sh` routes `build`, `test`, and `check` across `affected` (default), `changed`, `web` (the React Console frontend in `crates/dashboard/web`), any MSA alias (`controller`, `agent`, `console`, `autopilot`, `gw-s3`, `gw-table`, `gw-nfs`, `gw-registry`, `gw-webdav`, `csi`, `cli`), or any workspace crate (`volume`, `pool`, `vector`, `table`, etc.). See [`dev/checks/README.md`](../dev/checks/README.md).

## 2. CI Execution (`ubuntu-24.04`)

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs on GitHub-hosted `ubuntu-24.04` cloud runners using `dev/checks/` and `dev/nextest.toml`:

1. Ephemeral `TMPDIR` workspaces under `$RUNNER_TEMP` on the Linux `ubuntu-24.04` runner filesystem back `fast`, `durability`, and `heavy` nextest runs.
2. On PRs and `main` pushes, four jobs run: `fmt` (`cargo fmt --all --check`), `web` (`npm ci`, `typecheck`, `build`, `test` in `crates/dashboard/web`), `lint` (`dev/checks/dag.sh` + workspace `cargo clippy --locked --workspace --all-targets -- -D warnings`), and `test-and-deploy` (`bash dev/checks/run.sh build bins`, `--profile fast`, real-sync `--profile durability`, and `python3 dev/checks/deploy.py`).
3. On the nightly schedule (`0 18 * * *` UTC) or manual `workflow_dispatch`, `heavy-nightly` executes `--profile heavy --run-ignored only` followed by `--profile durability` with `GAMJA_TEST_FAST_SYNC=0`.

## 3. Chaos Scenarios (`dev/chaos`)

[`dev/chaos/scenarios.json`](../dev/chaos/scenarios.json) defines six bounded RPO=0 fault scenarios:

| Scenario | Fault Injected | Invariant Verified |
| --- | --- | --- |
| `leader_kill` | `SIGKILL` on active Raft controller leader mid-flight | Single-commit `Epoch E -> E+1`, stale leader fenced, contiguous BLAKE3 audit chain |
| `network_partition_minority` | `100%` bidirectional drop isolating `1/3` or `2/5` minority zone | Minority refuses mutations fail-closed; majority continues; rejoined minority reconciles monotonically |
| `gray_failure_nvme_slow` | `450 ms +/- 100 ms` NVMe latency spike on `3/10` disks | Isolation brake caps simultaneous isolations at `max(1, healthy / 10)`; write-approval and `FLUSH` hold |
| `bit_rot_corrupt_shard` | Silent 64-byte corruption at offset `4096` on `k=4, m=2` stripe | `P2` `BitRotScrubber` detects and parity-heals with `0` corrupted client reads |
| `disk_full_quota_pressure` | Soft (`80%`) / Hard (`95%`) tenant quota + `98%` physical fill | ILM reclaims on soft threshold; hard/`ENOSPC` fails closed; healthy tenant stays isolated |
| `rolling_upgrade_under_load` | `ClusterFeatureGate` staged rollout (`batch=1`) + conflicting maintenance op | Continuous writes complete with zero loss; concurrent maintenance guard rejects conflict |

## 4. Vector and KV Benchmarks (`--vector-bench`, `--kv-bench`)

Running `gamja-bench <new-dir> --vector-bench` ([`apps/bench/src/vector_bench.rs`](../apps/bench/src/vector_bench.rs) and [`apps/bench/src/vector_bench_sota.rs`](../apps/bench/src/vector_bench_sota.rs)) constructs a deterministic seeded corpus inside a fresh `TableEngine` (`2,048` 128-d dense + BM25 docs across `16` clusters, `16` `<1%` selectivity needle docs, and `256` 64-d multi-vector docs with `40` tokens/doc) and outputs `vector_result.json` across seven workloads:

1. **Dense ANN**: `SPFresh` + `FWHT` + `RaBitQ4` + `FastScanBlock32` (`nprobe=8`, `oversample=4`, `top_k=10`).
2. **Hybrid RRF**: Dense `RaBitQ4` + Sparse BM25 `BlockMaxWandIndex` fused with `RRF(k=60)`.
3. **Payload Filter Optimizer**: `<1%` selectivity `PreFilter` vs `PostFilter` latency and QPS comparison.
4. **Multi-Vector `MaxSim`**: `ExactF32` vs `RaBitQ4` late-interaction ColBERT scoring (`4` query tokens).
5. **Cascade Early-Stopping (`cascade_early_stopping`)**: RaBitQ 1-bit binary Stage-1 screening -> 4-bit `FastScan32`/`FastScan64` Stage-2 -> provable error-bound early-stopping exact rerank (`Recall@10 = 1.0`, `stage1_screened=102,400 -> stage1_kept=12,743` (`87.56%` Stage-1 pruned), `rerank_early_stopped=283` (`7.08%`), `22,830.4 QPS`, `p99=49.8 us`).
6. **Concurrent Micro-Batch GEMM (`concurrent_microbatch_gemm`)**: `32` threads x `100` queries (`3,200` total) through `MicroBatchFusion` across shared `AlignedBlock32` posting lists vs serial `0 us` bypass (`Recall@10 = 1.0`, `106` fused batches / `3,139` fused queries, avg `29.61` queries/batch; serial bypass `bypassed_count=100`, `22,874.8 QPS`).
7. **Multi-Partition Pushdown (`multi_partition_pushdown`)**: `4`-shard parallel `std::thread::scope` scatter-gather with `include_item=false`, `O(K)` merge, and selective `<= top_k` `BatchGet` hydration (`Recall@10 = 1.0`, `4,650,448 B -> 1,774,317 B` = `61.85%` wire byte reduction, `2,113.1 -> 4,341.4 QPS` (`2.05x`), `p99 841.8 -> 330.8 us` (`2.55x`)).

Running `gamja-bench <new-dir> --kv-bench` ([`apps/bench/src/kv_bench.rs`](../apps/bench/src/kv_bench.rs)) exercises `volume::Store` hotpaths directly and outputs `kv_result.json`: `BranchPage`/`MemoizedPage` cached point reads, `PrefixFilter` negative lookups, 4-thread concurrent `OverlayWal` `GroupCommitter` durability, and reopen key verification.

On `aarch64` release builds (`seed=1`, `queries=100`, Recall@10 = `1.0`), PR #37 and PR #38 improved `dense_rabitq4_fastscan32` from `7,890 -> 17,195 QPS` (`p50 110.1 -> 46.0 us`, `p99 304.0 -> 179.9 us`, and `22,830.4 QPS` / `p99 49.8 us` on `cascade_early_stopping`), `hybrid_dense_bm25_rrf` from `1,278 -> 5,983 QPS` (`p50 740.4 -> 163.5 us`, `p99 1,228.1 -> 242.9 us`, `4.68x` QPS / `5.06x` p99), `table_engine_prefilter` from `9,242 -> 42,438 QPS` (`p50 104.2 -> 23.3 us`, `4.59x` QPS), and `multivec_maxsim` (`exact_f32` `5,632 QPS`, `rabitq4` `9,861 QPS`), while `--kv-bench` measured `466.8k QPS` point reads (`p50 1,292 ns`), `6.12M QPS` negative lookups (`125 ns`, `0` false positives), and `526.91 ops/s` 4-thread `OverlayWal` group commits (`600` reopen-verified keys, `0` errors).

## 5. Explicit Validation Boundaries

- **`GAMJA_TEST_FAST_SYNC=1` vs production**: Fast-sync skips OS `fsync`/`fdatasync` calls solely during `test:fast`, `test:e2e`, and `--quick` loops. `crates/volume/src/device/direct_io/mod.rs` forbids compiling `test-fast-sync` into release builds at compile time, and `test:durability` / `test:heavy` always run with `GAMJA_TEST_FAST_SYNC=0`.
- **Simulated / VM vs bare-metal hardware**: GitHub-hosted `ubuntu-24.04` cloud runners exercise single-host Linux syscalls in ephemeral cloud VMs, and `dev/chaos --quick` runs local-process simulation. Multi-node bare-metal NVMe power-loss pull tests, multi-rack switch partitions, and external IR corpora (BEIR / MS MARCO / BigANN) are not covered by automated CI and require dedicated hardware qualification.
- **Process RSS vs `volume::Budget`**: Store memory limits (`32 MiB` default) meter requested Store allocations and S3-FIFO cache pages; total container/process RSS also includes TLS state, network buffers, allocator fragmentation, and OS page cache.
