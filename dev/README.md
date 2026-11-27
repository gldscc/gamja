# Development and Verification

Toolchain versions and top-level tasks live in [`.mise.toml`](../.mise.toml) and [`.config/checks/README.md`](../.config/checks/README.md). Install Rust, Python, Helm, Docker Compose, and `cargo-nextest` from the repository root with `mise install`. Helm manifest checks also require system `ruby` with its standard YAML library, and Docker image builds require a running Docker daemon.

## Directory Layout

| Path | Purpose |
| --- | --- |
| [`../.config/checks/README.md`](../.config/checks/README.md) | `build`, `test`, and `check` orchestration, affected-crate selection, and `deploy.py` |
| [`chaos/README.md`](chaos/README.md) | Deterministic RPO=0 fault-injection scenarios (`scenarios.json`, `run_chaos.sh`) |
| [`compose/tests/README.md`](compose/tests/README.md) | Compose HTTPS, drain, WebDAV, and kernel NFS integration tests |
| [`helm/tests/check.py`](helm/tests/check.py) | Helm template rendering and invalid-values rejection checks |
| [`registry/tests/README.md`](registry/tests/README.md) | OCI Distribution client interoperability fixtures and tests |
| [`benchmarks/README.md`](benchmarks/README.md) | Load generators, Linux cgroup/disk observer, and window merger |
| [`verification/`](verification/) | Recorded measurement logs and raw instrumentation artifacts |

## Unified Command Matrix (`build` / `test` / `check`)

Every local workflow uses one of three top-level verbs (`build`, `test`, `check`) with a target scope (`affected`, `changed`, `<component|crate>`, or `all`), dispatched by `.config/checks/run.sh` (`bash .config/checks/run.sh --help`).

### `build`

| Command | Behavior |
| --- | --- |
| `mise run build` (`bins`) | Build all 10 MSA binaries (`gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-{s3,nfs,registry,webdav,table}`, `gamja-csi`, `gamja`) |
| `mise run build affected` | Build modified crates and transitive reverse dependents |
| `mise run build changed` | Build only directly modified crates (`--changed-only`) |
| `mise run build <component\|crate>` | Build one MSA alias (such as `agent`, `gw-table`) or any workspace crate (such as `volume`, `vector`) |
| `mise run build all` | Build the full workspace (`cargo build --locked --workspace`) |
| `mise run build docker [component]` | Build all 10 non-root component Docker images (or a single named component) |

### `test`

| Command | Behavior |
| --- | --- |
| `mise run test` (`affected`) | Inner loop: test affected crates with `GAMJA_TEST_FAST_SYNC=1` (`--profile fast`) |
| `mise run test changed` | Test only directly modified crates (`--changed-only`) |
| `mise run test <component\|crate>` | Test a single MSA alias or crate under `--profile fast` (`cli` builds all 10 binaries first) |
| `mise run test:e2e` (`test e2e`) | Multi-process 10-binary MSA E2E suite (`--profile e2e`) |
| `mise run test:fast` (`test fast`) | **Gate 1 (Fast)**: full workspace tests with `GAMJA_TEST_FAST_SYNC=1` |
| `mise run test:durability` (`test durability`) | **Gate 2 (Durability)**: crash, `SIGKILL`, flush barriers, recovery, and MSA E2E with real OS sync (`GAMJA_TEST_FAST_SYNC=0`) |
| `mise run test:heavy` (`test heavy`) | **Gate 3 (Heavy Soak)**: `#[ignore = "heavy: ..."]` stress tests with `GAMJA_TEST_FAST_SYNC=0` |
| `mise run test all` | Run `test:fast` followed by `test:durability` |

### `check`

| Command | Behavior |
| --- | --- |
| `mise run check` (`affected`) | `cargo fmt --all --check` + `clippy --all-targets -- -D warnings` on affected crates |
| `mise run check changed` | `cargo fmt --all --check` + `clippy -D warnings` on directly modified crates |
| `mise run check <component\|crate>` | `clippy --all-targets -- -D warnings` on one MSA alias or crate |
| `mise run check:fmt` | Workspace formatting check (`cargo fmt --all --check`) |
| `mise run check:lint` | 10-binary Cargo DAG isolation proof (`.config/checks/dag.sh`) + full workspace `clippy -D warnings` |
| `mise run check:deploy` | Build all 10 MSA binaries, render Compose + 3 Helm charts, and validate configs via each binary's `check-config` |
| `mise run check:all` | Run `check:fmt`, `check:lint`, and `check:deploy` in order |

## `GAMJA_TEST_FAST_SYNC` Safety Boundary

`GAMJA_TEST_FAST_SYNC=1` skips `fsync`/`fdatasync` only in debug/test builds (`fast` and `e2e` profiles) so local loops stay fast while keeping fault-injection hooks and flush accounting active. `crates/volume/src/device/direct_io/mod.rs` enforces a compile error if `test-fast-sync` is enabled in a release build. All `durability` and `heavy` runs set `GAMJA_TEST_FAST_SYNC=0` to exercise real OS sync barriers.

## Deployment Config Validation and CI

Run `mise run check deploy` (or `mise run check deploy docker` / `mise run check deploy helm`) from the repository root. You can override the standalone Compose CLI with `GAMJA_COMPOSE_BIN` or pass prebuilt binaries via `GAMJA_BIN_DIR=/path/to/target/debug mise exec -- python3 .config/checks/deploy.py`. Render validation does not start containers or modify any Kubernetes cluster; live PVC attachment, failover, and Ingress behavior must be tested in a target cluster or Compose lab.

GitHub Actions (`.github/workflows/ci.yml`) runs the full 6-stage pipeline (`check:fmt`, `check:lint`, `build + test:fast`, `crates/dashboard/tests/ui.mjs`, `test:durability`, `check:deploy`) inside a Linux ARM64 container on `m1pro-ci` backed by an ext4 `/tmp` volume for real `O_DIRECT`, `statx(DIOALIGN)`, and `io_uring` coverage.
