# 개발과 검증

루트의 `.mise.toml`이 도구 버전과 12개의 핵심 작업을 관리한다. 저장소 루트에서
`mise install`로 Rust, Python, Helm, Docker Compose, `cargo-nextest`를 준비한다.
Helm 검사에는 시스템 Ruby와 표준 YAML 라이브러리가 필요하다. Docker 이미지
빌드에는 Docker CLI와 실행 중인 데몬이 필요하다.

## 3-동사 통합 명령 체계 (`build` · `test` · `check`)

모든 로컬 작업은 **3개 상위 동사(`build`, `test`, `check`) + 일관된 범위(`affected`, `changed`, `<component|crate>`, `all`)** 로 통일되어 있으며, `.config/checks/run.sh`가 컴포넌트·게이트 분배를 전담한다 (`bash .config/checks/run.sh --help`로 전체 문법 확인).

### 빌드 (`build`)

| 명령 | 동작 |
| --- | --- |
| `mise run build` (기본: `bins`) | 11개 MSA 바이너리(핵심 10개 + 선택 `gamja-autopilot`) 전체 빌드 (`mise run build bins`와 동일) |
| `mise run build affected` | 변경된 크레이트와 전이적 역의존 크레이트 빌드 |
| `mise run build changed` | 직접 수정된 크레이트만 빌드 (`--changed-only`) |
| `mise run build web` | 대시보드 React/Vite 프론트엔드 번들(`crates/dashboard/ui/dist`) 빌드 |
| `mise run build <component\|crate>` | 개별 MSA 별칭(예: `agent`, `autopilot`, `gw-s3`) 또는 임의 워크스페이스 크레이트(예: `volume`, `pool`) 빌드 |
| `mise run build all` | Rust 워크스페이스 전체 빌드 (`cargo build --locked --workspace`) |
| `mise run build docker [component]` | 현재 Docker 데몬에 11개 컴포넌트별 MSA 이미지 빌드 (별칭 지정 시 1개만 빌드) |

### 테스트 (`test`)

| 명령 | 동작 |
| --- | --- |
| `mise run test` (기본: `affected`) | **개발 내부 루프**: 변경된 크레이트와 전이적 역의존 크레이트만 `GAMJA_TEST_FAST_SYNC=1`으로 테스트 |
| `mise run test changed` | **초고속 편집 루프**: 직접 수정된 크레이트만 `GAMJA_TEST_FAST_SYNC=1`으로 테스트 (`--changed-only`) |
| `mise run test web` | 대시보드 프론트엔드 Vitest 단위·컴포넌트 스위트 실행 |
| `mise run test <component\|crate>` | MSA 별칭(예: `agent`, `autopilot`, `gw-s3`, `cli`) 또는 임의 워크스페이스 크레이트(예: `volume`, `pool`, `s3`)를 `--profile fast`로 테스트 (`cli`/`gamja` 실행 시 11개 MSA 바이너리 자동 빌드) |
| `mise run test:e2e` (`mise run test e2e`) | 11개 MSA 바이너리 기반 멀티프로세스 MSA E2E 스위트 (`--profile e2e`, 바이너리 자동 빌드) |
| `mise run test:fast` (`mise run test fast`) | **Gate 1 (Full Fast)**: 워크스페이스 일반 테스트 전체를 `GAMJA_TEST_FAST_SYNC=1` + `--profile fast`로 병렬 실행 |
| `mise run test:durability` (`mise run test durability`) | **Gate 2 (Durability)**: 실제 OS sync(`GAMJA_TEST_FAST_SYNC=0`)로 크래시·`SIGKILL`·flush 경계·복구·MSA E2E 실행 |
| `mise run test:heavy` (`mise run test heavy`) | **Gate 3 (Heavy Soak)**: 실제 OS sync(`GAMJA_TEST_FAST_SYNC=0`)로 `#[ignore = "heavy: ..."]` 장기·고부하 스트레스 실행 |
| `mise run test all` | `test:fast`와 `test:durability` 순차 실행 (`#[ignore]` heavy 시험 제외) |

### 검사 (`check`)

| 명령 | 동작 |
| --- | --- |
| `mise run check` (기본: `affected`) | `cargo fmt --all --check` + 영향받는 크레이트 `cargo clippy --all-targets -- -D warnings` |
| `mise run check changed` | `cargo fmt --all --check` + 직접 수정된 크레이트만 `clippy -D warnings` |
| `mise run check <component\|crate>` | 개별 MSA 별칭 또는 임의 워크스페이스 크레이트 `clippy --all-targets -- -D warnings` |
| `mise run check:fmt` (`mise run check fmt`) | Rust 워크스페이스 포맷 검사 (`cargo fmt --all --check`) |
| `mise run check:lint` (`mise run check lint`) | 11개 MSA 바이너리 Cargo DAG 격리 증명(`.config/checks/dag.sh`) + 워크스페이스 전체 `clippy --all-targets -- -D warnings` |
| `mise run check:web` (`mise run check web`) | 대시보드 프론트엔드 TypeScript(`tsc`) · Vitest 스위트 · Vite 프로덕션 빌드 검증 |
| `mise run check:deploy` (`mise run check deploy [docker\|helm]`) | 11개 MSA 바이너리 빌드 후 Helm(`deploy/controller`, `deploy/helm`, `charts/csi`) + 2-Zone Docker Compose(`compose.autopilot.yaml` 포함) 렌더링 및 실 바이너리 `check-config` 검증 |
| `mise run check:all` (`mise run check all`) | `check:fmt` → `check:lint` → `check:deploy` 순차 실행 |

### MSA 단축 별칭 (`<component>`)

`build`, `test`, `check`의 `<component|crate>` 자리는 아래 11개 MSA 단축 별칭과 모든 워크스페이스 크레이트 이름(`volume`, `pool`, `s3`, `nfs`, `transport` 등)을 모두 허용한다.

| 별칭 | Cargo 패키지 | 역할 |
| --- | --- | --- |
| `controller` | `gamja-controller` | 쿼럼 HA · 내장 CA · 감사 로그 |
| `agent` | `gamja-agent` | 스토리지 소유자 · 복제 · 온라인 GC |
| `console` | `gamja-console` | 무상태 UI · Guarded Admin · 선택적 Autopilot 프록시 |
| `autopilot` | `gamja-autopilot` | 선택적 독립 AI Ops 서비스 (`GAMJA_AI_API_KEY` 전담) |
| `gw-s3` | `gamja-gw-s3` | S3 프로토콜 게이트웨이 |
| `gw-nfs` | `gamja-gw-nfs` | NFSv4 프로토콜 게이트웨이 |
| `gw-registry` | `gamja-gw-registry` | OCI 레지스트리 게이트웨이 |
| `gw-webdav` | `gamja-gw-webdav` | WebDAV 게이트웨이 |
| `gw-table` | `gamja-gw-table` | DynamoDB 호환 Table & Vector 게이트웨이 |
| `csi` | `gamja-csi` | Block CSI Controller · Node |
| `cli` | `gamja` | 슬림 운영자 CLI · 멀티프로세스 MSA E2E |

## 컴포넌트 기반 개발 루프 (`.config/checks/affected.py`)

`.config/checks/affected.py`(순수 Python 3 표준 라이브러리)는 `git diff --name-only <base>...HEAD`, staged/unstaged 변경, untracked 파일과 `cargo metadata --no-deps --format-version=1`을 결합해 영향받는 크레이트만 선택하며 `build` · `test` · `lint` · `list` 4개 동사를 제공한다.

```sh
# 영향받는 크레이트 목록 확인
python3 .config/checks/affected.py list

# 변경된 크레이트 + 전이적 역의존 크레이트 테스트 / 검사 (기본 개발 루프)
mise run test
mise run check

# 직접 수정한 크레이트만 초고속 테스트 / 검사
mise run test changed
mise run check changed
```

- 루트 `Cargo.toml`, `Cargo.lock`, `.config/nextest.toml`이 변경된 경우에는 `--changed-only`를 주지 않는 한 안전하게 `--workspace`로 폴백한다.
- 문서·배포 파일만 변경되어 영향받는 Rust 크레이트가 0개이면 오류 없이 즉시 종료(`exit 0`)한다.
- 특정 바이너리나 크레이트만 집중 검증할 때는 `mise run test <component|crate>`(예: `mise run test agent`, `mise run test volume`)를 사용한다.

## 3-Gate 워크스페이스 및 CI 검증 체계 (`.config/nextest.toml`)

nextest 프로파일(`e2e`, `fast`, `durability`, `heavy`)은 `mise run test:<gate>`와 1:1로 대응한다.

| Gate | 명령 / 프로파일 | `GAMJA_TEST_FAST_SYNC` | 범위 및 실행 시점 |
| --- | --- | --- | --- |
| **MSA E2E** | `mise run test:e2e` (`--profile e2e`) | `1` (dev/test 전용) | 11개 MSA 바이너리 기반 멀티프로세스 MSA E2E 스위트. **컴포넌트 간 통합 빠른 확인용.** |
| **Gate 1 — Full Fast** | `mise run test:fast` (`--profile fast`) | `1` (dev/test 전용) | 워크스페이스 일반 테스트 및 멀티프로세스 MSA E2E 전체. **커밋·PR 준비 전 전체 기능·보안·경계 회귀 확인용.** |
| **Gate 2 — Durability** | `mise run test:durability` (`--profile durability`) | `0` (실제 OS sync) | 크래시·`SIGKILL`·flush 배리어·커밋 계측·교체·GC·장애 복구·MSA E2E 스위트. **쓰기 승인, `FLUSH`, writer 차단, 장애 복구 계약 변경 시 및 PR 통합 전 필수 검증.** |
| **Gate 3 — Heavy Soak** | `mise run test:heavy` (`--profile heavy --run-ignored only`) | `0` (실제 OS sync) | `#[ignore = "heavy: ..."]`로 분리된 대용량 병렬 업로드·장기 랜덤 B+Tree 변형 등 고부하 스트레스 테스트. **야간 CI(`schedule`) 및 대규모 저장 엔진 변경 시 실행.** |

### `GAMJA_TEST_FAST_SYNC` 비프로덕션 안전 경계

- `GAMJA_TEST_FAST_SYNC=1`은 **로컬 개발·테스트 빌드 전용 최적화**이며, 프로덕션/릴리스 바이너리에서는 컴파일 시점에 완전히 배제된다.
- `crates/volume`의 `test-fast-sync` 피처는 워크스페이스 크레이트의 `[dev-dependencies]`에서만 활성화되며, 일반(`normal`) 의존성 그래프에는 포함되지 않는다.
- `crates/volume/src/device/direct_io/mod.rs`는 `#[cfg(all(feature = "test-fast-sync", not(debug_assertions)))] compile_error!(...)`로 릴리스 빌드 활성화를 컴파일 오류로 차단한다.
- 환경 변수가 지정되지 않거나 `0`이면 테스트 빌드에서도 항상 실제 OS `fsync`/`fdatasync`(`io_uring` Fsync)를 수행한다. 또한 fast-sync 활성 시에도 장애 주입 훅과 flush 계측 회계는 그대로 유지된다.

### GitHub Actions CI 연계 (`.github/workflows/ci.yml`)

CI는 조직 셀프 호스트 러너 그룹 `m1pro-ci`(`[macOS, ARM64, m1pro]`)의 Colima Linux ARM64 Docker 데몬 위에서 `.github/ci/Dockerfile`과 `.github/ci/run.sh`를 통해 단일 Linux 컨테이너 파이프라인으로 실행된다. `gamja-m1pro-ci` 동시성 그룹으로 러너 충돌을 방지하고, 외부 포크 PR 실행은 차단하며, 브랜치별 영속 Cargo 캐시 볼륨(`gamja-ci-cargo-v1-main` / `gamja-ci-cargo-v1-review`)과 실행별 임시 ext4 `/tmp` 볼륨(실제 Linux `O_DIRECT` + `statx(DIOALIGN)` + `io_uring`)을 사용한다.

1. **`ci`** (`push` `main` / 동일 저장소 `pull_request` / `workflow_dispatch`): 단일 Linux ARM64 컨테이너 안에서 중복 빌드 없이 순차 검증.
   - `1/6 check:fmt` — `cargo fmt --all --check`
   - `2/6 console-web` — `crates/dashboard/web` `npm ci` + `typecheck` + `build` + `test` (`crates/dashboard/ui/dist`는 Git 추적 없이 온디맨드 빌드)
   - `3/6 check:lint` — `bash .config/checks/dag.sh` + `cargo clippy --locked --workspace --all-targets -- -D warnings`
   - `4/6 build + test:fast` — 11개 MSA 바이너리 빌드(`bash .config/checks/run.sh build bins`) + `GAMJA_TEST_FAST_SYNC=1` `cargo nextest run --locked --workspace --profile fast` (ext4 `/tmp`)
   - `5/6 test:durability` — `GAMJA_TEST_FAST_SYNC=0` `cargo nextest run --locked --workspace --profile durability` (ext4 `/tmp`, 실제 OS sync)
   - `6/6 check:deploy` — `run.sh --help` · `affected.py list --json` · `--profile e2e` 스모크 + `python3 .config/checks/deploy.py`로 2-Zone Compose 프로파일 및 `deploy/controller`·`deploy/helm`·`charts/csi` 렌더링과 실 바이너리 `check-config` 검증(클러스터 변경 없음)
2. **`heavy-nightly`** (`schedule` / `workflow_dispatch`): 실제 ext4 디스크 + `GAMJA_TEST_FAST_SYNC=0`으로 `test:heavy`(`--run-ignored only`) 및 `test:durability` 소크 검증 실행.

## Docker 및 배포 설정 검사

`mise run build docker`는 11개 컴포넌트별 이미지(`gamja-controller:local`, `gamja-agent:local`, `gamja-console:local`, `gamja-autopilot:local`, `gamja-gw-s3:local`, `gamja-gw-nfs:local`, `gamja-gw-registry:local`, `gamja-gw-webdav:local`, `gamja-gw-table:local`, `gamja-csi:local`, `gamja-cli:local`)를 빌드한다. 특정 컴포넌트 하나만 빌드하려면 `mise run build docker <component>`(예: `mise run build docker agent`)를 실행하며, 각 태그는 `GAMJA_*_IMAGE` 환경변수로 바꿀 수 있다.

배포 설정 검사(`mise run check deploy`, 또는 `mise run check deploy helm` / `mise run check deploy docker`)는 11개 MSA 바이너리를 빌드한 뒤 각 컴포넌트의 실제 `check-config` 명령으로 렌더링 결과를 검증한다. Compose 렌더링은 mise가 제공한 standalone CLI를 우선 사용하며 `GAMJA_COMPOSE_BIN`으로 다른 CLI를 지정할 수 있다. 바이너리 디렉터리를 직접 지정하려면 `GAMJA_BIN_DIR=/path/to/target/debug mise exec -- python3 .config/checks/deploy.py`를 실행한다.

설정 검사에서는 컨테이너를 실행하거나 클러스터에 리소스를 적용하지 않는다.
실제 PVC 연결·장애 전환·Ingress 검증은 별도의 배포 환경에서 수행한다.
