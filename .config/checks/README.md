# 개발과 검증

루트의 `.mise.toml`이 도구 버전과 작업 이름을 관리한다. 저장소 루트에서
`mise install`로 Rust, Python, Helm, Docker Compose, `cargo-nextest`를 준비한다.
Helm 검사에는 시스템 Ruby와 표준 YAML 라이브러리가 필요하다. Docker 이미지
빌드에는 Docker CLI와 실행 중인 데몬이 필요하다.

## 작업 명령

| 명령 | 범위 |
| --- | --- |
| `mise run build <component>` | 개별 MSA 바이너리 (`controller`, `agent`, `console`, `gw-s3`, `gw-nfs`, `gw-registry`, `gw-webdav`, `csi`, `cli`) |
| `mise run build:msa-bins` | 9개 MSA 바이너리 전체 빌드 |
| `mise run build all` | Rust 워크스페이스 전체 빌드 |
| `mise run build docker` | 현재 Docker 컨텍스트에 9개 컴포넌트별 MSA 이미지 빌드 |
| `mise run test:affected` | **개발 내부 루프(기본)**: 변경된 크레이트와 전이적 역의존 워크스페이스 크레이트만 `GAMJA_TEST_FAST_SYNC=1`으로 테스트 |
| `mise run test:affected:changed` | **초고속 편집 루프**: 직접 수정된 크레이트만 `GAMJA_TEST_FAST_SYNC=1`으로 테스트 |
| `mise run test <component>` | 개별 컴포넌트 테스트 (`controller`, `agent`, `console`, `gw-s3`, `gw-nfs`, `gw-registry`, `gw-webdav`, `csi`, `cli`) |
| `mise run test:msa` | 9개 실 바이너리 멀티프로세스 MSA E2E 스위트 실행 |
| `mise run test:fast` | **Gate 1 (Full Fast)**: 워크스페이스 일반 테스트 전체를 `GAMJA_TEST_FAST_SYNC=1` + `cargo-nextest`로 병렬 실행 |
| `mise run test:durability` | **Gate 2 (Durability)**: 실제 OS sync(`GAMJA_TEST_FAST_SYNC=0`)로 크래시·`SIGKILL`·flush 경계·복구·MSA E2E 실행 |
| `mise run test:heavy` | **Gate 3 (Heavy Soak)**: 실제 OS sync(`GAMJA_TEST_FAST_SYNC=0`)로 `#[ignore = "heavy: ..."]` 장기·고부하 스트레스 실행 |
| `mise run test:all` | `test:fast`와 `test:durability` 순차 실행 (`#[ignore]` heavy 시험 제외) |
| `mise run check:affected` | 변경된 크레이트와 역의존 크레이트에만 `cargo clippy --all-targets -- -D warnings` 실행 |
| `mise run check:format` | Rust 워크스페이스 포맷 검사 (`cargo fmt --all --check`) |
| `mise run check:dag` | 9개 MSA 바이너리의 Cargo 의존성 DAG 격리 증명 (`.config/checks/dag.sh`) |
| `mise run check:rust` | Rust 워크스페이스 전체 컴파일 검사 |
| `mise run check:docker` | 2-Zone Docker Compose 모든 프로파일(`default`, `init`, `nfs`, `registry`, `webdav`, `direct`, `ha`) 렌더링 및 실 바이너리 `check-config` 검증 |
| `mise run check:helm` | `deploy/controller`, `deploy/helm`, `deploy/helm/charts/csi` 차트의 lint·렌더링·거부 매트릭스 및 실 바이너리 `check-config` 검증 |
| `mise run check:deploy` | Docker와 Helm 렌더링 검증 일괄 실행 |
| `mise run check:all` | 포맷·DAG·컴파일·배포 검증 일괄 실행 |

## 컴포넌트 기반 개발 루프 (`.config/checks/affected.py`)

모놀리스 시절의 수동 큐레이션 프로파일 대신, `.config/checks/affected.py`(순수 Python 3 표준 라이브러리)가 `git diff --name-only <base>...HEAD`, staged/unstaged 변경, untracked 파일과 `cargo metadata --no-deps --format-version=1`을 결합해 영향받는 컴포넌트만 정확히 선택한다.

```sh
# 영향받는 크레이트 목록 확인
python3 .config/checks/affected.py list

# 변경된 크레이트 + 전이적 역의존 크레이트 테스트 (기본 개발 루프)
mise run test:affected

# 직접 수정한 크레이트만 초고속 테스트
mise run test:affected:changed

# 영향받는 크레이트만 clippy -D warnings 실행
mise run check:affected
```

- 루트 `Cargo.toml`, `Cargo.lock`, `.config/nextest.toml`이 변경된 경우에는 `--changed-only`를 주지 않는 한 안전하게 `--workspace`로 폴백한다.
- 문서·배포 파일만 변경되어 영향받는 Rust 크레이트가 0개이면 오류 없이 즉시 종료(`exit 0`)한다.
- 특정 바이너리나 크레이트만 집중 검증할 때는 `mise run test <component>`(예: `mise run test gw-s3`, `mise run test agent`)를 사용한다.

## 3-Gate 워크스페이스 및 CI 검증 체계 (`.config/nextest.toml`)

커밋·PR 준비 및 CI에서는 아래 3개의 워크스페이스 게이트를 사용한다.

| Gate | 명령 / 프로파일 | `GAMJA_TEST_FAST_SYNC` | 범위 및 실행 시점 |
| --- | --- | --- | --- |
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
   - `cargo fmt --all --check`
   - `bash .config/checks/dag.sh` (9개 MSA 바이너리 Cargo DAG 격리 증명)
   - `cargo clippy --locked --workspace --all-targets -- -D warnings`
   - 9개 MSA 바이너리 빌드 + `GAMJA_TEST_FAST_SYNC=1` `cargo nextest run --locked --workspace --profile fast` (ext4 `/tmp`)
   - `node --test crates/dashboard/tests/ui.mjs`
   - `GAMJA_TEST_FAST_SYNC=0` `cargo nextest run --locked --workspace --profile durability` (ext4 `/tmp`, 실제 OS sync)
   - `python3 .config/checks/deploy.py`로 2-Zone Compose 프로파일 및 `deploy/controller`·`deploy/helm`·`charts/csi` 렌더링과 실 바이너리 `check-config` 검증(클러스터 변경 없음)
2. **`heavy-nightly`** (`schedule` / `workflow_dispatch`): 실제 ext4 디스크 + `GAMJA_TEST_FAST_SYNC=0`으로 `heavy`(`--run-ignored only`) 및 `durability` 소크 검증 실행.

## Docker 및 배포 설정 검사

`mise run build docker`는 9개 컴포넌트별 이미지(`gamja-controller:local`, `gamja-agent:local`, `gamja-console:local`, `gamja-gw-s3:local`, `gamja-gw-nfs:local`, `gamja-gw-registry:local`, `gamja-gw-webdav:local`, `gamja-csi:local`, `gamja-cli:local`)를 빌드한다. 각 태그는 `GAMJA_*_IMAGE` 환경변수로 바꿀 수 있다.

배포 설정 검사는 9개 MSA 바이너리를 빌드한 뒤 각 컴포넌트의 실제 `check-config` 명령으로 렌더링 결과를 검증한다. Compose 렌더링은 mise가 제공한 standalone CLI를 우선 사용하며 `GAMJA_COMPOSE_BIN`으로 다른 CLI를 지정할 수 있다. 바이너리 디렉터리를 직접 지정하려면 `GAMJA_BIN_DIR=/path/to/target/debug mise exec -- python3 .config/checks/deploy.py`를 실행한다.

설정 검사에서는 컨테이너를 실행하거나 클러스터에 리소스를 적용하지 않는다.
실제 PVC 연결·장애 전환·Ingress 검증은 별도의 배포 환경에서 수행한다.

전체 lint 검사는 `mise exec -- cargo clippy --workspace --all-targets --locked -- -D warnings`로 실행할 수 있다.
