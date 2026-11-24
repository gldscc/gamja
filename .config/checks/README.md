# 개발과 검증

루트의 `.mise.toml`이 도구 버전과 작업 이름을 관리한다. 저장소 루트에서
`mise install`로 Rust, Python, Helm, Docker Compose, `cargo-nextest`를 준비한다.
Helm 검사에는 시스템 Ruby와 표준 YAML 라이브러리가 필요하다. Docker 이미지
빌드에는 Docker CLI와 실행 중인 데몬이 필요하다.

| 명령 | 범위 |
| --- | --- |
| `mise run build server` | 저장소 서버 바이너리 |
| `mise run build control-plane` | 저장 배치 제어면 바이너리 |
| `mise run test control-plane` | 제어면 패키지와 장애 격리 회귀 검사 |
| `mise run build block-csi` | Block CSI 바이너리 |
| `mise run build all` | Rust 워크스페이스 빌드 |
| `mise run test server` / `mise run test block-csi` | 선택한 패키지 테스트 |
| `mise run test fast` | 비프로덕션 dev/test 전용 `GAMJA_TEST_FAST_SYNC=1`으로 일반 워크스페이스 테스트를 `cargo-nextest`로 병렬 실행 |
| `mise run test durability` | 실제 OS sync(`GAMJA_TEST_FAST_SYNC=0`)로 장애·SIGKILL·flush 경계·복구 테스트 실행 |
| `mise run test heavy` | 실제 OS sync(`GAMJA_TEST_FAST_SYNC=0`)로 `#[ignore = "heavy: ..."]` 장기·고부하 스트레스 테스트 실행 |
| `mise run test all` | `test:fast`와 `test:durability` 순차 실행 (`#[ignore]` 수동/heavy 시험 제외) |
| `mise run check rust` | Rust 워크스페이스 컴파일 검사 |
| `mise run check format` | Rust 워크스페이스 포맷 검사 |
| `mise run check docker` | Compose 기본 구성과 Block·NFS·Registry 오버레이의 렌더링 및 native 설정 검사 |
| `mise run check helm` | 서버·제어면·Block CSI 차트의 lint·렌더링 및 native 설정 검사 |
| `mise run check deploy` | Docker와 Helm 설정 검사 |
| `mise run check all` | Rust 포맷·컴파일 검사와 배포 설정 검사 |
| `mise run build docker` | 현재 Docker 컨텍스트에 서버·제어면·Block CSI 이미지 빌드 |

Docker 빌드는 `gamja:local`, `gamja-control-plane:local`, `gamja-block-csi:local`을 기본 이미지 태그로
사용한다. `GAMJA_IMAGE`, `GAMJA_CONTROL_PLANE_IMAGE`, `GAMJA_BLOCK_CSI_IMAGE`로 바꿀 수 있다.

배포 설정 검사는 서버를 빌드한 뒤 실제 `native check-config`로 렌더링 결과를
검증한다. Compose 렌더링은 mise가 제공한 standalone CLI를 우선 사용하며
`GAMJA_COMPOSE_BIN`으로 다른 CLI를 지정할 수 있다. 서버 바이너리를 직접
지정하려면 `GAMJA_BIN=/path/to/gamja mise exec -- python3 .config/checks/deploy.py`
를 실행한다.

설정 검사에서는 컨테이너를 실행하거나 클러스터에 리소스를 적용하지 않는다.
실제 PVC 연결·장애 전환·Ingress 검증은 별도의 배포 환경에서 수행한다.

별도 lint 검사는 `mise exec -- cargo clippy --workspace --all-targets --locked -- -D warnings`로 실행할 수 있다.
