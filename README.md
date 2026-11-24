# Gamja

Rust로 구현하는 범용 S3·NFS·WebDAV·OCI 레지스트리·Block 저장소. 디스크 상주 인덱스, 제한된 작업 버퍼, 청크 중복 제거·압축으로 데이터가 커져도 전체 청크 목록을 RAM에 올리지 않는 구조를 사용한다.

기본 실행은 **저장 엔진을 내장한 메인 프로세스 하나**다. 외장 Storage Agent, 에이전트 등록, 원격 디바이스 소유권 계층은 만들지 않는다. 유지보수와 소유자 교체는 요청 수용 중단 → 실제 작업 종료 대기 → checkpoint → 디바이스 소유권 해제 순서의 drain으로 관리한다.

## 실행

배포에는 [Docker Compose·Helm 설치 가이드](deploy/README.md)를, 개발 검증과 부하 측정에는 [개발 도구 안내](dev/README.md)를 사용한다.

```sh
cargo build -p gamja
cargo run -p gamja -- native help
cargo run -p gamja -- native create-image /tmp/gamja.img 536870912
```

[네이티브 설정 예제](apps/gamja/src/daemon/native/examples/native.toml)를 복사하고 `devices`, 소켓, IdP, 포트와 bucket을 환경에 맞춘다. 상대 경로는 설정 파일 위치 기준이다. `serve`는 기존 Pool만 열며, 누락되거나 형식을 모르는 디바이스를 자동 포맷하지 않는다.

```sh
cargo run -p gamja -- native serve /absolute/path/native.toml
cargo run -p gamja -- native control /absolute/path/run/native.sock status
cargo run -p gamja -- native control /absolute/path/run/native.sock drain
```

`drain`의 성공 응답은 프로토콜 작업·blocking worker·read view가 종료되고 checkpoint와 마지막 Pool 참조 해제가 끝난 뒤에 보낸다. 실행 중인 Pool을 다른 프로세스에서 열면 독점 소유권 검사로 거부한다. 장애나 drain timeout은 성공으로 바꾸지 않는다.

NFS 상태까지 계획적으로 넘길 때는 `control ... handoff` 응답의 token을 후속 `native serve <config> <token>`에 전달한다. 기존 소유자가 소유권을 해제한 뒤 후속 소유자가 시작한다. 전체 데이터를 복사하는 절차는 없다. 실제 Kubernetes PVC·CSI 환경의 무중단 전환은 아직 검증하지 않았다.

오프라인 이미지·디바이스 추가와 확장은 `native join-image`, `join-device`, `grow-image`, `grow-device`를 사용한다. 먼저 메인을 drain하고 종료한다. 추가 후 설정의 로컬 `devices` 목록을 갱신한다. 기존 데이터의 해시를 다시 계산하지 않는다. 콘솔에서는 장치 추가·확장과 drain 후 물리 교체·멤버 제거·자동 재시작을 지원한다. 제어 장치0은 제거 대신 교체하며 OS 장치 축소는 지원하지 않는다. [장치 수명주기](crates/dashboard/LIFECYCLE.md)에 복구·호환성·I/O 중단 범위를 설명한다. 실제 Linux 블록 디바이스 초기화는 파괴적 작업이므로 전용 명령과 `--destroy-existing-data` 인자가 필요하다. 개발 테스트는 임시 이미지에만 수행한다.

## 구현 범위

| 영역 | 현재 구현 |
| --- | --- |
| Native 저장소 | 명시적 raw/image 초기화, 단일 온디스크 포맷(`gamja-native-pool`, packed tree page·banked witness·witnessed root), 로컬 복수 디바이스, 안정된 UUID/ID, checked COW tree, 제한된 트랜잭션·캐시·read view, 공통 Store 승인 엔진(`volume::journal::approval`·`pool::approval`) |
| 데이터 | FastCDC 16/64/256 KiB, BLAKE3, tenant 단위 정확한 중복 확인, Zstd/raw fallback, 짧은 청크 handle, 공유 불변 Manifest 범위 조회 |
| 파일 | stable inode, directory·hardlink·symlink, sparse 범위 변경, truncate, 원자적 rename, 전체 업로드 base + 64 KiB 수정 블록 |
| S3 | SigV4, 주요 object API·range·copy·list, multipart, 체크섬, 원자적 속성·조건부 공개, 재시작 가능한 multipart 상태 |
| NFS | 실제 NFSv4.0 TCP/RPC, OPEN·lock·재전송·lease/grace, FILE_SYNC, 계획적 상태 동결·복원 |
| WebDAV | 인증 HTTP 리스너의 `/dav/SHARE/`, OIDC Bearer·단기 자격 증명·세션 인증, NFS와 동일 파일시스템 공유, 영속 lock·조건부 게시·사용자 속성 |
| OCI Registry | Distribution v1.1.1 대상 push/pull·resumable upload·SHA-256·manifest/index/tag·mount·referrers·삭제, 별도 OIDC repository 권한 |
| Block·CSI | 독립 COW Block owner(`block::cold` 유휴 구간 불변 Zstd 압축 포함), `apps/block-csi` Controller·Node(Redfish 전원 장애 복구·온라인 lane 이전), `drivers/block` Linux 커널 `blk-mq`/kTLS 단일 경로 |
| 배치·제어면 | `crates/placement` 용량·가중치 기반 배치 계산, `apps/control-plane` 독립 토폴로지 제어면(데이터 I/O 경로와 분리) |
| 인증 | 외부 OIDC claim→RBAC 역할·리소스 범위, 일반 사용자/관리자 대시보드, 제한된 수명의 S3 STS 자격 증명, 로컬 admin 하나의 초기화·복구 API |
| 복구·GC | 결정 outbox, 디스크 기반 생존 표시, drain 후 세그먼트 재사용·제한된 재배치, 실제 subprocess 종료와 I/O 오류·torn-write 시험 |

Native 모드는 Namespace·파일·청크·인증·NFS·WebDAV lock·multipart·registry의 영속 상태를 같은 raw COW root에 둔다. 미출시 단계이므로 구버전 포맷 호환이나 자동 마이그레이션 경로 없이 단일 표준 온디스크 포맷만 유지하며, 형식이 맞지 않는 저장소는 명시적으로 거부한다. Block은 독립 COW Pool 또는 공통 승인 경로로 운영한다. HTTP spool은 승인 전의 임시 작업 공간이고 영속 multipart/registry part는 Pool에 저장한다. 일반 모듈 RPC 어댑터는 남겨 두지만 native 실행에서 원격 저장 에이전트로 사용하지 않는다.

이것은 운영 적합성이나 전체 S3/RFC 호환성 인증을 뜻하지 않는다. NFSv4.1/GSS, 전체 AWS IAM, 온라인 GC의 p99 보장, 실제 NVMe 전원 장애·장기 운영 검증은 남아 있다. GC는 `native gc <config>`와 `native gc-physical <config>`로 drain 후 실행한다. 주소 재사용과 OS 이미지 크기 축소는 다르며, 온라인 GC·실제 장치 검증은 [로드맵](docs/roadmap.md)에 구분한다.

## 메모리·성능 검증

Native Store 기본값은 요청 메모리 예산 32 MiB, 페이지 캐시 2 MiB다. 데이터 전체에 비례하는 RAM hash map이나 전역 Bloom filter를 두지 않고, 디바이스 수·세션·대기자·결과 크기·작업 동시성을 별도로 제한한다. 이 예산은 allocator·네트워크·스택·OS 페이지 캐시를 포함한 프로세스 RSS 상한이 아니다.

S3·registry의 공통 [스트리밍 bridge](crates/streaming/README.md)는 기본 64 KiB 버퍼 2개 안에서 생산자·큐·소비자가 보유한 frame을 함께 제한한다. 짧은 응답은 더 작은 버퍼·개수를 사용하고, native에서는 할당 전에 같은 Store 예산을 예약한다. RAW decoding의 추가 사본을 없애고 범위 요청 안에서 입력·Zstd 출력 버퍼와 context를 재사용한다. HTTP payload로 옮기는 복사는 남으며, [메모리 소유권 불변식](docs/architecture.md#스트리밍-버퍼와-메모리-소유권)은 프로세스 전체 RSS 보장과 구분한다.

Linux VM의 [S3/NFS 부하·최적화](dev/verification/2026-11-14-load.md), [동일 코퍼스 NFS 조회 비교](dev/verification/2026-11-14-point-lookup.md), [OCI 공식 suite·Docker·drain·메모리 검증](dev/verification/2026-11-14-registry.md)을 보존한다. 최종 S3/registry 프로필은64 MiB 동시2 업로드·전체 GET 검증·관리자 로그인 뒤 같은 PID의60초 idle RSS20.50 MB였다. 선택적 libc 설정을 사용한 결과이며 cgroup 전체 사용량은194.82 MB로 page cache와 구분한다. 수억 청크·실제 장치·장기 p99 상한을 뜻하지 않는다.

이전 macOS arm64 측정에서 빈 512 MiB 이미지에 S3·NFS·auth와 admin 초기화를 켠 release 메인은 반복 측정에서 RSS 25.58–25.78 MiB, Darwin physical footprint 약 21.58 MiB였다. 다른 실행의 늦은 RSS 표본 6.8 MiB는 재현되지 않았다. 같은 기능의 debug 시작 표본은 34,352 KiB였다. **release의 이 빈 이미지 조건에서는 30 MB 아래지만 대용량·고부하의 상한을 증명하지는 않는다.** ps RSS와 physical footprint·peak·cgroup 전체 사용량은 구분한다. 수억 청크·실제 NVMe 혼합 부하의 p99 역시 아직 측정하지 않았다. [원시 측정값·재현 코드](apps/gamja/src/daemon/native/measurements/README.md)를 제공하며 reference benchmark 결과를 native 결과로 대체하지 않는다.

데이터 플레인과 제어면(`apps/block-csi`·`apps/control-plane`)은 모두 단일 native `volume::Store`로 통합되어 있으며, 별도의 파일/`redb` 의존성은 워크스페이스 전체에서 제거했다. CLI는 `gamja native ...` 경로를 사용하고, `gamja-bench`는 새 sparse 이미지에서 실제 `pool::Pool` 쓰기·읽기·재시작을 측정한다(`--native` 플래그는 호환성 no-op으로 허용). 실행 방법과 한도는 [bench 문서](apps/bench/README.md)를 따른다.

[후속 업로드·다운로드 검증](dev/verification/2026-11-14-transfers.md)은 고정 payload 풀과 RAW 복사 제거·요청 내 decoder 재사용을 확인했다. 기본 전송 RSS peak는 기존20.41→20.32 MB로 차이가 작았고 idle RSS는 증가했다. 개선 범위는 정확한 동시 payload 상한과 할당 재사용이며 전체 RSS 절감 보증과 구분한다.

[후속 낭비 제거](dev/verification/2026-11-14-no-waste.md)에서는 버퍼·worker·예산을 유지하고 잘못된 요청을 본문 전에 거절하며 registry 완료 part 읽기2N→N, 64 KiB PUT의 temp fsync 제거로 건당5→4회 동기화를 확인했다. 입력은 flush하고 실제 영속 공개 위치의 장벽은 유지한다.

[제품 hot path 추가 개선](dev/verification/2026-11-14-hotpath.md)은 고정 길이 키의 힙 할당, GC의 overflow 중복 순회, Registry 헤더 복사와 잘못된 COPY의 본문 읽기를 제거한다. 같은 locator 조회 1,000회의 할당은4,000→1,000회였으며 RSS·서비스 p99와는 구분한다.

[실제 세 프로토콜 A/B](dev/verification/2026-11-15-protocol-comparison.md)에서는 개선과 회귀가 함께 관측됐다. 수정 후 기본 설정의 post-load idle RSS는53.12 MB로 목표를 넘었고, 기존 선택 glibc 프로필의 별도 재부하 후에는21.25 MB였다. 기본 설정의30 MB 달성을 주장하지 않는다.

[Registry·NFS 쓰기 경로 개선](dev/verification/2026-11-15-writepath.md)은 한도를 유지하고 커밋·조회·복사·잠금을 줄였다. 64 KiB·동시4 반복3회의 p99 중앙값은 Registry381.93→212.47 ms, NFS45.48→30.52 ms였다. 큰 요청 등의 회귀와 기본 idle53.96 MB 미달도 함께 기록한다.

## 개발

도구 버전은 mise에서 관리한다. 전체 검증은 다음 명령을 사용한다.

```sh
mise install
mise run build all
mise run test all
mise run check all
```

컴포넌트별 빌드·테스트와 Docker 이미지 빌드는 [개발 검사 안내](.config/checks/README.md)를 참고한다.

## 배포

[deploy/](deploy/README.md)에서 Docker Compose와 Helm 템플릿을 관리한다. 모든 native 설정 필드는 `GAMJA_CONFIG__` 환경변수로 덮어쓸 수 있고 Secret은 별도 환경변수·`_FILE`·Kubernetes Secret 참조로 주입한다. 배포는 내장 Pool 하나와 drain을 사용하며 일반 시작에서 자동 포맷하지 않는다.

레지스트리는 선택적으로 켠다. [OCI 설정과 Docker 로그인](crates/registry/README.md), [Compose registry overlay](deploy/docker/compose.registry.yaml), [Helm 설정](deploy/helm/README.md)을 따른다. S3 자격 증명이나 로컬 복구 admin 비밀번호를 registry 비밀번호로 사용하지 않는다.

## 문서

- [사용자 데이터 인터페이스](crates/dashboard/DATA.md): NFS·S3 파일 작업, 레지스트리 웹 관리, 권한·전송 한도
- [WebDAV](crates/webdav/README.md): `/dav/SHARE/` 인증·일관성·한도
- [Linux Block 커널 경로](drivers/block/README.md) · [Block CSI 차트](deploy/helm/charts/block-csi/README.md): `blk-mq`/kTLS 데이터 경로, 온라인 lane 이전, Redfish 장애 복구
- [아키텍처](docs/architecture.md): 저장·커밋·소유권·drain
- [코드베이스](docs/codebase.md): 폴더 책임과 의존 방향
- [로드맵](docs/roadmap.md): 구현 상태와 남은 검증
- [Chunk Index](docs/chunk-index.md), [메모리·디스크 연구](docs/research-memory-disk.md): 정보량 하한과 조회 비용
- [검증 계획](docs/validation.md), [native 메인](apps/gamja/src/daemon/native/README.md)

[1 MiB 쓰기 경로 재검증](dev/verification/2026-11-15-largewrite.md)에서는 BLAKE3 portable 강제와 불변 페이지의 반복 검증을 제거하고 Registry clone·저장 I/O를 줄였다. 같은 allocator 정책의 전후3회 p99 중앙값은 Registry317.60→190.30 ms, NFS470.12→290.18 ms였다. 새 Linux 이미지 기본 allocator 정책에서 부하 후 idle RSS23.06 MB를 확인했다. NFS 단일 반복과 쓰기 증폭의 회귀, 기존 allocator 결과도 함께 보존한다.

[NFS 잔여 p99·쓰기 증폭 개선](dev/verification/2026-11-15-nfswrite.md)은 COW batch의 불균형 분할을 수정했다. 동일 입력·한도에서 1 MiB/C4 p99 중앙값은467.48→138.89 ms, block 쓰기 증폭은4.64→2.66배, 부하 후 idle RSS는24.99→22.27 MB였다. 기존 깊은 트리는 일반 갱신으로 자동 축소되지 않으며 명시적 rewrite/drained GC가 필요하다.

[기존 깊은 Pool 실제 drain·GC 검증](dev/verification/2026-11-15-gcrewrite.md)에서는 같은 정지 snapshot으로 비교했다. 기존 CLI GC가 root level8→2로 재구성했고, 동일 현재 코드의1MiB/C4 p99 중앙값953.81→223.41ms·쓰기 증폭4.17→2.52배를 확인했다. 호스트 정체·idle-sleep 방지 재측정도 보존했으며, 추가 조회 최적화는 일관된 이득이 없어 복구했다.

[NFS p99·호스트 정체 분리 검증](dev/verification/2026-11-15-nfstail.md)에서는 반복 헤더 검증·불필요한 wake-up을 줄이고, Linux 파일 이미지의 불필요한 inode 시간 동기화를 분리했다. 같은 한도의1MiB/C4·각6,000건에서 p99는231.44→173.46ms, API IOPS는37.69→40.76, 변경 후 idle RSS 최대21.07MB였다. 기존4개 durable barrier와 실패 fencing을 유지했고, 실제 guest 메모리 손실 뒤 S3·Registry·NFS SHA256을 확인했다. 이전 회귀·시험 도구 오류·VM 내부 TLS로 수행한 복구 검증 범위도 보고서에 보존한다.

[NFS 동시16·32와 대기열 검증](dev/verification/2026-11-15-nfsqueue.md)은 같은서버한도로측정했다. 서버RSS는약21.5MB수준을유지했고,8KiB고정metadata병합으로10MiB당pwrite4230→2538회를확인했다. 전체p99는C16 5.60→5.14초/C32 7.93→6.43초로관측됐지만,host정체·RPC직렬queue와실행산포가남아코드단독p99안정화로해석하지않는다. GC구간재사용시옛세대headerproof가남는결함도수정했으며fault·강제guest종료뒤SHA검증을통과했다.

[NFS 단일 TCP WRITE 병합 검증](dev/verification/2026-11-15-nfspair.md)에서는 이미 수신한 두 WRITE를 기존 내구성 트랜잭션 하나로 게시했다. 한도와 단일 TCP를 유지한 ABBA 비교에서 1 MiB·동시16/32 각각 전후4,096건의 p99는699→339 ms/6,401→1,482 ms, API IOPS는40.2→67.5/36.5→57.0이었다. 변경 후 idle RSS 최대20.89 MB, 전체 HWM 최대21.26 MB였으며, 별도10 MiB 진단에서 커밋160→80회·동기화640→320회를 확인했다. 다만 동시32의 gap 미검출 집단 p99는1,296→1,270 ms로 비슷했고, 본 비교의 동시4 p99는190→338 ms로 악화됐다. 별도 cold 대조에서는167.9→124.1 ms로 악화가 재현되지 않았지만 원인은 확정하지 않았다. 실제 게스트 강제 종료 후 S3·Registry·NFS 해시 검증을 통과했으며 안정적인 p99 상한이나 host 전원 장애 보장을 뜻하지 않는다.

[NFS 동시32 대기열·동시4 p99 개선](dev/verification/2026-11-16-nfsrpc.md)은 같은 설정 한도에서 내부 처리 단위를 최대4개 WRITE로 바꾸고, 추가 수신 버퍼를 기존32MiB 예산에 계상했다. 동일 snapshot의 ABBA·동시성별 전후4,096건에서 C4 p99는124.33→52.24ms, C32는585.41→397.38ms, C32 RPC 평균 대기는281.14→191.91ms였다. C32 API IOPS63.93→90.21·쓰기 증폭1.89→1.54배, 변경 후 idle RSS 최대22.17MB/HWM22.48MB를 확인했다. 두 인접 AB에서도 방향이 같았으며 10MiB 별도 진단의 커밋80→40회·동기화320→160회는 각 root의4개 barrier를 유지한 결과다. 실패한 초기 후보와 응답 전송 대조도 보존했다. 실제 게스트 강제 종료 후 승인된 S3·Registry·NFS 해시 검증을 통과했으며 공유 VM 밖의 장기 SLO·물리 전원 장애 보장은 아니다.

[NFS 직렬 경로의 중복 metadata 조회 감소](dev/verification/2026-11-16-nfspipe.md)는 worker·연결·그룹4개·32MiB 한도를 유지하고, 커밋 후 GETATTR의 성공 snapshot을 요청 그룹 안에서 공유하며 요청하지 않은 FSID/filehandle 계산을 생략한다. 같은 조건의 전후 각4,096건에서 C32 p99는720.43→622.95ms·IOPS70.40→72.79·RPC 평균 대기261.00→246.32ms였다. C4 p99는87.76→90.77ms, C16 pooled p50은220.12→252.79ms로 악화돼 전체 부하 개선으로 해석하지 않는다. 두 시간대의 CPU 속도 차이와 인접 AB 결과를 함께 보존했다. 변경 후 idle RSS 최대22.11MB/HWM22.59MB, 정상 재시작 및 실제 게스트 강제 종료 후 SHA 검증을 통과했다. 단일 TCP·writer 직렬화와 장기 SLO 검증은 남아 있다.
