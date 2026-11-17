# 개발 로드맵

기본 방향은 **한 메인 프로세스에 내장한 raw Pool과 drain**이다. 외장 Storage Agent·온라인 장치 등록·원격 device routing은 개발 항목에서 제외한다. 아래의 ‘구현’은 해당 코드와 로컬 테스트가 있다는 뜻이며 운영 적합성·성능 목표의 달성을 뜻하지 않는다.

## M0. 코드베이스·계약 — 구현

단순한 crate 이름, 역할별 하위 폴더, streaming Object/Metadata/Blob/State 계약, 버전·operation identity·오류·조건부 공개를 구현했다. 일반 RPC 어댑터와 reference 엔진은 native 기본 배치와 구분한다.

## M1. raw 영속 엔진 — 구현, 실제 장치 검증 남음

로컬 device group·안정된 ID·명시적 이미지/블록 초기화·add/grow·checked tree/overflow·bounded transaction/cache/view·payload-before-root·witness 복구가 있다. fault injection은 write/flush/tear와 결과 불명확 상태를 검사한다.

남은 검증은 Linux 실제 block PVC·CSI attach/fencing, NVMe 전원 장애, writeback/sector 특성, full-device 조건이다. macOS 임시 이미지 시험을 이 검증으로 대체하지 않는다. 포맷 개발 중 이전 버전은 자동 변환하지 않는다.

## M2. 데이터·파일 경로 — 구현, 비용 최적화 남음

CDC·정확한 tenant별 dedup·압축·handle 기반 Manifest·범위 읽기, stable inode·sparse 수정·truncate·links·rename, 전체 PUT base + 부분 갱신 블록을 구현했다. native 작은 변경은 payload·extent·속성을 같은 root에 공개한다.

남은 항목은 대형 directory/list 비용, 장기적인 base+delta 재병합 정책, 작은 객체·작은 sync 쓰기의 padding/쓰기 증폭 계측과 추가 group commit이다. 데이터가 커져도 전체 목록을 RAM에 보관하지 않는 것과 일정한 조회 지연은 별개의 목표다.

## M3. GC·공간 재사용 — 오프라인 구현·이미지 검증

고정 snapshot에서 객체·직접 protocol state pointer·파일·orphan·private stage·통지 참조를 스트리밍하고, 디스크의 정확한 mark 집합으로 생존 여부를 판정한다. 전체 RAM HashSet은 없다. dead Manifest·hash entry를 정리하고 완전히 죽은 payload 세그먼트를 회수한다. 혼합 세그먼트 재배치는 pass당 하나로 제한하며, 생존 chunk handle은 유지한다. 미선택 혼합 세그먼트의 dead Locator는 정확한 물리 점유 정보로 남겨 다음 회수에 사용한다.

root 슬롯을 퇴역시키고 직접 reader까지 종료한 뒤 free inventory를 공개한다. 재사용 주소는 새 generation을 갖는다. 작은 live data tail은 닫지 않으며, 12회 tiny PUT·GC·재시작 시험에서 같은 data 세그먼트를 계속 활용했다. 현재 객체·pending/prepared·private state 보호, 잘못된 root/probe/공간 한도, root 게시 오류 후 재시작과 실제 세그먼트 재사용을 이미지에서 검증했다.

`native gc`는 보수적인 `gc-physical` sweep 후 논리 회수를 수행한다. 유지보수 전용 열기는 outbox 재생보다 먼저 admission을 닫으므로, 디스크가 찼을 때 새 COW 공간을 요구하는 통지 재생 때문에 확장·보수적 회수 진입이 막히지 않는다. queued 결정은 보존하고 정상 재시작이 재생한다.

전체 metadata 재작성은 O(N)이고 임시 scratch·새 root·복사 여유 공간이 필요하다. 부족하면 거부한다. 기본 mark scratch 한도는 디스크 1 GiB이며 큰 저장소는 명시적으로 조절한다. free는 엔진이 주소를 재사용할 수 있다는 뜻이다. 이미지 축소·hole punching·NVMe TRIM으로 OS 할당량을 줄이는 기능은 아니다. 온라인 GC·foreground I/O와의 p99 격리·실제 장치 검증은 남아 있다.

## M4. S3·NFS·인증 — 주요 경로 구현

S3 SigV4·주요 object/multipart/checksum API, NFSv4.0 stateful 프로토콜·lease/grace·locks/replay, OIDC→권한 매핑→STS S3 자격 증명을 구현했다. 로컬 admin은 복구용 하나이며 NFS 신원은 별도다. native multipart/NFS/identity의 영속 상태는 같은 raw Pool에 둔다.

실제 Linux Docker 이미지의 HTTPS S3·JWT/STS·admin 로그인과 Linux 커널 NFSv4.0 파일 I/O·root squash·종료/재시작·drain을 검증했다. 실행에서 드러난 Content-Encoding 보존, keep-alive 종료 지연, NFS 머신 clientid/UID 소유권 문제도 수정했다. [실행 보고서](../deploy/verification/2026-11-14-compose.md)를 따른다. 전체 S3 API·IAM 호환성, NFSv4.1·RPCSEC_GSS·kernel client 다종 검증은 남아 있다.

## M5. drain·계획적 교체 — 로컬 통합 구현

수용 중단·실제 worker 대기·NFS freeze·Store admission close·checkpoint·FD 해제 후 응답한다. 후속 메인은 기존 디바이스와 한 번만 사용하는 NFS token으로 복원한다. 평상시 하나의 메인이고 교체 시에만 old/new 메인이 일시적으로 존재할 수 있다.

남은 항목은 Linux container/PVC 환경의 fencing·비정상 종료·client 재연결·주소 전환, readiness/LB 전환과 장시간 상태 이관이다. Kubernetes rolling update나 RWO만으로 무중단을 보장하지 않는다.

## M6. 메모리·IOPS·p99 — 로컬 프로필 검증·규모 검증 남음

Linux VM의 S3/NFS 부하와 root 발행 축소, 조회 페이지의 borrowed decode를 검증했다. 별도 동일 코퍼스에서 NFS64 KiB READ 동시16의 p99는26.01→21.10 ms였다. 모든 p99가 개선된 것은 아니며 durable write 회귀도 보존한다. 최종 S3/OCI 프로필은64 MiB 동시2 업로드·전체 GET·관리자 로그인 후60초 idle RSS20.50 MB였지만 cgroup 사용량194.82 MB 중182.16 MB는 file cache였다. [부하 결과](../deploy/verification/2026-11-14-load.md), [조회 비교](../deploy/verification/2026-11-14-point-lookup.md), [OCI 결과](../deploy/verification/2026-11-14-registry.md)를 따른다. 요청 메모리 예약량을 RSS·노드 전체 메모리 보증으로 바꾸지 않는다.

전체 index·전역 filter·device segment 목록을 RAM에 전부 보관하지 않는 구조, 명시적 예약·bounded 작업/캐시/세션은 구현했다. macOS 빈 이미지·전체 daemon의 release 반복 측정은 RSS 25.58–25.78 MiB, Darwin physical footprint 약 21.58 MiB로 이 조건의 idle 목표 아래였다. 다른 실행의 늦은 RSS 6.8 MiB는 재현되지 않아 기준으로 일반화하지 않는다. debug 시작 표본은 34,352 KiB였다. 그러나 대용량·고부하·Linux의 전체 RSS 30 MB 상한을 증명한 것은 아니다. ps RSS는 압축 메모리·cgroup·peak 전체를 뜻하지 않는다.

다음 규모 검증은 백만→수억 청크의 동일 예산·장기 혼합 부하, p50/p95/p99/p99.9, 물리 읽기·쓰기와 peak disk amplification이다. OS cache·cgroup·allocator를 별도 수집한다. `gamja-bench --native`는 실제 Pool 이미지의 직렬 closed-loop 쓰기·읽기·범위 조회·재시작을 측정하고 raw geometry·요청 메모리·sparse 할당 공간을 구분한다. 기본값은 reference 파일/redb다. 이 작은 benchmark를 대규모 open-loop p99 검증으로 해석하지 않는다.

## M7. OCI Distribution — 주요 경로 구현·로컬 표준 검증

별도 DB 없이 ObjectService/StateStore/Authorizer에 registry를 연결했다. OCI v1.1.1 대상 push/pull·재개 가능한 upload·manifest/index/tag·mount·referrers·삭제, default-deny OIDC repository 권한, 환경변수·Compose·Helm·drain을 구현했다. 공식 suite75 specs 통과·실패0·조건부 skip4, 비-loopback TLS의 Docker 인증서 거부/허용 및 push/pull, 진행 중 PUT의 drain·재시작과64 MiB 동시2 무결성을 확인했다. NativeRecords의 writer 즉시 거부를 bounded wait로 바꾼 뒤8 MiB 동시2 반복은24/24 성공했다. 장기 registry 혼합 부하의 p99와 실제 CSI 운영 검증은 남아 있다.

## M8. 현재 기준에서 추가 10배 — 일부 구현, 단계별 검증

최근 기준은 [2026-11-16 처리량 검증](../deploy/verification/2026-11-16-throughput.md)의 after다. S3 동시32 GET의 기존10.26배 개선을 다음 목표에 다시 포함하지 않는다. [추가10배 설계](design/throughput-10x.md)와 [수치 모델](design/throughput-10x-model.json)을 따른다.

우선 hardware·TLS·client·codec ceiling과 비용을 분리 계측한다. 다음으로 기존 예산의 prepare/publish pipeline, verified-frame 전달, checksum/spool job 융합, 같은 Store의 ready publication을 각각 검증한다. durable log·exact delta index·지연 checkpoint는 새v3 형식과 failure proof·migration·장기 backlog/WAF gate를 통과한 뒤 채택한다. worker·buffer·active 한도 상향이나 조기 ACK를 성능 개선으로 취급하지 않는다.

v2 준비·게시 경계와 native verified-frame 경로를 구현해 [상한 및 전후 검증](../deploy/verification/2026-11-16-pipeline.md)을 진행했다. FS Snapshot pin·권한 race·same-generation refresh 생략·clone/terminal/read-view1 fallback을 검증한다. NFS는 아직 동기 dispatcher이므로 G2 전체 overlap이 완료된 것은 아니다. v3 journal/delta/checkpoint와 TLS 교체는 미구현이다.

현재 NFS 단일TCP p99 회귀와 Registry 동시32 PUT tail은 남아 있다. 추가10배의 모든 경로 달성을 검증한 것은 아니다. 위 설계는 실구현·실측 성능과 구분한다.

## M9. 불변 구조 공유·반복 순회 제거 — G1 로컬 검증·성능 채택 보류

[불변 Manifest 설계](design/shared-manifest.md)를 따른다. 우선순위는 locator DB 교체보다 독립적인 Manifest identity와 공유다. 현재 clone의 metadata 재생성을 없애고, 다음 단계에서 실제 읽기·snapshot pin에 묶인 검증 proof로 같은 Manifest/Locator 재순회를 없앤다. 두 단계를 혼동해 공유만으로 O(1) 검증이 구현됐다고 표시하지 않는다.

G1은 large clone의 독립 header·16-byte canonical 참조, 작은 direct clone 유지, 단일 멤버 v1 이미지의 원본 보존 변환, 정확한 shared-body GC와 읽기/cleanup을 구현했다. 원본 제거·clone의 clone·마지막 참조·손상·commit fault/reopen과 명시적 migration을 검증했다. [동일 조건 부하와 격리 진단](../deploy/verification/2026-11-17-shared-manifest.md)에서는 키 배치·트랜잭션 내부 재조회 작업을 줄였어도 전체 처리량 개선을 입증하지 못했고 C32 tail 회귀가 남았다. 원자료와 feature branch를 보존하고 main 기준은 유지한다. G2 proof와 locator/증분 GC는 구현하지 않았다. 원본 GC 후 단일 alias의 추가104B 비용과 작은 값 threshold의 범위를 설계 문서에 구분한다.

G0에서 작은 값의 header/참조 비용과 clone 절약분·기존 transaction 예산을 계산한다. G1에서 read/write/resume/cleanup/stats/roots/오프라인 exact GC를 함께 바꾸고 원본 삭제·clone의 clone·마지막 참조·손상·commit fault/reopen을 검증한다. G2에서 proof 수명·stale source·GC 이동·drain·결과 불명확을 검사한다. G3에서 명시적 Blob schema 전환·원본 보존 마이그레이션과 같은 한도의 1-MiB·동시4/16/32 전후 검증을 통과해야 제품에 채택한다. 한도 상향·조기 ACK·무결성 검사 축소는 하지 않는다.

첫 공유 구현에 foreground refcount/journal이나 온라인 GC를 묶지 않는다. 정확한 disk mark에 Manifest identity를 추가해 공유 body를 한 번 trace한다. locator 산술 슬롯과 증분 GC는 snapshot/COW·세대·삭제 hole·추가 쓰기와 복구 비용을 포함한 별도 비교 후 진행한다. [2026-11-17 Registry 후보](../deploy/verification/2026-11-17-registry-put.md)는 거부·기준 복원했으며 기존 p99 회귀는 미해결이다.

## M10. 멀티노드 authority·OSD 배치 — 설계 구체화·미구현

[정합성/정상 경로 비용](design/multinode-architecture.md), [코드베이스·구현 gate](design/multinode-codebase.md), [계산 모델](design/multinode-costs.json)을 따른다. embedded를 유지하고 distributed를 별도 role 조립으로 구현한다. 최초에는 dataset/export/registry realm 안의 Namespace·Manifest·protocol state·본문을 같은 authority에 둔다. 여러 dataset의 노드 분산·복제·이동과 하나의 dataset 내부 분할을 구분한다.

구현 순서는 owner-local coarse executor → control map/join/identity → 3-replica R0 정합성 기준선 → gateway/NFS state 연결 → R1 Pack/log·exact delta/checkpoint → snapshot/backfill·membership·drain → dataset 내부 분할이다. r=3/q=2의 read fence·durable ACK와 실제 RPC/Ready/commit 통지를 모두 센다. 기존 COW에 WAL을 덧붙이는 R0는 이중 기록 비용이 있어 최종 효율 구조로 간주하지 않는다. R1의 단일 log sync는 새 형식·복구 증명을 통과해야 할 목표다.

[M1 local owner](design/m1-local-owner.md)의 contracts/node executor·fused Native describe/pinned body·S3/Registry read 연결과 실제 native 조립을 구현했다. 기능·snapshot/view/admission/drop·기존 API 통합과 동일 한도의6종 C4/16/32 ABBA147456건·GC·강제 재기동 복구를 검증했다. idle RSS30MB 목표는 충족했지만 일부 p99 회귀가 남아 성능 gate는 통과하지 않았다. [실측 보고서](../deploy/verification/2026-11-17-m1.md)를 기준으로 판단한다. M1의 write는 기존 지속성·조건/ledger 경로에 위임하며 NFS는 기존 native backend를 그대로 사용한다. 원격 ShardService wire·principal/fencing·분산 state를 이미 구현했다고 표시하지 않는다.

원격화 전의 [내부 아키텍처 정리](design/internal-architecture-review.md)는 직접 routing → 반환 결과의 예약 소유권 → 기능별 typed owner port → catalog/protocol use case 이동 → NFS authority/file port → 논리 ID·결정적 apply·공통 node 예산 순서다. 각 단계를 독립 변경으로 검증하고 기존 native/reference 의미·내구성·메모리 한도를 유지한다. 이는 검토와 계획이며 전체 리팩토링을 완료한 상태가 아니다.

직접 라우팅과 상태 반환값의 예약 소유권을 구현했다. Catalog는 동적 공유의 route를 재사용하고, 상태 값은 마지막 참조가 해제될 때까지 예산을 보유한다. [구현과 검증 범위](design/catalog-state-ownership.md)

메모리·cache·worker를 shard/role 수만큼 복제하지 않는다. RequestId/outcome, 강한 최신 읽기, dataset dedup, 조건부 공개, rename/LIST, NFS locks/replay/grace, quota, shared Manifest/GC를 먼저 보존한다. 한 hot dataset을 모든 노드로 자동 분산한다거나 현재 idle30MB·p99가 멀티노드에서도 보장된다고 표시하지 않는다. prototype·R0·R1·local/remote gateway의 기능/실측 결과를 분리한 뒤 채택한다.

## 검증 완료 판단

workspace의 fmt·Clippy·테스트 통과 후에도 실제 하드웨어와 규모별 성능 조건을 별도로 통과해야 한다. 측정하지 않은 수치는 목표로 남긴다. 형식 변경은 새 이미지·명시적 마이그레이션을 요구하고 기존 운영 데이터로 자동 시험하지 않는다.
