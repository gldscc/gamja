# 현재 성능에서 추가 10배를 위한 저장 경로 설계

상태: **연구·구현 전 설계**. 기준은 2026-11-16 `throughput-after`다. 이전의 S3 GET 10.26배 개선을 다시 계산하지 않는다. 이 문서는 목표, 구현된 사실, 조건부 계산과 미검증 가설을 구분한다.

선택안은 **준비·게시 분리 → 같은 예산의 pipeline → 단일 durable commit coordinator → 디스크 delta index와 지연 checkpoint**다. 읽기는 별도로 **verified-frame 전달·조회 계획·TLS 경계**를 다룬다. WAL이나 프록시 교체 하나로 전체 10배가 나온다는 근거는 없다.

한 메인 프로세스·내장 Pool·drain을 유지한다. 외장 Storage Agent나 범용 분산 DB를 추가하지 않는다. 모듈의 나중 서비스 분리는 명시적 계약으로 준비하되 현재 경로에 IPC를 강제하지 않는다.

## 1. 목표와 변경할 수 없는 조건

[최근 실측](../../deploy/verification/2026-11-16-throughput.md), [원본 요약 JSON](../../deploy/verification/2026-11-16-throughput.json)을 사용한다. 계산 입력·식·단위·출처 SHA256은 [수치 모델](throughput-10x-model.json)에 보존한다.

| 1 MiB·동시 32 경로 | 현재 성공 MiB/s | 추가 10배 목표 MiB/s | payload만의 Gbit/s |
|---|---:|---:|---:|
| NFS durable WRITE | 103.75 | 1,037.45 | 8.70 |
| S3 PUT | 107.19 | 1,071.92 | 8.99 |
| Registry PUT | 65.62 | 656.18 | 5.50 |
| S3 GET | 344.69 | 3,446.89 | 28.91 |
| Registry GET | 344.78 | 3,447.81 | 28.92 |

동시 4·16의 목표도 각각 그 동시성의 현재 성공 처리량에 10을 곱한다. 동시 32의 한 행을 통과했다고 모든 크기·동시성·프로토콜의 10배를 선언하지 않는다.

- 서버 4 vCPU, native 요청 예산 32 MiB, cache 2 MiB를 유지한다. HTTP 연결 16·활성 요청 4·storage/read worker 각각 2, stream 64 KiB × 2, NFS nconnect=1·wsize=64 KiB를 유지한다.
- FS atomic group 최대 4개, transaction 512 operations·4 MiB write, native atomic API의 32 blobs·2 MiB 제한을 유지한다. 이들은 서로 다른 한도이며 하나가 다른 한도를 대신하지 않는다.
- metadata·payload·protocol 결정의 원자성, 정확한 dataset별 dedup과 byte 비교, 청크·전체 객체 무결성 검증, 조건부 PUT, stable NFS ACK를 유지한다.
- idle RSS는 **주 프로세스 30,000,000 bytes 미만**이 목표다. 커널 cache·TCP·TLS를 포함한 서버 전체가 30 MB라는 뜻은 아니다. Caddy를 없애 TLS를 본체로 옮겨도 같은 기준으로 재검증한다.
- client CPU·메모리·TLS·검증 비용은 별도 계측한다. client가 포화되면 동일 4 CPU client 조건의 10배 결과를 주장할 수 없다.

## 2. 10배의 필요조건

### 2.1 같은 코드를 병렬 실행하는 것만으로는 부족하다

현재 C32의 sampled API 창에서 S3 GET은 app 약 1.194 core, proxy 약 0.442 core를 사용했다. 같은 바이트당 비용을 선형 외삽하면 10배에는 약 16.36 core가 필요하다. 4 core 안에 넣으려면 app+proxy의 CPU/byte를 **적어도 약 75.6%** 줄여야 한다. OS 등 미귀속 비용을 제외한 낙관적 screening model이며 현재 4 core가 포화됐다는 의미는 아니다.

client GET도 전체 cell 기준 약 1.74 core를 사용했다. 같은 client 경로의 10배는 약 17.4 core다. 서버를 바꿔도 Python·TLS·전체 응답 검증이 있는 현재 client가 먼저 상한에 걸릴 수 있다.

GET 목표는 payload만 28.9 Gbit/s다. 25 Gbit/s 이하 링크에서는 성립하지 않는다. VM 간 사설 연결의 결과를 물리 NIC 속도나 NVMe 성능으로 바꾸지 않는다. 실제 링크·TLS·메모리 복사·클라이언트의 독립 ceiling 검증이 첫 관문이다.

### 2.2 flush만 제거해도 10배가 되지 않는다

현재 after C4 NFS 두 회차 평균은 1 GiB에 경과 약 10.953초, transaction commit 누적 약 4.912초다. 나머지 비용이 그대로라는 조건의 계산은 다음과 같다.

```text
f = 4.912 / 10.953 ≈ 0.449
commit 비용을 전부 제거한 조건부 speedup = 1 / (1 - f) ≈ 1.81
```

같은 두 회차의 backend I/O 누적 wall time은 평균 약 8.863초였다. commit과 backend의 차이를 codec CPU 시간으로 단정하지 않는다. 그 차이에는 해싱·압축·payload append·조회 등이 들어 있고, 별도 stage 계측이 필요하다.

commit timer는 callback·codec·초기 payload append를 제외한다. 중첩 timer를 더하거나 이 C4 모델을 C32의 확정 CPU 분해로 해석하지 않는다. 그래도 동기화 한 부분만으로 전체 10배를 약속하는 설계는 배제할 수 있다.

현재 256 KiB/epoch가 유지되면 NFS 목표에는 약 **4,150 epoch/s, 16,600 sync/s, writer 점유 241µs/epoch 이하**가 필요하다. 현재 commit 비용은 이보다 크다. 준비 pipeline과 영속화 경로를 함께 바꿔야 한다.

### 2.3 대기열과 로그의 산술도 통과해야 한다

- Little's law의 평균 필요조건: 1 MiB S3 PUT 목표에서 active=4이면 admitted service 평균은 약 3.73ms 이하여야 한다. GET은 약 1.16ms, read worker=2의 producer 점유는 약 0.58ms 이하다. p99는 이 식으로 보장되지 않는다.
- GET의 64 KiB frame은 약 55,150개/s다. 두 read job의 64 KiB × 2 transport payload, 총 256 KiB가 순환하는 평균 시간은 약 72.5µs여야 한다. 이는 WAN RTT가 아니라 buffer-credit 회수 시간이다.
- NFS 4,150 epoch/s에서 micro-run 16개는 merge가 없으면 **약 3.86ms** 만에 찬다. 고정 RAM의 작은 run 목록만 제안하고 checkpoint 처리율을 생략할 수 없다.

## 3. 확인한 병목과 아직 모르는 비용

| 지점 | 코드상 확인 | 의미·불확실성 |
|---|---|---|
| NFS TCP/replay | `nfs/server/batch`가 한 그룹의 backend·post attrs·replay 완료 후 다음 작업으로 진행 | state 잠금을 푸는 것과 receiver pipeline은 다르다 |
| FS inode stripe | `filesystem/data/atomic/batch`가 inode 잠금을 잡고 hash·encode·publish 수행 | 같은 inode의 다음 준비도 직렬화된다 |
| Store writer | `volume/transaction/write/admission`이 callback부터 commit까지 Group guard 소유 | journal 파일을 붙여도 이 소유권이 같으면 효과가 제한된다 |
| codec·hash | `pool/blob/atomic`은 batch 안에서 context를 재사용하지만 batch 사이에는 새 context, `filesystem`도 입력 digest 계산 | 동일 입력·동일 알고리즘의 중복만 제거할 수 있다. CDC별 hash와 전체 hash는 다른 검증이다 |
| HTTP PUT | native runtime은 current-thread, S3 spool 경로에서 checksum 계산과 Tokio file write 수행 | event loop의 CPU 점유·spool 복사·job 왕복 비용은 stage profile로 분리해야 한다 |
| GET | manifest→locator→read/검증→`Write`→stream pool copy, producer permit은 전송 대기까지 유지 | 메타데이터 조회·복사·worker 점유가 공통 후보다. 동일 GET ceiling이 어느 하나의 원인이라는 증거는 아니다 |
| durable 결정 | 현재 단일 장치 commit은 data·root·witness A/B의 네 장벽 | 순서·증거를 유지해야 한다. 동기화를 무조건 삭제할 수 없다 |

실측 harness 전체의 device commits/MiB는 C32에서 NFS 약 4.01, S3 PUT 약 7.06, Registry PUT 약 14.95였다. hotset 준비·protocol transition 등이 섞여 있으므로 순수 PUT당 필수 commit 수로 단정하지 않는다. 특히 Registry 1 MiB에는 이미 one-part digest/clone fast path가 있어 payload를 항상 두 번 쓴다고 설명하면 틀린다.

## 4. 공통 소유권과 데이터 흐름

```mermaid
flowchart TD
  A[인증과 byte credits] --> R[제한된 수신 frame]
  R --> P[준비 job: hash / codec / 검증]
  P --> Q[Owned PreparedPlan]
  Q --> C[단일 ordered publish coordinator]
  C --> L[immutable payload / delta journal / exact hot index]
  L --> D[durable certificate]
  D --> V[ReadEpoch 공개]
  V --> S[결과와 replay 확정 / 응답]
  V --> K[예산을 공유하는 checkpoint]
  K --> B[기준 B+Tree]
  B --> T[ReadEpoch: base + delta]
  L --> T
```

처음에는 기존 v2 commit을 그대로 사용해 준비·게시 분리만 검증한다. journal·certificate는 뒤의 별도 v3 단계다. 네트워크는 writer·inode·replay 잠금을 잡고 body나 worker를 기다리지 않는다.

**준비 결과**는 pool incarnation, dataset, inode/version·truncate epoch, operation identity, 논리 범위·길이·digest, immutable input/encoded buffers와 lease를 소유한다. drop은 게시하지 않는 동작이다. 준비 결과가 만들어졌다는 사실은 영속 receipt나 성공 응답이 아니다.

**게시**는 최신 권한·조건·inode·dedup 상태를 확인하고, 같은 authority의 payload reference·namespace·protocol 결정을 원자적으로 확정한다. 변경 전의 disjoint full-block 쓰기는 안전한 rebase를 검토할 수 있지만 truncate·base 교체·조건부 갱신을 무시하지 않는다. stale dedup proof는 writer를 놓고 정확한 bytes를 검증한 뒤 제한적으로 새 계획을 만든다. append/publication이 시작된 후 오류나 OutcomeUnknown에는 자동 재시도하지 않는다.

## 5. 포맷을 바꾸기 전의 pipeline

### NFS: 준비만 병렬화하고 게시 순서는 유지

1. receiver가 socket readiness와 완료 이벤트를 함께 처리한다. 다음 blocking read를 먼저 기다려 C1의 응답과 교착하지 않게 한다.
2. 짧은 state/replay 구간에서 권한·stateid를 확인하고 `Pending(peer,digest)`와 ordered ticket을 예약한다. duplicate는 같은 terminal 결과를 기다리며 재실행하지 않는다.
3. `PreparedWriteBatch`는 inode/recovery/Store 잠금 밖에서 준비한다. 현재 `write_batch`의 encode와 publish를 나누는 private backend hook이 필요하다.
4. commit lane은 초기에는 모든 mutation에 대해 보수적으로 직렬화한다. 같은 파일의 겹치는 WRITE는 선택한 수신 순서를 지키며, OPEN/CLOSE/LOCK/SETATTR/COMMIT·partial/general COMPOUND는 앞선 작업을 drain하는 barrier다. READ/GETATTR도 이전 결과를 관찰해야 하면 barrier를 지난다.
5. group1의 post attrs와 replay 결과를 group2 게시 전에 고정한다. COMPOUND 내부 연산 순서·실패 시 중단을 유지한다. FILE_SYNC는 영속 commit 이후에만 반환한다.
6. 연결별 reply 공간·byte credit을 ticket/게시 시작 전에 확보한다. commit 이후 queue가 찼다는 이유로 coordinator가 slow sender를 기다리지 않게 한다. 결과 송신은 계산 worker를 점유하지 않는다. 실제 reply bytes를 별도로 예약하고, 연결별 현재 송신 1개·대기 완료 1개처럼 기존 예산 안에서 제한한다.

owner 전체 준비+게시 job 합계는 기존 storage worker **2개 이내**로 둔다. 연결마다 2개를 만드는 방식은 제외한다. group당 4개를 유지해도 두 group이면 최대 8 RPC가 진행 중이라는 구조 변화가 있다. 이는 기존의 per-TCP 미승인 4개까지 그대로라는 뜻이 아니다. 기존 NFS `Shared.enter`는 freeze 카운터이며 독립적인 hard active cap이 아니다. 새 owner-global 8 pending cap과 byte credits로 기존 연결별 암묵적 상한을 재분배·축소하는 설계다. per-TCP 미승인도 4개로 고정해야 한다면 이 overlap은 제한되며 10배를 약속하지 않는다.

Pending 예약 뒤 EOF·취소·panic·준비 실패는 terminal 결과로 전이하고 duplicate 대기자를 깨운다. publication 전 실패와 OutcomeUnknown/fenced 결과를 구분하며 영구 Pending을 남기지 않는다. upfront unsupported `None`만 기존 경로로 전환하고, `SomeErr`는 frontend에서 split/single 재실행하지 않는다. pre-append read-only dedup refresh만 backend가 제한적으로 수행한다.

현재 `Request<'a>`는 borrowed guard라 worker로 넘길 수 없다. Arc-backed owned guard로 raw frame·plan·실제 blocking 작업·terminal 처리의 수명을 묶는다. client pin은 expiry만 막으므로 CLOSE/LOCK 변경은 ordered lane에서 보호한다. 앞 준비를 기다리는 commit이 worker를 점유한 채 그 준비를 queue 뒤에 가두지 않도록, ready job만 실행한다.

[RFC 7530](https://www.rfc-editor.org/rfc/rfc7530) §9·§16의 state/replay·WRITE·COMMIT 의미를 기준으로 한다. 현재처럼 더 강한 FILE_SYNC를 제공하는 경로를 RAM staging ACK나 약한 UNSTABLE 응답으로 바꿔 점수를 만들지 않는다.

### PUT: checksum·spool 준비를 한 제한된 job으로 묶기

우선 같은 spool 의미를 유지하면서 이미 수신된 frame의 checksum 갱신과 positional write를 한 job으로 처리한다. frame credit이 생긴 뒤 계산 slot을 얻고, 실제 I/O 종료 후 slot을 돌려준다. 느린 송신자의 body를 기다리며 worker 2개를 붙잡지 않는다. 전체 upload를 RAM에 올리지 않는다.

Tokio의 파일 I/O는 blocking pool을 사용하고 호출을 묶는 것이 중요하다. future 취소는 시작된 파일 작업의 취소를 뜻하지 않는다. `flush`도 durable sync와 구분한다. [Tokio 공식 설명](https://docs.rs/tokio/latest/tokio/fs/index.html#tuning-your-file-io)

SigV4 library가 실제 EOF 검증 완료를 증명하는 경우에만 같은 SHA-256 결과를 재사용한다. 예상 digest 헤더만 신뢰하지 않는다. proof는 request identity·길이·algorithm·byte domain·immutable spool/receipt에 binding한다. UNSIGNED-PAYLOAD·AWS chunked·content coding·OCI digest·BLAKE3는 각각의 검증을 유지한다.

다음 단계의 direct native ingest는 temp spool 재읽기를 줄일 후보지만, PENDING payload의 quota·abort·GC가 먼저 준비돼야 한다. 잘못된 checksum·끊긴 upload가 offline GC 전까지 공간을 차지하므로 무조건 spool을 없애지 않는다.

### Native publication의 작은 원자적 묶음

검증된 ready receipt와 namespace·terminal protocol 결과·quota 전이를 같은 Store의 한 transaction에 참여시키는 private capability를 검토한다. POST 응답 이전 session 생성, PATCH 응답 이전 bytes/offset 보존처럼 **서로 다른 클라이언트 왕복의 필수 영속 경계는 합치지 않는다.** 원자화 가능한 내부 전이만 식별한다. reference/원격 backend는 기존 prepare·decision·outbox fallback을 유지한다.

## 6. 지속적인 쓰기 비용을 낮출 v3 commit plane

### 6.1 payload는 한 번, 변경 기록과 최신 조회 인덱스는 별도로

- encoded payload는 기존 immutable extent에 한 번 쓴다. journal에는 locator reference·bounded KV mutation·operation decision을 기록한다. payload를 WAL에 다시 복제하는 안은 기본안에서 제외한다.
- 단일 coordinator가 handle·physical address·LSN과 게시 순서를 배정한다. prepare worker는 authoritative counter나 allocator를 독립 갱신하지 않는다.
- 최신 읽기는 `ReadEpoch { base_root, delta_index_root, visible_lsn, member_bounds }`를 pin한다. snapshot 생성 시의 짧은 Arc/RwLock 교체를 사용하고 긴 I/O 동안 writer mutex를 잡지 않는다.
- base는 기존 B+Tree, hot delta는 **디스크의 제한된 exact-key 인덱스**다. key별 최신 value/tombstone과 log 위치를 둔다. snapshot의 immutable delta root가 해당 LSN 이하의 상태를 정한다. 전체 latest-key HashMap을 RAM에 만들지 않는다.
- point lookup은 delta 우선, tombstone이면 NotFound, 없으면 base다. range/export/list는 정렬 병합하며 중복·tombstone을 처리한다. typed GC·outbox·PENDING/PREPARED 조회도 이 결합 view를 사용한다.

초기 실험의 sorted micro-run은 소규모 프로토타입으로 한정한다. 고정 run 16개가 약 3.86ms에 차는 문제를 해결하지 않고 채택하지 않는다. bounded delta B+Tree도 자체 COW·write cost가 있으므로 현재 전체 트리 재작성보다 유리한지 검증해야 한다.

### 6.2 먼저 네 장벽, 두 장벽은 별도 안전성 증명

**v3-A**는 현행 data→root→witness A→witness B의 영속 순서를 유지하고, root가 base+delta view를 가리키게 한다. 주된 절약 대상은 매 요청의 전체 index materialization이다. root 형식·조회 그래프가 바뀌므로 기존 데이터를 자동으로 v3로 열지 않는다.

**v3-B 연구안**은 다음 두 *단계*다. 복수 장치에서는 두 syscall이라는 뜻이 아니다.

1. payload·journal·hot index와 그 위치 정보를 모든 관련 member에 sync한다.
2. 기존 승인 증거를 덮지 않는 append-only commit certificate 두 개를 서로 다른 4 KiB 페이지에 기록하고 control device를 sync한 뒤 ACK한다.

certificate는 pool/format epoch·LSN·payload/log/index/checkpoint 범위와 digest를 묶는다. authoritative membership, allocator bank selector/digest, per-member active/free cursor와 물리 generation도 같은 cut으로 확정한다. tail만 복구하고 free cursor를 과거로 돌려 같은 슬롯을 재할당하면 안 된다. 단일 4 KiB 손상에도 승인 generation의 증거가 하나 남아야 한다. 복구는 고정 크기 journal 영역 전체에서 최고 유효 certificate를 찾고 hole에서 일찍 멈추지 않는다. 증거가 가리킨 필수 기록이 없으면 과거 성공으로 rollback하지 않고 fail-closed한다.

이것은 **기존 in-place witness write 두 개를 한 flush로 합치는 패치가 아니다.** crash 중 두 증거를 잃는 경우, checkpoint 전환, ring wrap, certificate 발견 가능성과 이전 root 퇴역의 증명을 새로 해야 한다. 성공 전 durable payload+결정, 실패 시 fence/OutcomeUnknown이라는 계약은 그대로다.

[WAL/group commit 원리](https://www.postgresql.org/docs/current/wal-intro.html)는 이런 분리의 근거지만, 우리 single-page fault 모델이나 10배 성능을 대신 증명하지 않는다.

### 6.3 checkpoint·GC까지 포함해야 지속 처리량이다

checkpoint는 연속 LSN prefix를 최대512 operations·4 MiB 안의 작은 작업으로 materialize하고, 이후 suffix는 delta에 남긴다. 전체 N개 index를 매번 다시 쓰지 않는다. 기준 root·checkpoint LSN·새 delta root의 교체도 영속 certificate로 확정한다. 계획의 base identity를 게시 시 재검증하고, 그 사이 확정된 최신 suffix를 coordinator에서 보존한다. 오래된 delta root로 덮지 않는다. 한 logical transaction과 delta pruning을 합쳐 기존 예산을 넘는 경우에는 scratch를 여러 bounded step으로 만들되, 완성 전의 중간 base를 공개하지 않는다. 필요하면 새 base와 현재 delta를 먼저 안전하게 결합하고 prefix pruning을 작은 작업으로 나눈다. prefix를 참조하는 index·snapshot이 남아 있으면 log-retirement watermark를 진행하지 않는다.

```text
metadata backlog 증가율 = journal 유입률 - checkpoint 소비율
필요조건: 장기 평균 checkpoint 소비율 >= 유입률
조회 비용 상한: delta key/bytes + index depth를 제한
공간 상한: journal/대기 checkpoint/retired snapshot 공간을 제한
```

bytes·entry 수·oldest uncheckpointed LSN·읽기 fanout에 상한을 둔다. reserve에 도달하기 전에 admission backpressure를 건다. 초반 burst만 빠르고 checkpoint가 계속 밀리면 10배 달성이 아니다.

GC roots는 base+미체크포인트 journal/index+모든 snapshot LSN+live payload+durable PENDING/PREPARED다. old snapshot과 직접 reader가 해제되고 이전 복구 root/certificate가 퇴역하기 전에는 log wrap·segment reuse를 허용하지 않는다. 기존 drain 기반 물리 GC를 먼저 유지한다.

```text
실제 쓰기 = 고유 compressed payload U
          + journal J + hot index I + checkpoint C + relocation G
peak disk = live graph + bounded J/I + 새 checkpoint + retired pinned graph + GC reserve
```

payload를 한 번 썼다고 총 WAF가 1인 것은 아니다. victim live 비율이 1에 가까워지면 relocation 비용의 보편적 상한은 없다. headroom·victim 정책·거부 조건과 장기 측정이 필요하다.

## 7. codec·읽기·TLS plane

### codec와 동일 바이트의 중복 작업

- 기존 context는 한 batch/range 안에서 이미 재사용된다. 추가 후보는 기존 worker 2개의 **burst 동안만** cross-batch context를 재사용하는 것이다. 각 context의 Store lease를 유지하고 idle·memory pressure·drain 때 실제 context를 해제한다. thread마다 cache를 두어 연결 수만큼 늘리지 않는다.
- RAW payload는 immutable input owner의 slice를 빌리고, 압축 output은 leased buffer를 교환해 준비 객체로 소유권을 넘기는 안을 검토한다. 원본·압축본·queue·frame의 실제 capacity를 모두 계상한다.
- 같은 입력의 BLAKE3를 FS와 native가 중복 계산하는 경우에는 sealed `HashedInput`으로 한 번 계산한 증거를 전달한다. generic/untrusted backend의 receipt 검증을 제거하지 않는다. CDC chunk hash·전체 object hash·SigV4/OCI SHA-256 등 서로 다른 검증을 같은 hash라고 합치지 않는다.
- incompressible data를 이유로 압축을 꺼 벤치 점수를 만들거나, 크기를 키워 dedup 성질을 바꾸지 않는다. codec/CDC 변경은 별도 실험이다.

### GET: verified read plan과 frame 소유권

manifest 한 블록의 locator keys를 정렬된 multi-get으로 읽어 공통 tree 경로를 재사용하고, snapshot에 묶인 bounded read plan을 만든다. plan의 window는 고정 크기이며 큰 객체 전체 extent 목록을 올리지 않는다. allocation·segment generation·checksum 검증을 생략하지 않는다. 일관된 immutable view 안에서 어떤 validation을 재사용할 수 있는지는 기존 corruption 테스트와 함께 증명한다.

optional `VerifiedFrameSource`는 기존 `Write` push API 대신 destination credit을 먼저 받아 `read_into`하거나 검증된 immutable bytes owner를 넘긴다. generic fallback은 유지한다. compressed 256 KiB chunk를 64 KiB frame으로 slice할 때도 실제 underlying allocation과 lease가 마지막 clone까지 남는다. 64 KiB × 2 bridge 한도를 숨은 세 번째 buffer로 우회하지 않는다. 청크 검증과 전체 객체 최종 검증을 모두 유지한다.

read permit 2개는 유지하되 network credit을 기다리는 동안 CPU worker를 park하지 않는 ready-chunk scheduler를 검토한다. slow client가 worker·cache·snapshot을 독점하지 못하게 deadline·pin 수명·bytes를 묶는다. 매 frame마다 새 무제한 task를 spawn하지 않는다.

### TLS: 별도의 채택 gate

native Rust TLS로 proxy hop과 이중 HTTP/TCP 경계를 줄이는 안은 선택지다. 기존 CA/SNI·SigV4 Host·인증·header/content-encoding/range·certificate 갱신을 그대로 검증해야 한다. Caddy 모드는 유지하고 Rust TLS에서도 idle30MB와 전체 서버 메모리를 다시 측정한다. 프록시 제거는 crypto 연산 제거가 아니다.

kTLS는 userspace handshake·키 설치·kernel/NIC 지원이 필요하다. 진정한 `TLS_TX_ZEROCOPY_RO`는 device offload와 전송 완료까지의 불변성을 요구한다. compressed/dedup pack을 그대로 `sendfile`할 수 없으며 검증된 payload 경로가 먼저다. [Linux kTLS 문서](https://docs.kernel.org/networking/tls.html)

Caddy buffer를 늘리거나 flush 설정만 바꾸는 안은 기본 해법으로 두지 않는다. 버퍼 메모리와 disconnect 후 backend 작업 의미가 달라질 수 있다. [Caddy streaming 설명](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy#streaming)

## 8. 같은 32 MiB 안의 진행 보장

다음은 가능한 **계정 예시**이며 구현된 할당량이나 RSS 보장이 아니다. 최대값을 모두 독립적으로 더 예약하는 것이 아니라, byte credits로 자리를 먼저 확보하고 소유권이 이동할 때 계정도 이동시킨다.

| Store 내부 항목 | 예시 상한 MiB |
|---|---:|
| codec 2개·입력·prepared payload 합 | 14 |
| read 2개의 기존 작업 공간 | 4 |
| cache | 2 |
| publisher/checkpoint 공용 arena | 8 |
| raw frame·pending/reply descriptor | 1 |
| view/bridge/bookkeeping·진행 여유 | 3 |
| 합 | 32 |

writer/checkpointer의 완료 공간을 먼저 보장한다. 모든 준비 객체가 RAM을 점유한 채 writer의 추가 예약을 기다리는 cycle을 허용하지 않는다. publisher와 checkpoint는 큰 arena를 동시에 점유하지 않는다. 작은 shape만 fast path에 넣고, 큰 reply·metadata·unaligned 요청은 그 요청이 단독으로 진행할 자리를 마련하거나 기존 fallback으로 처리한다.

codec 실제 작업 공간·Vec capacity·snapshot·pipeline·bridge·parked reply까지 산정해 이 표를 증명해야 한다. 기존 protocol/replay 한도·Tokio·TLS·allocator·stack·kernel 메모리는 별도 전체 RSS/cgroup/VM 계측 대상이다. idle에는 payload·codec cache가 남지 않아야 한다. 데이터가 커져도 descriptor·cache·journal cap은 고정하지만 base index 크기·조회 I/O·GC 시간은 커질 수 있다.

## 9. 실패·drain·이전 형식

| 시점 | 허용 결과 |
|---|---|
| 준비 중 취소/EOF | namespace에 게시하지 않음, 실제 worker 종료 뒤 lease 반환 |
| data sync 이전 crash | 미승인 payload 유실 가능, 성공 응답 없음 |
| data sync 후 certificate 이전 | orphan/재개 가능한 PENDING 가능, 승인으로 표시하지 않음 |
| certificate 일부 기록 중 오류 | fence·OutcomeUnknown, recovery가 durable 결과를 판정 |
| certificate 영속 후 응답 유실 | 원래 operation/result를 조회, mutation 재실행·임의 abort 금지 |
| ACK 이후 단일 페이지 손상 | 성공 세대로 조용히 rollback하지 않음, 가용 복구 또는 명시적 corruption |
| checkpoint·log wrap·GC 중 crash | 승인 graph와 payload를 가리키는 증거를 먼저 퇴역시키지 않음 |

타임아웃은 미저장을 보장하지 않는다. pending·prepared를 TTL만으로 삭제하지 않는다. drain은 수신을 멈추고 raw/prep/append/실제 blocking job/replay/response owner를 모두 기다린 뒤 checkpoint·reader retirement·FD 해제를 수행한다.

v3는 drain 후 별도 target에 bounded typed export·주소 remap·payload/hash 검증을 하고 durable activation으로 전환하는 것을 첫 migration으로 택한다. 원본을 검증 전 폐기하거나 header version만 덮지 않는다. source와 target을 동시에 writable authority로 활성화하지 않는다. activation 전에는 검증된 source로 돌아갈 수 있지만, target에서 새 ACK가 발생한 뒤 source를 자동 재활성화하면 새 쓰기를 잃는다. 그 이후 rollback은 최신 상태의 검증된 재이전 절차가 필요하다. inode/export·객체 version·upload offset·결정 이력을 보존하며 NFS remount/grace나 handoff가 필요한지 별도로 검증한다. 일반 원격 서비스 계약에는 내부 transaction·physical address·borrowed lease를 노출하지 않는다.

## 10. 코드베이스 책임과 순서

아래는 **예정 경로**이며 구현되지 않은 폴더를 미리 만들지 않는다.

| 책임 | 예정 위치 |
|---|---|
| NFS receive/completion·ticket/replay | `crates/nfs/src/server/pipeline/` |
| 순수 준비·inode 검증·한 번의 publish | `crates/filesystem/src/data/atomic/{prepare,publish}/` |
| native ready participant·locator plan | `crates/pool/src/{publication,blob/read}/` |
| durable log·certificate·복구 | `crates/volume/src/journal/` |
| exact delta 조회·scan | `crates/volume/src/delta/` |
| bounded materialization | `crates/volume/src/checkpoint/` |
| frame credit·owned verified bytes | `crates/streaming/src/{credit,frame}/` |
| TLS listener/config·조립 | `apps/gamja/src/daemon/native/` |

`volume`은 NFS stateid·HTTP auth·inode 의미를 모른다. protocol ticket의 순서는 gateway, 논리 조건은 filesystem/object/protocol participant, physical address·durability는 coordinator/volume이 맡는다. 같은 root의 atomicity는 local optional capability로 한정하고 public contracts는 bounded stream·operation identity·결과 불명확 상태를 유지한다.

## 11. 검증 순서와 중단 기준

| Gate | 해야 할 일 | 통과하지 못하면 |
|---|---|---|
| G0 ceiling | 동일4CPU에서 verified codec/hash, raw read/write+sync, TLS byte-pump, loopback/VM network, client generator의 독립 ceiling 측정 | 해당 경로 10배 가능 주장을 보류 |
| G1 profile | CPU stage·allocation/copy bytes·각lookup/validation read·spool I/O·queue wait·callback/append·protocol transition별 root/sync 추가 분해 | 비용이 작은 곳의 재설계 중지 |
| G2 v2 pipeline | 같은 한도에서 prepare/publish·replay pending·EOF/drain·1/4/16/32·slow sender·mixed inode 검증 | 기존 경로 유지, 한도 상향으로 우회 금지 |
| G3 GET/ingest | verified-frame·spool job 융합·proof 재사용·ready participant를 각각 단독 A/B | 효과·무결성·RSS가 나쁘면 미채택 |
| G4 v3 안전성 | 각 write/sync/tear·certificate 한 장 손상·hole·ring wrap·full disk·snapshot/GC/PENDING·migration 실패 검증 | v3 기본 경로 전환 금지 |
| G5 지속 처리량 | checkpoint·GC가 실제로 돌고 backlog가 안정되는 장기 부하, peak disk·실제 write bytes 포함 | burst 10배를 지속 10배로 보고 금지 |
| G6 목표 판정 | 모든 비교에서 성공 bytes/s·같은 크기/동시성/압축률/dedup·같은 서버 한도·같은 검증·RSS·p99 모두 공개 | 일부 행만 통과하면 그 행에만 10배 표시 |

호환 비교로 기존 1 MiB·동시4/16/32·1024회×2·정/역순·동일seed·TLS/NFS조건을 유지한다. 주판정은 충분한 지속 시간·표본 수를 더하고 p99.9·journal occupancy·checkpoint lag·peak WAF·OOM/swap·서버 전체 메모리를 수집한다. 히스토그램/원본을 streaming으로 기록해 client 표본 배열도 무제한으로 키우지 않는다. warm/cold·working set이 cache보다 큰 경우·압축/비압축·중복/고유·작은 랜덤 쓰기를 분리한다.

NFS p99는 현재 값보다 나빠지지 않는 것과 기존 회귀 전 기준(C4 55.32ms/C16 244.67ms/C32 397.68ms) 회복을 별도로 검사한다. 실패·deadline·재시도를 표본에서 빼지 않는다. 전체 성능 곱셈, client 교체 효과, hardware/backend 교체 효과를 엔진 개선율로 합치지 않는다. client를 최적화하면 동일 새 client로 현재/후보를 다시 측정한다.

**채택 결론:** 먼저 G0/G1과 포맷 없는 G2/G3를 수행한다. 추가 10배의 쓰기 후보는 pipeline+durable log+bounded materialization의 결합이다. GET 추가 10배는 CPU/링크/client ceiling을 통과하기 전에는 확약하지 않는다. 어떤 경로도 메모리·디스크·내구성·기능을 완화해 목표를 달성한 것으로 처리하지 않는다.
