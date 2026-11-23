# 현재 성능에서 추가 10배를 위한 저장 경로 설계

1–11절의 수치 모델은 2026-11-16 `throughput-after`를 기준으로 한다.
현재 공통 경로의 대표 부하, 실측 장치·TCP 비용과 다음 후보는 12절에
정리했다. 이전의 S3 GET 10.26배 개선은 추가 10배에 포함하지 않는다.

선택안은 **준비·게시 분리 → 같은 예산의 pipeline → 단일 durable commit coordinator → 디스크 delta index와 지연 checkpoint**다. 읽기는 별도로 **verified-frame 전달·조회 계획·TLS 경계**를 다룬다. WAL이나 프록시 교체 하나로 전체 10배가 나온다는 근거는 없다.

한 메인 프로세스·내장 Pool·drain을 유지한다. 외장 Storage Agent나 범용 분산 DB를 추가하지 않는다. 모듈의 나중 서비스 분리는 명시적 계약으로 준비하되 현재 경로에 IPC를 강제하지 않는다.

## 1. 목표와 변경할 수 없는 조건

[최근 실측](../../dev/verification/2026-11-16-throughput.md), [원본 요약 JSON](../../dev/verification/2026-11-16-throughput.json)을 사용한다. 계산 입력·식·단위·출처 SHA256은 [수치 모델](throughput-10x-model.json)에 보존한다.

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

## 12. 공통 경로에서 추가 10배를 검증할 기준

대표 워크로드는 **4 KiB 랜덤 Block WRITE+FLUSH**로 지정한다. 단독과
S3 1 MiB PUT·NFS 64 KiB READ/WRITE를 함께 제공하는 부하를 모두 측정한다.
Block random READ, NFS metadata, S3 GET은 별도 비교 셀로 실행한다.
공유 큐가 도입된 기준의 기존 기록과 현재 소스의 동시대 반복값을
보존한다. 회귀한 실행을 10배의 분모로 선택하지 않는다.
[공유 큐 기준](../../dev/verification/2026-11-20-native-mixed-io.json)

| 공유 큐 기준 작업 | 성공 처리량 | 10배에 필요한 성공률 | 현재 클라이언트 동시성에서의 평균 응답 상한 |
|---|---:|---:|---:|
| Block WRITE+FLUSH 단독 | 4.606 MiB/s | 11,791회/s | 170 µs |
| Block WRITE+FLUSH 혼합 | 0.598 MiB/s | 1,530회/s | 1.31 ms |
| NFS READ 혼합 | 12.246 MiB/s | 1,959회/s | 1.02 ms |
| NFS WRITE+fsync 혼합 | 11.160 MiB/s | 1,786회/s | 1.12 ms |
| S3 PUT 혼합 | 271.291 MiB/s | 2,713회/s | 1.47 ms |

마지막 열은 closed-loop 평균 응답의 필요조건 `N / λ`다. Block 두
클라이언트, NFS 동작별 두 클라이언트, S3 네 클라이언트로 계산했다.
S3 혼합 목표는 본문만 약 22.76 Gbit/s다. 실제 전송·영속화 상한을
측정하기 전에는 이를 달성 가능 수치로 해석할 수 없다.

5초 혼합 추적에서 S3 PUT은 스토리지 처리 전에 평균 3.56 ms의 슬롯을
사용했다. 이를 기존 평균 슬롯 보유 7.30 ms에서 완전히 제거해도
슬롯 처리율의 조건부 이득은 최대 `7.30 / (7.30 - 3.56) ≈ 1.95배`다.
Block WRITE와 FLUSH의 슬롯 보유 평균은 각각 5.27 ms와 3.91 ms로,
FLUSH 비용을 전부 지워도 두 동작의 합산 슬롯 시간을 기준으로
약 `(5.27 + 3.91) / 5.27 ≈ 1.74배`다. 이 비율은 전체 요청 처리율
예측이 아니다. NFS에서는 표본 805개 WRITE가 전송 전 평균 5.63 ms를
차지해 단일 연결의 5초 중 약 4.53초를 사용했다. READ 본문 복사만
줄이는 것으로 정상 쓰기와 섞인 동일 TCP의 대기를 충분히 없앨 수 없다.

Block 4 KiB 논리 쓰기의 게스트 쓰기 증폭은 기준 단독에서 약 13.5배다.
현행 COW 경로는 payload와 index 경로를 쓰고 root 및 두 witness를
발행한다. 다음 후보는 샤드별로 이미 안정화된 변경 레코드의 주소를
최신 섹터 위치로 사용하는 bounded journal 경로다. sector 데이터와
publication 증거를 같은 내구성 권한에 둔다. 새 쓰기 ACK 이전에
기존 역할·generation fence를 검증하고, 최신 조회는 checkpoint되지 않은
정확한 섹터 주소부터 확인한다. 배치 승인 후 뒤에서 COW를 진행하고,
지속적인 checkpoint가 journal 유입률을 따라가는 조건에서만 성공으로
판정한다. 고정 reader/GC 예산과 한 번의 쓰기 결과를 복구하는 증거는
기존 journal과 fault injection 테스트에서 재사용한다.

이 후보를 검증하기 전에 동일 파일시스템에서 4 KiB 위치 쓰기와 장벽,
지속 쓰기, 랜덤 읽기 및 TCP/client 상한을 각각 측정한다. 대표 Block
단독 셀의 평균 응답 필요조건 170 µs는 현재 fixture의 두 왕복과
물리 안정화 최소 시간의 합을 함께 넘어야 한다. 카운터의 실제 장치
범위와 호스트 SSD 범위를 결과에 각각 기록한다.

같은 게스트 ext4 데이터 파일시스템의 단일 스트림 예비 측정에서
4 KiB 위치 쓰기와 `fdatasync`는 17,200회/s·p99 76.42 µs,
`RWF_DSYNC`는 16,375회/s·p99 75.50 µs, 직접 랜덤 읽기는
36,970회/s·p99 35.29 µs였다. 이 수치는 격리된 게스트 파일의
3초 측정이다. 실제 Block 왕복, COW, 게스트 밖 SSD의 IOPS와 정상
부하의 지속 처리율을 각각 별도로 확인한다.

장벽 하나를 위 위치 쓰기와 같은 비용으로 놓는 낙관적인 모델에서도,
직렬 장벽 세 번으로 한 건씩 승인하면 `17,200 / 3 ≈ 5,733`건/s다.
대표 단독 목표 11,791건/s에는 같은 장벽 비용에서 승인당 평균
2.06건 이상을 묶거나, 승인 경로의 장벽 수와 물리 쓰기량을 줄여야 한다.

같은 두 VM 사이에서 인증과 TLS를 제외한 단일 TCP 흐름은
업로드 574.47 MiB/s, 다운로드 577.47 MiB/s였다. 1 MiB 단위이며
실제 PUT·GET의 해시, 준비, 영속화, 응답을 포함하지 않는다.
네 흐름의 합산 한계는 이 값만으로 결정하지 않는다.
[재현 및 원본 수치](../../dev/verification/2026-11-20-native-mixed-credit-stages.json)

## 13. 랜덤 Block 기준과 승인 레코드의 실측 비용

동일 릴리스 이미지와 고정된 워커·메모리 설정으로 새 Pool 두 개에서
`--coverage`를 실행했다. 기존 Block 드라이버의 오프셋은 순차적이었다.
이번에는 워커별 4 MiB를 채운 뒤 4 KiB 랜덤 덮어쓰기와 FLUSH를
수행했으므로 기존 수치와 바로 전후 비교하지 않는다. 각 셀은 5초이며,
실패 없이 완료한 요청 기준으로 두 반복의 범위를 표시한다.

| 작업 | 단독 성공 처리량 | 단독 p99 | 혼합 성공 처리량 | 혼합 p99 |
|---|---:|---:|---:|---:|
| Block 4 KiB READ | 10,717–15,856회/s | 0.23–0.42 ms | — | — |
| Block FLUSH | 18,875–19,199회/s | 0.18–0.18 ms | — | — |
| Block 4 KiB WRITE+FLUSH | 871–2,331회/s | 1.07–4.72 ms | 145–181회/s | 26.96–32.73 ms |
| NFS READ | 762.6–769.6회/s | 5.30–5.96 ms | 193.6–245.7회/s | 20.45–25.96 ms |
| NFS WRITE+fsync | 510.6–516.4회/s | 6.24–6.94 ms | 130.2–165.5회/s | 23.95–29.79 ms |
| NFS RENAME | 565.3–701.1회/s | 4.56–5.21 ms | — | — |
| S3 1 MiB GET | 319.3–326.0 MiB/s | 14.49–14.94 ms | — | — |
| S3 1 MiB PUT | 227.5–252.0 MiB/s | 26.03–31.61 ms | 184.6–252.1 MiB/s | 33.13–40.93 ms |

동일 이미지에서 Block 단독 처리율이 2.68배 달랐지만 각 반복의 성공
덮어쓰기당 Volume 안정화 호출은 정확히 3회였다. Volume은 논리 4 KiB당
약 28 KiB를 썼고, 게스트 장치에서 본 쓰기 증폭은 12.74–12.76배였다.
NFS RENAME도 성공 요청당 Volume 안정화가 정확히 3회였다.

같은 게스트 ext4에서 데이터 4 KiB와 증거 페이지 2개에 해당하는
12 KiB를 실제로 썼다. 세 페이지를 한 번의 `RWF_DSYNC`로 쓰면
13,648회/s, 평균 72.77 µs, p99 88.76 µs였다. 데이터를 먼저
`fdatasync`하고 증거 두 장을 따로 안정화하면 6,915회/s,
평균 144.09 µs, p99 174.13 µs였다. 이 측정은 원시 I/O이며
증거 검증 또는 장애 복구를 구현한 포맷의 결과는 아니다.

랜덤 쓰기 두 반복의 중앙 처리율을 기준으로 단독 10배는 약 16,011회/s,
동시 요청 두 건에서 평균 왕복 약 125 µs가 필요하다. FLUSH 단독의
closed-loop 평균 주기만 약 105 µs다. 단일 승인 장벽으로 줄인
원시 I/O도 16,011회/s에는 미치지 못했다. 따라서 독립 쓰기를 승인
장벽에 묶는 경로와 이미 안정화된 쓰기의 FLUSH 왕복을 줄이는 경로를
함께 검증해야 한다. 연결·클라이언트·장애 복구를 포함한 실제 경로의
수치로 두 최적화의 효과를 판단한다.

[기준선과 원시 I/O 결과](../../dev/verification/2026-11-20-native-coverage-baseline.json)

## 14. 두 쓰기의 저널 승인 공유

`Index::put_pair`는 서로 다른 키의 준비된 쓰기 두 건을 하나의 기존
저널 시퀀스로 확정한다. 데이터는 이어 쓴 뒤 한 번 안정화하고, 승인
증거 두 장은 기존 내구성 쓰기 경로로 한 번 안정화한다. 각 키에는
독립 범위와 다이제스트가 있다. 체크포인트는 두 참조와 승인 커서를
같은 COW 트랜잭션에서 반영한다. 절단된 승인 사본, 누락된 두 번째
payload, 체크포인트 예산 초과를 장애 테스트에서 확인했다.

같은 게스트에서 일반 승인→쌍 승인→쌍 승인→일반 승인 순으로 측정했다.
실행마다 4 KiB 쓰기 8,192건과 32건마다 한 번씩 총 256회의 동일한
체크포인트를 적용했다. 측정 시간에는 체크포인트가 들어간다. p99는
준비된 쓰기를 제출한 시점부터 승인까지다.

| Volume 경로 | 성공 처리량 | 승인 p99 | 장치 안정화 호출 합계 | 장치 제출 쓰기 |
|---|---:|---:|---:|---:|
| 단건 승인 | 2,409–3,722건/s | 0.342–1.570 ms | 17,152회 | 132.28 MB |
| 두 건 공동 승인 | 6,552–6,695건/s | 0.367–0.369 ms | 8,960회 | 98.73 MB |

쌍 승인의 중앙 처리율은 단건의 **2.16배**였다. 두 경로의 최대 Store
예약은 모두 4,363,316바이트였다. 재개방 후 각 실행의 최신 키
2,048개를 읽고 데이터를 대조했다. 가장 빠른 단건 반복은 p99에서
쌍 승인보다 빨랐다.

이 실험에는 TCP, 펜싱, 요청 짝을 기다리는 시간과 GC가 들어가지
않는다. 두 경로 모두 payload 파일이 33.56 MB까지 증가했으며, 이전
범위의 회수는 이번 fixture에 포함하지 않았다. Native Block 결선은
새 쓰기·DISCARD·attachment 전환을 같은 권위에서 순서대로 처리하고,
승인 뒤 최신 읽기 범위를 보존해야 한다. 새 배치를 기다리기 위해
응답을 지연하는 경우와 단건으로 즉시 보내는 경우는 실제 두 클라이언트
부하에서 비교한다.

한 번의 안정화에 데이터와 별도 증거 페이지를 같이 넣는 포맷은
전원 장애에서 증거만 먼저 남은 미승인 기록과 승인 뒤 데이터가
손상된 기록을 구분할 복구 증명이 필요하다. 둘을 구분할 수 있을
때까지 위 두 장벽과 기존 fail-closed 규칙을 적용한다.

[재현 및 교차 실측](../../dev/verification/2026-11-20-paired-index-approval.json)

## 15. Native Block 요청에서 짝이 실제로 생기는 조건

`GAMJA_CONFIG__BLOCK__COALESCE_WRITES=true`는 같은 attachment의 다른
섹터를 쓰는 4 KiB RPC 두 건에만 적용한다. 첫 요청이 기존 Store writer를
획득하는 동안 뒤따른 요청 한 건이 합류할 수 있다. 따로 대기 타이머를
두지 않는다. 두 요청은 각자 기존 접수·메모리 예약을 유지하고, 받은
payload를 그대로 전달한다. 트랜잭션 안에서 펜스를 확인하고 적용 가능한
두 쓰기를 같이 커밋한 뒤 응답한다. 이 실험은 저널 승인이 아닌 기존
COW 트랜잭션을 사용해, 짝 형성률과 RPC 비용을 디스크 포맷 변경에서
분리한다.

성공한 쓰기 `N`건의 측정 구간에서 Block 클래스의 writer 시작이
`W`번이고 실패가 없으면, `N - W`회가 실제로 합쳐진 두 건 커밋이다.
현재 Block FLUSH는 게시된 읽기 뷰에서 확인하므로 writer를 열지
않는다. COW의 쓰기당 안정화 장벽은 짝을 이룬 요청 비율 `f`에
대해 평균 `3(1 - f/2)`회다. 합류율은 준비된 입력을 가정한
Volume 실험의 처리율을 제품 경로에 적용하기 전에 확인한다.

동일 이미지와 한도에서 옵션만 바꿔 ABBA(각 5초)를 실행했다.
단독에서는 15,060건 중 공동 커밋이 5회(요청 비율 0.066%)였고, 혼합은
1,689건 중 92회(10.89%)였다. 단독에서는 장벽 감소율이 0.033%에
그쳤고, 혼합에서도 장벽 기준 기대 처리율 이득은 약 1.06배다.
관측된 중앙값은 다음과 같다.

| 작업 | 성공 처리량 전 → 후 | p99 전 → 후 |
|---|---:|---:|
| Block 4 KiB WRITE+FLUSH 단독 | 1,456 → 1,506건/s | 3.26 → 3.79 ms |
| Block 4 KiB WRITE+FLUSH 혼합 | 212 → 169건/s | 22.99 → 27.17 ms |
| NFS READ 혼합 | 16.45 → 13.53 MiB/s | 19.33 → 23.45 ms |
| NFS WRITE+fsync 혼합 | 10.94 → 9.21 MiB/s | 22.48 → 27.11 ms |
| S3 PUT 혼합 | 281.02 → 212.85 MiB/s | 23.52 → 33.09 ms |

측정은 합류 옵션을 기본으로 채택할 근거를 제공하지 않았다. 단독의
낮은 합류율은 두 closed-loop 클라이언트가 각자 WRITE의 응답과 FLUSH를
기다린 뒤 다음 WRITE를 보낸다는 조건과 일치한다. 이미 준비된 두 건을
항상 입력한 Volume 실험의 향상률을 이 RPC 워크로드로 외삽할 수 없다.
각 반복은 승인 데이터의 강제 종료 후 readback과 drain을 통과했다.

세 장벽을 공유하는 COW만으로 단독 10배를 달성하는 경로는 실측한
합류율에서 기회가 거의 없다. 승인 비용 자체를 줄이려면 별도 섹터
저널을 결선하고, 최신 섹터 위치는 이전 기록을 순회하지 않고 찾을
수 있어야 한다. 펜스 상태와 쓰기는 같은 소유자에서 순서대로 승인하고,
체크포인트와 회수는 아직 읽기 뷰나 승인 기록이 참조하는 범위를
보호해야 한다. 저널을 결선해도 두 RPC의 왕복 비용은 별도로 남으므로,
FLUSH의 권한 검증과 이미 안정화된 쓰기 순서를 유지하는 조건에서
실제 클라이언트 경로의 비용을 다시 잰다.

[교차 실측과 소스 해시](../../dev/verification/2026-11-20-native-block-coalesce.json)

## 16. 승인 로그를 순회하지 않는 최신 섹터 위치 조회

64개 승인까지 체크포인트를 늦추는 기존 조회에서 오래된 pending 키와
없는 키는 승인 사본 페이지를 최대 128개 읽는다. 섹터 저널의 ACK
비용을 줄인 뒤에도 이 경로가 읽기나 중복 쓰기 검증을 지배할 수 있다.
`Index::with_live_projection`은 키 64바이트 이내인 이 경로에 승인당
최대 두 위치, 총 128개의 최신 참조와 삭제 표식을 정렬 배열에 유지한다.
정렬 배열의 구성 비용은 승인 경로에 한정되며 조회는 이진 탐색과
필요할 때의 COW 조회 하나다. 전체 볼륨 섹터 수와 무관하게 슬롯 상한이
고정된다.

기존 Store 예산에 조회표 19,536바이트를 예약했다. 성공 ACK 전 두 키를
같이 게시하고, 체크포인트는 게시된 시퀀스까지만 반영한다. 체크포인트
후 참조를 지우더라도 읽기가 이전 COW 루트와 비어 있는 새 조회표를
섞어 보지 않도록 조회 miss에서 뷰를 먼저 고정한다. 재개방은 승인
로그에서 표를 복구한다.

동일 게스트에서 64개의 공동 승인, 키 종류별 2,048회, ABBA 순으로
검증했다. hit 지연시간에는 4 KiB 본문 읽기와 다이제스트 확인도
들어간다. 읽기 수는 게스트 파일에 제출한 장치 큐 호출이며, 호스트
SSD까지 내려간 요청 수와는 범위가 다르다.

| 키 | 제출 읽기/요청 전 → 후 | p99 전 → 후 |
|---|---:|---:|
| 가장 오래된 pending 키 | 약 129 → 1 | 573–796 → 2.42–2.46 µs |
| 최신 pending 키 | 3 → 1 | 14.08–14.13 → 2.29–2.42 µs |
| COW 기준 키 | 129 → 약 1 | 545–550 → 3.00–3.25 µs |
| 없는 키 | 128 → 0 | 549–1,125 → 0.792 µs |

조회표 갱신 비용은 동일한 쌍 승인으로 별도 비교했다. 각 실행에서
4 KiB 쓰기 8,192건과 체크포인트 256회를 수행했다. 조회표 없이
6,301–6,700건/s, 조회표를 유지하면 6,662–6,717건/s였다. 승인 p99는
각각 366–372 µs와 363–368 µs였다. 두 경로의 장치 쓰기량과 안정화
호출 수가 같았고, 재개방 뒤 각 실행의 최신 키 2,048개를 검증했다.
이 반복에서 쓰기 처리율 하락은 관측되지 않았다.

이 수치는 섹터 저널에 필요한 조회 경로의 비용을 측정한 것이다.
짧은 고정 창의 조회와 복구를 검증했으며, Native Block 디바이스 경로의
지속 처리량에는 펜스 결선, 지연 체크포인트와 payload 회수가
추가로 필요하다.

[동일 장치의 교차 실측](../../dev/verification/2026-11-20-live-index-projection.json)

## 17. Native Block 섹터 저널 결선

`[block].journal_directory`를 설정한 소유자는 새 볼륨을 별도 섹터
저널에 배치한다. 볼륨의 영속 상태가 저장 모드를 결정하며, 기존 COW
소유자가 그 볼륨을 열어도 정상 응답을 할 수 없다. 오프라인 블록
생성·attach와 재개방에도 같은 `journal_directory`를 지정한다. Pool의
전용 바인딩과 로그 헤더가 다른 샤드 또는 경로의 채택을 차단한다.

소유자의 공용 게이트에서 attachment 제어와 저널 쓰기를 순서대로
처리한다. 4 KiB 쓰기는 기존 데이터·승인 장벽을 통과한 뒤 ACK한다.
읽기는 최신 위치 조회표에서 시작하며, FLUSH는 현재 펜스와 저널 상태를
확인한다. 큰 쓰기와 범위 DISCARD는 승인 위치를 먼저 체크포인트하고
같은 키 공간의 COW 페이지를 한 트랜잭션으로 갱신한다. 4 KiB DISCARD는
삭제 결정으로 게시해 이전 값이 되살아나지 않게 한다.

현재 64개 승인 창이 차면 쓰기 요청이 제한된 체크포인트를 수행한다.
저널 payload 상한은 256 MiB이며 승인된 payload 범위의 재사용은 남아
있다. 이 결선은 이전 버전의 COW 볼륨을 변환하는 마이그레이션을 포함하지
않는다. 실측은 새 볼륨을 사용해 ACK 경로와 체크포인트 꼬리 지연을
분리한다.

같은 이미지로 5초 ABBA를 실행했다. 표의 p99는 성공 요청 기준이며
혼합에서 거절이 늘었으므로 성공 지연만으로 통과를 판정하지 않는다.

| 작업 | 성공 처리량 COW → 저널 | p99 COW → 저널 | 저널 거절 |
|---|---:|---:|---:|
| Block WRITE+FLUSH 단독 | 1,590 → 2,480건/s | 3.13 → 2.42 ms | 0/24,805 |
| Block WRITE+FLUSH 혼합 | 178 → 372건/s | 27.91 → 14.72 ms | 660/4,377 |
| NFS READ 혼합 | 14.61 → 14.26 MiB/s | 22.52 → 23.63 ms | 0/2,285 |
| NFS WRITE+fsync 혼합 | 9.83 → 9.57 MiB/s | 26.95 → 27.28 ms | 0/1,537 |
| S3 PUT 혼합 | 240.65 → 196.39 MiB/s | 35.38 → 31.78 ms | 464/2,431 |

단독 Block 쓰기당 장치 안정화 호출은 3.00회에서 2.094회로,
게스트 쓰기 증폭은 약 12.71배에서 10.66배로 줄었다. 두 저널 반복에서
payload는 약 52–65 MB까지 증가했다. Native Block READ
단독 처리율은 16,370 → 14,923건/s였으며 p99는 0.227 → 0.235 ms였다.
5초 구간의 공간 증가와 처리율로 지속 성능을 판단하지 않는다.

혼합 부하를 다시 돌려 Block RPC의 알려진 오류를 집계했다. 거절
306건 전부가 Store의 `shard append limit reached`였고, 해당 실행의
Store 예약 peak는 24.49 MB였다. S3는 별도로 192건의 `SlowDown`을
반환했다. 기존 Storage 워커 한도에서 공통 append 허용 두 건에 대한
대기를 먼저 계측·조정해야 한다. 합계 슬롯을 늘리지 않고, 대기 중에
실제 장벽 실행과 메모리 작업 공간을 잡아두는 시간을 점검한다.

회수 결선에서 세그먼트 주소는 S3가 사용하는 네 슬롯과 충돌하지
않아야 한다. 체크포인트된 인덱스는 COW 본문과 저널 위치를 구분해
살아 있는 저널 범위만 표시하고, 드레인 이후 읽기·미승인 작업의 참조가
사라진 범위만 회수한다. 초기 유한 저널의 바인딩을 임의로 재해석하는
전환은 이전 데이터를 잃을 수 있으므로 별도의 포맷 전환 검증이 필요하다.

[교차 실측 및 거절 사유 진단](../../dev/verification/2026-11-20-native-sector-journal.json)

## 18. 공통 append 슬롯의 제한된 대기

`[storage].journal_wait_ms`를 설정하면 Store의 append 슬롯 두 개를
그대로 사용하고, 가득 찼을 때 요청 클래스를 교대하며 대기한다.
즉시 거절은 설정의 기본값 0에 유지된다. COW writer 대기와 journal
대기는 기존 Store 대기자 상한을 나눠 쓴다. 슬롯을 받을 때까지
append 버퍼와 결과 작업 공간을 잡지 않고, 각 대기자는 기존 예산에서
작은 descriptor를 예약한다. timeout·drain은 대기 티켓을 제거한다.

`commit-metrics`의 `coordination.journal`에는 클래스별로 append
슬롯을 받은 수, 대기·거절 수와 누적·최대 대기가 기록된다. 이 수에는
사용자 요청의 기존 네트워크·스토리지 워커 대기를 합산하지 않는다.
25 ms는 실험에서 사용한 값이다.

같은 섹터 저널 구성과 이미지에서 대기만 끄고 켜며 5초 ABBA를
실행했다. 기존 32 MiB Store·워커 한도를 유지했다.

| 혼합 작업 | 성공 처리량 전 → 후 | 성공 p99 전 → 후 | 거절 전 → 후 |
|---|---:|---:|---:|
| Block WRITE+FLUSH | 425 → 404건/s | 15.79 → 16.36 ms | 1,141 → 0 |
| NFS READ | 15.93 → 15.62 MiB/s | 27.17 → 23.67 ms | 0 → 0 |
| NFS WRITE+fsync | 10.82 → 10.60 MiB/s | 33.28 → 27.85 ms | 0 → 0 |
| S3 PUT | 218.71 → 254.09 MiB/s | 35.71 → 35.05 ms | 478 → 1 |

남은 S3 거절과 journal admission timeout은 각각 한 건이었다.
Block의 p99는 0.56 ms 늘고 성공 처리량은 약 5% 줄어, 거절 제거의
이득과 별도 비용으로 기록한다.

같은 랜덤 혼합 부하를 20초씩 한 번 더 실행했다. 거절 2,111건은 0건으로
줄었고 Block 성공 처리량은 1.25 → 1.50 MiB/s, S3 PUT은
163.14 → 212.94 MiB/s였다. 대기 요청의 평균 append 대기는
Block 1.03 ms(241건), S3 0.87 ms(616건)였다. 이 실행의 Store
예약 최고치는 26.62 MB였다. 모든 실행에서 강제 종료 후 확인 데이터를
읽고 drain했다. 20초 비교는 한 쌍이므로 5초 교차 반복과 별도로
해석한다.

20초 후보 실행에서 Block payload가 31.48 MB까지 증가했다. 그
쓰기율이 유지되면 현재 유한 256 MiB 저널은 약 171초 만에 찬다.
거절 없는 20초 구간 이후에도 같은 처리율을 검증하려면 승인된 위치와
읽기 참조를 보존하면서 닫힌 payload 세그먼트를 회수해야 한다.

[교차·연장 실측과 소스 해시](../../dev/verification/2026-11-20-native-journal-admission.json)

## 19. 닫힌 섹터 payload 세그먼트 회수

새 Block 저널은 S3의 0–3과 겹치지 않는 바인딩 4를 사용한다.
64 MiB payload 파일을 네 개까지 유지한다. 예전 선형 바인딩은 같은
경로에서 계속 읽고 쓰며 자동으로 다른 포맷으로 해석하지 않는다.

다섯 번째 파일이 필요할 때 Block 소유자의 게이트 안에서 pending
승인을 체크포인트한다. 이어서 고정한 COW 루트의 섹터 키 범위를
32개씩 읽고, 네 파일에 대한 고정 표시 배열에 현재 locator를 표시한다.
COW에 들어 있는 넓은 쓰기의 본문에는 외부 locator가 없다. 누락된
파일이나 잘못된 locator를 발견하면 삭제 전에 중단한다.

표시가 없고 이미 닫힌 payload 파일만 삭제하고 디렉터리를
안정화한다. 파일을 삭제한 뒤에도 시퀀스와 논리 오프셋은 전진하므로
오래된 locator가 새로운 데이터를 가리키지 않는다. 게이트를 사용하는
독자는 lookup부터 본문 확인까지 참조를 보유할 수 있다. 같은 검사
경로를 소유자가 중지된 상태에서 `native block reclaim`으로도 열 수 있다.

현재 정책은 살아 있는 데이터가 일부 남은 파일을 그대로 유지한다.
네 파일 모두에 참조가 남으면 새 파일을 만들기 전에 용량 오류를
반환한다. 살아 있는 범위의 재배치와 Pool의 오래된 COW 페이지 회수는
이 용량 상한과 별도로 검증할 사항이다.

같은 Linux 게스트에서 Native Block 소유자가 4 KiB 덮어쓰기와
FLUSH 74,000건을 처리했다. 네 파일의 저장 한도를 넘어 다섯 번째
논리 세그먼트로 전진하면서, 파일은 관측상 최대 네 개,
payload 사용량은 최대 267,935,744바이트였다. 재개방 뒤 첫
세그먼트에 남겨둔 섹터와 순환으로 갱신한 최신 1,024개를 모두 확인했다.

직접 소유자 호출 기준 약 2,940건/s였고 p99는 1.47 ms,
최대는 40.17 ms였다. 회수는 드물어서 p99만으로 회수 지연을
판정하지 않는다. 같은 실험에서 raw Pool 파일도 289,579,008바이트를
할당했다. 128 MiB 시험 Pool에서는 payload 한도에 닿기 전에
체크포인트 공간을 소진했다. 성공 실행은 기존 부하 시험과 같은
16 GiB 희소 Pool을 사용했다. payload가 한도 안에서 회전하더라도
Pool 체크포인트 회수는 지속 처리율의 별도 조건이다.

같은 이미지에서 20초 혼합 RPC 시험도 별도로 했다. Block은
6,357건이 성공(약 318건/s, p99 20.61 ms)했고 거절은 없었다.
NFS READ 3,586건과 WRITE+fsync 2,393건이 성공했고, S3는
3,437건 성공과 거절 한 건을 기록했다. 이 시험은 첫 세그먼트 안에서
끝났으며, 같은 Pool에서 S3와 섹터 저널이 동시에 동작하고 강제 종료
뒤 확인 데이터를 복구할 수 있음을 검증한다.

[한도 초과 쓰기, 재개방과 혼합 검증](../../dev/verification/2026-11-20-native-block-segment-reclaim.json)

## 20. 읽기 순회 작업 공간

분리 Pool 추적에서 NFS READ의 2,113,536바이트 예약 거절은
읽기 순회가 COW writer 작업 공간을 함께 사용한 지점과 일치했다.
순회 전용 상한은 최대 깊이 64에서 유지하는 검증 페이지와 두 경계 키,
동시에 디코딩할 수 있는 노드 두 개, 탐색 키와 외부 비교 키 두 개로
계산한다. 디코딩 노드 슬롯 수는 디코더가 허용하는 최대 슬롯 수와
같은 상수를 사용한다. 반환 행과 장치 읽기 작업 공간은 별도 예약한다.

리프에서 이미 디코딩한 inline 키와 값은 순회 결과로 이동한다.
키 순서와 부모 범위, overflow 검증은 그대로 수행한다. 남은 Store
공간 800 KiB에서 정방향·역방향 스캔과 export가 성공했다.

공유 Pool ABBA에서 Block READ를 포함한 혼합 부하의 NFS READ는
158→182건/s, p99 31.02→26.28 ms였다. 기본 혼합 부하의 NFS READ는
158→130건/s, p99 28.71→42.93 ms였고, S3 PUT p99는
28.47→36.20 ms였다. 같은 기본 혼합 셀의 평균 payload 안정화는 반복별
0.89·1.82 ms와 1.28·1.89 ms였다. 순회 메모리 절감은 재현됐으며
전체 혼합 처리량과 p99 개선은 반복에서 일관되지 않았다.

분리 Pool 후보 추적에서 지연 RPC의 XID 7개를 모두 대조했다.
마지막으로 거절된 요청 크기는 READ 2건에서 2 MiB, WRITE 1건에서
2 MiB, WRITE 4건에서 4 MiB였다. 이전 순회 예약 크기는 이 표본에서
관측되지 않았다. 컴파일을 끝낸 뒤 추가한 전후 한 쌍에서는 NFS READ가
174→254건/s, p99 115.90→25.44 ms였고, DELAY 응답은 27→13건이었다.
전체 분리 Pool 반복의 p99 범위는 서로 겹쳤다. 이 수치는 동일
파일시스템의 두 Pool과 같은 메모리·워커 제한에 해당한다.

[전후 반복, 요청 추적, 장애 복구와 자원 계측](../../dev/verification/2026-11-20-native-cursor-budget.json)

## 21. Native Block 두 섹터의 공동 승인

섹터 저널의 단건 경로는 본문을 안정화하고 승인 사본 두 장을 한 번의
내구 쓰기로 게시한다. 이미 검증한 두 키 승인 형식을 Native Block에
연결했다. 같은 attachment에 속한 서로 다른 4 KiB 쓰기 중 데이터가 있는 요청만
데이터 장벽과 승인 장벽을 공유한다. 리더가 짧게 기다리는 동안 기존
요청 크레딧과 워커 한도가 적용된다. 두 섹터를 함께 넣으면 payload가
다음 세그먼트로 넘어가는 경우에는 기존 경로를 실행한다.

한 장의 승인에 최대 두 키가 들어가므로, 체크포인트의 승인 개수는
기존 트랜잭션 키 예산의 절반으로 제한한다. 같은 파일을 공동 승인
옵션 없이 다시 열어도 그 상한을 적용한다. 양쪽 ACK는 데이터 장벽,
승인 장벽과 최신 위치 설치가 끝난 뒤 반환된다.

4 KiB 랜덤 WRITE+FLUSH 단독 시험에서 성공 건당 장치 승인 호출은
1.00회에서 0.50–0.87회로, 게스트 쓰기 증폭은 10.61–10.87배에서
6.18–10.03배로 감소했다. 후보의 처리량은 433–3,193건/s,
p99는 2.07–13.27 ms였다. 기준은 1,415–2,668건/s 및
2.62–3.47 ms였다. 후보 반복의 승인 I/O 평균 서비스 시간은
62.7 µs와 420.8 µs였다. 승인 호출을 줄이는 효과와 처리량 회귀를
각각 남기고, 공동 승인의 기본값은 꺼진 상태로 유지한다.

30초 혼합 대조에서 Block WRITE+FLUSH는 315→289건/s 및
p99 20.16→21.55 ms였다. NFS READ는 117→118건/s,
WRITE+fsync는 114→115건/s, S3 PUT은 151→157 MiB/s였다.
Block 클라이언트가 결과를 확인하지 못한 시도는 기준 두 건과 후보
한 건이었고, 후보 S3 거절은 한 건이었다. 각 실행에서 승인 확인용
데이터를 세 프로토콜로 기록하고 SIGKILL 후 재개방해 검증했다.

쌍이 된 쓰기의 비율을 p로 두면 쓰기당 승인 수는 1−p/2다. 쌍이
항상 만들어져도 이 방식으로 줄일 수 있는 장벽 비용은 최대 절반이다.
기존 FLUSH 왕복과 체크포인트 비용도 남으므로, 대표 부하 10배에 도달하려면
요청 간 짝이 생기기를 기다리는 비용과 단건 자체의 장벽 비용을 더
줄여야 한다.

[단독·혼합 반복, 쓰기 증폭, 큐와 복구 계측](../../dev/verification/2026-11-20-native-sector-pair.json)

## 22. 한 섹터 본문의 동기 범위 쓰기

단일 4 KiB 본문은 `pwritev2(RWF_DSYNC)`로 제출하고, 본문이 안정화된
뒤 기존 승인 사본 두 장을 게시한다. 시스템이 범위 동기 쓰기를
지원하지 않으면 일반 쓰기 뒤 `fdatasync`로 복귀한다. 승인 사본 형식,
섹터 위치, 체크포인트, FLUSH와 소유자 검사 규칙은 같다.

단독 ABBA에서 쓰기당 일반 쓰기 호출은 약 1.62–1.64→0.64회,
별도 flush 호출은 약 1.09→0.09회, 동기 쓰기 호출은 1→2회였다.
체크포인트까지 포함한 장치 제출 합계에서 쓰기당 호출 하나가 줄었다.
본문과 승인에 걸린 두 안정화 경계는 유지한다. 단독 성공 처리량은
368–2,587→2,720–2,790건/s, 성공 p99는 2.68–14.98→1.81–2.01 ms,
게스트 쓰기 증폭은 10.79–11.34→9.73–10.18배였다.

30초 혼합 대조 한 쌍에서는 Block WRITE+FLUSH가 374→444건/s,
p99 20.29→17.82 ms였다. NFS READ는 136→161건/s,
WRITE+fsync는 132→155건/s, S3 PUT은 192→214 MiB/s였다.
Block 전송 중 응답 확인 실패는 각 두 건이었다. 5초 혼합 반복의
처리량과 지연은 실행 순서에 따라 엇갈렸다. 이 Block 전용 실험 옵션을
제품에서 제거했으며, 승인된 저널 레코드의 복구 형식은 유지한다.

같은 파일시스템의 단일 스트림 원시 측정에서 4 KiB 일반 쓰기와
`fdatasync`는 17,871건/s, 4 KiB 동기 범위 쓰기는 15,355건/s였다.
4 KiB 본문과 승인용 4 KiB 두 장을 쓰는 원시 I/O 모형은
경계 두 개에서 8,182건/s, 경계 하나에서 14,302건/s였다.
같은 장치에서 단일 스트림 대표 목표 11,791건/s를 검토할 때
현재 두 경계의 비용과 비교할 수 있는 수치다. 원시 측정에는
복구 가능한 레코드 구현, 프로토콜 왕복과 체크포인트가 포함되지 않는다.

본문과 승인 페이지 두 장을 함께 측정한 당시 탐침은 Git
`3af9db92bd767e22afbe57af1f2700e1427353b7`의
`dev/benchmarks/common/durable_ceiling.py`에 있다.

[전후 부하, 장치 제출, 원시 장치 상한과 복구 자료](../../dev/verification/2026-11-20-native-sector-dsync.json)

## 23. Block WRITE와 FLUSH의 왕복 결합

동일 벤치마크 장치인 Colima의 ext4에서 4·8·16 KiB 길이로
`O_DIRECT` 동기 쓰기와 동기 원자 쓰기를 대조했다. 일반 동기
쓰기는 각각 요청한 바이트 수를 반환했고 `RWF_ATOMIC | RWF_DSYNC`는
모두 `ENOTSUP`였다. 이 환경에서는 본문과 승인 정보를 한 번에
안정화하는 경로를 활성화하지 않는다. 실제 장치와 파일시스템의
원자 쓰기 단위 및 지원 조건을 확인한 환경에서 별도로 검증해야 한다.
[Linux ext4 원자 쓰기 조건](https://docs.kernel.org/filesystems/ext4/atomic_writes.html)

당시 [원자 쓰기 측정 기록](../../dev/verification/2026-11-20-native-block-fused-rpc.json)의
탐침 소스는 Git `3af9db92bd767e22afbe57af1f2700e1427353b7`의
`dev/benchmarks/common/atomic_write_support.py`에 있다.

Block 클라이언트는 앞선 쓰기가 완료된 뒤 WRITE와 FLUSH를 한
소유자 요청으로 보낼 수 있다. 소유자는 동일한 검증과 내구성 순서로
WRITE와 FLUSH를 수행한다. WRITE가 성공한 뒤 FLUSH가 실패한 경우
결과 불명으로 응답한다. 앞선 쓰기의 순서를 결정하는 주체는
클라이언트다. 스트라이프 볼륨의 단일 스팬 쓰기는 해당 소유자에
결합 요청을 보내고 나머지 활성 소유자에도 FLUSH를 보낸다.
여러 스팬에 걸친 쓰기는 모든 쓰기를 끝낸 뒤 전체 FLUSH를 수행한다.

단독·혼합 ABBA에서 Block WRITE+FLUSH 한 건당 크레딧 발급은 2→1회였다.
단독 4 KiB 랜덤 WRITE+FLUSH는 358–2,144→2,886–3,238건/s,
p99는 3.13–15.52→1.90–2.76 ms였다. 짧은 혼합 반복에서는
Block이 116–306→110–480건/s였고, NFS READ p99는 후보 한
실행에서 436 ms까지 올랐다. 그 실행에서 서버 관측에도
348 ms 공백이 있었으며, 이 공백만으로 지연 원인을 확정할 수 없다.

30초 BA 대조 한 쌍에서 Block은 395→469건/s, p99는
20.88→18.48 ms였다. NFS READ는 124→139건/s, S3 PUT은
185→194 MiB/s였다. 혼합 게스트 쓰기 증폭은 1.296→1.313배였고,
후보 한 건은 연결 종료로 Block의 결과를 확인하지 못했다.
두 방법 모두 SIGKILL 이후 승인 확인용 데이터를 검증했다.
조합 연산은 접근 검사와 저장 장벽을 적용하므로, 단독 목표
11,791건/s에는 저널 자체의 비용 절감이 여전히 필요하다.

[장치 지원 확인, 반복 부하, 요청 크레딧과 재개방 검증](../../dev/verification/2026-11-20-native-block-fused-rpc.json)

## 24. 최신 키 인덱스로 Block 체크포인트

기존 체크포인트는 승인 슬롯마다 두 사본을 읽어 같은 변경을 다시
해석한다. 후보는 이미 승인된 전체 창을 저널 쓰기 게이트로 고정하고,
최신 키 인덱스의 위치와 삭제 표식을 COW에 반영한다. 전체 창을
반영하므로 같은 키의 과거 변경을 다시 적용할 필요가 없다. 시작 커서가
기존 COW 루트의 영속 커서와 일치할 때만 최신 변경과 새 커서를
같은 트랜잭션에 게시한다. 창 전체가 트랜잭션 예산을 초과하면
저널의 순서를 따라 현재 한도에 맞는 앞부분을 처리한다.

WRITE+FLUSH 결합 RPC를 두 실행 조건에서 모두 사용했다. 4 KiB 랜덤
단독 부하에서 장치 큐 읽기 제출은 쓰기당 3.55–4.30→1.21–1.28회,
COW 커밋은 약 32건당 한 번에서 약 63–64건당 한 번으로 줄었다.
게스트 쓰기 증폭은 10.77–10.91→9.38–10.32배였다.
성공 처리량은 527–2,190→1,482–2,496건/s,
p99는 3.01–11.70→2.65–2.82 ms였다. 후보 한 실행에서
4.50초 지연 두 건과 관측기의 4.37초 표본 공백이 함께 나타났다.
표본 공백은 원인을 확정하는 증거로 사용하지 않는다.

30초 혼합에서는 실행 순서를 바꿔 두 쌍을 측정했다. Block은
BA에서 324→168건/s와 p99 20.19→52.28 ms, AB에서
444→419건/s와 p99 18.69→18.77 ms였다. NFS READ p99는
39.32→118.42 ms와 47.57→106.45 ms, S3 PUT p99는
61.02→139.29 ms와 45.41→96.75 ms였다. COW 커밋 평균은 두 쌍에서
4.96→10.53 ms와 3.74→4.23 ms였다. 두 실행에서 지연이
늘었으므로 독립 실행 옵션을 제거했다.

장애 주입 뒤 승인 저널을 재생해 최신 덮어쓰기와 삭제를 확인했고,
다시 체크포인트를 적용해 재개방 뒤에도 같은 값을 읽었다.
백그라운드 체크포인트와 단일 worker의 동기 fallback은 이 구현을 공유한다.

[전후 부하, 처리량·꼬리 지연과 재개방 결과](../../dev/verification/2026-11-20-native-projected-checkpoint.json)

## 25. 최신 키 체크포인트의 배치 상한

기존 최신 키 체크포인트는 64개 승인 슬롯이 찼을 때 전체를 한 번에
반영했다. 이번 구현은 Block 소유자가 순차 재생에 쓰던 배치 크기를
최신 키 경로에도 적용한다. 기본 Store 예산에서는 승인 32개에서
체크포인트를 시작한다. 이전 실행에서 그보다 큰 창을 남긴 경우
순서가 보존된 앞부분을 우선 반영한다. 최신 값으로 앞부분을 덮어쓰면
커서와 COW 루트가 서로 다른 시점을 나타낼 수 있기 때문이다.

같은 빌드에서 순차 재생 32개와 최신 키 32개를 대조해 승인 사본 재읽기
비용을 분리했다. 이전 빌드의 최신 키 64개와도 30초 혼합 부하를 대조해
배치 크기 자체의 영향을 기록했다. 두 비교 모두 결합 WRITE+FLUSH,
동일 작업 부하와 기존 노드·Store·워커 한도를 사용했다.

단독 4 KiB 랜덤 쓰기에서 COW 커밋 빈도는 두 32개 경로 모두 쓰기 약
32건당 한 번이었다. 장치 큐 읽기 제출은 3.47–3.66→1.42–1.58회,
게스트 쓰기 증폭은 10.08–10.53→10.38–10.52배였다.
30초 혼합 대조에서는 다음 값이 관측됐다.

| 비교 | Block 성공 건/s | Block p99 | NFS READ p99 | S3 PUT p99 |
|---|---:|---:|---:|---:|
| 순차 재생 32 → 최신 키 32 | 417 → 404 | 21.36 → 17.53 ms | 45.70 → 47.56 ms | 46.48 → 49.30 ms |
| 최신 키 64 → 최신 키 32 | 419 → 417 | 26.30 → 22.71 ms | 85.60 → 140.38 ms | 111.25 → 103.11 ms |

배치 축소 후에도 혼합 부하의 NFS 꼬리 지연이 남았다. 실행당 한 쌍의
결과이므로 편차와 배치 크기 효과를 단정할 수 없다. 최신 키
체크포인트는 기본 비활성으로 유지한다.

[32개 순차 재생과 32·64개 최신 키 체크포인트 비교](../../dev/verification/2026-11-20-native-bounded-checkpoint.json)

## 26. 기존 RPC 워커에서 Block 체크포인트 실행

요청 완료 뒤 승인 잔량이 기존 배치 크기에서 네 개를 뺀 값에
도달하면 체크포인트 알림을 보낸다. 기본 설정에서는 28개다. 알림은 한
건으로 합쳐지고, 서버는 여유가 있을 때만 기존 RPC 워커 하나에서
실행한다. 그 워커는 대기 중인 COW writer를 추월하지 않는다. 승인
창이 가득 차면 요청이 앞부분을 반영해 진행하고, 종료는 이미 시작한
체크포인트를 기다린다.

체크포인트는 승인 범위와 최신 키 편집을 Store 예산으로 예약한
스냅샷에 복사하고 저널 writer를 풀어준다. 그 범위의 COW 루트와
새 커서는 한 트랜잭션으로 커밋한다. 새로 승인된 키는 기존
스냅샷에 들어가지 않으며, 이전 범위 정리 뒤에도 최신 키 인덱스에
남는다. 테스트에서 기존 COW writer를 잡아둔 동안 같은 키의 새
승인을 완료하고, 체크포인트 및 재개방 뒤 새 값을 확인했다.

첫 Linux 시험에서는 요청 게이트와 체크포인트 준비가 경합해
백그라운드 writer에 진입하지 못했다. 해당 시험을 중단하고 승인
잔량 및 작업 준비를 요청 게이트에서 분리했다. 이후 동일 릴리스
이미지의 초기 단독 대조에서는 후보에 백그라운드 writer 진입이
570회 발생했고 요청 경로 체크포인트 진입은 0회였다.

두 단독 반복에서 후보의 요청 경로 체크포인트는 모두 0회였고,
백그라운드 writer 진입은 570회와 456회였다. 4 KiB 랜덤
WRITE+FLUSH 처리량은 1,713–2,203→2,646–3,307건/s,
p99는 3.45–4.08→2.01–2.81 ms였다. 30초 혼합 반복의 후보는
백그라운드 writer 진입이 각각 1회와 0회였으며 요청 경로가
394회와 393회를 처리했다. 두 대조의 Block p99는
14.78→17.99 ms와 26.87→15.56 ms로 엇갈렸다.
혼합 부하에서는 백그라운드로 옮겨진 작업이 거의 없어 이 경로의
꼬리 지연 개선을 입증하지 못했다. 기본값은 비활성이다.

[사전 시험, 전후 부하와 큐·복구 자료](../../dev/verification/2026-11-20-native-background-checkpoint.json)

## 27. 승인 범위 고정과 writer 재시도

백그라운드 워커가 작업을 시작할 때 현재 최신 키 인덱스를 읽으면,
그 시점에 이미 승인 수가 32개를 넘었을 수 있다. 새 경로는 승인
28개부터 다음 쓰기를 처리하기 전에 가장 이른 승인 범위 하나를
Store 예산으로 예약한 메모리에 고정한다. 쓰기 요청은 그 범위를
COW에 쓰기 전에 계속 진행할 수 있다.

기존 RPC 워커의 작업은 기존 Store writer 큐에서 최대 5 ms까지
기다린다. 시간 초과 시 같은 키 편집과 커서를 유지하고 이후 승인
알림에서 재시도한다. 승인 창이 가득 차면 요청 경로도 같은 범위를
커밋할 수 있다. 커밋은 소유자와 시작 커서의 일치를 확인하고
COW 루트와 끝 커서를 함께 게시한다. 후속 승인은 저널과 최신 키
인덱스에 남는다. 승인 시점과 두 내구성 장벽은 유지한다.

테스트에서 승인 범위 28개를 고정하고 총 40개까지 같은 키를
갱신했다. 체크포인트 뒤에는 후속 승인 12개가 남았고 최신 값이
노출됐다. COW writer가 바쁜 상태에서 한 번 거절된 스냅샷도
재사용할 수 있었으며, 이미 커밋한 스냅샷을 다시 적용하는 요청은
거절됐다.

5초 혼합 ABBA에서 기존 경로의 백그라운드 writer 진입은
2회와 4회였고, 요청 경로 진입은 65회와 44회였다. 후보에서는
백그라운드가 56회와 42회 진입했고 요청 경로 진입은 두 번 모두
0회였다. 두 후보의 NFS READ p99는 50.75 ms와 60.38 ms였고
기준은 28.21 ms와 43.34 ms였다. writer 진입 위치가 바뀌어도
한 Store writer와 장치의 물리 안정화 비용은 공유된다.

30초 혼합 대조에서 기존 경로는 백그라운드 writer 진입이 두 번
모두 0회였다. 후보에서는 백그라운드가 508회와 547회 진입했고
요청 경로 진입은 두 번 모두 0회였다. 백그라운드 진입 실패
550회와 696회는 내부 재시도 계정이다.

| 30초 대조 | Block 성공 건/s | Block p99 | NFS READ p99 | S3 PUT p99 |
|---|---:|---:|---:|---:|
| BA | 380 → 474 | 21.12 → 10.59 ms | 47.49 → 56.35 ms | 55.06 → 54.99 ms |
| AB | 416 → 511 | 21.71 → 10.50 ms | 45.30 → 67.55 ms | 50.35 → 53.04 ms |

같은 순서에서 NFS 클래스의 누적 writer 큐 대기도
11.26→13.74초와 12.83→15.00초였다. 이 누적치는 COW writer를
요청한 NFS 작업들의 시간을 더한 것이다. READ 요청별 지연과는
측정 범위가 다르다. 백그라운드 체크포인트의 기본값은 비활성이다.

[전후 부하, writer 큐와 재개방 결과](../../dev/verification/2026-11-20-native-staged-checkpoint.json)

## 28. COW writer 큐에서 전경 진입 우선

이 절은 제거된 전경 진입 할당 옵션의 실험 기록이다. 당시 설정은
Git `3af9db92bd767e22afbe57af1f2700e1427353b7`에서 확인할 수 있다.

승인 범위를 고정한 체크포인트는 혼합 부하에서도 백그라운드
writer에 진입했지만 NFS READ p99가 늘었다. 이전 30초 후보 실행의
NFS와 S3 체크포인트 writer 진입을 합하면 백그라운드 진입 한
번당 약 7–8회였다. 그 비율에서 시작해
`GAMJA_CONFIG__STORAGE__BACKGROUND_COMMIT_FOREGROUND_GRANTS=8`을
대조했다.

두 종류의 작업이 계속 대기하면 백그라운드 진입 사이에 전경 진입
여덟 번이 선행한다. 각 전경 클래스의 순환 순서는 유지한다.
백그라운드 티켓이 시간 초과로 취소돼도 전경 진입 횟수는 남으며,
다음 백그라운드 진입에서 초기화된다. 전경 대기 티켓이 없으면
백그라운드가 빈 writer를 사용할 수 있다. 이 규칙은 공유 writer의
진입 순서에 적용하며 저널 append 큐에는 적용하지 않는다.

같은 빌드로 순환 정책과 전경 8회 정책을 비교했다. 단독 Block
ABBA 네 실행의 writer 대기는 모두 0건이었으나 처리량은
1,246–3,378건/s로 벌어졌다. 이 구간에서 대기 순서 정책의
효과로 처리량 차이를 해석할 수 없다.

| 30초 혼합 대조 | Block 성공 건/s | NFS READ p99 | S3 PUT p99 | 백그라운드 writer 진입 실패 |
|---|---:|---:|---:|---:|
| BA | 467 → 447 | 35.99 → 35.16 ms | 50.99 → 50.85 ms | 273 → 160 |
| AB | 445 → 472 | 36.95 → 40.40 ms | 50.62 → 50.60 ms | 290 → 243 |

백그라운드 진입 실패는 내부 재시도 계정이다. 두 대조의 NFS
클래스 writer 누적 대기는 11.01→10.91초와 11.25→11.90초였고,
장치 큐 누적 대기는 7.15→7.17초와 7.23→6.80초였다.
두 지표의 합은 NFS READ의 요청별 p99를 나타내지 않는다.
혼합 p99 이득이 일관되지 않아 전경 진입 할당 옵션을 제거했다. 현재 COW writer
큐는 클래스별 순환 정책을 사용한다.

[writer 큐, 단독·혼합 부하와 재개방 결과](../../dev/verification/2026-11-20-native-foreground-quota.json)

## 29. S3와 Block 체크포인트의 COW 커밋 결합

이 절은 제거된 Block·S3 공유 체크포인트 경로의 실험 기록이다.
당시 설정과 구현은 Git `3af9db92bd767e22afbe57af1f2700e1427353b7`에 있다.

S3는 승인된 객체와 참조 위치를 COW에 반영할 때 저널 커서도 같은
트랜잭션에 쓴다. 여기에 이미 승인된 Block 범위 하나의 위치와 끝
커서를 넣는다. 두 저널의 체크포인트가 같은 루트에 반영되므로
Block 범위에 대해 별도 COW 안정화를 한 번 줄일 수 있다.

Block 소유자나 시작 커서가 달라지면 공유 적용을 거절한다. S3가
사용한 실제 트랜잭션 비용을 먼저 확인하고, 남은 예산에 Block
범위가 맞지 않으면 S3만 커밋한다. Block 체크포인트 게이트를 즉시
얻을 수 없으면 S3는 자기 작업을 진행한다. 확정 전에 공유 적용이
명확한 자원 부족으로 실패하면 S3는 독립 경로로 재시도한다.
결과가 불명인 커밋은 재시도 대상으로 취급하지 않는다.

첫 시험에서는 Block을 고려하지 않고 S3 배치를 먼저 선택해 실제
결합이 0건이었다. 이후 준비된 Block 범위의 비용을 배치 선택에
반영했다. 혼합 전용 점검에서는 73건을 함께 커밋했다. 단독 Block
시험을 먼저 실행하면 승인 창이 꽉 찰 때 발생하는 다른 문제가
나타났다. 순차 재생으로 32개 승인을 반영한 뒤 곧바로 새 승인을
추가하면 33개가 되어 준비 가능한 구간을 건너뛸 수 있었다. 실험에서는
순차 재생 바로 뒤에 남은 범위를 준비했다.

`GAMJA_CONFIG__BLOCK__CHECKPOINT_WITH_S3=true`인 소유자는
기존 승인 창에서 네 슬롯을 남긴 시점부터 별도 백그라운드
체크포인트도 허용한다. S3 쪽에서 합칠 기회가 없어도 같은 창 안에서
진행할 수 있다. 테스트에서는 트랜잭션 예산 초과 시 상대 작업만
커밋되는 경우, 실패한 공유 커밋 후 승인된 Block 데이터의 복구,
그리고 정상 결합이 하나의 루트 세대에 반영되는 경우를 검증했다.

30초 혼합 대조에서 다음 결과를 얻었다.

| 대조 | 공유 커밋 | 전체 COW 커밋 | Block 성공 건/s | NFS READ p99 | S3 PUT p99 |
|---|---:|---:|---:|---:|---:|
| BA | 0 → 434 | 5,157 → 4,626 | 418 → 407 | 37.91 → 39.75 ms | 52.49 → 57.37 ms |
| AB | 0 → 499 | 4,972 → 5,260 | 380 → 466 | 31.05 → 31.38 ms | 43.33 → 43.86 ms |

두 순서에서 성공한 Block 쓰기, NFS 쓰기, S3 PUT의 합으로
COW 커밋을 나눈 값은 0.238→0.221과 0.245→0.218이었다.
각 프로토콜의 성공 건수 구성도 달랐다. 이 비율은 혼합 부하의
관측치이며 개별 프로토콜의 쓰기당 COW 비용은 아니다.

별도 30초 대조에서는 S3 배치 선택 때 Block 공간을 고려하는 방식과,
S3 배치를 유지하고 실제 남은 공간만 쓰는 방식을 비교했다. 각각
공유 커밋은 428건과 404건, 트랜잭션 예산 때문에 건너뛴 횟수는
0건과 33건이었다. Block은 400→390건/s, S3 PUT은
176.7→169.4 MiB/s였다. 한 쌍의 결과를 바탕으로 이번 후보는
배치 선택 시 Block 공간을 고려하는 방식으로 실험했다. 이후 Block·S3
공유 체크포인트 옵션과 결합 경로를 제거했다. Files·S3 체크포인트 결합은 유지한다.

[공유 커밋 수, 단독·혼합 부하와 재개방 결과](../../dev/verification/2026-11-20-native-shared-checkpoint.json)

## 30. 4 KiB Block READ의 최종 응답 버퍼

한 섹터 읽기는 응답의 길이를 요청을 검증한 시점에 안다. 후보는
기존 스트림 접두부, 데이터 헤더, 본문, 종료 프레임을 4,116바이트의
연속 버퍼에 기록한다. 소유자는 본문 위치에 직접 쓴다. 각 요청에서
4 KiB 본문 복사 한 번과 응답용 채널 전송 세 번을 제거한다.
기존 스토리지 계층이 소유한 읽기와 검증은 그대로 실행된다.
실패하면 쓰다가 만 본문을 반환 버퍼에서 잘라낸 뒤 기존 오류
종료 프레임을 적용한다. 더 큰 요청은 기존 스트림을 사용한다.

응답 버퍼가 예약을 직접 소유한다. HTTP가 바이트를 해제할 때
워커와 응답 메모리 예약도 반환한다. 단계별 크레딧 설정에서는
별도 실행 슬롯을 소유자의 작업 종료 시점에 먼저 돌려준다.
승인된 쓰기와 FLUSH의 커밋 경계는 기존 경로를 따른다.

같은 소스 스냅샷에서 transport 변경만 적용한 두 이미지로 비교했다.
새 Pool에서는 `lab.py --mixed-reads-only --order ABBA --seconds 12`,
단독과 대표 Block WRITE+FLUSH 혼합 검증에서는
`lab.py --coverage --block-reads --order BA --seconds 5`를 사용했다.
요청별 추적은 5초 READ 혼합 실행에만 적용했다.

완성된 응답을 기다린 뒤 HTTP 응답을 여는 후보에서 새 Pool
혼합 Block READ는 4,443→4,259건/s, p99 범위는
2.09–2.16→2.24–2.24 ms였다. 같은 조건의 두 후보 실행이
각각의 기준보다 느렸다. 별도 단독 대조에서는 성공 처리량이
17,599→11,758건/s, p99가 0.206→0.324 ms였다. 단독 셀의
서버 cgroup CPU를 성공 건수로 나눈 값도 48.0→63.7 µs로
늘었다. 게스트 장치의 평균 IOPS는 두 단독 셀 모두 4 이하였다.
같은 실행 쌍에서 변경 경로를 사용하지 않는 Block FLUSH와 S3 GET
단독 처리량도 감소했다. 이 제어 셀의 변동 때문에 단독 측정의
차이를 응답 코드가 만든 비용으로 귀속할 수 없다. HTTP 응답을
열면서 완료된 버퍼를 기다리는 방식도 별도로 교차 대조했다.

응답을 먼저 여는 후보의 12초 BAAB 혼합 대조에서는 Block READ
중앙 처리량이 4,803→4,924회/s였다. S3 PUT은 243→223회/s,
NFS READ는 195→163회/s였다. 두 S3 PUT 후보 실행의 p99
범위는 30.58–34.93 ms였고 기준은 28.88–30.46 ms였다.
별도 5초 ABBA 단독 Block READ에서 성공 처리량은 기준
14,189–17,443회/s, 후보 11,407–17,848회/s였다.
단독 게스트 IOPS는 모두 4 이하였다.

응답 완료 시점부터 슬롯을 반환하기까지의 시간도 집계했다.
첫 후보 추적에서 이 구간의 평균은 55→237 µs로 늘었다.
같은 추적에서는 스토리지 실행도 67→303 µs로 늘었으며,
동시에 실행한 S3와 NFS의 성공 처리량도 함께 감소했다.
이 추적만으로 스토리지 밖 지연의 단일 원인을 확정할 수 없다.
응답을 먼저 여는 후보에서는 완료 후 슬롯 반환까지 평균
57→59 µs, 슬롯 보유는 201→200 µs로 비슷했다.
제품의 Block READ 응답 경로는 실험 전 코드로 복원했다.

두 후보 모두 전송 계층의 복사와 채널을 줄였다. 그 아래 일반
Block COW 경로는 4 KiB 값을 읽을 때 별도의 소유 버퍼를
만든 뒤 요청 버퍼에 복사한다. 트리의 오버플로 페이지 본문에는
페이지 헤더 64바이트와 연결 정보 31바이트가 필요하므로
일반 4 KiB 값에는 두 페이지가 쓰인다. 저널의 extent 참조는
이미 최종 버퍼로 읽을 수 있으며, 큰 쓰기의 COW 값에는
일반 페이지 경로가 남아 있다.

[전후 측정, 후보 패치, 요청 추적과 복구 결과](../../dev/verification/2026-11-20-native-sector-read-reply.json)

## 31. 가득 찬 Block 승인 창의 체크포인트

섹터 저널의 승인 창은 64개다. 기본 섹터 저널 설정에서
승인 창이 가득 차서 다음 쓰기를 받을 수
없으면, 최신 키 인덱스에서 창 전체의 최종 변경을 계산해 공간을
비운다. 같은 키의 여러 쓰기에서 마지막 extent만 반영하고 마지막
연산이 삭제면 tombstone을 적용한다. 기존 체크포인트 시작 위치와
캡처한 끝 위치 사이만 반영한다.

기본 Store에서 최악의 경우에도 승인 하나는 두 개의 변경을
가지므로, 이번 시도의 논리 변경량은 128개와 커서 비용 이하다.
실제 키·extent 바이트와 커서 비용을 기존 트랜잭션의 연산 및
바이트 한도에 대조한다. 인덱스 스냅샷도 기존 Store 예산으로
예약한다. 기록을 순차 반영하는 경로는 승인당 복제 페이지를
두 장 읽으므로, 기본 32승인 경계로 64승인을 반영할 때 전경
공유 writer 안에서 발생하던 승인 페이지 읽기를 없앤다.
조건이 맞으면 COW 커밋 횟수도 2→1로 줄어든다. 섹터마다 필요한
승인 장벽은 유지하므로 이 감소만으로 10배를 기대할 수 없다.

새 커서와 extent 변경은 동일한 COW 루트에서 내구성을 얻는다.
트랜잭션 예산을 넘거나 Store가 게시 전에 작업을 거절하고
롤백을 확인한 경우에는 기존 작은 체크포인트를 사용한다.
게시 또는 롤백 결과가 불명확한 경우에는 Store와 저널의
fencing을 적용한다.

4 KiB 랜덤 WRITE+FLUSH의 12초 ABBA 대조에서 단독 성공
1,000건당 COW 커밋은 31.3–31.4→15.7–15.8회였다.
승인 바이트당 게스트 쓰기 바이트 비율은 10.76–10.87에서
9.42–9.92로 줄었다. 후보 단독 실행의 관측 공백은 최대 5.9초였고
두 arm의 단독 처리량 범위가 겹쳤다. 혼합 실행에서는 Block
처리량과 p99가 개선됐으나 일부 기준 셀에도 관측 공백이 있었다.
5초 전체 프로토콜 대조에서는 변경 경로를 타지 않는 Block
READ와 FLUSH도 크게 흔들렸다. 이 비교는 체크포인트 작업량을
검증하며, 모든 워크로드의 지연 개선을 확정하지 않는다.

최종 구현은 writer 진입까지 기존 대기 기한을 사용한다.
진입이 만료되면 호출자에게 오류를 반환한다. 기존 작은
체크포인트로 다시 writer 대기를 시작하는 경우는 앞선
트랜잭션이 확보됐고 게시 전 자원 거절을 해소해야 할 때다.

백그라운드 설정의 전경 fallback에도 전체 창 반영을 적용한 초기
후보의 25초 혼합에서는
Block 성공 처리량이 441→368건/s, S3 PUT p99가 87.65→116.69 ms,
NFS READ p99가 65.17→105.77 ms였다. 최종 구현은 백그라운드
설정에서 앞서 준비된 작은 prefix를 쓰는 경로를 유지한다.

최종 이미지의 첫 16초 대조에서는 후보 셀과 로컬 Cargo 빌드가
겹쳤다. 그 실행은 원본 수치만 보존한다. 빌드 종료 뒤
새 Pool에서 실행한 12초 단독 대조에서는 Block 성공 처리량이
2,805→3,334건/s, p99가 2.88→1.71 ms였다. 성공 1,000건당
COW 커밋은 31.34→15.67회, 게스트 쓰기 증폭은
10.67→10.24였다. 이 쌍의 처리량을 별도의 기존 12초
교차 반복과 합쳐 일반적인 개선율로 계산하지 않는다.

별도로 새 Pool에서 시작한 최종 이미지의 16초 혼합 대조는
다음과 같았다.

| 작업 | 기준 → 후보 성공 건/s | 기준 → 후보 성공 p99 (ms) |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 452 → 451 | 18.78 → 15.08 |
| S3 PUT | 186 → 190 | 45.77 → 43.69 |
| NFS READ | 121 → 145 | 39.59 → 35.32 |

관측 게스트 디스크 IOPS는 10,424→7,231, 승인 바이트당
게스트 쓰기 바이트는 1.287→1.287이었다. 후보 프로세스의
혼합 RSS 최고값은 26.1 MB였다.

실행에서 양쪽 모두 섹터 저널 경로와 25 ms의 저널 진입 대기를
사용했다. 4 KiB Block 쓰기는 단일 WRITE+FLUSH RPC였다.
`lab.py --coverage`의 `block-random`와 `mixed-random` 셀을
각각 새 Pool에서 실행했다. 초기 후보의 백그라운드 실행에는
`GAMJA_CONFIG__BLOCK__BACKGROUND_CHECKPOINT=true`를 양쪽에
추가했다.

[측정 결과, 후보별 소스 패치와 SIGKILL 후 복구](../../dev/verification/2026-11-20-native-full-window-checkpoint.json)

## 32. Block 공동 승인에서 먼저 제출하는 본문

버퍼드 섹터 저널의 공동 승인 후보는 권한과 범위를 검사한 뒤
첫 4 KiB를 파일에 쓴다. 짝을 기다리는 시간에는 최초 검증과
버퍼드 쓰기에 이미 걸린 시간을 포함한다. 두 번째 요청이 같은
attachment에 속하고 현재 세그먼트에 들어가면 두 본문을
한 번에 안정화하고 기존 두 사본 승인 레코드를 게시한다.
한 건이면 기존 단일 키 레코드를 게시한다.

다른 세그먼트가 필요하거나 두 번째 요청이 삭제면 두 승인을
나눈다. 첫 번째 본문을 제출한 뒤 승인이 실패하거나 요청이
끝나면 복구에서 미승인 범위를 버린다. 두 본문을 승인할 때는
기존 전체 extent 해시와 각 섹터 해시를 기록한다. 첫 쓰기에서
구한 첫 섹터 해시를 재사용한다.

짝이 이미 준비된 경우 기존 경로는 두 본문을 한 번의 벡터
쓰기로 제출할 수 있다. 먼저 제출하는 후보는 두 번의 버퍼드
쓰기를 써서 그 이점을 잃을 수 있다. 관측되는 이득은 짝 대기,
동일 승인에 들어간 쓰기의 비율, 추가 호출 비용의 차이로
판단한다.

최종 후보는 이미 짝이 준비되면 기존 벡터 쓰기를 사용한다.
성공 쓰기 중 이미 준비된 쌍에 속한 비율을 e, 첫 본문을
쓴 다음에 붙인 쌍에 속한 비율을 l로 두면, 쓰기당 승인 수는
`1 - (e + l) / 2`다. 본문 제출 수는 `1 - e / 2`다.
같은 e와 l을 전제로 기존 벡터 쓰기에 비해 쓰기당 본문 제출이
`l / 2`회 늘어난다. 한 번의 승인 비용은 그대로이며,
먼저 제출하는 경로의 이득은 이 추가 비용보다 절약된 대기 비용이
클 때 발생한다.

초기 후보의 12초 ABBA에서는 단독 처리량 중앙값이 양쪽 모두
약 2,249건/s였다. 일부 단독과 혼합 셀에서 게스트 관측 공백이
최대 5.9초에 이르렀다. 초기 후보 이미지의 별도 16초 설정 비교에서
공동 승인을 켜자 단독 승인 호출은 쓰기당 1.00→0.50회,
게스트 쓰기 증폭은 10.25→5.98배였다. 단독 처리량은
3,168→4,133건/s, p99는 2.68→1.86 ms였다. 같은 비교의
혼합 Block은 427→328건/s, p99는 14.82→20.24 ms였다.
공동 승인 활성화 효과는 요청 짝 수집 방식을 바꾼 결과와 분리한다.

이미 준비된 짝에는 벡터 쓰기를 사용한 최종 후보를 12초 BAAB로
대조했다. 단독 쓰기당 승인용 동기 쓰기는 기준 0.50–0.53회,
후보 0.50–0.50회였다. 별도의 일반 장치 쓰기는 기준 0.83–0.86회,
후보 1.22–1.23회였다. 이 카운터는 체크포인트 쓰기도 포함한다.
혼합 Block p99는 기준 11.89–15.65 ms에서
후보 17.72–18.97 ms로 늘었다. 일부 셀에 게스트 관측 공백이
있어 처리량만으로 경로 효과를 분리하기 어려웠다.

공동 승인 경로는 실험 전 코드로 복원했다. 단건 승인 두 번을
한 번으로 묶으면 안정화 장벽을 공유할 수 있다. 이미 공동
승인을 사용하는 경로에서는 본문을 먼저 쓰는 후보가 같은
장벽을 거쳤고 일반 쓰기 호출은 늘었다.

짝이 도착할 수 없는 `--block-workers 1`의 8초 ABBA에서는
양쪽 모두 공동 승인 설정을 켰다. 단독 처리량 중앙값은
1,221→2,013건/s, p99 범위는 1.34–1.41→1.24–1.27 ms였다.
이 조건에서 먼저 제출하는 경로는 기존 짝 대기 비용을 줄였다.
공동 승인 설정을 끈 단일 요청과의 성능 차이는 이 비교에서
측정하지 않았다.

재현에는 `lab.py --coverage --block-write-and-flush`의
`block-random`과 `mixed-random` 셀을 사용했다. 양쪽에
`GAMJA_CONFIG__BLOCK__COALESCE_WRITES=true`를 지정하고,
정책 비교에서만 같은 초기 후보 이미지의 이 값을 바꿨다.

[측정 결과, 후보 패치와 SIGKILL 후 복구 검증](../../dev/verification/2026-11-20-native-staged-sector-pair.json)

## 33. 결합 Block 쓰기에서 내구성과 소유권을 한 번 확정

결합 RPC는 소유자의 WRITE+FLUSH 연산으로 전달한다. Native의
일반 COW 쓰기는 소유권을 검증한 트랜잭션에서 안정화한 뒤 끝난다.
저널 쓰기는 장착 제어와 공유하는 쓰기 게이트 안에서 본문과
승인 사본을 안정화하고 최신 인덱스에 설치한 뒤 끝난다.
클라이언트가 앞선 쓰기를 완료한 다음 호출하므로, 이 시점을
결합 연산의 완료점으로 사용한다. 두 번째 FLUSH의 소유권
조회와 게이트 진입을 제거한다. 독립 FLUSH와 다른 샤드에 보내는
FLUSH는 별개 연산이다. 별도 FLUSH를 구현한 일반 소유자는
기존 쓰기 후 FLUSH와 결과 불명 오류 처리를 사용한다.

저널의 장착 상태는 한 항목만 보관한다. 캐시 키는 볼륨 ID와
게시된 Store 스냅샷의 세대이며, 해당 스냅샷을 매번 기존
읽기 admission으로 얻는다. 적중한 경우에도 요청의 owner epoch,
장착 세대, writer를 검사한다. 새 루트가 발행되면 트리를 다시
읽는다. 캐시 적중에는 스냅샷 예산과 drain 규칙을 적용한다.

격리된 한 볼륨에서는 64건의 승인 사이에 루트가 바뀌지 않으면
같은 상태를 반복해서 읽지 않는다. 공유 Pool에서는 S3나 NFS의
루트 변경도 캐시를 무효화한다. 동시 읽기에서 늦게 끝난 이전
세대 조회는 더 최신 항목을 교체할 수 없다.
테스트는 같은 루트에서 다른 볼륨 권한을 재사용하지 않는지,
루트가 바뀌면 다시 조회하는지, 재장착 후 이전 writer가 거절되는지
확인한다.

12초 ABBA에서 4 KiB 랜덤 WRITE+FLUSH의 단독 처리량
중앙값은 2,222→2,760건/s였다. 단독 p99 범위는
2.58–6.04→1.56–1.59 ms였고 혼합 Block의 p99 범위는
12.05–27.97→9.47–11.16 ms였다. 일부 셀의 게스트 관측
공백은 최대 5.57초였으며 후보 혼합에서 S3 503 SlowDown이
한 건 있었다. 따라서 이 대조의 처리량 차이는 장기
개선율로 사용하지 않는다.

같은 단독 대조에서 성공 건당 저널의 내구 범위 쓰기는 모두
1.00회였다. 체크포인트를 포함한 장치 flush 호출도 두 arm에서
1.047–1.048회였다. 이 변경은 본문과 승인 사본의 장벽을 유지한다.

별도 5초 단독 요청 추적에서 Block 쓰기의 평균 스토리지 실행은
563→518 µs, 슬롯 보유는 575→530 µs였다. 장치 실행 평균은
302→287 µs였다. 개별 단계는 중첩될 수 있으므로 차이를 합산해
CPU 비용을 계산하지 않는다.

공동 승인 옵션을 켠 별도 12초 혼합에서는 Block이
386→397건/s, p99 16.88→16.48 ms였다. S3 PUT p99는
38.42→40.68 ms였다. 이 대조는 버퍼를 소유하는 결합 RPC의
내구성과 기능을 함께 확인한다.

새 Pool에서 시작한 25초 혼합 대조의 결과는 다음과 같았다.

| 작업 | 기준 → 후보 성공 건/s | 기준 → 후보 성공 p99 (ms) |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 422 → 429 | 16.92 → 15.66 |
| S3 PUT | 183 → 182 | 45.58 → 44.53 |
| NFS READ | 143 → 147 | 31.31 → 31.18 |

게스트 IOPS는 7,040→6,746, 게스트 쓰기 증폭은
1.308→1.314배였다. 후보 프로세스는 혼합 부하에서 26.1 MB
RSS가 최고였다. 이 대조는 한 실행 쌍이며 목표로 정한 10배에는
미치지 못했다.

양쪽에 기본 섹터 저널과 25 ms 저널 진입 대기를 적용했다.
`lab.py --coverage --block-write-and-flush`의 `block-random`과
`mixed-random` 셀을 사용했다. 별도 실험에서만 양쪽에
`GAMJA_CONFIG__BLOCK__COALESCE_WRITES=true`를 사용하거나
요청 추적을 켰다.

[전후 실부하, 요청 추적 및 SIGKILL 후 복구 검증](../../dev/verification/2026-11-20-native-fused-fence.json)

## 34. 준비된 결합 Block 요청의 worker 공유

게스트 커널 6.8.0-117에서 backing ext4 파일에 4, 8, 16 KiB
동기 직접 쓰기를 수행했다. 대조 쓰기는 각 크기에서 성공했고
원자 쓰기는 모두 ENOTSUP였다. 이 장치에서는 본문과 증거의
두 안정화 경계를 적용한다. 이미 준비된 요청끼리는 기존 두 키
승인 형식으로 그 경계를 공유할 수 있다.

후보는 공동 승인을 켠 Native 섹터 저널의 4 KiB WRITE+FLUSH를
정상 admission과 본문 수신 뒤 서버의 단일 슬롯에 올린다.
첫 blocking 작업을 즉시 제출한다. 작업이 슬롯을 가져가기 전에
같은 attachment의 다른 오프셋이 도착하면 두 요청이 같은 작업에
들어간다. 두 요청은 각각 확보한 요청·바이트·워커 예약을 보유한다.
장치 비용은 리더에서 기록하고 각 요청의 응답은 독립 채널로 돌려준다.

소유자는 쓰기 게이트를 잡고 공통 권한과 각 범위를 검사한다.
동일 오프셋, 용량 밖 범위, 삭제, 세그먼트 이동은 공동 승인
전에 거절할 수 있으며 각 요청은 기존 개별 내구 쓰기로 진행한다.
승인 오류가 발생한 배치는 재시도하지 않는다. 큐에는 최대 두
요청만 들어가고 별도 대기 타이머를 쓰지 않는다.

이 방식은 실제 준비 시점에 좌우된다. 두 클라이언트의 닫힌 루프에서
첫 작업이 슬롯을 곧바로 가져가면 기존 짧은 대기 경로가 묶던
요청도 단건으로 실행할 수 있다. 대기 제거 효과와 승인 수
변화를 분리해서 판단해야 한다.

즉시 슬롯을 가져간 초기 후보에서는 단독 쓰기당 승인 호출이
약 0.50→1.00회로 늘었다. 게스트 쓰기 증폭은 기준
5.82–5.87배, 후보 9.81–10.20배였다. 따라서 같은 창에
요청이 이미 들어왔을 때만 묶는 방식은 대표 닫힌 루프에서
기존 묶음률을 유지하지 못했다.

두 번째 후보는 기존의 50 µs 대기를 owner 쓰기 게이트
앞으로 옮겼다. 두 번째 요청은 기존 Work 예약을 유지하면서
별도의 blocking 작업을 띄우지 않는다. 응답 채널을 깨우기
전에 본문과 두 Work 예약을 해제한다. 이 경우 승인당 물리
장벽의 수는 기존 공동 승인과 같고, worker 실행과 게이트 점유가
비교 대상이다.

12초 BAAB에서 게이트 바깥에서 대기하는 후보의 단독 쓰기당
승인 호출은 0.606–0.946회였다. 기존 공동 승인은 두 번 모두
0.500회였다. 게스트 쓰기 증폭은 기존 5.73–5.86배에서
후보 6.79–9.79배였고 단독 p99 범위는 각각
1.83–2.29 ms와 1.94–2.70 ms였다. 일부 셀에서는
게스트 관측 공백이 5초를 넘었다.

기존 공동 승인 경로를 복원했다. 단독에서 승인 호출을 줄이는
효과는 준비된 짝이 worker와 승인 경계에 함께 도달하는
빈도에 의존한다. 현재의 단일 서버 슬롯으로는 그 빈도가 낮아졌다.
즉시 제출한 후보를 같은 이미지의 공동 승인 비활성 상태와
비교한 단독 처리량은 2,216→2,221건/s였다.

새 Pool의 25초 혼합 AB 대조에서 게이트 바깥 대기 후보를
기존 공동 승인과 비교했다.

| 작업 | 기준 → 후보 성공 건/s | 기준 → 후보 성공 p99 (ms) |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 439 → 307 | 17.75 → 29.26 |
| S3 PUT | 229 → 143 | 74.62 → 115.48 |
| NFS READ | 155 → 96 | 65.71 → 96.72 |

양쪽의 혼합 쓰기 증폭은 약 1.282배였다. 단독 Block
쓰기 증폭 증가와 혼합 장치 카운터는 별도로 해석한다.
후보에 대한 성능 판정은 이 한 쌍의 결과뿐 아니라 단독 승인의
반복된 증가와 함께 내렸다.

비교는 `lab.py --coverage --block-write-and-flush`와 섹터
저널, 25 ms 저널 진입 대기를 사용했다. 공동 승인을 양쪽에
켠 대조와 같은 후보 이미지에서 설정만 바꾼 대조를 분리했다.
기본 설정에서는 모든 프로토콜 검증 셀도 실행했다.

[원자 쓰기 프로브, 후보 패치, 실부하 및 SIGKILL 복구](../../dev/verification/2026-11-20-native-ready-sector-batch.json)

## 35. 부분 체크포인트의 승인 읽기를 writer 앞에서 수행

최신 키 인덱스에는 선택한 컷 이후의 승인도 들어있을 수 있다.
부분 체크포인트에서는 최신 값만으로 그 컷의 상태를 복원할 수
없으므로, 기존 승인 페이지를 시간순으로 읽는다. 이 후보는
checkpointer 게이트로 시작 컷을 고정한 뒤 공유 Store writer를
요청하기 전에 승인 페이지와 범위를 검증한다.

짧은 키 인덱스의 기존 창에서 승인 하나는 최대 두 변경을 담는다.
준비 버퍼는 그 크기까지만 Store 예산에서 예약한다. 같은 키에
대한 변경을 컷 안의 마지막 변경으로 접고, extent 참조와 삭제를
새 커서와 함께 한 COW 트랜잭션에서 게시한다. 컷 뒤의 승인은
live 인덱스와 승인 로그에 남는다. 준비 메모리가 부족하면 일반
직렬 반영 경로를 사용한다.

백그라운드 설정에서는 준비된 계획이 없고 승인 창이 staging
범위를 넘어선 경우 기존 worker가 부분 컷을 캡처한다. 동시에
하나의 계획과 기존 writer 대기 기한을 적용한다. 제어 소켓의
ordered checkpoint 준비 수는 writer를 얻기 전 계획을 성공적으로
만든 건수다. 이 수에는 writer가 바빠 나중에 재시도한 계획도 포함한다.

테스트에서 공유 Store writer를 잡아 둔 상태로 두 승인 사본의
손상을 검출했다. 준비한 부분 컷을 게시하고 재개방한 뒤에도
컷 이후 같은 키에 쓴 값이 조회됐다.

제어 소켓의 이 카운터는 S3와 체크포인트를 공유하는 Block
소유자에서 읽었다. 일반 백그라운드 ABBA와 재시작 대조에서는
필드가 `null`이어서 준비 건수를 확인할 수 없다. S3와
체크포인트를 공유하는 설정의 25초 혼합 BA에서는 후보가
7건의 부분 컷을 준비했다.

| 작업 | 기준 → 후보 성공 건/s | 기준 → 후보 성공 p99 (ms) |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 500 → 549 | 11.83 → 10.19 |
| S3 PUT | 198 → 227 | 52.03 → 40.49 |
| NFS READ | 162 → 177 | 34.04 → 29.46 |

이 쌍에서 혼합 게스트 쓰기 증폭은 1.300→1.310배,
후보 프로세스 RSS 최고값은 26.3 MB였다. 이 처리량 차이를 일반
ABBA나 다른 설정의 개선율로 사용하지 않는다.

별도 대조에서 48건의 승인을 남기고 SIGKILL했다. 재시작 뒤
8개 섹터의 마지막 값을 양쪽 모두 읽어 확인했다. 이어 12초
혼합 Block 성공 처리량은 501→498건/s, p99는
9.90→11.13 ms였다.

## 36. 한 파일에서 앞 승인과 다음 본문의 장벽 공유

동일 파일에서 순서대로 준비된 쓰기를 생각한다. 처음에는
본문 D0를 동기 쓰기한다. 이후 단계 i에서는 이미 안정화된
본문 Di의 승인 사본 두 장과 다음 본문 D(i+1)을 한 번의
동기 범위 쓰기로 넣는다. 해당 호출이 성공한 뒤 i를 ACK할
수 있다. 다음 본문에는 아직 승인 사본이 없다. 다음 단계에서
그 본문을 인증한다.

한 단계가 중단되었을 때 승인 사본 하나가 유효하면 그 사본이
가리키는 본문은 앞선 장벽에서 안정화된 상태다. 이후의 미승인
본문은 복구 접미부에 남는다. 승인 사본 두 장을 전부 검증할 수
없는 경우의 기존 fail-closed 규칙은 별도로 적용해야 한다.
이 순서는 서로 다른 승인 레코드를 필요로 하는 작업끼리도
물리 장벽을 공유할 수 있다.

n건의 요청이 끊김 없이 준비되었을 때 별도 동기 쓰기 호출은
2n회, 이 모형은 초기 본문을 포함해 n+1회다. 준비 요청이 한
건이면 여전히 두 번 필요하고, 끝에서 다음 본문을 기다리지
않고 남은 승인을 수행해야 한다. 이미 두 요청이 하나의 승인을
공유하는 경우 두 요청당 두 장벽을 사용하는 기존 경로와도
비교할 필요가 있다.

원시 실험은 게스트의 데이터 파일시스템에서 범위 쓰기와 readback을
측정했다. 당시 탐침은 Git `3af9db92bd767e22afbe57af1f2700e1427353b7`의
`dev/benchmarks/common/durable_pipeline.py`에 있다. 제품
레이아웃의 장애 복구와 ACK는 별도로 검증했다.

기록 32,768건씩 ABBA로 실행했다. 분리 패턴의 동기 쓰기는
65,536회, 파이프라인은 32,769회였다. readback 검증은
각 실행에서 성공했다.

| 원시 기록 방식 | 성공 기록/s | p99 (µs) |
| --- | ---: | ---: |
| 본문과 승인을 별도로 안정화 | 2,776–2,871 | 416–498 |
| 앞 승인과 다음 본문을 한 번에 안정화 | 5,281–5,348 | 231–253 |

[제품 경로와 원시 비교, 재현 스크립트 및 복구 결과](../../dev/verification/2026-11-20-native-ordered-checkpoint.json)

## 37. 복구 가능한 단일 파일 파이프라인 프로토타입

이 절 이후 Block 파이프라인 포맷과 옵션을 다룬 설명은 과거 실험 기록이다.
현재 제품에서 해당 빌드 기능, 저장 포맷, 설정 및 실행용 벤치는 제거했다.
실험 결과의 소스와 재현 조건은 링크된 당시 검증 기록을 사용한다.

`journal-pipeline-experiment`에서 파일 헤더 뒤에 본문과 승인
사본 두 장을 각 4 KiB씩 고정 배치한다. 헤더는 Pool과 shard에
묶고 승인에는 순번, 물리 범위, 본문 해시와 변경 내용을 넣는다.
초기 본문을 안정화한 뒤 이전 두 승인 사본과 다음 본문을
동기 범위 쓰기로 제출한다. 다음 요청이 없으면 이전 승인만
완료할 수 있다.

Store에 게시한 체크포인트에서 최대 64건의 미반영 승인을
복구한다. 읽기는 하나 이상의 유효한 승인과 본문 해시를
확인한다. 두 사본이 비어 있지 않고 모두 검증에 실패한 경우,
유효한 사본의 내용이
충돌한 경우, 유효한 승인이 본문 손상을 가리키는 경우 또는
빈 슬롯 너머에 승인이 나타나는 경우에는 fail-closed한다.
파일에서 이미 확인한 승인과 미승인 본문만 검사하는 최대 범위를
두고, 파일 크기는 시작점에서 제한한다.

준비 본문 한 건과 다음 요청은 기존 Journal admission을 각각
사용한다. 미승인 본문까지 합해 Store 컷 이후 64건에서 막고,
가득 차면 다음 본문 없이 현 승인을 끝내 요청 예약을 반납한 뒤
체크포인트할 수 있다. 오류로 결과가 불명확하면 journal을
fence하고 미승인 예약을 해제한다. 메타데이터 포인터와 컷은
기존 Store의 동일 COW 트랜잭션으로 게시한다.

테스트는 진행 중인 동기 쓰기의 각 사본을 없음, 정상, 손상으로
나누고 다음 본문이 남는 경우를 곱해 18가지 파일 상태를
실제로 재개방했다. 승인된 섹터 반환, 미승인 다음 본문의
비가시성, 단일 사본 손상, 예약 반환 및 실패한 COW
체크포인트 뒤의 데이터도 검증했다.

비교 예제는 같은 프로토타입 포맷으로 별도 안정화와 파이프라인을
번갈아 실행한다. 두 모드는 각각 16,384번 쓰고 32승인마다
COW 체크포인트한다. 양쪽 모두 한 건의 준비된 다음 쓰기를
가정해 이전 작업의 시작부터 다음 ACK까지 재며, ACK 간격도
별도로 기록한다. 최종 32승인은 미반영으로 남겨 재시작한 뒤
고정 키 집합 전체의 최신 데이터를 점검한다.

코드는 feature를 명시한 실험 예제만 사용한다. 이 파일은
append-only이며 승인된 물리 슬롯 재사용과 native Block의
attachment 전이, 실제 수신 큐 및 혼합 S3/NFS 경로의 연결은
별도 작업이다.

4 vCPU, 256 MiB 컨테이너에서 ABBA로 비교했다. Store 예산은
32 MiB였고, 승인 또는 준비 중인 창은 64건이었다.

| 방식 | 성공 ACK 건/s | 준비부터 ACK까지의 p99 (ms) | 저널 동기 쓰기 호출 |
| --- | ---: | ---: | ---: |
| 별도 안정화 | 2,263–2,616 | 1.59–1.76 | 32,768 |
| 파이프라인 | 4,034–4,548 | 1.28–1.38 | 16,385 |

각 실행에서 COW 체크포인트의 flush 호출 1,533회와 장치
읽기 44,011회가 같았다. 동기 쓰기와 일반 쓰기의 완료 바이트
합계는 248,627,200바이트였다. 모든 실행에서 재개방 후
1,024개 키의 데이터 전체를 확인했다. 실제 SIGKILL을 한 번
수행해 체크포인트된 승인과 미반영 승인 각 한 건을 복구했고,
다음 미승인 본문은 가시 상태에 없음을 확인했다.

실행에는
`cargo build --locked --release -p volume --features journal-pipeline-experiment --example pipeline_index`를
사용한다. 같은 데이터 장치에서 `pipeline_index <dir> separate`와
`pipeline_index <dir> pipeline`을 순서 바꿔 실행한다. 프로세스
장애는 별도 빈 디렉터리에서 `crash-seed`의 준비 메시지를
확인한 뒤 SIGKILL하고 같은 디렉터리에서 `crash-verify`한다.

[실측, 온디스크 장애 시험과 SIGKILL 복구 기록](../../dev/verification/2026-11-20-volume-pipeline-format.json)

## 38. 실험 파이프라인을 Native Block에 연결

`cargo build --release -p gamja --features journal-pipeline-experiment`로 빌드한 뒤 새
Block 저널에 `journal_directory`와 `pipeline_journal = true`를
함께 설정한다. 내장 소유자의 환경 변수는
`GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL=true`다. 기존 섹터
저널과 binding을 공유하므로 같은 Pool에서 두 포맷을 동시에
열 수 없다. 일반 설정은 기존 섹터 저널을 쓴다.

4 KiB 결합 WRITE+FLUSH의 두 요청이 같은 attachment를 쓰고
범위가 다르면 한 작업에 들어갈 수 있다. 각 요청은 자기 요청,
메모리, worker 예약을 유지한다. 첫 본문을 안정화한 뒤 첫 승인과
두 번째 본문을 함께 안정화한다. 최신 키 인덱스에 첫 승인을
설치하면 첫 응답을 보낸다. 그 뒤 두 번째 승인을 완료한다.
첫 응답 후 다음 요청이 이미 들어온 경우에도 이 실험은 배치당
두 요청까지만 수행한다.

writer 전환은 배치와 같은 소유자 게이트를 사용한다. 이 게이트
안에서 장착과 범위를 다시 검사한다. 첫 ACK 이후 두 번째
승인이 실패한 경우 첫 성공은 유지되고 두 번째 호출에 오류를
전달한다. 읽기는 기존의 제한된 live 인덱스와 COW 참조를 쓴다.
넓은 쓰기와 discard는 이전 승인들을 체크포인트한 뒤 한 COW
트랜잭션으로 수행한다.

승인 창은 64건이며 Store의 트랜잭션 한도 안에서 전체 컷을
반영할 수 있으면 live 인덱스를 사용한다. 물리 파일은 기존
섹터 세그먼트의 256 MiB 규모 안에 두었다. append-only 파일이
가득 차면 공간 부족을 반환한다. 이 실험 프로필은 아직 물리
슬롯을 재사용하지 않는다.

제어 소켓은 S3 체크포인트와 별도로 Block 소유자의 메트릭을
조회한다. `block_pipeline_transitions` 카운터는 첫 승인과
다음 본문을 공유하는 동기 쓰기가 완료된 횟수다.

모든 요청이 성공하고 범위 쓰기가 나뉘지 않으면 W건의 본문과
승인에는 두 경계씩 필요하다. 공유 전환이 G건이면 동기 호출은
2W−G회다. 두 요청씩 끝내는 이 어댑터에서는 G가 W/2를
넘을 수 없다. 따라서 실험 예제의 길게 이어지는 파이프라인
상한을 Native의 두 요청 배치에 그대로 적용할 수 없다.

같은 feature 빌드에서 기본 섹터 저널과 파이프라인을 대조했다.
4초 단독 ABBA의 Block 처리량 중앙값은 2,396→2,118건/s,
p99 범위는 1.68–3.38→1.94–4.37 ms였다. 게스트 쓰기 증폭은
10.09–10.34→14.39–16.25배였다. 파이프라인 단독 실행에서
공유 전환은 464–1,244회였다.

12초 혼합 BAAB의 Block 처리량 중앙값은 482→379건/s,
p99 범위는 13.32–14.15→13.60–16.45 ms였다.
파이프라인의 공유 전환은 각 실행에서 17회와 19회였다.
같은 요청 한도에서 혼합 부하가 두 섹터를 함께 준비할 수 있는
빈도가 단독 실행보다 훨씬 낮았다.

같은 파이프라인 이미지로 파일 초기화만 바꾼 4초 BA 단독
대조를 추가했다. 새 파일의 헤더 뒤를 쓰고 안정화한 뒤 측정을
시작했다. 물리 시작 크기는 4 KiB→256 MiB였다.

| 파이프라인 파일 시작 상태 | Block 성공 건/s | 성공 p99 (ms) | 게스트 쓰기 증폭 | 공유 전환 |
| --- | ---: | ---: | ---: | ---: |
| 희소 | 1,646 | 5.47 | 15.77 | 402 |
| 사전 초기화 | 4,951 | 4.01 | 3.91 | 9,894 |

이 표의 쓰기 증폭은 측정 구간만 집계한다. 초기화 쓰기는
포함되지 않는다. 초기화 상태에 따라 요청이 함께 준비되는
빈도도 달라지므로, 차이를 파일 할당 비용만으로 설명할 수 없다.
이 대조에서는 실제 물리 파일을 재사용하지 않았다.

4초 단독 ABBA와 12초 혼합 BAAB는 같은 feature 이미지의
`--candidate-env GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL=true`로
구분했다. Native 개발용 기본값에는 적용하지 않았다.
12개 실행의 SIGKILL 이후 Block·S3·NFS 승인 데이터를 확인하고
drain을 검증했다.

[실부하, 파일 초기화 진단과 재개방 검증](../../dev/verification/2026-11-20-native-pipeline-journal.json)

## 39. 같은 파이프라인 파일의 재사용

제한된 파일의 끝에서 승인된 기록을 먼저 체크포인트한다.
파이프라인 인덱스의 현재 extent 참조를 최대 16쪽씩 읽어
COW의 인라인 본문으로 바꾼다. 승인된 본문 해시를 검사한
뒤에만 해당 참조를 바꾼다. 한 배치씩 Store 예산을 예약하고
본문을 읽은 뒤 writer를 얻는다. 순회 중 실패해도 이미 인라인화된
본문은 유효하며, 다음 시도에서 그 키는 건너뛴다.

모든 현재 참조가 인라인화된 다음, 해당 파일 identity와 마지막
순번에 묶인 재사용 허가를 별도 COW 트랜잭션에 게시한다.
그 이전에는 파일 슬롯을 덮어쓸 수 없다. 허가가 게시되면
같은 물리 슬롯을 다시 사용하되 논리 오프셋과 승인 순번은 증가한다.
이전 세대의 extent는 읽기에서 거절한다. 재개방은 허가와
체크포인트를 검증하고, 체크포인트 이전 순번의 승인 사본을
현재 승인에서 제외한다.

파일 끝에 한 슬롯만 있으면 두 요청을 붙이기 전에 거절하고
개별 경로로 끝까지 사용한다. 같은 물리 파일을 사용하며 본문
배치나 요청을 하나 더 admit하지 않는다. Native의 배치와 파일
재사용은 같은 쓰기 게이트를 사용한다. 따라서 데이터 이동의
시간은 롤오버 요청에 포함되며, 일반적인 p99와 최대 지연을
함께 확인할 필요가 있다.

테스트에서 일부 인라인화가 이미 내구화된 뒤 다음 COW
트랜잭션이 실패하는 상태, 재사용 허가 직후의 재개방, 재사용된
슬롯에서 새 승인 한 장과 이전 승인 한 장이 함께 남는 상태를
검증했다. 이전과 새 본문의 바이트가 같은 경우에도 이전
extent는 물리 슬롯을 읽을 수 없었다.

사전 초기화한 동일 256 MiB 파일의 3초 ABBA에서 첫 재사용 전
Block 성공 처리량 중앙값은 5,232→5,372건/s, p99 범위는
3.86–3.91→3.78–3.86 ms였다. 18초 후보 단독 실행은
91,670건을 모두 승인했고 물리 슬롯을 네 번 재사용했다.
처리량은 5,093건/s, p99는 3.91 ms, 최대 지연은 176.50 ms,
승인 바이트당 게스트 쓰기는 4.23배였다.

첫 경계 128슬롯 전에 SIGKILL한 뒤 시작한 18초 혼합 실행은
파일을 한 번 재사용했다. Block p99는 11.66 ms, 최대 지연은
439.38 ms였다. 프로세스 RSS 최고값은 단독 19.94 MB,
혼합 26.48 MB였다. 해당 두 실행에서 페이지 캐시를 포함한
cgroup 메모리 최고값은 각각 268.44 MB와 269.61 MB였다.
혼합 실행의 시작과 종료에서 모두 재개방 직후 같은 cold sector
256개를 검증했다. 여섯 실행 모두 SIGKILL 후 승인 데이터를
확인하고 drain했다. 경계를 넘은 두 실행에는 이전 구현 대조군이
없으며, 최대 지연을 특정 롤오버에 귀속할 요청별 자료도 없다.

[ABBA, 경계 통과, SIGKILL 복구 및 재현 코드](../../dev/verification/2026-11-20-native-pipeline-reuse.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-pipeline-reuse-cleanup.json)

### 재사용 때 이미 이전된 본문의 읽기 제거

기존 순회는 리프의 값을 전부 가져온 뒤 4 KiB 값을 건너뛰었다.
4 KiB COW 값 하나를 건너뛰는 데 overflow 페이지 두 장을 읽고,
본문을 복사하고, 결과 메모리를 예약했다. 새 순회는 검증된 리프의
값 길이와 저장 종류를 사용한다. COW 본문은 건너뛰고 저널 참조만
해석해 참조가 가리키는 본문을 검증한다. 이미 COW에 내구화된 본문은
사용자가 읽을 때 기존 본문 검증을 거친다.

대상 키가 N개이고 아직 저널 참조가 L개라면 두 경로가 리프에서
확인하는 키는 N개다. 후보는 그중 N−L개에 대한 overflow 페이지
읽기 요청 2(N−L)회와 해당 본문 복사를 생략한다. 장치의 실제
읽기 감소량은 캐시 적중에 따라 달라진다. 한 순회는 최대 128개의
헤더를 확인하고, 기존 예약 범위인 최대 16개 저널 참조를 바꾼다.
이미 이전된 값은 이 16개에 포함되지 않아 듬성듬성 남은 참조도
같은 COW 트랜잭션에 모을 수 있다.
읽기 뷰를 해제한 뒤 COW를 커밋하고, 모든 저널 참조가 사라진 뒤에
기존 방식으로 재사용 허가를 영속화한다. 디스크 포맷, 정상 ACK의
동기화 횟수와 Store·요청 한도는 그대로다.

동일 ext4 게스트에서 파일을 미리 할당한 뒤 43,562건을 승인하고
SIGKILL했다. 두 번째 롤오버까지 128슬롯을 남겼으며, 새 실행에서
이미 이전된 저온 섹터 1,023개의 값을 확인했다. 6초 단독 ABBA에서
Block 4 KiB WRITE+FLUSH 처리량 중앙값은 5,026→5,754건/s였다.
성공 p99의 범위는 3.69–3.84→1.40–3.60 ms였다. 최초 256개
시도 중 최대 지연은 두 기준 실행에서 95.92–96.75 ms,
두 후보 실행에서 16.61–17.82 ms였다. 이 창은 두 번째 롤오버를
포함한다. 어느 RPC가 롤오버 시간을 전부 사용했는지는 이 자료로
확정할 수 없다. 두 단독 구성 모두 측정 구간의 게스트 장치
읽기는 0건이었다.

6초 혼합 ABBA에서 성공 처리량과 p99의 실행 중앙값은 다음과 같다.
최초 256개 Block 시도의 최대 지연은 225.58–264.24→59.69–94.49 ms였다.
혼합 후보 한 번에서는 시작 약 4.45초 뒤 S3·NFS·Block 최대 지연
405–432 ms가 겹쳤다. 그 시점에 게스트 관측 표본도 269 ms 동안
비었다. 이 지연은 초기 롤오버 구간 바깥에서 관측됐다.

| 혼합 작업 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 714 → 712 | 10.08 → 9.86 |
| S3 PUT | 257 → 252 | 25.40 → 24.73 |
| NFS READ | 269 → 262 | 18.53 → 18.61 |
| NFS WRITE+fsync | 252 → 244 | 18.78 → 18.69 |

두 혼합 실행씩 합산한 Block 일시 거절은 699→652건, S3
SlowDown은 509→542건이었다. 클라이언트 재시도는 0건이었다.
장치 IOPS 중앙값은 7,487→7,222, 승인 바이트당 게스트 쓰기는
양쪽 1.223배였다. 후보 혼합 실행의 프로세스 RSS 최고값 중앙값은
26.21 MB, idle RSS 중앙값은 20.04 MB였다.
단독·혼합의 여덟 실행 모두 재사용을 관측했고, 측정 후 SIGKILL과
재개방에서 프로토콜별 승인 데이터와 동일 저온 섹터를 확인했다.
롤오버 비용은 줄었으나 혼합 지속 성공 처리량 목표는 남았다.

[실측, 요청 지연과 관측 표본 공백, 복구와 재현 방법](../../dev/verification/2026-11-20-native-pipeline-reuse-projection.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-pipeline-reuse-projection-cleanup.json)

## 40. 같은 Block 저널의 append 슬롯 전달

Store에는 공용 append 슬롯이 두 개 있다. 이전 파이프라인은
첫 본문을 쓴 뒤 슬롯을 들고 있다가, 첫 승인과 다음 본문을
같이 쓸 때 슬롯을 한 번 더 요청했다. 다른 저널이 한 슬롯을
쓰고 있으면 이 요청이 실패했다. 대기 모드에서는 같은 조건에서
이미 가진 슬롯을 쥔 채 두 번째 슬롯을 기다렸다.

같은 파일의 순차 쓰기는 소유자의 쓰기 게이트로 직렬 실행된다.
이 경로의 `advance`는 기존 append 슬롯을 다음 본문에 넘긴다.
Store의 합계 슬롯 두 개와 프로토콜의 개별 요청·메모리 예약을
유지한다. 첫 슬롯은 입력 검증 뒤 작업 버퍼를 확보하기 전에
얻는다. `finish`, 취소 또는 디스크 쓰기 실패 시 슬롯을 돌려준다.
같은 배치의 승인 증거 개수, 저장 순서와 동기 쓰기 횟수는
이전과 같다.
단위 테스트는 다른 append가 한 슬롯을 보유한 상태에서 두 요청
승인, 독립 세 번째 append 거절, 완료·취소 후 슬롯 반환을 확인한다.

같은 파일에서 완료한 W건 중 첫 승인과 다음 본문을 함께 기록한
횟수가 G라면, 실패·재시도와 체크포인트를 제외한 동기 쓰기는
`2W−G`회다. 이 변경으로 다른 저널이 슬롯 하나를 쓰는 동안에도
G가 늘 수 있다. 두 요청씩 묶는 한 `G ≤ W/2`라서 이 효과만으로
동기 쓰기를 줄일 수 있는 범위는 최대 25%다. 두 슬롯이 모두
다른 작업의 append에 사용 중이면 새 Block 작업의 첫 접수도
기존 설정에 따라 거절되거나 대기한다.

파이프라인 재사용의 앞선 조건과 같이 같은 ext4, 사전 할당한 256 MiB
파일, 두 번째 롤오버 전 128슬롯, 단일 WRITE+FLUSH RPC를 사용했다.
6초 단독 ABBA의 Block 성공 처리량 중앙값은 5,043→5,065건/s,
성공 p99는 3.96→3.94 ms였다. 양쪽 모두 거절이 없었고
성공 요청의 거의 절반이 공유 전환 횟수였다.

6초 혼합 ABBA의 실행 중앙값은 다음과 같다.

| 혼합 작업 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 665 → 736 | 11.60 → 9.74 |
| S3 PUT | 246 → 262 | 27.49 → 24.01 |
| NFS READ | 247 → 268 | 19.43 → 17.79 |
| NFS WRITE+fsync | 231 → 252 | 20.15 → 18.67 |

기준 혼합 한 번에서는 게스트 관측 표본이 296 ms 비었고
Block·NFS에서 약 397–424 ms 지연이 겹쳤다. 혼합 성공 Block
처리량 범위는 577–752→702–770건/s로 겹쳤다. Block 일시
거절은 두 실행 합계 699→690건이었다. 양쪽에서 성공 100건당
공유 전환이 약 1.8회여서, 단독보다 두 요청을 묶을 기회가 적었다.
S3 SlowDown은 546→522건이었고 애플리케이션 재시도는 없었다.
혼합 장치 IOPS 중앙값은 6,865→7,450, 쓰기 증폭은 1.223→1.227,
프로세스 RSS 최고값의 중앙값은 25.83→26.00 MB였다.

같은 후보 이미지에서 `journal_wait_ms`를 0과 25 ms로 비교한
6초 혼합 BA 한 쌍에서는 Block·S3 일시 거절이 각각 298→0,
271→0건으로 줄었다. 대기한 Block 요청 93건의 평균 대기는
1.03 ms, S3 312건은 0.63 ms였다. Block 성공 처리량은
669→504건/s, p99는 10.13→14.30 ms였다. S3는 252→273건/s,
p99는 22.79→27.12 ms였고 NFS READ는 254→202건/s였다.
게스트 관측의 최대 표본 간격은 양쪽 약 104 ms 이하였다.
대기 옵션은 거절과 프로토콜 간 처리량 분배를 바꾼다.
이번 비교는 한 쌍이며 기본값 0은 기존대로다.

ABBA 여덟 실행과 대기 비교 두 실행에서 실제 저널 재사용을
관측했다. 모두 SIGKILL 후 승인 센티널과 저온 섹터 1,023개를
확인하고 drain했다.

[실부하, 제한 대기 진단, 승인 상태와 재현 방법](../../dev/verification/2026-11-20-native-pipeline-lane.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-pipeline-lane-cleanup.json)

## 41. 후속 Block 요청을 기다려 승인 체인을 이어갈 때의 비용

두 요청을 묶어 첫 요청의 ACK를 발행한 시점부터 다음 적합한 RPC가
본문 수신·접수·worker 예약을 마칠 때까지의 시간 G를 측정했다.
그동안 두 번째 요청은 기존대로 승인했다. 같은 attachment에서 다른
오프셋으로 받은 첫 요청을 사용했다. 두 번째 승인 이후 도착한
요청은 그 응답에 의존했을 수 있어, 응답을 보류할 체인에 낙관적인
준비 시점이다. 별도로 저널의 첫 본문 안정화 S, 기존 승인과 다음
본문을 같이 안정화하는 A, 마지막 승인 F를 표본으로 측정했다.

첫 ACK를 시간 0으로 두면, 두 번째 승인 뒤 다음 본문을 따로
저장하는 경로에서 본문 안정화는 단순 모형상 `max(F,G)+S`에
끝난다. 다음 요청을 기다려 같은 동기 쓰기에 합치면 `G+A`에
끝난다. 체인이 두 번째 ACK에 더하는 시간은 `G+A−F`다.
새 체인의 비용 모형은 worker 재진입과 락 대기, 추가 구현 비용을
제외한다. S와 A의 중앙값을 사용하고, 관측한 G와 쌍의 완료 시점
F를 대조한다.

6초 단독 ABBA의 계측 실행 두 번에서 적합한 후속 RPC 표본
243개 중 두 번째 승인 완료 전에 준비된 표본은 없었다. G의
p50은 93.25 µs, p95는 120.38 µs였다. S의 p50은 65.84 µs,
A는 70.34 µs, 저널 내부 F는 70.96 µs였다. 모형에서 다음
본문 안정화는 4.50 µs 늦었고, 보류한 두 번째 ACK는 중앙값
79.50 µs 늦었다. 대기와 파일 경계가 없는 이상적 체인도
표본의 평균 저널 실행 시간만 적용하면 약 14,148건/s다.
이 수치는 저널의 서비스 시간 추정치이며 장치 자체의 상한이나
실제 체인의 처리량 측정값이 아니다.

혼합 계측에서는 G의 p50이 230.51 µs, p95가 1,036.96 µs였다.
28개 표본 모두 두 번째 승인이 끝난 뒤 도착했다. 모형에서 두
번째 ACK는 중앙값 167.67 µs 늦어진다. 두 프로필 모두 ACK를
보류해 새 요청을 기다리는 방식을 채택할 근거가 부족하다. 보류 없이
더 많은 요청이 이미 준비되는 구성과 승인 자체의 동기 쓰기 비용은
별도의 검증 대상이다.

Rust Block 클라이언트는 WRITE와 WRITE+FLUSH의 고정 본문 길이를
HTTP에 명시한다. 4 KiB의 실제 요청 프레임은 헤더를 포함해
4,171바이트이며, 길이를 모르는 본문에 적용하는 1 MiB 예약 대신
이 크기를 사용한다. 헤더와 본문은 기존처럼 연속해서 읽어 보내고
두 부분을 합치는 버퍼는 만들지 않는다. 위 실부하의 Python
클라이언트가 이미 길이를 보내므로, 그 실부하 수치를 이 변경의
성능 효과로 사용하지 않는다.

[단독·혼합 ABBA, 계측 코드와 표본](../../dev/verification/2026-11-20-native-pipeline-ack-gap.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-pipeline-ack-gap-cleanup.json)

## 42. 준비된 Block 두 요청의 내구성 장벽 공유

새 실험용 파이프라인 파일의 `GJPIPE02` 슬롯은 4 KiB 본문 두 장과
같은 승인 증거 두 사본을 연속 배치한다. 준비된 두 요청은
attachment·범위를 검사한 뒤 본문 두 장을 한 범위에 안정화한다.
이어서 두 본문을 참조하는 같은 승인 증거를 두 장에 내구화한다.
하나의 승인 시퀀스로 두 키의 읽기 위치를 게시한 뒤 두 요청에
응답한다. 단일 쓰기는 본문 첫 페이지만 사용한다.

승인 증거는 합쳐진 본문의 해시와 각 4 KiB 키의 독립 해시를
기록한다. 복구는 승인 증거가 가리키는 본문을 모두 검증한다.
한 사본의 손실로는 승인이 사라지지 않으며, 승인에 포함된 두 번째
본문이 손상됐으면 복구를 중단한다. 두 참조는 같은 체크포인트
트랜잭션에 반영된다. 재사용은 모든 이전 참조가 COW에 들어간 뒤
허가를 게시하는 기존 절차를 사용한다. 이전 파일 `GJPIPE01`의
재개방은 헤더 버전으로 구분한다. 새 Store의 한 트랜잭션 예산에
두 키와 승인 커서를 담을 수 없으면 기존 포맷으로 초기화한다.

같은 256 MiB 상한에서 물리 슬롯 수는 21,845→16,383이다.
전부 단일 쓰기라면 이전보다 일찍 롤오버하고, 전부 두 요청으로
묶이면 두 쓰기가 슬롯 하나를 사용한다. 준비된 쌍의 저널 동기
쓰기는 3회→2회, 제출 데이터는 24→16 KiB다. 이 계산은
체크포인트와 장치 계층의 쓰기 증폭을 제외한다. 공용 append 슬롯과
worker·요청 크레딧, 메모리 한도를 그대로 사용한다.

동일 게스트 ext4에서 두 포맷을 미리 할당하고 두 번째 롤오버
128 승인 슬롯 전부터 6초 단독·혼합 ABBA를 실행했다. 슬롯
크기가 달라 이 지점까지의 초기 쓰기 횟수도 다르다. 단독
처리량은 2,707–4,253→5,475–6,136건/s, 실행 p99 중앙값은
3.64→2.85 ms였다. 성공 쓰기당 동기 쓰기 호출은
1.51–1.87→1.00회였다. 게스트 쓰기 증폭 중앙값은
4.09→2.75배, IOPS는 11,983→11,710이었다. 두 기준 실행의
쌍 형성률도 달랐으므로 처리량 변화를 고정된 쌍의 장벽
수 차이로만 환산할 수 없다.

| 혼합 작업 | 성공 건/s 실행 중앙값 기준 → 후보 | 성공 p99 (ms) 실행 중앙값 기준 → 후보 |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 570 → 625 | 13.30 → 12.48 |
| S3 PUT | 219 → 220 | 29.56 → 30.51 |
| NFS READ | 210 → 226 | 23.01 → 23.57 |
| NFS WRITE+fsync | 197 → 212 | 23.39 → 25.02 |

혼합 후보의 프로세스 RSS 최고값 중앙값은 25.86 MB, cgroup
메모리 최고값 중앙값은 269.23 MB였다. 혼합의 전체 게스트
쓰기 증폭은 1.207→1.184배였고, 동기 쓰기 호출에는 S3 등
같은 장치의 다른 작업도 포함된다.

체크포인트 예산 검사를 포함한 최종 바이너리의 6초 BA에서는
단독 후보가 6,267건/s, p99 1.76 ms를 기록했다. 기준 실행의
관측 표본에 5.52초 공백이 있어 이 한 쌍의 처리량 비율은
채택 판단에 사용하지 않았다. 성공 한 건당 동기 쓰기는 같은
한 쌍에서 1.50→1.00회였다. 혼합 BA에서 성공 처리량은
Block 712→711건/s, S3 PUT 259→264건/s, NFS READ
259→262건/s, NFS WRITE+fsync 243→244건/s였다. 각각의
p99는 10.29→10.02, 24.45→23.64, 19.25→18.37,
20.45→19.09 ms였다. ABBA와 BA를 함께 보면 혼합
S3·NFS p99 변화 방향은 반복에서 일치하지 않는다.

열두 실부하 실행 모두 실제 롤오버를 통과했다. SIGKILL 후
승인 센티널과 저온 섹터 1,023개를 확인하고 drain했다.

[단독·혼합 교차 실측과 재현 방법](../../dev/verification/2026-11-20-native-pipeline-group.json)
[자원 정리](../../dev/verification/2026-11-20-native-pipeline-group-cleanup.json)

## 43. 두 COW 루트에 독립된 승인 증거 뱅크

앞선 혼합 대조에서 COW 장치 커밋의 평균 1.86 ms 중
승인 증거 A·B 단계가 합계 0.81 ms였다. 장치 큐는 내구성
호출을 한 번에 하나씩 제출한다. 동일 장치에서 A와 B를
각각 안정화하는 비용을 없애면 COW writer 점유와 공유 장치
대기를 함께 줄일 수 있다.

`gamja native create-image <NEW-image> <capacity-bytes> --banked-witnesses`는
새 이미지의 control header에 뱅크 형식을 기록한다. 두 기존
COW 루트 슬롯 각각에 승인 증거 두 장을 배정한다. 두 루트와
총 네 증거 장은 기존 512 KiB 제어 범위 안에 들어간다.
새 payload와 후보 루트를 안정화한 후 후보 뱅크의 증거 두 장을
쓴다. 두 장을 한 번 안정화한 뒤에만 성공을 반환한다. 직전
승인 뱅크는 현재 커밋 중에 쓰지 않는다. 애플리케이션 커밋은
기존 payload 장벽 하나와 증거 장벽 하나를 사용한다.

복구는 해당 형식의 네 증거를 읽고 최신 유효 증거가 가리키는
루트 및 다이제스트를 확인한다. 새 장벽이 완료되기 전에 새
증거 두 장이 모두 손상된 경우 직전 승인 뱅크로 재개방할 수 있다.
최신 유효 증거가 있는 상태에서 그 루트가 사라졌으면 복구를
중단한다. 사본 하나만 유효하면 그 페이지를 보존하고 다른
페이지만 고친다. 장치가 성공한 동기화의 내구성을 보장한다는
기존 계약과, 승인 증거 한 페이지의 손상 허용 범위를 유지한다.

새 형식은 생성 시 선택하며 기존 이미지는 기존 형식을 사용한다.
새 control header 형식을 이해하는 바이너리가 재개방에 필요하다.
Store·장치 큐·요청 한도와 Block 저널 형식은 이 실험에서
공통으로 유지한다.

같은 바이너리로 4초 전체 ABBA와 6초 새 Pool 혼합 BAAB를
실행했다. 두 혼합 비교 모두 커밋당 Store flush는 정확히
3→2회였다. 새 Pool 혼합에서 커밋 단계 시간의 실행 중앙값은
2.78→2.35 ms, 증거 단계 합계는 1.48→0.96 ms,
writer 접수 대기는 1.22→0.96 ms였다. 프로세스 RSS 최고값
중앙값은 양쪽 25.88 MB, idle은 약 18.75→18.79 MB였다.

| 부하와 동작 | 성공 건/s 기준 → 뱅크 | 성공 p99 (ms) 기준 → 뱅크 |
| --- | ---: | ---: |
| 단독 4 KiB Block WRITE+FLUSH | 1,637 → 2,479 | 6.37 → 2.71 |
| 단독 S3 PUT | 264 → 309 | 39.59 → 22.41 |
| 단독 S3 GET | 461 → 452 | 10.95 → 12.42 |
| NFS 부하의 WRITE+fsync | 569 → 756 | 7.58 → 5.16 |
| NFS 메타데이터 rename | 557 → 714 | 6.57 → 6.65 |
| 새 Pool 혼합 Block WRITE+FLUSH | 372 → 326 | 15.62 → 18.27 |
| 새 Pool 혼합 S3 PUT | 205 → 183 | 34.75 → 43.67 |
| 새 Pool 혼합 NFS READ | 206 → 237 | 23.43 → 24.50 |
| 새 Pool 혼합 NFS WRITE+fsync | 193 → 225 | 25.83 → 24.40 |

직전 부하의 데이터가 남은 전체 실행의 혼합 셀에서도 Block
및 S3가 회귀했다. 새 Pool 혼합의 게스트 IOPS는 5,722→4,985,
쓰기 증폭은 1.281→1.305배였다. 같은 창에서 Block·S3의
장치 대기는 총합으로 오르고 NFS 장치 대기는 줄었다. 이 대기
통계는 요청별 인과관계를 확정하지 않는다. 혼합 기준의
처리량·p99를 동시에 지키는 결과가 나오지 않아 생성 옵션을
실험용으로 유지한다.

두 포맷의 제어 장치 교체에 각 I/O 전후 실패와 torn write를
주입했다. 뱅크 경로의 두 후보 증거가 모두 손상된 경우와 기존
유효 증거 한 장을 보존한 채 다른 사본만 복구하는 경우도 확인했다.
실부하 여덟 실행 모두 SIGKILL 후 승인 센티널을 재확인하고
drain했다.

[전체와 새 Pool 혼합 대조 및 재현 방법](../../dev/verification/2026-11-20-native-banked-witnesses.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-banked-witnesses-cleanup.json)

## 44. 장치 큐의 차례 계산과 스레드 깨우기

기존 큐는 대기 요청이 있을 때 상태가 바뀔 때마다 모든 대기
스레드를 깨웠다. 선택되지 않은 스레드도 mutex를 다시 얻어
24개 레인을 순회하고 다시 잠들 수 있었다. 새 큐는 대기자가
있는 레인을 32비트 마스크로 유지한다. 전체 제출 깊이, 진행 중인
내구성 호출, 백그라운드 몫에 따라 마스크를 걸러낸 뒤 기존
round-robin 순서에서 다음 레인을 찾는다. 먼저 처리할 수 있는
읽기·쓰기는 이전과 같이 내구성 호출을 추월할 수 있다.

총 in-flight, 바이트, 요청당 전송 한도와 내구성 호출 한 개
제한은 유지한다. 지정 깨우기 후보는 레인별 조건 변수로 선택된
레인 하나만 깨웠다. 대안은 조건 변수 하나를 사용하며, 실행
가능한 레인이 생겼을 때만 전체에 알리고 그 외 알림을 생략한다.
두 경로 모두 스레드별 큐 항목을 할당하지 않는다. 같은 레인에
대기자가 여럿 있는 경우와 다른 레인으로 차례가 넘어가는 경우를
테스트했다.

제어 소켓은 실제 조건 변수 반환 수(`wakeups`), 차례를 받지
못하고 다시 잠든 수(`reparks`), 진입 시 이미 내구성 호출이
진행 중이었던 내구성 요청 수(`blocked_by_durable`)를
프로토콜별·I/O 종류별로 집계한다. 마지막 카운터는 초기 상태
분류이며 전체 대기 시간의 단일 원인을 뜻하지 않는다.

기존 깨우기와 지정 깨우기는 같은 계측을 포함한 두 바이너리로
비교했다. 표준 포맷 4초 ABBA의 혼합 셀에서 재수면은 기준
32,753–32,974회에서 275–440회로 줄었다. 세 프로토콜 모두 두
후보 실행에서 처리량과 p99가 회귀했다. 이 셀에서 단일 내구성
슬롯이 기록한 서비스 시간 합계는 실행당 약 3.69–3.88초였다.
별도의 뱅크 포맷 혼합 비교에서도 재수면은 43,821–44,176회에서
413–419회로 줄었으나 S3·NFS 쓰기 p99는 개선되지 않았다.
제거한 깨우기 수를 처리량 이득으로 환산할 수 없어 지정
깨우기는 실험 후보로 기록한다.

실행 불가능한 때의 알림만 생략한 대안도 새 Pool에서
6초씩 반복했다. 표준 포맷 혼합의 재수면 중앙값은
39,362→6,811회였고, 뱅크 포맷 혼합에서는 46,286→6,268회였다.

| 혼합 프로필 | 동작 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | --- | ---: | ---: |
| 표준 | Block WRITE+FLUSH | 332 → 309 | 17.15 → 21.27 |
| 표준 | S3 PUT | 198 → 178 | 33.65 → 43.54 |
| 표준 | NFS WRITE+fsync | 175 → 164 | 30.42 → 34.18 |
| 승인 뱅크 | Block WRITE+FLUSH | 324 → 344 | 18.23 → 16.21 |
| 승인 뱅크 | S3 PUT | 182 → 191 | 46.60 → 44.23 |
| 승인 뱅크 | NFS WRITE+fsync | 226 → 239 | 26.18 → 21.45 |

이 6초 비교의 내구성 슬롯 서비스 시간은 실행당 약
5.51–5.67초였다. 표본 경계 오차를 감안한 점유 추정이
약 92–94%다. 서비스 시간과 작업 구성이 고정되면 남은
공백을 전부 채워도 그 슬롯에서 얻을 수 있는 처리량은 약
1.09배 이하다. 이 계산은 게스트에서 관측한 호출 시간의
모형이다. 물리 장치의 상한이나 어떤 깨우기가 디스크 서비스
변화를 일으켰는지는 이 자료만으로 확정할 수 없다.

기존 스케줄링을 유지하고 재수면·내구성 경쟁 계측을 제품
코드에 남겼다. 두 후보의 계측 소스와 결과는 재현 자료에
포함했다. 단독·혼합 전체 16개 실행에서 SIGKILL 후 승인
센티널을 확인하고 drain했다.

[두 후보의 교차 대조와 재현 방법](../../dev/verification/2026-11-20-native-device-wake.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-device-wake-cleanup.json)

## 45. 승인 뱅크의 두 증거를 범위 동기 쓰기로 게시

승인 뱅크에서 payload와 후보 루트를 안정화한 다음, 연속된
두 4 KiB 증거를 `pwritev2(RWF_DSYNC)`로 제출한다.
기존 경로는 두 번의 쓰기와 전체 이미지 `fdatasync`를
수행했다. 이 변경은 앞선 payload 장벽, 이전 루트의 증거
뱅크, 두 사본의 유지, ACK 순서를 보존한다. 장애 시 두 증거
중 하나만 기록될 수 있으며 기존 뱅크 복구 규칙으로 판단한다.
범위 쓰기의 부분 완료를 처리하는 저널 벡터 I/O를 재사용한다.
이 경로를 지원하지 않으면 버퍼드 벡터 쓰기와 `fdatasync`로
안정화한다.

두 페이지가 기존 전송 한도 안에 드는 Linux 이미지의 애플리케이션
커밋만 바꾼다. 그 외 이미지·장치와 관리 커밋은 각각의 기존
동기화 경계를 사용한다. 디스크 형식과 공용 내구성 슬롯 한 개
제한은 같다. 제어 소켓의 큐 `durable_write`는 범위 동기 쓰기
제출을 집계하고, Group `flush_calls`는 Group의 명시적
flush만 집계한다. 두 지표를 함께 보면 내구성 경계 두 개 중
어느 형태의 호출을 썼는지 구분할 수 있다.

같은 승인 뱅크 포맷 두 이미지로 4초 전체 ABBA와 6초 새
Pool 혼합 BAAB를 실행했다. NFS rename 셀에서 후보의 범위
동기 쓰기는 커밋당 정확히 한 번이었으며 제출 실패가 없었다.
새 Pool 혼합에서 증거 단계는 1.04→0.70 ms, COW 장치
커밋은 2.57→1.95 ms로 줄었다. 아래는 실행 중앙값이다.

| 새 Pool 혼합 동작 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| Block WRITE+FLUSH | 304 → 333 | 19.85 → 16.48 |
| S3 PUT | 174 → 220 | 59.23 → 28.84 |
| NFS READ | 224 → 269 | 27.64 → 19.22 |
| NFS WRITE+fsync | 213 → 251 | 27.98 → 19.84 |

같은 혼합의 프로세스 RSS 최고값 중앙값은 25.99→25.93 MB,
쓰기 증폭은 1.305→1.275배, 게스트 IOPS는 4,756→5,521이었다.
앞선 독립 부하를 같은 Pool에 실행한 뒤의 혼합 셀에서는
Block 처리량 349→243건/s, p99 13.63→20.79 ms였으며
NFS 쓰기 처리량도 210→169건/s로 줄었다. 독립 rename 셀
p99는 4.20→5.82 ms였다. 새 Pool과 앞선 부하가 남은 Pool의
결과를 구분하고, 범위 게시를 기존 실험용 승인 뱅크에 한정한다.

실부하 여덟 실행에서 SIGKILL 후 승인 센티널을 확인하고
drain했다. 단일 물리 디스크 호스트에서 실행했으므로 실제 장치
분리의 효과는 포함하지 않는다.

[범위 동기 쓰기 실측·재현 방법](../../dev/verification/2026-11-20-native-witness-range.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-witness-range-cleanup.json)

## 46. COW 트리의 4 KiB 본문을 한 페이지에 저장

Block 저널을 재사용하려면 아직 사용 중인 섹터를 다른
공간으로 옮겨야 한다. 기존 COW 트리의 4 KiB 값은
오버플로 페이지의 헤더 때문에 본문만 저장해도 페이지
두 장을 쓴다. 준비된 키 내용이 동일해도 한 번 옮기는
비용은 8 KiB와 리프 변경이다.

`gamja native create-image <NEW-image> <capacity-bytes>`는
승인 뱅크가 있는 새 이미지에서 정확히 4 KiB인 트리 값을
한 장에 저장한다. 체크섬과 주소는 인증된 리프의 값 기술자에
속한다. 이 경로의 리프 기술자는 32바이트 커지고, 해당
본문은 한 페이지 작아진다. 작은 값과 다른 길이의 값은 기존
저장 형식을 사용한다. 정렬 순회는 값 길이를 확인해 이미
이전된 페이지의 본문을 건너뛸 수 있다.

읽기와 GC는 리프의 주소를 검증하고 본문 전체를 해시한다.
GC는 기존 트리 순회에서 해당 본문의 주소를 마킹한다.
기존 루트 게시와 장애 복구의 경계를 사용한다. 최대 공간
예측은 두 페이지의 보수적인 예약을 유지하고 더 큰 기술자도
반영한다. 워커·동시 요청·Store 메모리 설정은 그대로다.
새 control header 버전을 이해하는 바이너리로 열어야 한다.

같은 바이너리의 승인 뱅크 v3와 전체 페이지 값 v4를 6초
단독·혼합 ABBA로 비교했다. 양쪽 모두 256 MiB 한도의
`GJPIPE02` 파일을 사용했다. 두 번째 롤오버 128슬롯
전부터 부하를 걸었다. 기준과 후보의 초기 승인 수 및
검증한 저온 섹터 1,023개는 같았다.

| 동작 | 성공 건/s 실행 중앙값 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| 단독 Block WRITE+FLUSH | 6,400 → 6,200 | 3.33 → 2.06 |
| 혼합 Block WRITE+FLUSH | 408 → 570 | 19.41 → 11.27 |
| 혼합 S3 PUT | 207 → 244 | 36.23 → 28.95 |
| 혼합 NFS READ | 195 → 271 | 31.84 → 22.13 |
| 혼합 NFS WRITE+fsync | 182 → 250 | 32.95 → 20.73 |

롤오버 부근의 최초 512개 Block 시도에서 최대 지연의
실행 중앙값은 단독 20.14→17.29 ms, 혼합
134.17→65.18 ms였다. 이 창에는 롤오버 외의 작업도
들어간다. 전체 게스트 쓰기 증폭은 단독 2.800→2.848배,
혼합 1.205→1.226배였다. 혼합 IOPS는 4,615→5,823,
부하 프로세스 RSS 최고값은 25.88→25.78 MB였다.
본문 한 페이지 감소가 전체 워크로드의 쓰기 증폭 감소로
이어지지는 않았다.

트리 테스트는 리프와 본문 두 장만 순회하는 것, GC와 재개방
뒤 값 보존, 손상된 본문의 읽기·순회 거절을 확인했다. 제어
장치 교체 장애 테스트에서도 v4의 값과 포맷이 보존됐다.
실부하 여덟 실행은 SIGKILL 뒤 승인 센티널과 저온 섹터를
재확인하고 drain했다.

[롤오버 실측과 재현 방법](../../dev/verification/2026-11-20-native-packed-tree-pages.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-packed-tree-pages-cleanup.json)

## 47. 롤오버에서 이미 예약된 본문으로 COW 커밋

롤오버 순회가 준비한 섹터는 키 순서대로 정렬돼 있고
별도 Store 예약을 보유한다. 기존 경로는 그 본문을 COW
트랜잭션의 수정 버퍼에 복사했다. 새 경로는 이미 예약된
본문을 트리 배치 적용 시 참조한다. 중복 본문과 키 복사를
없애고, 16개였던 이동 배치를 24개까지 늘렸다. 쓰기 연산·바이트
한도와 COW 트리 작업 공간 예약은 동일한 예산을 사용한다.
순회 스냅샷은 writer를 얻기 전에 놓는다.

본문과 트리 작업 공간의 배치당 예약을 비교하면, 이전 경로는
본문을 두 벌 유지한 16개와 각 키의 트리 작업 공간이
필요했다. 새 경로는 본문 한 벌과 키별 트리 작업 공간을
24개에 사용한다. 최대 24개의 참조 기술자는 스택에 둔다.
처리할 섹터 수를 L이라 하면 이동 커밋은 가득 찬 배치에서
`ceil(L/16)`에서 `ceil(L/24)`로 줄어든다. 순회의
스캔 한도나 키 분포에 따라 부분 배치가 생길 수 있다.

새 writer에만 정렬 배치를 넘길 수 있다. 검증과 트리 적용에
실패하면 기존 커밋 경로의 롤백 및 펜싱 규칙을 사용한다.
모든 참조가 옮겨진 뒤에만 재사용 허가를 게시하고 물리
슬롯을 덮어쓴다. 48개를 옮기는 단위 테스트에서는 이동
커밋 두 번과 재사용 허가 한 번을 확인했고, 재개방에서
48개 값을 읽어 검증했다.

큰 배치가 실제 페이지 쓰기 한도 또는 메모리 예산에
걸리고 Store가 계속 정상일 때는 기존 크기인 16개 이하로
나누어 시도한다. 승인 결과가 불명확하거나 Store가
펜싱된 경우 재시도 경로에 들어가지 않는다. 재사용 허가는
나뉜 배치가 전부 내구화된 뒤 게시한다.

같은 v4 트리와 `GJPIPE02`로 두 번째 롤오버 128슬롯
전부터 6초 ABBA를 실행했다. 양쪽 모두 초기 승인과 검증한
저온 섹터 1,023개가 같았다. 아래는 실행 중앙값이다.

| 동작 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| 단독 Block WRITE+FLUSH | 6,079 → 5,880 | 3.75 → 2.75 |
| 혼합 Block WRITE+FLUSH | 451 → 648 | 15.77 → 10.14 |
| 혼합 S3 PUT | 218 → 269 | 33.18 → 22.18 |
| 혼합 NFS READ | 214 → 298 | 23.49 → 16.86 |
| 혼합 NFS WRITE+fsync | 196 → 276 | 24.33 → 16.81 |

롤오버 부근의 첫 512개 Block 시도의 최대 지연 중앙값은
단독 23.97→19.37 ms, 혼합 111.22→49.75 ms였다.
이 창에는 롤오버 외 지연도 포함된다. 단독의 COW 커밋은
434.5→384회였고, 더 많은 쓰기를 완료한 혼합 후보의 전체
COW 커밋은 늘었다. 게스트 쓰기 증폭은 단독
2.843→2.836배, 혼합 1.206→1.227배였다. 혼합 프로세스
RSS 최고값의 중앙값은 25.65→25.85 MB였다.

최종 바이너리에는 큰 배치의 쓰기 한도 fallback을 포함했다.
99 KiB 한도의 단위 테스트에서는 24페이지가 들어가지 않아
이동 커밋 네 번으로 나뉘었고, 재사용 허가 뒤 재개방에서
48개 값을 모두 확인했다.

최종 바이너리의 별도 6초 BA에서 최초 512개 시도의 최대
지연은 단독 18.41→16.43 ms, 혼합 86.24→65.19 ms였다.
성공 처리량과 p99는 단독 Block 6,007→6,384건/s 및
2.38→2.22 ms, 혼합 Block 647→536건/s 및 10.40→11.98 ms였다.
혼합 S3 PUT은 263→241건/s 및 24.42→25.95 ms,
NFS WRITE+fsync는 263→232건/s 및 18.02→19.55 ms였다.
혼합 Block 일시 거절은 이 한 쌍에서 415→660건이었다.
롤오버 부근 최대 지연은 두 비교에서 감소했고, 혼합
전체의 처리량과 p99 변화 방향은 일치하지 않았다.

열두 실행 모두 롤오버와 SIGKILL을 거쳤다. 재개방 뒤 승인
센티널과 같은 저온 섹터를 확인하고 drain했다.

[배치 변경, 단독·혼합 실측과 재현 방법](../../dev/verification/2026-11-20-native-rehome-batch.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-rehome-batch-cleanup.json)

## 48. 전체 롤오버와 64슬롯 단위 회수 비교

기존 파이프라인은 한 바퀴를 다 쓰면 저널에 남은
모든 현재 COW 참조를 한꺼번에 옮긴다. 후보 `GJPIPE03`은
같은 물리 파일 크기와 슬롯 형식을 사용하고, 가장 오래된
승인 슬롯을 최대 64개씩 회수한다. 이 승인들의 컷이
이미 COW에 있으면 최신 승인들을 추가 체크포인트하지 않는다.

회수할 각 슬롯의 승인 사본 두 장을 확인한다. 해당 기록의
키에 대해 현재 COW 값이 같은 논리 extent를 가리킬 때만
본문을 옮긴다. 최근 저널에 더 새로운 승인이 남아 있어도
기존 COW 참조는 먼저 안전하게 옮긴다. 모든 이동 커밋이
끝나면 마지막 회수 순번을 영속화하고 해당 범위만 덮어쓴다.
이전 포맷은 전체 롤오버 경로로 계속 열 수 있다.

최대 대기 한 번은 전체 살아 있는 키 수에서 64개 승인과
최대 128개 본문까지로 제한된다. 대신 물리 파일 한 바퀴마다
모든 승인 사본을 읽고 인덱스를 조회하며, 약 슬롯 수 / 64회의
회수 허가를 내구화한다. 커밋 수와 평균 처리량이 나빠질 수
있으므로 메모리와 요청 한도를 유지한 채 따로 계측한다.

같은 packed v4 Pool과 256 MiB Block 저널에서 6초 ABBA를
실행했다. 64슬롯 후보의 최초 512개 Block 시도 최대
지연 중앙값은 단독 17.64→5.62 ms, 혼합
71.40→33.57 ms였다. 이 창은 롤오버 부근을 포함한다.
단독 성공 처리량은 6,393→5,548건/s, 전체 성공 p99는
3.75→4.10 ms였다. 같은 단독 비교에서 앱 장치 읽기
제출은 35,307→62,809회, COW 커밋은 406→530회였다.

혼합 Block은 623→600건/s와 p99 10.41→12.44 ms였다.
혼합 S3 PUT은 261→266건/s와 p99 27.39→23.31 ms,
NFS WRITE+fsync는 272→269건/s와 p99 16.41→16.58 ms였다.
혼합 RSS 최고값의 실행 중앙값은 약 25.64→25.70 MB였다.

회수 허가 빈도를 줄이는 후속 후보는 256슬롯을 사용한다.
두 승인 페이지는 연속된 한 범위로 읽되 두 사본 검증을 유지한다.

256슬롯 후보의 6초 BA에서 단독의 앱 장치 읽기
제출은 35,653→47,577회였다. COW 커밋은
410→348회로 줄었다. 첫 512개 최대 지연은 단독
18.95→6.33 ms, 혼합 78.35→39.24 ms였다.

| 256슬롯 대조 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| 단독 Block WRITE+FLUSH | 6,492 → 5,855 | 2.08 → 2.86 |
| 혼합 Block WRITE+FLUSH | 488 → 457 | 13.59 → 16.70 |
| 혼합 S3 PUT | 231 → 212 | 25.79 → 32.77 |
| 혼합 NFS WRITE+fsync | 214 → 200 | 21.05 → 26.28 |

두 후보의 롤오버 부근 최대 지연은 낮았으나 단독과 혼합
Block의 전체 성공 처리량 및 p99를 함께 유지하지 못했다.
현재 제품 경로는 기존 전체 회수를 유지한다. 후보의 생성·복구
코드와 소스 해시는 재현 자료에 남겼다. 열두 실부하 실행은
롤오버 뒤 SIGKILL·재개방을 통과했고, 승인 센티널과 저온
섹터 1,023개를 확인한 뒤 drain했다.

[64·256슬롯 비교와 후보 소스](../../dev/verification/2026-11-20-native-rolling-reuse.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-rolling-reuse-cleanup.json)

## 49. Block 파이프라인의 권한 조회와 COW 루트 갱신 분리

파이프라인은 READ·WRITE·FLUSH에서 현재 attachment,
owner epoch, 용량을 확인한다. 이전 경로는 매 요청 또는
쓰기 쌍마다 Store 스냅샷과 권한 키의 트리 조회를 사용했다.
S3·NFS 커밋으로 루트가 바뀌어도 Block의 권한이 그대로
유지되는 경우에 이 조회가 반복됐다.

후보는 Store에 고정 크기의 key-family epoch 하나를 등록한다.
이 epoch는 접두사와 길이가 모두 맞는 권한 키의 변경이
내구화되고, 새 읽기 루트가 게시될 때 증가한다. 정렬된
수정 목록에서 키 범위만 확인한다. 같은 접두사의 더 긴
섹터 키와 다른 프로토콜의 키는 이 범위에 포함되지 않는다.
스냅샷이나 메타데이터 페이지를 캐시에 붙잡아 두지 않고
파이프라인 owner마다 한 볼륨의 해석된 상태만 보관한다.

요청마다 현재 epoch와 볼륨을 확인하고, owner epoch·attachment
및 범위 검증은 이전과 동일하게 수행한다. 새 스냅샷을 읽는
동안 epoch가 바뀌면 그 상태는 캐시에 넣지 않는다. Store
펜싱 및 drain을 확인하며, 기존 owner 게이트와 ACK 경계를
유지한다. 테스트에서 다른 키가 바뀐 뒤 FLUSH의 트리
조회가 늘지 않는 것, 권한 키의 raw 갱신·삭제와 attach가
다음 요청에 반영되는 것을 확인했다.

같은 packed v4 Pool, `GJPIPE02`, 초기 승인 수에서 6초
단독·혼합 ABBA와 별도 FLUSH 단독 BA를 실행했다. 아래는
실행 중앙값이며 FLUSH는 한 쌍이다.

| 동작 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| 단독 Block WRITE+FLUSH | 6,238 → 6,051 | 2.29 → 3.87 |
| 단독 Block FLUSH | 18,553 → 17,067 | 0.195 → 0.319 |
| 혼합 Block WRITE+FLUSH | 454 → 626 | 13.66 → 10.25 |
| 혼합 S3 PUT | 226 → 249 | 28.02 → 25.97 |
| 혼합 NFS READ | 235 → 284 | 20.91 → 18.05 |
| 혼합 NFS WRITE+fsync | 215 → 263 | 21.81 → 18.80 |

FLUSH 단독 두 실행에서 Block 클래스의 장치 제출은 0회였다.
혼합 프로세스 RSS 최고값의 실행 중앙값은 25.79→25.89 MB,
게스트 IOPS는 4,967→6,107, 게스트 쓰기 증폭은
1.200→1.224배였다. 코드에서 본 조회 절감과 종단 간 성능의
변화 방향이 부하별로 달랐다. 제품은 기존 스냅샷 기반
권한 경로를 유지하고, 후보 코드 및 절감·펜싱 테스트는
재현 자료에 남겼다.

쓰기 포함 여덟 실행에서 롤오버를 확인했다. FLUSH 단독을
포함한 열 실행 모두 SIGKILL 후 승인 센티널과 저온 섹터
1,023개를 확인하고 drain했다.

[권한 epoch 후보와 단독·혼합·FLUSH 실측](../../dev/verification/2026-11-20-native-block-authority-epoch.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-block-authority-epoch-cleanup.json)

## 50. Blob 게시 writer의 인덱스·locator 배치 조회

Blob을 게시할 때 writer는 청크별 해시 인덱스와 locator를
다시 확인한다. 후보는 서로 다른 청크 2–64개를 가진 단일
Blob에서 해시 키를 정렬해 함께 읽고, 찾은 handle의 locator도
정렬해 같이 읽는다. 같은 경로의 리프와 상위 노드를 재사용하고,
값은 콜백이 사용할 때 빌린다. 앞서 같은 트랜잭션에 들어간
미커밋 수정·삭제가 있어도 이를 우선한다.

표본은 기존대로 키당 하나의 논리 연산과 키 길이의 바이트를
청구한다. 원시 writer가 이미 예약한 트리 작업 공간을
재사용한다. 같은 청크가 반복되거나 여러 Blob을 동시에
게시하는 경우는 기존 경로를 사용한다. locator 해시·길이와
기존 데이터 다이제스트의 재검증, 순서와 ACK는 그대로다.

캐시를 끈 단위 테스트에서 두 기존 값을 담은 같은 리프를
한 번만 읽었다. overlay의 새 값과 tombstone을 같은
조회 결과에 반영했고 논리 연산·바이트 비용이 입력과
일치하는 것도 확인했다. 실제 NFS와 S3에서 이 작업이
공용 writer 대기 및 혼합 p99에 미치는 영향은 따로 측정한다.

같은 packed v4 Pool과 `GJPIPE02`에서 4초 전체 ABBA,
새 Pool 혼합 6초 BAAB를 실행했다. S3와 NFS는 같은
Store에 있는 별도 데이터셋을 사용했다. 전체 순서 뒤의 혼합
셀에서는 COW writer 접수 대기 평균의 실행 중앙값이
1.80→1.32 ms였다. 새 Pool 혼합에서는 0.79→0.89 ms였다.
이는 writer 접수 대기이며 writer를 보유한 시간과 구분한다.

| 프로필·동작 | 성공 건/s 기준 → 후보 | 성공 p99 (ms) 기준 → 후보 |
| --- | ---: | ---: |
| 단독 S3 PUT | 309 → 288 | 20.07 → 33.51 |
| NFS 단독 WRITE+fsync | 786 → 778 | 4.96 → 5.22 |
| 전체 순서 혼합 Block WRITE+FLUSH | 240 → 267 | 26.59 → 18.84 |
| 전체 순서 혼합 S3 PUT | 172 → 193 | 44.93 → 38.51 |
| 전체 순서 혼합 NFS WRITE+fsync | 161 → 184 | 37.86 → 27.72 |
| 새 Pool 혼합 Block WRITE+FLUSH | 332 → 303 | 15.83 → 17.05 |
| 새 Pool 혼합 S3 PUT | 218 → 205 | 32.68 → 33.89 |
| 새 Pool 혼합 NFS WRITE+fsync | 249 → 235 | 21.92 → 20.72 |

새 Pool 혼합에서 게스트 IOPS는 5,322→4,991,
쓰기 증폭은 1.279→1.281배, 프로세스 RSS 최고값
중앙값은 25.74→26.00 MB였다. 새 Pool 혼합과 단독 S3에서
성공 처리량이 회귀해 기존 조회 경로로 복원했다.
실험 코드와 단위 테스트는 재현 자료에 남겼다.

실부하 여덟 실행 모두 SIGKILL 후 승인 센티널을 확인하고
drain했다.

[writer 조회 후보와 단독·혼합 실측](../../dev/verification/2026-11-20-native-blob-writer-lookup.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-blob-writer-lookup-cleanup.json)

## 51. 한 데몬 안의 독립 Block Pool

Native 데몬은 `[block.pool]`을 설정하면 Block의 권한 상태,
저널, COW writer를 별도의 기존 Pool에서 연다. 데이터 요청은
기존 로컬 Block owner로 바로 간다. S3와 NFS는 이전의 파일
Pool과 공유 writer를 사용한다. 두 Pool의 ID가 달라야 하며
Block 체크포인트는 같은 Block Pool에서 처리한다.

단일 노드의 Store 32 MiB, 워커와 요청 크레딧은 그대로다.
실험에서는 Block 8 MiB와 파일 24 MiB로 나누고, 캐시·read
view·대기자·결과 메모리를 같은 비율로 분할한다. append
슬롯 두 개를 파일 Pool의 기존 접수 큐에서 공유하고, 두 intake
슬롯도 파일 Pool에 둔다. Block은 자신의 drain 활동과 공용
접수 슬롯을 함께 보유한다. 물리 backing이 같으면 장치 큐는 기존 제출 깊이와
한 개의 동기 쓰기 슬롯을 계속 공유한다. 별도 backing은
별도 장치 큐에 연결된다.

종료에서 프로토콜 요청을 중지하고 두 Pool을 같은 deadline
안에 drain한다. 제어 소켓에서 두 COW writer의 통계를
따로 읽을 수 있다. 제어 소켓의 최상위 그룹 ID는 기존과
같이 파일 Pool을 나타낸다.

초기 후보에서 append 슬롯을 하나씩 고정한 실행은
S3 단독 PUT 230번 중 95번에 SlowDown을 반환했다.
뒤이은 GET의 준비 PUT도 실패해 교차 비교에서 제외했다.
기존 공용 슬롯 두 개를 공유하는 방식으로 바꾸고
Block이 쉬는 동안 파일 Pool이 둘을 모두 쓰고, 둘이
함께 일할 때 세 번째 append는 거절되는 것을 확인했다.

같은 바이너리의 전체 4초 ABBA 및 새 Pool 혼합 6초 BAAB를
실행했다. 양쪽 모두 로컬 관리자 초기 생성을 생략하고 OIDC
시험 계정을 사용했다. 분리 후보의 이미지 inode는 달랐고
두 Store의 장치 도메인 ID와 노드 크레딧은 같았다.

| 프로필·동작 | 성공 건/s 기준 → 분리 | 성공 p99 (ms) 기준 → 분리 |
| --- | ---: | ---: |
| 단독 Block WRITE+FLUSH | 2,651 → 3,418 | 2.37 → 2.73 |
| 단독 S3 PUT | 335 → 316 | 19.34 → 20.50 |
| 단독 NFS WRITE+fsync | 790 → 709 | 5.06 → 5.05 |
| 전체 순서 혼합 Block WRITE+FLUSH | 394 → 234 | 12.42 → 20.51 |
| 전체 순서 혼합 S3 PUT | 229 → 172 | 38.24 → 41.61 |
| 전체 순서 혼합 NFS WRITE+fsync | 235 → 171 | 32.29 → 29.14 |
| 새 Pool 혼합 Block WRITE+FLUSH | 323 → 361 | 16.15 → 13.27 |
| 새 Pool 혼합 S3 PUT | 218 → 220 | 29.08 → 28.59 |
| 새 Pool 혼합 NFS WRITE+fsync | 241 → 277 | 21.20 → 17.02 |

새 Pool 혼합에서 파일 writer 접수 대기 평균의 실행 중앙값은
0.88→0.62 ms였다. 공용 내구성 슬롯의 서비스 시간은
6초당 5.61→5.58초였다. 혼합 프로세스 RSS 최고값은
25.73→25.79 MB, 쓰기 증폭은 1.287→1.312배,
게스트 IOPS는 5,675→6,224였다. 전체 순서 뒤 혼합
셀에는 반대 방향의 처리량 변화가 있었으므로 설정을
선택 사항으로 유지한다.

초기 새 Pool 대조의 실패는 Block attach 준비 단계에
있었다. 시험별 고정 owner 설정을 게스트에서 확인한
뒤 새 Pool 교차 비교를 다시 실행했다. 최종 여덟 실행은
SIGKILL 후 두 저장 경로의 승인 센티널을 확인하고 drain했다.
여기서 검증한 호스트에는 물리 디스크가 하나였으므로
별도 장치에 배치한 성능은 측정 대상에 들어가지 않았다.

[독립 Block Pool 실측과 재현 방법](../../dev/verification/2026-11-20-native-embedded-block-pool.json)
[실험 자원 정리](../../dev/verification/2026-11-20-native-embedded-block-pool-cleanup.json)

## 52. 절전 조건을 고정한 단독·혼합 기준선

같은 Linux ARM64 이미지, 서버 4 vCPU와 클라이언트 3 vCPU,
Store 32 MiB와 노드 요청 크레딧 4개를 유지했다. A는 엄격한 S3 요청
슬롯, B는 본문 수신과 저장 슬롯 분리다. 두 부하 모두 프로토콜 추적을
끄고 AC에서 시험 명령의 수명 동안 `caffeinate -i -s`를 적용했다.
16개 커버리지 셀과 4개 온라인 혼합 셀의 측정 시간대에서 전원
전환은 관측되지 않았다. 기존 100 ms 서버 표본의 최대 간격은
각각 105.75 ms와 103.82 ms였다.

### 일반 COW Files의 5초 커버리지

아래 값은 프로토콜별 성공 건수와 성공 지연이다. NFS 전용 데이터
셀은 READ와 WRITE를 동시 실행했다. Block WRITE는 4 KiB 랜덤이며
별도 FLUSH RPC를 보냈다. S3 PUT은 서로 다른 1 MiB 본문을 사용했다.

| 작업 | 성공 건/s A→B | p99 ms A→B |
|---|---:|---:|
| Block 4 KiB READ | 17,914→17,991 | 0.192→0.190 |
| Block 단독 FLUSH | 18,432→18,967 | 0.185→0.181 |
| Block 랜덤 WRITE+FLUSH | 1,650→2,145 | 3.58→2.31 |
| NFS READ | 813→789 | 3.52→3.94 |
| NFS WRITE+fsync | 814→790 | 3.50→4.01 |
| NFS RENAME | 735→553 | 3.28→6.66 |
| S3 1 MiB GET | 498.30→496.79 | 9.62→9.84 |
| S3 1 MiB PUT | 346.64→337.66 | 18.11→20.06 |
| 혼합 Block WRITE+FLUSH | 346.35→456.44 | 17.84→11.46 |
| 혼합 NFS READ | 178.10→232.84 | 30.63→20.64 |
| 혼합 NFS WRITE+fsync | 172.71→223.06 | 31.04→19.73 |
| 혼합 S3 PUT | 209.05→245.82 | 51.22→23.87 |

Block 단독 FLUSH는 WRITE가 이미 영속 승인한 경로의 소유권과
상태를 확인한다. 측정된 Block 클래스의 장치 flush와 영속 쓰기
호출은 0회였다. S3 슬롯 분리는 NFS RENAME이나 Block 단독 부하에
개입하지 않으므로, 단독 셀 간 편차를 해당 옵션의 효과로 해석하지
않는다. 랜덤 혼합의 게스트 IOPS는 5,417→6,833, 승인 쓰기 바이트당
게스트 쓰기 바이트는 1.276→1.297이었다.

### 온라인 Files 저널의 24초 혼합 ABBA

반복 1 MiB S3 PUT과 50% 반복 NFS 덮어쓰기를 기존 Block 파이프라인과
공유 Pool에서 실행했다. A1/B1/B2/A2 순서의 S3 성공 PUT/s는
329.96/323.88/329.90/329.46이었다. S3 p99는
25.89/22.38/19.30/25.87 ms, NFS WRITE p99는
15.75/17.98/14.59/15.96 ms였다. S3 성공당 크레딧 대기 누계는
5.048/0.159/0.130/5.022 ms로 줄었고, 성공 처리율은 비슷했다.
게스트 IOPS는 5,681/5,614/5,872/5,767, 승인 쓰기 바이트당
게스트 쓰기 바이트는 0.234/0.237/0.244/0.239였다.

두 비교의 데몬 유휴 RSS는 18.07~18.62 MiB, 부하 피크는
26.20 MiB였다. 파일 캐시를 포함한 cgroup 피크는 257.33 MiB였고
OOM은 없었다. 모든 Pool에서 SIGKILL을 확인한 뒤 승인 검증 데이터를
읽고 drain했다. 반복 부하는 각 S3 워커의 최근 승인 키도 확인했다.
이 측정은 현재 경로의 기준선이며, 앞서 정한 10배 목표와 분모는
유지한다.

온라인 반복 S3 PUT의 성공률 약 330회/s에서 기존 혼합 목표인
2,713회/s까지는 약 8.2배의 추가 처리량이 필요하다. 1 MiB 본문은
그대로 전송하므로 목표에는 본문만 약 22.8 Gbit/s가 필요하다.
같은 VM 간 별도 TCP 실측 최고값은 588.1 MiB/s였다. 이는
해당 경로에서 관측한 값이며, 물리 NIC의 상한은 별도로 측정해야 한다.
요청 슬롯 분리는 이 혼합 부하에서 대기 시간을 줄였고 성공률은
약 330회/s에 머물렀다.

앞선 유휴 절전 방지 전용 A/B에서 측정 중 전원 전환과 긴 디스크
대기가 관측된 셀은 별도 원본에 보존했다.
[단독·랜덤 혼합 커버리지](../../dev/verification/2026-11-21-linux-awake-protocol-coverage-ab.json) ·
[온라인 혼합 ABBA](../../dev/verification/2026-11-21-linux-awake-online-mixed-abba.json) ·
[초기 유휴 절전 방지 A/B](../../dev/verification/2026-11-21-linux-protocol-coverage-idle-assertion-ab.json) ·
[VM 간 TCP 실측](../../dev/verification/2026-11-21-linux-vm-tcp-envelope.json)

기준 이미지가 고정된 뒤, RAW 청크 중복 검증에서 같은 물리 범위에
연속된 청크를 기존 최대 청크 크기인 256 KiB 안에서 한 번에 읽도록
변경했다. 청크별 BLAKE3 검증과 입력 바이트 비교를 유지하고,
공용 버퍼 예산을 확보하지 못하면 청크별 경로를 사용한다. 1 MiB
스트리밍 PUT 테스트에서 검증용 Store 읽기가 12회에서 5회로 줄었다.
직접 Native GET도 Manifest 순회와 마지막 프레임이 한 읽기 뷰를
공유하도록 변경해 요청당 16 KiB view 예약 하나를 제거했다.
이 두 제품 변경의 서비스 부하 효과는 위 기준선에 포함되지 않는다.

## 53. RAW 검증·Native GET·Block 슬롯 탐색의 동시대 전후 비교

한 시점의 소스에서 이미지 두 개를 만들었다. A와 B의 차이는
RAW 검증 읽기의 묶음, Native GET의 읽기 뷰 재사용,
Block 재사용 비트맵의 탐색 방식 세 경로다. 워커, 노드 요청 크레딧
4개와 Store 32 MiB, 동일한 장치 배치를 유지했다. 측정 중
`caffeinate -i -s`를 적용했고 프로토콜 추적을 껐다.
10개 측정 구간에서 전원 전환은 관측되지 않았고, 100 ms 서버
관측기의 최대 표본 간격은 104.85 ms였다.
[이미지 간 소스 차이](../../dev/verification/2026-11-21-linux-readpath-targeted-ab.diff)

| 부하 | A→B 관측값 | 검증 범위 |
|---|---|---|
| 반복 1 MiB S3 PUT 혼합, 24초 ABBA | 322.88→324.89 PUT/s, p99 17.88→17.00 ms | 두 셀 평균. timed GET 0건, Block 재사용 0회 |
| Native 1 MiB S3 GET, 12초 AB | 289.29→409.81 GET/s, p99 16.61→11.29 ms | 성공 GET 전체가 Native 프레임 경로 |
| Native 1 MiB S3 GET, 12초 BA | 497.63→502.42 GET/s, p99 9.32→9.43 ms | 역순 대조를 A→B로 표시. 성공 GET 전체가 Native 프레임 경로 |
| Block 강제 재사용, 혼합 AB | 517.47→527.02 WRITE+FLUSH/s, p99 10.96→12.99 ms | 각 셀에서 재사용 승인 1회, 옮긴 페이지 12개 |

반복 PUT 혼합의 S3 성공당 전체 프로토콜 큐 읽기 요청은
43.16→37.96회로 12.0% 감소했다. 같은 분모의 요청 읽기 바이트는
1.28~1.29 MB였다.
게스트 물리 읽기는 성공 PUT당 약 0.01회로 파일 캐시 영향이 컸다.
큐 읽기 집계에는 Block과 NFS도 들어간다. 첫 GET 쌍의 큰 처리량
차이는 역순에서 재현되지 않았다. 읽기 뷰 한 건을 덜 잡는 동작은
낮은 view 한도의 집중 테스트에서 검증했다. 강제 재사용의 마지막
승인은 10.24→5.76 ms였으며, 장치 작업까지 포함한 셀별 한 건의
관측값이다.

10개 셀에서 SIGKILL 뒤 각 프로토콜의 승인 검증 데이터를 확인하고
drain했다. 반복 PUT은 S3 워커별 최근 승인 키도 확인했다.
기준 소스 고정 이후의 RAW 재해시 생략은 이 측정에 포함되지 않았다.
수신 시 해시가 확정된 불변 RAW 바이트와 정확히 일치할 때 같은
해시를 사용하며, 바이트가 다를 때는 저장 청크 해시를 계산해
입력 불일치와 저장 데이터 손상을 구분한다.
[반복 PUT 혼합 ABBA](../../dev/verification/2026-11-21-linux-readpath-repeat-mixed-abba.json) ·
[Native GET AB](../../dev/verification/2026-11-21-linux-readpath-pinned-get-ab.json) ·
[Native GET BA](../../dev/verification/2026-11-21-linux-readpath-pinned-get-ba.json) ·
[Block 강제 재사용 AB](../../dev/verification/2026-11-21-linux-readpath-block-wrap-ab.json)

## 54. 현행 Block 파이프라인의 결합 요청과 TCP 왕복

같은 이미지의 `GJPIPE02` 파이프라인에서 A는 WRITE 다음 FLUSH를,
B는 결합 WRITE+FLUSH를 보냈다. 4 KiB 랜덤 쓰기, Block 워커 2개,
Store 32 MiB, 노드 요청 크레딧 4개를 고정했다. 혼합에서는
일반 COW Files와 엄격한 S3 슬롯 예약을 양쪽에 적용했다.
12초 단독 ABBA와 24초 혼합 ABBA는 추적을 끄고
시험 명령에만 `caffeinate -i -s`를 적용했다.

| 작업 | 성공 건/s A→B | p99 ms A→B |
|---|---:|---:|
| 단독 Block WRITE+FLUSH | 2,633→4,335 | 2.83→1.75 |
| 혼합 Block WRITE+FLUSH | 388.25→381.60 | 15.71→15.03 |
| 혼합 NFS READ | 198.59→190.61 | 26.82→28.86 |
| 혼합 NFS WRITE+fsync | 191.43→183.30 | 27.38→29.00 |
| 혼합 S3 1 MiB PUT | 230.94→237.92 | 42.10→37.71 |

성공한 논리 Block 작업당 요청 슬롯 발급은 단독과 혼합에서
모두 2→1회였다. Block 클래스의 내구성 쓰기는 단독에서
2.000→1.136회, 혼합에서는 2.000→1.987회였다.
결합 요청은 FLUSH 왕복을 제거하는 동시에 4 KiB 쓰기 두 건이
하나의 승인에 참여할 수 있는 경로를 사용한다. 따라서 단독
셀의 효과는 두 변화의 합이다. 혼합에서는 발급 횟수가 줄었지만
장치 투입량과 Block 성공률은 비슷했다.

Node 요청 슬롯 4개와 활성 프로토콜 3개에서는 각 활성 클래스의
최초 요청 슬롯 하나가 보호된다. 다른 백그라운드 사용을 제외하면
Block이 동시에 쓸 수 있는 슬롯 상한은
`4 - max(S3 사용 슬롯, 1) - max(NFS 사용 슬롯, 1)`이다.
S3와 NFS 중 하나가 슬롯 2개를 쓰면 Block 상한은 1개가 된다.
현행 ReadyLane에는 승인에 참여하기 전 각 요청이 슬롯을 가지고
들어간다. 이 상한은 혼합에서 승인 묶음이 줄 수 있는 조건을
설명한다. 실제 대기자 타임라인은 별도 단계 추적이 필요하다.

4 KiB 요청과 11바이트 응답만 오가는 원시 TCP 대조는 같은 게스트
loopback과 두 VM 사이를 분리했다. 각각 두 연결을 사용했다.
loopback은 66,407~66,929회/s, 평균 29.68~29.91 µs를 기록했고,
두 VM 사이는 19,846~19,950회/s, 평균 99.95~100.46 µs였다.
실제 단독 Block 셀의 드라이버는 서버 게스트 loopback을 사용한다.
두 원시 경로는 기존 목표 11,791회/s와 랜덤 목표 16,011회/s의
전송량을 관측했지만 인증·owner 처리·영속화는 포함하지 않는다.
현재 결합 RPC의 단독 성공률 약 4,335회/s에서 랜덤 목표까지는
약 3.7배의 추가 작업률이 필요하다.

두 ABBA의 시험 풀은 SIGKILL 뒤 승인 데이터를 검증하고
drain했다. 이 비교에는 그 뒤 추가한 Block의 동일 영속 세대 확인
최적화와 원격 S3 전체 GET의 메타데이터·본문 결합이 들어가지 않는다.
[단독 Block ABBA](../../dev/verification/2026-11-21-linux-current-block-fused-isolated-abba.json) ·
[공유 Pool 혼합 ABBA](../../dev/verification/2026-11-21-linux-current-block-fused-mixed-abba.json) ·
[TCP 왕복 원본](../../dev/verification/2026-11-21-linux-block-tcp-roundtrip-paths.json)

원시 TCP 탐침 소스는 Git `3af9db92bd767e22afbe57af1f2700e1427353b7`의
`dev/benchmarks/common/tcp_roundtrip.py`에 있다.

## 55. Block 배치가 실행 슬롯 하나를 공유할 때

현행 파이프라인과 결합 WRITE+FLUSH는 양쪽에서 사용했다.
`GAMJA_CONFIG__BLOCK__SHARE_READY_EXECUTION`만 B에 적용했다.
기존 Block 동시 시작 수와 워커 한도 중 낮은 값으로 수신을
제한하고, 한 배치는 실행 슬롯 하나를 신청한다.
각 요청은 자기 바이트와 워커 예약을 유지한다. 레거시 순차
승인이 첫 요청을 먼저 응답해도 실행 슬롯은 두 번째 결과가
정해질 때까지 유지된다. 타임아웃 때문에 슬롯을 얻지 못하면
owner를 호출하기 전에 요청이 실패한다.

24초 랜덤 혼합 ABBA에서 두 Block 워커, 네 S3 워커, NFS
READ·WRITE 각각 두 워커와 노드 실행 슬롯 4개, Store 32 MiB를
유지했다. 두 조건 모두 엄격한 S3 슬롯과 일반 COW Files 경로를
사용했다. 아래 수치는 같은 조건에서 두 셀의 평균이다.

| 작업 | 성공 건/s A→B | p99 ms A→B |
|---|---:|---:|
| Block WRITE+FLUSH | 371.76→617.21 | 14.94→11.96 |
| NFS READ | 186.86→181.54 | 26.36→29.48 |
| NFS WRITE+fsync | 180.26→175.15 | 26.55→29.55 |
| S3 1 MiB PUT | 235.73→235.85 | 37.41→40.53 |

성공 Block 쓰기당 실행 슬롯 발급은 1.000→0.556회, 노드
크레딧 대기 누계는 2.378→0.264 ms, 장치 내구성 쓰기는
1.994→1.111회였다. 전체 게스트 IOPS는 A 6,950~6,999,
B 6,777~6,866이었다. 승인 쓰기 바이트당 게스트 쓰기 바이트는
A 1.301~1.309, B 1.296~1.301이었다. NFS WRITE의 추가
RPC는 관측되지 않았다.

Block 클라이언트는 앞선 작업의 완료 후 다음 쓰기를 보내므로,
B에서 Block 성공률이 높아지면서 같은 동시성의 실제 도착빈도도
달라졌다. 이 비교에서 NFS·S3 p99는 증가했다. 같은 Block 도착률로
맞춘 비교가 있어야 승인 슬롯의 효과와 부하 증가를 분리할 수
있다. 옵션은 기본 비활성으로 유지한다. 이전 혼합 Block 목표인
1,530건/s까지는 이 측정에서 약 2.5배가 더 필요하다.
[같은 이미지 ABBA, 메모리·복구 원본](../../dev/verification/2026-11-21-linux-block-ready-credits-mixed-abba.json)

## 56. 동일한 Block 도착률에서 실행 슬롯 공유

앞선 높은 부하 비교의 Block 성공률은 372→617건/s였으므로,
슬롯 공유와 늘어난 Block 작업량이 함께 바뀌었다. 같은 이미지와
4개 노드 실행 슬롯, Store 32 MiB에서 기존 두 Block 워커의 목표
시각을 맞췄다. 시각을 놓친 요청은 건너뛰고 대기열을 늘리지
않았다. S3와 NFS는 이전의 워커 수와 완료 후 다음 요청을 보내는
방식을 유지했다.

300건/s 시도의 네 셀에서 실제 Block 전송률의 최대·최소 비율은
1.088이었다. 사전 기준인 1.02를 초과한 결과는 별도로 보존했다.
150건/s에서 다시 실행한 24초 ABBA의 실제 전송률은
149.791/149.833/149.777/149.666건/s였으며, 최대 편차는 0.111%였다.
각 셀은 3,600건을 계획했고 각각 5/4/5/8건을 건너뛰었다.

| 작업 | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| Block WRITE+FLUSH | 149.69→149.76 | 15.91→16.56 |
| NFS READ | 227.07→238.76 | 24.19→22.19 |
| NFS WRITE+fsync | 211.80→219.78 | 24.35→22.99 |
| S3 1 MiB PUT | 273.91→280.06 | 28.47→25.43 |

성공 Block 쓰기당 실행 슬롯 발급은 1.000→0.568회,
장치 내구성 쓰기는 1.986→1.136회, 노드 슬롯 대기 누계는
1.410→0.184 ms였다. 게스트 IOPS는 A 6,431~6,750,
B 6,313~6,354였다. 승인 쓰기 바이트당 게스트 쓰기 바이트는
A 1.240~1.245, B 1.233~1.237이었다.

150건/s 조건에서는 앞서 높아졌던 NFS·S3의 평균 p99가 재현되지
않았다. 이 대조는 Block 도착률만 고정했고, 다른 프로토콜의
실제 요청률은 완료 속도에 따라 달라졌다. 617건/s 조건의 동반
지연이나 더 높은 동일 도착률의 효과는 별도 검증 범위다.
[150건/s 매칭 대조](../../dev/verification/2026-11-21-linux-block-ready-paced-150-abba.json) ·
[300건/s 전송률 불일치 원본](../../dev/verification/2026-11-21-linux-block-ready-paced-300-abba.json)

## 57. 같은 owner에 배치된 여러 Block 볼륨의 공동 승인

요청 크레딧 네 개를 세 프로토콜이 사용하는 혼합 부하에서 S3와 NFS의
최소 슬롯 하나씩을 지키면 Block은 최대 두 요청을 함께 보유할 수 있다.
이 크레딧으로 구형 순차 포맷과 독립 단건은 4 KiB 쓰기마다 본문과 증거를
각각 내구화한다. 신형 GJPIPE02에서 두 쓰기를 묶으면 두 본문 8 KiB를
한 번, 증거 복제본 8 KiB를 한 번 내구화한다. 이 계산은 체크포인트와
세그먼트 재사용을 제외한다.

성공 쓰기 중 그룹에 속한 비율을 `p`라 두면 승인당 내구 제출은
`2 - p`회다. 단일 볼륨의 기존 슬롯 공유 실측에서 ACK당 1.11–1.15회였으므로
모든 나머지 요청을 짝지어도 이 호출 수의 절감 상한은 약 10–13%다.
그러나 서로 다른 볼륨의 요청을 각각 받는 경우에는 두 요청이 이미 준비돼
있어도 기존 경로가 승인 증명을 공유하지 않는다. 이 경우 준비된 두 독립
볼륨이 실제로 한 승인에 들어가면 내구 제출은 두 쓰기당 4회에서 2회,
본문과 증거의 논리 기록량은 24 KiB에서 16 KiB로 줄어든다.

공동 승인은 동일한 owner의 기존 요청 게이트 아래에서 두 볼륨의 범위와
쓰기 권한을 각각 확인한다. 두 요청은 독립 섹터 키를 유지하므로 볼륨 내
오프셋이 같아도 두 위치를 구분한다. 검증에 실패한 공동 요청은 저널 쓰기
전에 개별 경로로 돌려보내 각자의 권한과 결과를 사용한다. 기존 GJPIPE02
증거에 두 섹터를 기록하며 구형 포맷의 순차 ACK는 기존 경로를 사용한다.

실측은 양쪽 이미지에서 기존 Block 워커 두 개를 각각 같은 Pool의 별도
볼륨에 붙인다. 데이터, 메모리, 노드 크레딧, 워커, S3·NFS 클라이언트는
같게 두고 교차 볼륨의 공동 승인 허용 여부만 바꾼다. timed 구간의 실제
공동 승인 수와 ACK당 장치 제출을 비교하고, SIGKILL 재개방 후 두 볼륨의
서로 다른 승인 데이터를 확인한다. 이 셀은 단일 볼륨 랜덤 쓰기의 10배
목표 달성 여부와 구분한다.
[두 볼륨 혼합 부하 재현 방법](../../dev/benchmarks/mixed/README.md)

무추적 Linux 24초 ABBA에서 두 볼륨과 Block 공동 실행 슬롯 공유를
모두 사용했다. A는 서로 다른 볼륨끼리의 승인 결합을 껐고 B만 허용했다.
Store는 32 MiB, 노드 실행 크레딧은 4개, cgroup 설정은 256 MiB였다.
각 수치는 같은 조건 두 셀의 평균이다.

| 작업 | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| Block WRITE+FLUSH | 380.57→631.31 | 14.43→11.03 |
| NFS READ | 186.33→185.13 | 26.92→26.95 |
| NFS WRITE+fsync | 179.98→178.18 | 26.92→27.46 |
| S3 1 MiB PUT | 227.96→239.99 | 41.40→37.43 |

B의 성공 Block 쓰기 30,305건 가운데 26,738건이 공동 승인 13,369회에
포함됐다. 성공 쓰기당 실행 슬롯은 1.000→0.559회, 장치 `DurableWrite`는
2.000→1.118회였다. 네 셀에서 실패한 Block·NFS 요청은 0건이었다.
S3는 A에서 2건, B에서 1건이 실패했다. 같은 동시성에서 B의 실제 Block
작업량이 늘었으므로 NFS WRITE의 p99 차이가 승인 공유 자체 때문인지는
이 비교로 분리할 수 없다.

유휴 프로세스 RSS는 18.63–18.91 MiB였고, 부하 RSS의 최고치는
A 26.17 MiB와 B 26.18 MiB였다. 표본에서 관측한 cgroup 메모리 최고치는
A 257.84 MiB와 B 257.08 MiB로 설정값과 구분한다. 게스트 IOPS는
A 6,816–6,849, B 6,817–7,021이었고, 게스트 기록량/성공 논리 쓰기량은
A 1.306–1.308, B 1.293–1.295였다. 네 셀 모두 SIGKILL 뒤 두 Block
볼륨과 NFS·S3의 승인 데이터를 읽고 drain했다.
[두 볼륨 ABBA 원본·복구 기록](../../dev/verification/2026-11-21-linux-cross-volume-gjpipe02-abba.json)

## 58. 서로 다른 NFS 연결의 COW 공동 승인 기회

64 KiB `FILE_SYNC` 두 건을 한 COW 커밋에 게시하면 기존 저장 계층에서
동기화 호출 수가 6회에서 3회로 줄었다. 기존 혼합 셀에서는 같은 TCP
연결에서 동시에 준비된 두 RPC가 드물어 성공 쓰기 4,243건 중 4건만
묶였다. 별도 TCP 연결을 고려하면 현재 replay 락을 기다리는 두 번째
요청이 첫 요청의 파일 stripe 또는 writer 획득 전에 본문을 모두
받았는지가 핵심이다. 다른 두 프로토콜이 각각 크레딧 한 개를 사용하면
NFS 요청은 최대 두 개이므로 두 번째 요청을 기다리는 타이머를 추가해도
세 번째 요청을 허용하지 않는다.

진단에서는 단일 WRITE가 들어 있는 COMPOUND의 `io_request`와
`nfs_cow_probe`를 프로세스 ID와 요청 trace ID로 연결한다. 같은 단조
시계의 본문 수신 완료, replay miss 확보, 쓰기 권한 확인, COW 준비 및
writer 획득을 대조한다. 같은 owner의 서로 다른 inode에 쓰는 두 연결을
고정하고, 뒤 요청의 본문 수신이 앞 요청의 권한 확인보다 빠른 경우와
COW 준비보다 빠른 경우를 따로 센다. COW 준비는 기존 경로에서 이미
inode 락을 잡았으므로 detached preparation을 가정한 낙관적 상한이다.
재생된 응답과 성공하지 않은 요청은 그룹 후보에서 제외하며, 한 요청을
두 후보 쌍에 포함하지 않는다.

두 건씩 묶는 조건에서 NFS 동기화를 20% 줄이려면 성공 쓰기의 40% 이상이
공동 승인에 속해야 한다. 앞선 혼합 부하에서 NFS가 전체 내구 서비스의
18.7%였으므로, 동기화 비용이 같은 비율로 준다는 가정에서 전체 내구
서비스 수요는 약 3.7% 감소한다. 같은 입장 한도에서 후보가 얼마나 자주
생기는지 먼저 측정한다. 검증된 후보를 게시할 때는 각 연결의 replay
결과, 독립 권한·stateid, owner 확인과 쓰기 슬롯, 기존 순서의 inode 락을
유지해야 한다. 두 연결의 출력을 공유 커밋 결과가 확정된 뒤 각각 보낸다.
Native COW fixture의 성공 쓰기 260건에서 trace ID가 모두 한 행에
대응했다. 수신부터 replay, 권한, 준비, writer, 커밋, 응답까지 단조
시각 순서도 일치했다. 거절된 WRITE 7건과 성공 COW 기록은 연결되지
않았다. 이 시험에서 서로 다른 연결의 공동 승인 후보 비율은 측정하지
않았다.
[기존 혼합 NFS 그룹 검증](../../dev/verification/2026-11-20-nfs-cross-inode-batch.md) ·
[NFS 내구 서비스 기준](../../dev/verification/2026-11-20-mixed-capacity.md)

Linux 12초 ABBA에서 커널 NFS READ 두 개, GJPIPE02 Block 두 개, S3
PUT 네 개와 함께 64 KiB `FILE_SYNC` 쓰기를 각각 한 건씩 보내는 NFS
TCP 연결 두 개를 사용했다. 두 쓰기 연결은 같은 Pool의 서로 다른 inode를
사용했고 Store 32 MiB와 노드 크레딧 네 개를 유지했다. 같은 이미지에서
B에만 요청 추적과 COW 단계 기록을 켰다.

두 B 셀의 성공 NFS 쓰기 5,460건을 요청과 COW 기록에 모두 연결했다.
권한 확인 전에 상대 본문이 도착한 겹치지 않는 후보는 31쌍(성공 쓰기의
1.14%)이었다. writer 직전까지 넓혀도 117쌍(4.29%)이었다. 모든 후보가
논리 쓰기 한도에 들어갔다. writer 직전의 모든 후보를 정확하게 묶는다고
가정해도 NFS 동기화 호출의 감소는 `117 / 5460 ≈ 2.14%`에 그친다.
권한을 마친 상대가 준비된 비율이 아니라 본문 수신만 확인한 상한이다.
writer를 확보하고 변경을 만든 뒤의 커밋 직전까지 넓힌 별도 상한도
411쌍(15.05%)이었다. 그 시점에는 새 inode를 기존 락 순서대로 끼워
넣을 수 없으므로 실제 공동 승인 지점으로 사용하지 않는다. 본문 수신 후
replay miss 확보까지는 p50 35.5 µs, p95 3.27 ms, p99 7.38 ms였다.
파싱·해시·스케줄링·락 대기가 포함된다. writer 준비부터 획득까지는
p50 0.92 µs, p95 5.78 ms, p99 8.57 ms였다. 이 조건에서 교차 연결
COW 배치의 구현 근거는 부족하다.

NFS WRITE는 추적 없는 A에서 평균 200.64건/s와 p99 27.78 ms,
추적 B에서 227.31건/s와 23.35 ms였다. 반면 NFS READ와 S3 처리량은
추적 B에서 감소했다. 완료 후 다음 요청을 보내는 부하이므로 이 차이를
계측 오버헤드 또는 배치 개선으로 귀속하지 않는다. 유휴 RSS는
18.95–19.13 MiB였고 부하 RSS는 최고 26.17 MiB였다. 게스트 IOPS는
A 5,787–5,948, B 6,057–6,670이었다. 네 셀 모두 강제 종료
뒤 각 소켓의 최근 승인 블록을 검증하고 drain했다.
[두 TCP 연결 ABBA와 후보 집계](../../dev/verification/2026-11-21-linux-nfs-two-tcp-cow-census-abba.json)

온라인 Files 저널의 고유 64 KiB 덮어쓰기는 본문을 쓰고 `fdatasync`한
뒤 별도의 승인 증거를 내구화한다. 기존 Volume 범위 동기 쓰기를
본문에 사용하면 첫 두 시스템 호출을 합칠 수 있다. 같은 Linux 게스트
ext4의 임시 파일에서 기존 할당 범위와 파일·디렉터리를 먼저 동기화한
새 파일의 첫 64 KiB 범위에 `RWF_DSYNC`가 성공했고, 재개방 후 전체
바이트도 일치했다. 본문과 증거의 내구성 경계는 여전히 두 개다. 이
시험은 시스템 호출 지원을 확인했고 제품 처리량·물리 flush·전원 손실
복구는 측정하지 않았다.
[64 KiB 범위 동기 쓰기 지원 확인](../../dev/verification/2026-11-21-linux-rwf-dsync-64k-qualification.json)

## 59. 두 Block 볼륨의 쓰기 권한 캐시

교차 볼륨 공동 승인은 같은 게시 루트에서 두 권한을 확인한다. 캐시
후보는 최대 두 볼륨의 디코딩된 권한 상태를 그 루트의 세대와 함께
보관했다. 두 항목이 현재 게시 세대와 같으면 Store의
일반 읽기 입장을 확인한 뒤 재사용한다. 새 세대가 게시됐으면 스냅샷 한 개에서
필요한 상태를 읽고 각 쓰기의 attachment를 검사한다. 기존 writer가 아직
게시하지 않았으면 현재 읽기 뷰는 계속 사용할 수 있다.

검증에서 같은 세대의 공동 승인에 필요한 권한 키 조회가 첫 배치 2회에서
다음 배치 0회로 줄었다. 다른 COW 작업이 새 루트를 게시하면 두 항목을
다시 조회했다. 읽기 슬롯 소진·drain·이전 attachment는 기존 승인 경계를
따르며, 재개방 뒤 두 볼륨의 정확한 데이터를 확인했다. 실제 혼합 부하의
권한 조회 수는 COW 게시 빈도와 볼륨별 요청 순서에 의존한다.

두 볼륨 혼합 부하의 무추적 Linux 12초 ABBA에서 양쪽에 공동 승인과
같은 두 슬롯 단건 캐시를 사용하고, B에서만 공동 승인에 캐시를 더했다.
Block은 평균 618.89→623.15건/s, p99 11.08→10.77 ms였다. 공동 승인
콜백은 6,591→6,644회였으며, 성공 Block 쓰기당 내구 기록은 두 조건
모두 약 1.11회였다. NFS READ p99는 24.26→26.75 ms, WRITE는
24.92→26.88 ms, S3 PUT은 34.69→38.29 ms였다. 전체 장치 읽기에는
모든 프로토콜이 포함돼 권한 조회 절감으로 직접 해석하지 않는다.
후보를 채택할 만큼의 처리량 개선을 확인하지 못해 기존 공동 승인에서
한 스냅샷으로 두 권한을 조회하는 경로를 유지했다. 단건 캐시도 후보
적용 전의 한 슬롯으로 되돌렸으며, ABBA에서는 이 단건 캐시 차이를
비교하지 않았다.
[Block 캐시 ABBA, 후보 diff와 복구 기록](../../dev/verification/2026-11-21-linux-block-scope-cache-abba.json)

## 60. Files 저널의 본문 쓰기와 동기화

기존 64 KiB 단건 덮어쓰기는 본문 `pwritev`, 본문 `fdatasync`, 승인 증거
내구 쓰기를 순서대로 본다. Linux의 범위 동기 쓰기를 사용하면 지원되는
경로에서 앞 두 호출과 장치 큐 진입을 하나로 합칠 수 있다. 본문을
영속화한 뒤 증거를 게시하는 두 단계는 유지된다. 세그먼트가 새로 필요하면
기존대로 헤더와 디렉터리 항목이 먼저 내구화된다.

단건 `GJFW0001` 기록만 대상으로 한다. 기존 내용 재사용의 증거 전용
경로와 그룹·framed 기록은 독립적이다. 범위 동기 쓰기를 지원하지 않는
경로는 기존 `pwritev`와 `fdatasync`를 사용한다. 본문 단계가 실패하면
승인 증거를 쓰지 않고, 증거 단계의 결과가 불확실하면 shard를 차단해
재개방 시 유효 증거로 결과를 확정한다. 단건의 포맷, 해시, 승인 후 읽기
뷰 설치와 결과 반환 순서는 그대로 사용한다.

이 비교는 같은 inode의 기존 위치에 서로 다른 본문을 쓰며 온라인
저널 승인인지 확인한다. A와 B는 같은 레이아웃과 크레딧을 사용한다.
지원되는 B 경로에서는 NFS 클래스의 본문 `Write`와 `Flush`가 본문
`DurableWrite`로 바뀐다. 이 호출 수 차이와 게스트 장치의 실제 flush
및 쓰기 바이트는 각각 집계한다. 계측에서 B의 본문 동기 시간은 append
구간에 포함되므로 `payload_sync_ns`만 따로 비교하지 않는다.

같은 Linux ext4 위에 32 MiB Store, 노드 크레딧 4개, cgroup 256 MiB를
사용했다. NFS는 READ 두 개와 고유 64 KiB 단건 덮어쓰기 워커 하나,
Block은 WRITE·FLUSH 워커 두 개, S3는 1 MiB PUT 워커 네 개였다.
두 이미지의 차이는 단건 본문 기록 호출 한 줄이었다. 별도 계측 셀에서
A의 승인 298건은 각각 본문 `Flush`와 8 KiB 증거 `DurableWrite`를
수행했다. B의 승인 290건은 각각 성공한 64 KiB 범위 동기 쓰기와
같은 8 KiB 증거 쓰기를 수행했다. B에서 본문 `fdatasync` 폴백은
관측되지 않았다.

| 무추적 24초 ABBA | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| NFS WRITE+fsync | 179.54→163.99 | 13.96→15.20 |
| NFS READ | 407.97→374.24 | 13.39→14.53 |
| Block WRITE+FLUSH | 369.49→345.41 | 14.06→14.66 |
| S3 1 MiB PUT | 261.82→257.30 | 28.81→29.44 |

NFS 성공 쓰기당 장치 큐의 내구 호출 대기 누계는 1.054→1.332 ms,
서비스 누계는 0.772→0.871 ms였다. 이 집계는 다른 프로토콜과의 장치
대기를 포함하며 물리 SSD 서비스 시간의 측정값과 구분한다. 유휴 RSS는
16.62–16.68 MiB, 부하 피크는 26.14 MiB 이하였다. 게스트 IOPS는
A 5,745–5,828, B 5,409–5,513이며, 같은 부하에서 성공 처리량도
줄었다. 승인 바이트당 게스트 기록량은 A 1.249–1.254, B
1.242–1.243이었다. 네 셀에서 강제 종료 후 최신 NFS 승인 데이터와
별도 프로토콜 표식을 읽고 drain했다. 지연과 처리량이 회귀해 기존
단건 본문 기록을 유지한다.
[단건 Files 범위 동기 쓰기 ABBA](../../dev/verification/2026-11-21-linux-files-singleton-dsync-abba.json)

## 61. 파일 끝에 쓰는 64 KiB를 저널로 승인하는 조건

기존 온라인 덮어쓰기 경로는 `끝 위치 <= inode 크기`를 조건으로 사용했다. 따라서
파일 끝의 전체 블록이 64 KiB 정렬·전송 한도·권한 검사를 모두 만족해도
크기가 늘어나는 첫 요청은 COW에 들어간다. 새 파일의 순차 쓰기에서는
덮어쓰기 최적화만으로 이 비용을 줄일 수 없다.

후보는 기존 저널에 **정렬된 EOF 추가**를 별도 승인 기록으로 제공한다.
입력은 정확히 64 KiB이고 오프셋은 현재 승인된 파일 크기와 같아야 한다.
현재 inode ID, generation, 선행 change 및 크기는 승인 gate에서 한
읽기 뷰로 검사한다. 범위를 건너뛰는 sparse 쓰기, 부분 블록, truncate가
진행 중인 inode, 링크가 제거된 inode는 기존 경로를 사용한다.
기존 `GJFW0001`은 덮어쓰기로 유지하고, 새 단건 `GJFW0006`을 EOF 추가로 해석한다.
EOF 유형에서는 기록의 오프셋 자체가 선행 크기이며, 더해지는 64 KiB는
기존 포맷의 본문 길이로 확인한다. 덮어쓰기 유형의 기존 범위 검증은
유지한다.

| 경계 | 승인에 포함되는 변경 |
|---|---|
| ACK 전 | 완전한 데이터 범위와 inode ID·세대·선행 크기·change를 내구화 |
| 읽기 뷰 | 승인된 블록과 새 크기·mtime·ctime을 함께 공개 |
| COW 체크포인트 | 새 블록 locator, inode 크기·change, 승인 cursor를 한 루트로 게시 |
| 재개방 | 기존 루트의 선행 조건과 증거가 맞는 기록을 순서대로 적용 |

기존 snapshot은 승인 전에 선택한 EOF와 읽기 범위를 보존한다. 같은
inode의 후속 EOF 쓰기는 이미 승인된 projection의 크기를 기준으로
검사한다. rename·truncate·GC는 기존 journal COW 경계를 통과하며
승인 데이터를 잃지 않아야 한다. 채택 전에는 각 장애 지점에서 재개방 후
데이터·크기·change·이전 snapshot을 검사하고, 실제 NFS 신규 파일
순차 쓰기의 COW fallback 비율과 장치 대기를 고정 한도로 비교한다.
기존 EOF에서 이어 쓰는 첫 승인과, 그 블록을 뒤에서 다시 덮어쓰는
경우를 검증한다. 뒤 쓰기가
블록의 locator를 대체해도 앞선 EOF 증가와 change는 적용한다. S3가
공유 파일을 읽을 때 기존 base의 가시 범위는 늘리지 않고, 새 부분은
승인된 블록에서 읽는다. 단건 저널이 실제로 선택되도록 첫 Linux 셀은
64 KiB 쓰기 한 건씩 발행한다. 새 타입의 비압축 본문이 디스크에 머무는
동안의 기록량과 압축·중복 제거 효과를 COW 기준과 별도 비교한다.
[현재 승인 범위](../../crates/filesystem/src/data/atomic/replay/approval.rs) ·
[inode 적용 경계](../../crates/filesystem/src/data/atomic/replay.rs)

Native 통합 시험은 빈 파일에 실제 `FILE_SYNC`로 쓰고, NFS GETATTR·READ와
서명된 공유 S3 HEAD·GET에서 같은 크기와 바이트를 확인했다. 동일 XID의
재전송은 실행 중인 owner에서 같은 응답을 반환했다. 체크포인트 전후
각각 강제 종료했고, 재생을 시작하기 전에 물리 루트 세대로 두 시점을
구분했다. 재개방과 같은 오프셋 재요청 뒤에도 파일 크기가 두 번
늘어나지 않았다.
[Native EOF 통합 검증](../../apps/gamja/tests/native/files_eof.rs)

같은 Linux ext4와 Store 32 MiB, 노드 크레딧 4개, cgroup 256 MiB에서
단건 NFS 쓰기는 같은 TCP 연결로 한 건씩 64 KiB `FILE_SYNC`를
보냈다. 두 조건 모두 4 MiB의 같은 선행 파일과 온라인 Files
저널을 사용했다. A에서는 EOF만 기존 COW 경로로 보냈고 B는 새
승인 레코드를 사용했다. NFS READ 두 개, Block WRITE+FLUSH 두 개,
S3 PUT 네 개의 워커 수를 유지했다. 별도 2초 진단에서 A의 성공
305건은 모두 COW를 사용했고, B의 296건은 모두 본문과 증거를
각각 내구화했다. 아래 성능 비교에서는 요청 추적을 껐다.

| 24초 ABBA | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| NFS EOF WRITE | 155.65→184.66 | 17.13→14.72 |
| NFS READ | 315.03→408.34 | 17.94→13.67 |
| S3 1 MiB PUT | 230.56→250.05 | 43.53→33.93 |
| Block WRITE+FLUSH | 423.81→365.62 | 14.03→14.20 |

NFS EOF 쓰기 성공당 전경 NFS 클래스의 내구 호출은 3.000→2.002회였다.
별도의 체크포인트 비용은 이 호출 수와 구분한다. B는 EOF가 바뀌지
않았음을 확인한 `DELAY` 네 건만 같은 데이터와 새 XID로 재시도했다.
네 셀 모두 SIGKILL 뒤 선행 파일, 승인된 추가 블록 16,341개 전체와
다른 프로토콜 표식을 확인하고 drain했다. 전원 로그의 절전 이벤트는
마지막 측정 창이 닫힌 뒤 복구 과정에 기록됐다.

유휴 RSS는 16.45–16.59 MiB, 부하 피크는 25.96 MiB 미만이었다.
게스트 IOPS는 A 5,915–5,993, B 5,622–5,811이었다. 게스트 기록량을
승인된 논리 바이트로 나눈 값은 A 1.305–1.308, B 1.262–1.267이었다.
완료 후 다음 요청을 보내는 부하에서 프로토콜별 실제 요청률이 변했다.
이 셀의 Block 처리량은 13.7% 낮았으므로, 동일한 요청률에서 승인 신규
경로가 Block에 미친 영향은 별도로 측정해야 한다. 온라인 Files 저널의
기본값은 꺼져 있으며, 이 결과는 이미 활성화된 단건 64 KiB 쓰기 범위다.

두 셀씩 평균한 장치 큐의 내구 서비스 누계는 NFS 클래스 약 3.39→3.35초,
Block 12.05→11.22초, Control 0.88→1.90초였다. 장치 내구 슬롯 점유는
약 91.2→92.5%였다. Control은 Files 외 체크포인트도 포함한다. EOF
승인이 NFS 전경 호출을 줄여도 백그라운드 게시와 다른 프로토콜의
실행량을 포함한 장치 점유가 더 낮아졌다고 볼 수는 없다.
기존 `GAMJA_IO_JOINT_COW_PROBE`의 `files_checkpoint`,
`files_joint_checkpoint`, `s3_checkpoint_probe`로 단독·공동 게시 수와
구간 시간을 분리할 수 있다. 일반 COW의 장치 동기화 시간은 현재 Control
합계이므로, 이 구간 시간을 각 저널의 물리 동기화 시간으로 간주하지 않는다.
[EOF 쓰기 ABBA와 전체 복구 기록](../../dev/verification/2026-11-21-linux-files-eof-append-abba.json)

## 62. EOF 혼합 부하에서 발행률을 고정한 비교

완료 후 다음 요청을 보내는 비교에서는 B의 NFS READ·WRITE와 S3의
실제 부하가 늘고, Block의 부하는 줄었다. 두 실행의 승인을 같은 비율로
비교하려면 프로토콜별 발행률을 고정해야 한다. 우선 더 느렸던 기존
처리량의 약 57–66%로 맞춰 한도보다 아래에서 비교한다.

| 작업 | 고정 발행 목표 | 워커 수 |
|---|---:|---:|
| Block WRITE+FLUSH | 240건/s | 2 |
| NFS READ | 180건/s | 2 |
| NFS EOF WRITE | 95건/s | 1 |
| S3 1 MiB PUT | 135건/s | 4 |

양쪽에 같은 발행 슬롯과 워커를 부여한다. 이전 요청이 진행 중이거나
발행 시점을 놓치면 해당 슬롯을 건너뛰고, 나중에 몰아서 보내지 않는다.
워크로드마다 실제 발행률의 최대·최소 비율이 1.02 이하인 ABBA만
부하 일치 비교로 사용한다. EOF는 ACK 뒤에만 전진한다. 확정된 `DELAY`는
파일 크기를 확인해 같은 오프셋을 시도할 수 있으며, 결과가 불확실하면
시험을 중단한다. 복구에서 승인된 전체 접미사와 파일 크기를 확인한다.

무추적 처리량·p99와 별도 진단의 체크포인트 횟수·배치 크기·경과 시간은
나누어 기록한다. S3의 20 ms 게시 대기와 초당 135건 목표에서는 명목상
20 ms마다 2.7개가 도착한다. 8개가 준비돼야 하는 `Full` 조건과
마감 시점에 이미 준비된 일부 기록의 게시를 구분한다. Files와 S3가
공동으로 게시한 경우에는 COW 루트 하나로 센다. Control의 실제 장치
서비스는 현재 합계이며, 각 저널의 경과 시간을 장치 서비스로 환산하지
않는다.

무추적 Linux 24초 ABBA에서 네 작업군의 실제 논리 요청 발행률 편차는
최대 0.49%였다. Block의 차이는 초당 약 0.5건이었으며 앞선 폐루프
시험의 처리량 하락이 이 발행률에서는 재현되지 않았다. 각 행은 두 셀의
평균이다.

| 고정 발행률 혼합 부하 | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| Block WRITE+FLUSH | 239.38→239.88 | 6.55→3.83 |
| NFS READ | 179.88→180.00 | 7.24→5.83 |
| NFS EOF WRITE | 94.94→95.00 | 10.81→8.34 |
| S3 1 MiB PUT | 135.00→135.00 | 14.92→11.26 |

Block p99는 A 셀에서 3.98·9.11 ms, B 셀에서 3.59·4.07 ms였다.
A의 한 셀에서 여러 프로토콜의 지연이 함께 늘었으므로 평균의 차이를
그대로 반복 가능한 Block 지연 개선으로 해석하지 않는다. 게스트 IOPS
평균은 3,453→3,152, 승인 논리 바이트당 게스트 기록량은 1.319→1.275,
서버 CPU는 1.00→0.96코어였다. 두 조건을 통틀어 부하 프로세스 RSS는
최고 24.97 MiB였다.

별도 8초 진단은 같은 발행률로 A에서 S3 단독 체크포인트 315개,
B에서 S3 단독 194개와 Files 단독 194개를 기록했다. 공유 커밋은 두
셀에서 관측되지 않았다. S3 쓰기 수는 1,078→1,077로 비슷하고
체크포인트당 객체 수는 3.42→5.55로 증가했다. 전체 Control 루트
수는 315→388, Control flush는 948→1,170회였다. Control 장치
서비스 합계는 지연 추적과 별도인 카운터 창에서 224.07→225.45 ms로
비슷했다. 계측에서 두 체크포인트가 동시에 준비 기한에 도달했음을
확인한 사례는 없었다. 모든 순증 루트를 같은 평균 비용으로 합칠 수
있다고 가정하면 이 창에서 가능한 절감 규모는 약 42 ms다. 실제
공동 게시 가능 비용을 증명한 수치는 아니다.

더 높은 16초 ABBA에서는 Block·NFS READ·NFS EOF WRITE·S3 PUT을
285·240·120·175건/s로 정했다. 실제 발행률의 최대 편차는 Block 3.53%,
NFS READ 3.48%, EOF WRITE 3.39%, S3 PUT 2.75%였다. 네 작업군 모두
사전에 정한 2% 조건을 넘었으므로 이 결과는 부하가 일치한 비교에서
제외했다. 두 ABBA의 전체 셀은 강제 종료 후 승인 EOF 길이·본문과
프로토콜별 표식을 확인하고 drain했다.
[고정 발행률 ABBA와 체크포인트 진단](../../dev/verification/2026-11-21-linux-files-eof-paced-abba.json) ·
[높은 발행률 민감도 기록](../../dev/verification/2026-11-21-linux-files-eof-paced-near-abba.json)

## 63. Block 단독 목표와 내구 슬롯 비용

결합 WRITE+FLUSH의 단독 ABBA에서 B 두 셀은 4 KiB 랜덤 쓰기
104,052건을 승인했다. Block 클래스의 내구 쓰기 서비스 누계는
16.728초, flush 서비스 누계는 0.440초였다. 성공 쓰기당 각각
160.77 µs와 4.23 µs다. 동일한 내구 슬롯 하나에서 이 서비스 비용이
유지된다는 가정의 장치 큐 상한은 약 6,061건/s다. Block flush 비용이
전부 사라진 경우에도 모델 상한은 약 6,220건/s다. 두 수치는 커널·게스트
장치 경로에서 관측한 비용을 그대로 둔 계산이며 물리 SSD의 실측
최대값과 구분한다.

랜덤 목표 16,011건/s는 단독 실측 4,335건/s의 3.69배다.
동시 요청 2개의 평균 왕복은 124.91 µs 이하여야 하며, 직렬 내구 슬롯은
요청당 평균 62.46 µs 이내에 서비스를 마쳐야 한다. 현재 성공 쓰기당
내구 쓰기 호출은 1.136회다. 이미 준비된 두 요청이 항상 묶인 경우에도
기존 증거 순서에서 장치 내구 쓰기는 요청당 최소 한 번이다. 체크포인트
flush와 일부 묶이지 않은 요청만 제거해서는 이 목표를 설명할 수 없다.
[단독 ABBA와 장치 클래스별 집계](../../dev/verification/2026-11-21-linux-current-block-fused-isolated-abba.json)

공유 Store에서는 GJPIPE02 Block과 S3의 **이미 준비된** 체크포인트를
같은 COW 루트에 실을 수 있는지 검증할 가치가 있다. 현행 S3와 Block
공동 경로의 Block 참여자는 선형 저널이다. 파이프라인 후보에는 같은
writer로 확정한 시작 커서, 한도에 맞는 최신 참조, 성공 뒤에만 수행하는
승인 접두부 정리가 필요하다. 공유 writer를 기다리면서 Block 요청
게이트를 잡으면 읽기·FLUSH 꼬리가 늘 수 있다. 따라서 먼저 강제 순환과
정상 부하에서 승인 창 고갈, 준비와 writer 대기, 루트 게시가 각각
얼마나 자주 겹치는지 계측한다. 이 후보의 대상은 체크포인트 꼬리이며,
별도 S3 요청이 없는 Block 단독 목표의 근거로 사용하지 않는다.
[Block 승인 창](../../crates/volume/src/journal/index/pipeline.rs) ·
[Block 공동 체크포인트 연결](../../crates/pool/src/block/mod.rs)

`GAMJA_IO_JOINT_COW_PROBE=1`을 켜면 파이프라인의 승인 창 고갈·순환에
따른 체크포인트, writer 요청·획득과 커밋 구간을 기록한다. 혼합 하네스의
`block-checkpoints.log`에는 같은 게스트 시간 구간에 발생한 S3
체크포인트 발행도 포함된다. 분석기는 동일 Pool·프로세스 안에서 두 작업의
writer 획득 전 구간이 겹쳤는지와 Block 인덱스 보유 구간에 S3가
발행됐는지를 구분한다. 겹침은 공동 커밋 후보의 상한이며 실제 거래의
예산 적합성·잠금 획득을 증명하지 않는다. 강제 순환과 장애 재생을 포함한
Volume 파이프라인 시험 15개에서 계측을 확인했다.
당시 분석기 소스는 [측정 기록의 `analyzer_source`](../../dev/verification/2026-11-21-linux-block-s3-checkpoint-census.json)에 보존한다.

## 64. GJPIPE02와 S3의 writer 준비가 겹치는 빈도

같은 Linux ext4와 Store 32 MiB, cgroup 256 MiB, 노드 크레딧 4개에서
Block 워커 두 개와 S3·NFS 부하를 실행했다. 두 셀 모두 GJPIPE02와
일반 COW NFS 쓰기를 사용했다. 정상 셀은 24초, 강제 순환 셀은 12초다.
강제 셀은 Files sidecar를 준비하는 기존 픽스처를 사용하고 온라인 Files
게시를 끈 뒤, 측정 전에 Block 단건 16,255개를 승인했다. 초기 파일
상태가 다른 별도 진단이므로 두 셀의 처리량을 직접 비교하지 않는다.

| 측정 | 정상 24초 | 강제 순환 12초 |
|---|---:|---:|
| Block 창 고갈 체크포인트 | 152 | 107 |
| Block 순환 직전 체크포인트 | 0 | 1 |
| S3 단독 체크포인트 | 854 | 445 |
| Block 인덱스 보유 중 S3 발행 | 19 | 24 |
| 두 writer 요청이 함께 대기한 쌍 | 15 | 7 |

함께 대기한 쌍은 모두 창 고갈에서 발생했다. 정상 셀에서 15쌍 모두
S3가 writer를 먼저 획득했다. 준비 시각이 겹쳤어도 Block은 이미
인덱스 잠금을 잡고 있었으므로, 현재 코드에서 곧바로 두 작업을 합칠 수
있는 횟수로 해석하지 않는다. 정상 셀의 Block 인덱스 보유 누계는
616.62 ms, p99는 14.55 ms였다. 그중 writer 대기는 누계 344.07 ms와
p99 11.15 ms였으므로, 승인 창이 차기 전에 writer 대기를 인덱스
밖에서 처리할 수 있는 구조가 우선 후보다.

증거 64개에서 증거당 최대 두 locator와 커서 하나를 반영하면 Block의
정렬된 쓰기 작업은 최대 129개다. S3 계측의 `max_operations-operations`가
129개 이상인 겹친 쌍은 정상 15쌍 중 1쌍, 강제 셀 7쌍 중 0쌍이었다.
이 계산은 가능한 최악의 Block 작업 수에 대한 여유를 확인한다. 개별
접두부의 중복 키를 제거하고 실제 트리·메모리 예산을 통과하는 경우의
공동 게시 가능 수를 계산한 것은 아니다.

강제 순환의 한 번의 회수는 12.22 ms였다. 체크포인트로 기존 승인
접두부를 비우는 데 2.19 ms, 슬롯 탐색에 1.69 ms, 옮길 페이지의
게시와 새 순환 경계 저장에 8.34 ms가 들었다. 이때 writer 대기는
약 30 µs였으며 공동 writer 대기 쌍도 없었다. 두 셀 모두 강제 종료 후
최신 승인 섹터를 검증했고, 강제 셀은 이전 순환의 표식과 새 경계 뒤
승인 섹터를 각각 확인했다.

백그라운드 개선 후보는 승인 창 한도 64개를 유지하고, 이미 승인된
접두부의 위치 정보를 기존 예산으로 준비한 뒤 Block 게이트 밖에서
writer를 얻는다. 커밋은 같은 내구 커서를 비교한 뒤 진행한다.
커밋 성공과 로컬 커서 갱신 사이에 다른 체크포인트가 오래된 커서로
쓰기 시작하지 않도록 두 경로가 하나의 체크포인트 권위를 공유해야
한다. 새 승인 suffix는 그대로 유지하고, 순환 전에 폐기된 위치가
최신 조회 뷰에 남지 않도록 정리한다. 이 후보의 p99와 루트 기록 수는
아직 측정하지 않았다.
[정상·강제 순환 Linux 진단과 복구 기록](../../dev/verification/2026-11-21-linux-block-s3-checkpoint-census.json)

## 65. Block의 승인 접두부를 잠금 밖에서 게시

기존 `block.background_checkpoint` 옵션을 켠 GJPIPE02는 승인 창이
가득 차기 네 증거 전에 기존 백그라운드 워커를 깨운다. 64개 창에서는
60개부터 시도한다. 준비 작업은 인덱스 읽기 잠금 아래서 이미 승인된
접두부의 최신 위치를 기존 Store 예산으로 복사하고, 잠금을 놓는다.
별도의 요청 워커나 승인 슬롯을 추가하지 않는다. 두 전경 워커가
사용 중일 때는 기존 예비 워커 정책을 따른다.

백그라운드 경로와 전경 경로는 같은 인증 커서와 체크포인트 순서를
사용한다. 백그라운드 작업은 잠금 밖에서 writer를 얻어 저장된 시작
커서를 검증한 뒤 접두부를 게시한다. 충돌이나 예산 거절이면 새 루트를
게시하지 않고 전경 경로가 기존 승인 창 한도에서 처리한다. 영속 커밋
성공 뒤 인증 커서를 전진시키며, 그사이 승인된 뒤쪽 쓰기는 다음
접두부에 남는다. 승인에 필요한 증거의 게시 순서와 FLUSH의 범위는
기존 Block 경계를 사용한다.

순환은 같은 체크포인트 순서에 참여해 폐기될 위치를 먼저 정리한다.
커밋 결과가 불확실해 차단된 Store는 그 상태를 관찰한 새 성공 응답을
내지 않는다. 64개 대신 매번 60개만 게시하게 되면 동일한 승인 수를
처리하는 루트 수가 이론상 약 6.7% 늘 수 있다. 실제 발행 수, 전경
대기, 다른 프로토콜의 p99와 기억장치 동기화 비용을 함께 비교한다.
[접두부 준비](../../crates/volume/src/journal/index/pipeline.rs) ·
[Block 백그라운드 경로](../../crates/pool/src/block/pipeline.rs)

검증에서는 백그라운드 작업이 writer를 잡고 기다리는 동안 같은 키에
대한 새 승인 네 개를 창 한도까지 넣었다. 접두부를 게시한 뒤에도 새
값과 증거를 읽었으며, 강제 순환과 재개방 뒤 기존·최신 데이터를
검증했다. 기존 두 워커를 쓰는 실제 Block 통합 시험에서는 60번째
단건 WRITE+FLUSH 뒤 유휴 상태에서 새 루트가 게시됐고, 이전
attachment의 FLUSH는 fence 뒤 거절됐다. 메모리 예산을 모두 예약한
경우에는 준비·게시 거절 뒤 기존 접두부가 유지됐다.

정상 Linux 혼합 부하는 일반 COW NFS, Store 32 MiB, cgroup 256 MiB,
노드 크레딧 네 개와 Block 워커 두 개에서 24초씩 ABBA를 사용했다.
이미지는 같고 기존 백그라운드 옵션만 바꿨다. 네 작업군의 실제 논리
시도율 최대·최소 차이는 최대 0.314%였다. 각 수치는 같은 조건의 두
셀 평균이다.

| 무추적 정상 혼합 | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| Block WRITE+FLUSH | 239.46→239.65 | 5.76→3.88 |
| NFS READ | 179.79→179.81 | 7.64→6.93 |
| NFS WRITE+fsync | 94.94→94.94 | 10.33→9.73 |
| S3 PUT | 134.92→135.00 | 11.62→11.21 |

Block p99는 A 셀 4.33·7.20 ms, B 셀 3.71·4.05 ms였다. 기준 셀
사이에도 차이가 있어 평균 하락폭을 그대로 일반화하지 않는다. WRITE
p99는 4.60→3.67 ms, FLUSH p99는 1.17→0.65 ms였다. 전체 Store
루트 게시 수 평균은 3,307.5→3,319.5, 게스트 IOPS는
3,484→3,493, 기록 바이트/성공 논리 바이트는 1.319→1.314였다.
각 A 셀의 전경 Block flush는 267회였고 Background flush는 0회였다.
각 B 셀에서는 전경 Block flush 0회와 Background flush 285회를
기록했다. Block 데이터·증거 내구 쓰기는 네 셀 모두 성공당 2회였다.
부하 프로세스 최대 RSS는 25.07→24.94 MiB였다. 네 셀에서 최신 승인
Block 섹터 2,048개씩과 다른 프로토콜의 표식을 강제 종료 후 읽고
drain했다.

별도 12초 강제 순환은 같은 16,255개 쓰기로 시작했다. A는 정상 창
고갈 44회와 순환 직전 접두부 한 번을 전경에서 게시했다. B는
백그라운드에서 48회 게시(60개 접두부 44회, 61개 4회), writer가
바빠 건너뜀 8회, 정상 창 고갈 전경 게시 0회를 기록했다. 마지막
순환 직전의 전경 접두부는 A 63개, B 3개였다. 두 셀 모두 물리
순환 한 번과 살아 있는 12페이지 이동, 이전 주기 표식과 이후 승인
섹터 2,048개의 정확한 재생을 확인했다. 이 단일 순환의 총 시간은
1.88→4.01 ms였다. 정상 부하의 p99 결과를 순환 가속으로 해석하지
않는다.
[정상 ABBA·강제 순환·복구 기록](../../dev/verification/2026-11-21-linux-block-detached-checkpoint-abba.json)

## 66. GJPIPE02 증거 크기와 내구 경계

GJPIPE02는 본문을 내구화한 뒤 서로 다른 두 4 KiB 페이지에 동일한
승인 증거를 게시한다. 현재 섹터 키를 사용한 논리 증거는 무결성 해시를
포함해 단건 160바이트, 쌍 277바이트다. 증거 자체를 압축해도 두
물리 페이지에 복제본을 두어야 하나가 손상된 뒤 나머지를 읽을 수
있다. 짧은 positional 쓰기 두 개는 두 파일시스템 페이지를 변경하고,
연속 쓰기 하나로 내보내면 페이지 사이의 빈 범위도 전송해야 한다.
두 복제본을 같은 페이지 안에 두는 방법은 현행 복구 조건을 바꾼다.

본문과 증거를 하나의 비원자 내구 호출에 넣으면 중단 시 완전한
증거가 불완전한 본문보다 먼저 살아남을 수 있다. 현재 복구는 이
상태와 승인 뒤의 본문 손상을 구별할 수 없어 오류로 멈춘다. 앞선
ext4 원자 쓰기 검증에서는 `ENOTSUP`이었다. 따라서 두 경계는 유지하고
이미 준비된 두 요청만 공유하는 현재 그룹화의 상한을 사용한다.
[Block 게시와 재개방](../../crates/volume/src/journal/pipeline/mod.rs) ·
[단독 장치 서비스 모델](#63-block-단독-목표와-내구-슬롯-비용)

복구·회수 경로의 두 증거 페이지는 물리 주소가 연속이다. 이 경로는
같은 8 KiB를 한 번의 범위 읽기로 가져오고 두 페이지를 기존 규칙으로
판정할 수 있다. 기존 장치 전송 한도가 4 KiB이면 `read_exact_at`이
기존처럼 나눠 읽는다. 효과의 범위는 재개방과 순환의 증거 조회다.
독립 큐 시험에서 8 KiB 한도의 읽기 제출은 1회, 4 KiB 한도에서는
2회였고 두 조건 모두 8 KiB를 읽었다. 짧은 파일의 EOF, 한 복제본
손상, 서로 다른 유효 증거 충돌과 본문 손상 판정은 유지했다.
[범위 읽기와 복구](../../crates/volume/src/journal/pipeline/mod.rs) ·
[범위 읽기 회귀 시험](../../crates/volume/src/journal/pipeline/tests.rs)

S3·Files에서 사용하는 일반 `Shard`의 증거 조회에도 같은 범위 읽기를
적용했다. 첫 페이지 검증이 성공하고 두 페이지가 바이트 단위로 같을
때만 두 번째 디코딩을 건너뛴다. 8 KiB 전송 한도에서는 제출 1회,
4 KiB 한도에서는 2회로, 읽은 바이트는 양쪽 모두 8 KiB였다. 부분 EOF,
서로 다른 유효 증거, 이전 커서의 필터링 및 원자 초기화 이후 재개방을
포함한 Volume 저널 테스트 76개가 통과했다. 이 결과는 복구·증거 조회
범위이며 쓰기 처리량을 측정한 것이 아니다.
[일반 저널 증거 조회](../../crates/volume/src/journal/mod.rs)

## 67. 높은 발행률과 포화에서의 백그라운드 체크포인트

이전 240/135/180/95건/s 고정 비교의 실행 파일과 바이트가 같은 서버를
사용했다. 하드웨어와 Store·노드·워커 한도를 유지하고 `background_checkpoint`
옵션만 바꿨다. 높은 고정 비교는 Block 280, S3 PUT 170, NFS READ 220,
NFS WRITE 110건/s로 정하고 24초 ABBA를 실행했다. 실제 논리 시도율의
최대 차이는 작업군별 0.15–0.80%로, 사전 2% 기준을 충족했다.

| 높은 발행률 | 성공 건/s A→B | 성공 p99 ms A→B |
|---|---:|---:|
| Block WRITE+FLUSH | 279.31→277.54 | 4.79→9.03 |
| NFS READ | 219.58→218.58 | 8.91→10.74 |
| NFS WRITE+fsync | 109.94→109.83 | 9.66→14.44 |
| S3 PUT | 169.83→169.42 | 11.01→17.89 |

네 작업군 모두 두 B 셀의 p99가 두 A 셀보다 높았다. 시작한 요청은
모두 성공했고, 게스트 IOPS는 4,211→4,198, 성공 논리 바이트당 기록량은
1.307→1.306이었다. Store 루트 수는 A 3,714·3,710, B 3,691·3,696이었다.
장치 내구 슬롯 점유는 A 약 41–44%, B 48–51%였다. B에서 S3와 NFS의
장치 flush 대기와 서비스 시간이 늘었다. 이 변화에는 작업 순서와 파일
시스템 경합이 포함되므로, 루트 게시 횟수만으로 지연 차이를 설명하지 않는다.

24초 셀당 Block과 Background의 체크포인트 flush 서비스 합계는
약 68.0→70.2 ms였다. 더 큰 차이는 Block 내구 쓰기 서비스
5.30→6.23초, S3 flush 2.42→2.77초, NFS flush 1.62→1.84초에
있었다. 따라서 백그라운드 flush 자체의 서비스 증가만으로 전체 꼬리
지연을 설명하기 어렵다. 추가 진단은 Block 잠금을 놓은 뒤 실제 Pool
장치의 내구 슬롯·대기자가 비어 있는지 관측하는 방식이다. 이 관측은
writer 획득이나 이후 flush의 장치 사용권을 보장하지 않는다. 대기
시점에서 얻는 정보만으로 스케줄 순서를 바꾸지 않는다.

같은 한도에서 완료 직후 다음 요청을 보내는 별도 24초 ABBA에서는
실제 발행률이 조건에 따라 달라졌다. Block은 383.38→378.32건/s와
p99 14.59→14.56 ms였다. S3 PUT은 226.06→222.95건/s, NFS READ는
196.97→190.87건/s, NFS WRITE는 190.07→184.31건/s였다. 이 셀에서
반복 가능한 처리량·지연 개선을 확인하지 못했다. 별도의 짧은 진단에서
B는 백그라운드 체크포인트 9회, writer 사용 중 거절 49회와 전경
폴백 4회를 기록했다. 이 진단은 무추적 처리량에 포함하지 않았다.

두 ABBA 모두 강제 종료 후 최신 Block 섹터와 NFS·S3 표식을 검증하고
drain했다. 낮은 고정 요청률에서 관측한 지연 개선은 높은 요청률에
일반화하지 않는다. 백그라운드 옵션은 기본 비활성 상태다.
[높은 고정률·포화 ABBA와 복구 기록](../../dev/verification/2026-11-21-linux-block-detached-high-and-closed-abba.json)

높은 고정률의 회귀를 분리하기 위해 두 조건 모두 백그라운드 게시를
켜고 동일한 경로의 실행 클래스만 `Background`와 `Block`으로 바꾼
별도 ABBA를 실행했다. 두 설정의 차이는 장치 큐 순서뿐 아니라 Store
writer의 클래스와 장치의 백그라운드 깊이 검사에도 영향을 준다. 별도
진단에서 `Block` 클래스의 백그라운드 체크포인트는 실제 7회 성공했고,
Background로 집계된 flush는 0회였다.

성능 비교의 실제 논리 시도율 편차는 Block 2.97%, NFS READ 2.97%,
S3 PUT 2.08%로 사전 조건 2%를 넘었다. Block p99는 `Background`
두 셀에서 8.40·13.59 ms, `Block` 두 셀에서 10.30·11.42 ms였다.
네 셀은 승인 데이터 검증과 drain을 통과했다. 이 비교는 높은 고정률
회귀가 어느 큐 순서에서 발생했는지 확정하지 못해 민감도 자료로
보존했고, 실행 클래스는 변경하지 않았다.
[실행 클래스 진단과 복구 기록](../../dev/verification/2026-11-21-linux-block-detached-io-class-abba.json)

## 68. 같은 혼합 비율의 장치 용량 모델

이전 30초 혼합 기준에서 한 내구 슬롯의 사용률은 약 91%였고, 서비스
시간은 Block 52.7%, S3 24.4%, NFS 18.7%, Control 4.1%였다.
고정된 성공 작업 비율에서 장치 서비스 비용이 같다면 내구 슬롯 한
개의 처리율 상한은 기준의 `1 / 0.91 ≈ 1.10`배다. 블록 쪽 서비스를
전부 없애도 `1 / (0.91 × (1 - 0.527)) ≈ 2.32`배다. 같은 장치로
10배를 내려면 성공 작업당 내구 서비스 수요를 관측 기준의 약 11%
이하로 내려야 한다. 서비스 시간은 게스트 파일시스템과 스케줄링을
포함하며 물리 디스크의 독립 속도와 구분한다.

동등한 서비스 용량의 독립 장치로 Block, S3+Control, NFS를 분리해도,
해당 클래스의 비용을 그대로 두면 가장 먼저 Block 장치가 약 2.09배에서
찬다. 10배 수요를 그대로 분배하는 모델의 최소 슬롯 수는 Block 5개,
S3+Control 3개, NFS 2개다. 이상적인 고른 분배의 필요조건으로, 이 수의
장치가 제품에서 10배를 보장한다는 의미는 아니다. 기존 혼합 입력만
약 2,121 MiB/s가 필요하며, 당시 동일 게스트 경로의 TCP 업로드는
약 520 MiB/s였다.

현재 호스트에는 물리 내부 디스크가 한 개다. 논리 Pool이나 파티션을
분리하면 writer는 나눌 수 있지만 같은 backing device의 내구 슬롯을
공유한다. 같은 Group의 멤버를 늘리는 경우 기존 게시가 멤버들을
순서대로 안정화한다. 별도 물리 장치 실험에서는 독립적인 S3 객체
데이터셋의 Pool과 저널을 함께 옮긴다. NFS와 S3가 공유하는 Files
데이터셋은 같은 권위를 유지해야 하며, 독립 S3 owner로 나누는 기존
배치의 측정 범위에 들어가지 않는다.
[혼합 기준의 서비스 배분 및 TCP 관측](../../dev/verification/2026-11-20-mixed-capacity.md) ·
[장치 큐의 backing 식별](../../crates/volume/src/device/queue.rs)

## 69. Block 체크포인트 시작 전 장치 상태 관측

동일 Linux Pool에서 백그라운드 체크포인트를 켜고 낮은 부하와 높은
부하를 24초씩 ABBA로 실행했다. 실제 논리 시도율의 셀 간 최대 편차는
수준별 0.454%, 0.222%였다. `GAMJA_IO_JOINT_COW_PROBE=1`의 표본은
Block 인덱스 잠금을 놓은 뒤, Store writer를 시도하기 전에 잡는다.
Pool 멤버의 DeviceQueue를 읽으며 같은 backing domain을 공유하는
저널도 그 큐에 포함된다. 이 경로와 다른 backing domain인 저널의 큐는
포함하지 않는다. 잠금을 바로 얻지 못하면 관측 불가로 표시한다.

| 관측 부하 | 낮음 | 높음 |
|---|---:|---:|
| 준비한 백그라운드 체크포인트 | 334 | 476 |
| 유휴를 관측하고 게시 | 169 | 179 |
| 진행 중인 내구 작업을 관측하고 게시 | 19 | 36 |
| 대기 중인 내구 작업만 관측하고 게시 | 0 | 2 |
| Group 잠금 관측 불가 | 146 | 257 |
| 실제 백그라운드 게시 성공 | 188 | 217 |
| 유휴 조건을 대입했을 때 남는 성공 비율 | 89.9% | 82.5% |

Group 잠금 때문에 장치 상태를 읽지 못한 403건은 모두 기존 경로에서
writer를 얻지 못했다. 높은 부하에서 유휴 또는 대기만 관측한 경우도
각각 한 건씩 writer를 얻지 못했다. 잠정 조건을 성공한 게시에 대입하면
낮은 부하의 10.1%와 높은 부하의 17.5%를 미룬다. 높은 부하의 게시
대부분은 이 조건을 통과하며, 낮은 부하에서의 성공도 일부 미룬다.
관측 뒤 큐 상태는 달라질 수 있고, 미뤘을 때의 p99나 전경 폴백은
이 자료로 예측하지 않는다. 이 결과로 백그라운드 정책은 변경하지
않았다.

네 셀에서 최신 승인 Block 섹터와 NFS·S3 표식을 강제 종료 후 읽고
drain했다. `block-pressure.log`은 같은 게스트 측정 창에서 관측 행과
분리 게시의 writer 행을 모으며, 기존 `block-checkpoints.log` 형식을
유지한다. 추적을 켠 서로 다른 부하의 p99 차이는 정책 A/B가 아니다.
[장치 상태 관측 및 복구 기록](../../dev/verification/2026-11-21-linux-block-checkpoint-pressure-shadow-abba.json)

## 70. 같은 장치에서 S3 COW writer 분리

같은 Linux 바이너리와 한 ext4 장치에서 Block·NFS·S3의 COW Store를
공유하는 구성과 S3 객체 버킷을 내장 Pool에 전부 배치하는 구성을
비교했다. 두 구성 모두 Dataset 2의 전체 키 범위를 같은 로컬 shard로
라우팅한다. 분리 구성은 Store 32 MiB와 이미지 16 GiB를 절반씩 나눈다.
양쪽 모두 노드 크레딧 4개, 서버 워커 4개, cgroup 256 MiB, 동일한
Block 파이프라인과 노드 공통 저널 대기 설정을 사용했다. NFS와 S3는
일반 COW이며 서로 다른 데이터셋이다. Block은 순차 4 KiB 쓰기와
FLUSH, S3는 1 MiB 고유 객체 PUT, NFS는 64 KiB READ와 WRITE를
사용했다.

두 요청률에서 24초 ABBA를 각각 실행했다. 높은 부하의 실제 연산별
시도율 편차는 최대 4.64%, 낮은 부하는 최대 46.04%로 두 비교 모두
2% 기준을 통과하지 못했다. 특히 낮은 부하의 마지막 공유 셀은
첫 공유 셀보다 디스크 flush가 적었지만, 게스트의 flush I/O 합계는
2.93초에서 5.00초로 늘었다. 이 차이는 게스트 블록 장치에서 관측했으며
호스트 정체와 제품의 대기를 단독 원인으로 확정할 근거는 부족하다.

COW Store 분리는 큐 카운터에서 확인됐다. 두 요청률의 모든 분리
셀에서 S3 writer 진입은 primary에서 0건이고 S3 Pool의 COW 커밋이
증가했다. 높은 부하에서 primary NFS 평균 writer 대기는 공유 셀
731–877 µs에서 분리 셀 4–12 µs로 줄었다. 낮은 부하의 첫 공유 셀과
두 번째 분리 셀은 네 연산의 실제 시도율이 0.03% 이내였고, 같은
큐 평균은 194→3 µs였다. 해당 두 셀의 성공 요청 p99는 S3 13.96→13.98 ms,
NFS READ 6.68→6.85 ms, NFS 쓰기와 fsync 8.46→8.41 ms,
Block 쓰기와 FLUSH 4.28→4.41 ms였다. 이 두 셀은 사후 관찰이며,
전체 ABBA에서 종단 지연 개선은 확정하지 않았다.

별도 12초 AB 추적에서 네 연산의 실제 시도율이 같았다. S3 PUT은
성공 1,320건 중 1,319건씩 로그에 포함됐다. 요청별 Store writer
대기 p99는 1.542 ms에서 1 µs 미만으로 줄었다. 장치 큐 p99는
2.386→1.874 ms, 서버가 기록한 전체 PUT p99는 13.185→12.492 ms였다.
writer 대기 감소가 평균 저장 실행 시간에 그대로 반영되지는 않았다
(3.543→3.540 ms).

측정한 무추적 8개 셀에서 프로세스 RSS는 idle 최대 18.10 MB,
부하 최대 29.01 MB였다. Linux cgroup에는 캐시와 커널 메모리도
포함되며 부하 중 `memory.current` 표본은 최대 271.65 MB였다.
공유 장치의 IOPS와 ACK 바이트당 게스트 쓰기 바이트는 측정 기록에
셀별로 남겼다. 종료 상태 137 이후 승인된 Block·NFS·S3 표식의
정확한 읽기와 drain을 8개 셀에서 확인했다.

[혼합 부하 반복 측정과 복구 기록](../../dev/verification/2026-11-21-linux-embedded-cow-s3-mixed-placement.json)

## 71. 내장 S3 Pool의 수신 버퍼 예약

동일한 ext4 게스트 장치, 프로세스, 내장 COW 배치에서 1 MiB PUT의
수신 버퍼 경로를 비교했다. 두 이미지 모두 S3 버킷 전체를 shard 1에
두고, Store 메모리는 16+16 MiB, Pool 이미지는 8+8 GiB, 노드 크레딧은
4개로 맞췄다. A만 별도 빌드에서 `SmallObjects::prepare_put`을 끄고
기존 primary 예약과 별도 RAW 청크 복사 경로를 사용했다. B는 실제 owner에
예약하고 RAW 청크에서 해당 버퍼를 재사용하는 제품 경로를 실행했다.
B에는 예약 이동, RAW 복사 제거, 게시 시 재라우팅 제거가 함께 들어간다.

서명한 1 MiB 요청 두 개를 4 KiB만 전송한 상태에서, primary 예약은
A에서 2,101,416 B, B에서 4,264 B 늘었다. 차이는 정확히 2 MiB다.
둘 다 연결을 끊은 뒤 미완성 객체가 없고 크레딧이 반환됐다. 내장
Store의 수명 피크는 이 진단에서 갱신되지 않았으며, 개별 성공 요청의
버퍼 재사용률은 직접 계측하지 않았다. 무추적 B에서 내장 Store의
수명 피크는 11,651,164 B로 16 MiB까지 5,126,052 B가 남았다. 같은
Store에서 1 MiB 일반 예약이 용량 때문에 거절된 경우를 배제할 수
있다. 할당기와 별도 입장 허가까지 이 수치로 검증하지는 않는다.

12초 ABBA에서 네 연산의 실제 시도율 편차는 최대 0.084%였다.
다음 수치는 각 arm의 두 셀을 사용했다. p99는 성공 요청을 합쳐
계산했고, RSS와 cgroup은 표본 최대값이다.

| 측정 | A | B |
|---|---:|---:|
| S3 PUT 성공/s | 110.00 | 110.00 |
| S3 PUT p99 | 13.54 ms | 13.71 ms |
| Block WRITE+FLUSH p99 | 3.91 ms | 4.41 ms |
| NFS READ p99 | 6.30 ms | 6.50 ms |
| NFS WRITE+fsync p99 | 8.28 ms | 8.09 ms |
| 프로세스 idle RSS | 18.03 MB | 18.14 MB |
| 프로세스 부하 RSS | 26.37 MB | 25.46 MB |
| 서버 cgroup 부하 메모리 | 268.44 MB | 268.51 MB |
| 게스트 장치 IOPS 평균 | 2,949 | 2,951 |
| 게스트 쓰기 바이트/승인 쓰기 바이트 | 1.312 | 1.301 |
| 게스트 CPU 코어초/초 | 0.747 | 0.745 |

성공 처리량은 설정한 입력률에 제한됐다. 이 셀에서 처리 용량 최대치나
속도 향상은 입증되지 않았다. Block 회귀는 FLUSH보다 WRITE RPC의
p99에서 두드러졌다. Block 내구 쓰기 2회/ACK의 장치 평균 대기는
65.9→77.5 µs, 실제 평균 장치 실행은 350.3→375.1 µs였다. 같은
장치의 경합과 함께 관측됐으며, 이 집계만으로 애플리케이션 변경과
p99 회귀 사이의 인과관계를 확정하지 않았다. 별도 12초 추적 AB도
실제 시도율 편차 0.056%로 일치했으나 Block 전체 p99는 5.31→4.53 ms,
WRITE의 장치 큐 p99는 2.595→1.760 ms로 반대 방향이었다. 이
진단에서는 양쪽 모두 WRITE 2,398건을 로그에서 확인했다. 다음
원인 분석에는 반복 가능한 무추적 회귀와 장치 큐 대기의 요청별 연결이
필요하다.

부하와 계측을 끝낸 시점부터 추가 쓰기와 drain 없이 SIGKILL했다. 네
셀에서 성공한 S3 PUT 5,280건의 본문과 ETag 전부, Block 최신 8,192
섹터, NFS 최신 512블록을 같은 Pool을 다시 열어 검증했다. 기존 VM을
멈추고 시험 이미지와 임시 클라이언트 VM, 볼륨, 실행 자료를 정리했다.
[혼합 ABBA 및 데이터 복구 기록](../../dev/verification/2026-11-21-linux-s3-owner-budget-abba.json)

## 72. 독립 NFS owner 앞의 전역 재전송 락

제품 NFS 리스너에서 TCP 두 개와 독립 모의 Files owner 두 개를
연결했다. 첫 owner의 64 KiB `FILE_SYNC`를 backend에서 정지시킨
동안 다른 owner의 완전히 수신된 요청도 대기했다. 캐시된 재전송은
첫 owner 해제보다 153.224 ms 앞서 수신됐으며, 이후 상태 락과
backend 재실행 없이 저장된 동일 응답을 반환했다. 별도 단계의 새
쓰기 역시 해제 152.981 ms 전에 수신됐고, 해제 159.542 µs 뒤에
재전송 실행권을 얻었다. 모의 backend를 정지시킨 실험이므로 물리
장치의 p99나 분산 내구성은 이 수치로 판정하지 않는다.

전역 재전송 락을 쥐는 평균 시간이 H라면 일반 단건의 해당 실행
경로는 한 리스너에서 최대 `1/H` 요청/초다. 여기에 owner RTT를
넣으면 다른 owner까지 같은 경로의 대기를 공유한다. 먼저 일반·페어·
배치가 같은 `(peer, digest)`의 실행 및 응답을 한 번만 승인하는
권위를 공유하도록 한다. 정확한 `PUTFH + FILE_SYNC`를 분리할 때는
수행 중인 쓰기와 충돌하는 open, inode, 바이트 범위 상태의 수명을
보호해야 한다. 현재 쓰기 pin은 클라이언트 만료만 막는다. 기존
실행권을 푸는 조건은 별도 owner 진행, 동일 재전송 응답과 중복 게시
방지, `CLOSE`·`LOCK` 충돌, drain에서 상태와 응답을 함께 확정하는
테스트로 검증한다. 전역 락 바깥에서 독립 owner가 진행할 수 있을 때
기존 inode 홈 조회와 단일 owner RPC의 비용을 평가할 수 있다.
[독립 owner 재현과 요청 시각 검증](../../dev/verification/2026-11-21-darwin-nfs-replay-cross-owner.json)

## 73. NFS 완료 응답과 단건 WRITE 실행권 분리

완료 재전송의 자료구조와 한도를 유지하고, 응답 조회를 새 실행권에서
분리했다. 연결은 충분히 검증된 이전 응답이 있으면 저널 입장 대기와
새 상태 검사 전에 돌려준다. 일반·페어·배치는 같은 캐시에 기록하고
기존처럼 배타 실행한다. 독립 실행이 지원되는 단건 쓰기는 확인된 open,
기존 WRITE 권한, 한 inode의 직렬화를 확보한 후에만 공유 실행권을
쓴다. 처리 중인 동일 RPC는 해당 inode가 풀린 뒤 캐시를 확인한다.
기존 WRITE 클라이언트 pin 네 개는 개별 수명으로 관리한다.
공유 실행권을 놓기 전에 내구 쓰기 결과를 캐시에 보존한다.
멈춤과 동결은 기존 admission이 모두 빠진 뒤 상태와 캐시를 저장한다.

같은 제품 리스너와 독립 Files owner 두 개를 연결한 실험에서, 첫
owner를 최소 170 ms 정지시켰다. 직렬 대조군은 완료 캐시 우회와
단건 독립 실행만 비활성화했다. 완전한 RPC 수신부터 응답 송신까지
측정한 두 경로와 중복 경합은 다음과 같다.

| 두 번째 요청 | 직렬 | 독립 |
|---|---:|---:|
| 완료된 재전송 | 175.592 ms | 0.817 ms |
| 다른 owner의 WRITE+GETATTR | 174.237 ms | 0.672 ms |
| 실행 중인 동일 WRITE | 169.979 ms | 172.047 ms |

독립 실행에서 앞의 두 요청은 첫 owner를 해제하기 전에 응답했다.
마지막 요청은 해제 뒤 바이트가 같은 응답을 받았고, backend에 한 번만
게시됐다. 네 개의 요청 크레딧과 입장 한도를 양쪽에서 사용했다. 이
실험은 모의 Files owner의 락 직렬화를 측정한다. 원격 owner의 네트워크
비용과 공유 디스크의 처리량 최대값은 별도의 검증 범위다. 같은 inode에
대한 직렬화와 일반 상태 변경의 배타 실행은 유지한다.
[독립 WRITE와 정확한 재전송 전후 재현](../../dev/verification/2026-11-21-darwin-nfs-independent-write-ab.json)

실제 Linux `nconnect=2` 혼합 부하는 같은 4개 노드 크레딧, 32 MiB
Store 합계, 256 MiB cgroup과 같은 ext4 게스트 장치에서 12초씩
ABBA로 실행했다. 네 셀 모두 같은 마운트에서 TCP 두 개가 연결됐고,
실제 시도율 편차는 가장 큰 연산에서도 0.042%였다.

| 무추적 혼합 부하 | 직렬 | 독립 |
|---|---:|---:|
| NFS WRITE+fsync 성공/s | 80.00 | 80.00 |
| NFS WRITE+fsync p99 | 8.32 ms | 8.49 ms |
| NFS READ p99 | 5.98 ms | 5.80 ms |
| Block WRITE+FLUSH p99 | 4.17 ms | 4.52 ms |
| S3 PUT p99 | 13.44 ms | 13.69 ms |
| 프로세스 idle RSS | 18.40 MB | 18.33 MB |
| 프로세스 부하 RSS | 25.28 MB | 25.25 MB |
| 서버 cgroup 부하 메모리 | 268.55 MB | 268.86 MB |
| 게스트 장치 IOPS | 2,953 | 2,953 |
| 게스트 쓰기 바이트/승인 쓰기 바이트 | 1.312 | 1.312 |

같은 실제 요청률의 별도 추적에서 NFS WRITE 상태 락 보유 p99는
5.826 ms→9 µs였다. NFS READ의 상태 락 대기 p99는 2.669 ms→1 µs
미만이었고, 서버에서 기록한 READ 총 p99는 3.000→0.476 ms였다.
WRITE의 장치 큐 대기 p99는 3.491→3.551 ms였다. 이 고정률 실험은
락 보유 비용이 제거됐음을 확인했으며 같은 디스크에서의 최대 성공
처리량은 확인하지 않았다. 추적과 무추적 두 비교에서 NFS 쓰기
종단 p99의 방향도 같지 않았다.

무추적 네 셀은 SIGKILL 뒤 성공한 S3 PUT 5,280건의 본문·ETag,
최신 Block 8,191섹터와 NFS 512블록을 재검증했다. 요청 실패와
계측 구간의 NFS 전송 재시도는 없었다. 테스트 컨테이너, 볼륨,
이미지, 임시 VM과 실행 자료를 정리했다.
[Linux 혼합 부하와 재시작 검증](../../dev/verification/2026-11-21-linux-nfs-independent-write-mixed-abba.json)

## 74. NFS 루트 Files의 별도 Pool 배치

`[nfs.pool]`은 NFS 루트 데이터와 프로토콜 상태를 별도 Pool에 둔다.
같은 데이터셋에 연결한 S3 버킷은 그 Files 인스턴스를 공유한다.
인증·카탈로그와 별도로 관리되는 공유 폴더는 기존 주 Pool에 있다.
Node 크레딧과 동일 backing domain의 장치 큐를 공유하며, Cache와
Store 예산은 기존 합계에서 분할한다. NFS 리스너를 멈춘 뒤에는 두
Pool을 모두 drain한다. 계획 재시작에서 NFS 복구 상태 또한 선택된
Files Pool에서 읽는다.

등록 단계에서 주 Pool에 대상 Pool ID와 데이터셋을 먼저 기록하고,
Files Pool에 역방향을 기록한다. 중간에 종료되면 기존 주 Pool에서
같은 대상·데이터셋으로만 등록을 마칠 수 있다. 배치 설정을 생략하거나
다른 Pool로 바꾸면 시작을 거부한다. 빈 루트의 최초 배치를 지원하며
기존 Files 또는 객체 데이터의 자동 이전은 거부한다. 유지보수 CLI는
오프라인 복구를 적용하기 전에 영속 배치를 검사한다. Files 저널의 초기
프로비저닝이 커밋 전에 중단된 경우에는 기존 준비 디렉터리를 보존하고
새 인스턴스 식별자와 바인딩, 초기 커서를 함께 커밋해 재시도한다.

계획 재시작 실험은 NFS 핸들과 락, S3에서 보이는 공유 파일, NFS에서
보이는 S3 저장 데이터를 보존했다. 별도 Pool의 저널 프로비저닝이
지정한 Files Pool을 선택하는 것도 검증했다. 온라인 Files 저널의
기존 메모리·활성화 조건은 동일하며, 혼합 성능 실험은 COW 경로였다.

Files 배치를 분리한 Linux 비교에서는 두 Store가 같은 ext4 게스트
장치와 장치 큐를 사용했다. A는 공유 Store 32 MiB, B는 주 Store
16 MiB와 Files Store 16 MiB였다. cgroup 256 MiB, 노드 크레딧
4개, NFS TCP 두 연결을 유지했다.

| 측정 | A 공유 Store | B 별도 Files Store |
|---|---:|---:|
| 높은 부하 12초 ABBA의 NFS writer 평균 대기 범위 | 385–3,317 µs | 0–6.1 µs |
| 낮은 부하 12초 ABBA의 NFS writer 평균 대기 범위 | 259–285 µs | 1.6–17.6 µs |
| 낮은 부하 추적 AB의 WRITE 커밋 큐 p99 | 4.120 ms | 1 µs |
| 같은 추적의 WRITE 장치 큐 p99 | 2.772 ms | 5.198 ms |
| 같은 추적의 클라이언트 WRITE+fsync p99 | 9.57 ms | 15.55 ms |

무추적 두 실험에서 연산별 실제 시도율 편차가 각각 최대 30.81%,
3.79%로 2% 기준을 넘었다. 낮은 부하 추적의 최대 편차는 0.21%로
기준을 통과했다. 커밋 큐와 장치 큐를 분리해 보면, Store 자체의 대기를
줄여도 같은 장치의 대기가 남는다. 추적 셀의 p99 상승을 비추적
종단 성능의 인과적 회귀로 결론 내릴 수는 없다. 이 호스트에서 확인한
물리 디스크는 하나다.

무추적 여덟 셀은 SIGKILL 후 S3 승인 PUT 8,485건의 본문·ETag,
최신 Block 15,190섹터와 NFS 1,024블록을 검증했다. 샘플 최대
프로세스 RSS는 idle 18.49 MB, 부하 25.65 MB였고 cgroup 부하
최대치는 270.23 MB였다. 부하 실험용 컨테이너, 볼륨, 이미지와
일회용 클라이언트 VM을 정리했다.
[배치 비교 및 재시작 검증](../../dev/verification/2026-11-21-linux-nfs-files-placement-mixed-abba.json)
