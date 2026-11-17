# HTTP admission·NFS 잠금 개선과 커밋 비용 검증 — 2026-11-16

**S3 동시 32 GET은 10.26배, PUT은 약 3.23배로 개선됐다. 수정 후 30,720회 요청은 모두 성공했다. 전체 쓰기 경로의 10배 목표는 아직 달성하지 못했다.** NFS 단일 TCP의 pooled p99는 회귀했으며 개선으로 주장하지 않는다.

## 변경과 검증

- S3: 총 연결 16·활성 요청 4·storage/read worker 2 유지. 재사용 가능한 연결을 `max_connections - min(max_active_requests, max_connections)`로 제한해 실제 설정에서는12개, 나머지4개는 첫 응답부터 Connection:close로 알려 새 요청의 진입 기회를 보장한다. 기존 idle 연결을 임의로 끊거나 mutation을 재시도하지 않는다.
- Registry: 연결16개 안의 HTTP/1 요청이 기존 request permit4개를 FIFO로 기다린다. 실행권 획득 전 application body를 poll하지 않는다. 기존 하나의 deadline이 대기·body·response를 함께 제한하며, permit은 response EOF가 아닌 transport flush/connection 종료까지 유지한다. graceful drain과 실제 blocking worker lease를 유지한다.
- NFS: 확인된 stateful WRITE batch의 backend I/O 동안 state 잠금만 해제한다. 최대4개 client를 고정32바이트 배열로 pin해 expiry/close로부터 보호하며 replay 잠금과 응답 전 commit·중복 실행 방지를 유지한다. 새 worker·queue·한도는 없다. 다른 TCP의 독립 READ 진행을 실TCP 회귀검사로 확인했지만 단일 TCP WRITE·mutating RPC 직렬성은 남는다.
- volume: writer admission·group mutex·tree overlay·data/root/witness 단계·총 commit과 write/flush 횟수를 고정5504바이트 카운터로 계측한다. 요청별 heap/trace 배열은 없다. 저장 포맷·동기화 순서·기존4barrier/7fault event는 유지한다.
- 관리 CLI: `native control <socket> commit-metrics [phase]`. 모든 단계 summary와 선택한 한 단계의64bin histogram만 반환해 기존8192바이트 응답 한도를 유지한다. max u64 회귀검사를 통과했다.

## 처리량·오류·p99

처리량은 실패를 제외한 실제 성공 payload MiB/s다. 각 행은1MiB 요청1024회×2회이며, 순서는4→16→32와32→16→4다. p99는 두 회차 전체 시도의 nearest-rank로 실패도 포함한다. Registry PUT1회는 POST+finalPUT의 전체 업로드다.

|프로토콜/작업|동시|성공 MiB/s 전→후|배율|성공/2048 전→후|p99 ms 전→후|
|---|---:|---:|---:|---:|---:|
|nfs write_durable|4|95.52 → 93.49|0.98×|2048 → 2048|55.32 → 62.09|
|nfs write_durable|16|95.40 → 96.93|1.02×|2048 → 2048|244.67 → 266.40|
|nfs write_durable|32|92.64 → 103.75|1.12×|2048 → 2048|397.68 → 443.21|
|s3 put|4|101.71 → 107.81|1.06×|2048 → 2048|104.37 → 72.08|
|s3 put|16|90.62 → 114.92|1.27×|2048 → 2048|260.31 → 217.67|
|s3 put|32|33.20 → 107.19|3.23×|2016 → 2048|30068.32 → 1089.26|
|s3 get|4|337.38 → 365.94|1.08×|2048 → 2048|17.98 → 24.36|
|s3 get|16|327.81 → 338.31|1.03×|2048 → 2048|110.40 → 94.13|
|s3 get|32|33.59 → 344.69|10.26×|2018 → 2048|30030.44 → 166.05|
|registry put|4|61.96 → 61.46|0.99×|2048 → 2048|121.44 → 151.00|
|registry put|16|39.01 → 66.63|1.71×|218 → 2048|532.66 → 424.31|
|registry put|32|26.47 → 65.62|2.48×|152 → 2048|572.69 → 826.70|
|registry get|4|336.16 → 341.83|1.02×|2048 → 2048|22.88 → 13.94|
|registry get|16|325.33 → 331.75|1.02×|1563 → 2048|131.77 → 105.55|
|registry get|32|322.77 → 344.78|1.07×|1070 → 2048|161.80 → 142.79|

Registry 동시32 PUT p99는 약573→827ms로 늘었다. 기존의 대량 거절과 새 전량 성공은 서로 다른 완료 작업량을 가지므로 이를 숨기거나 지연 개선으로 주장하지 않는다. S3 동시32 PUT도 약1.09초의 tail이 남는다. NFS 단일TCP p99는 C4 약55→62ms, C16 약245→266ms, C32 약398→443ms로 회귀했으며 원인을 코드와 호스트로 완전히 분리한 결과는 아니다.

## 메모리와 I/O

메모리는MiB. 주 프로세스 RSS·앱+proxy cgroup current·서버 VM 전체는 서로 겹치므로 합산하지 않는다. 서버 VM 전체는kernel/cache/TCP·Docker·테스트OIDC·observer를 포함하며, client는 별도VM이다. 표의 서로 다른 열 peak는 다른 시점일 수 있다.

|단계|주 프로세스 peak RSS|proxy peak RSS|앱+proxy 동시 current peak|서버 VM cache 포함 peak|
|---|---:|---:|---:|---:|
|before|27.91|67.99|368.81|1493.21|
|after|28.21|61.68|348.56|1459.18|

|단계/idle60초|주 RSS 중앙값/최대|서버 VM 중앙값|가용량 기반 압박 추정 중앙값|
|---|---:|---:|---:|
|before/idle-before|17.25/17.27|1060.98|424.75|
|before/idle-after-nfs|20.01/20.05|1295.82|416.10|
|before/idle-after-tls|26.46/26.46|1425.91|440.64|
|after/idle-before|17.52/17.53|1053.73|416.93|
|after/idle-after-nfs|20.29/20.29|1283.88|411.48|
|after/idle-after-tls|26.39/26.39|1423.12|437.39|

주 프로세스 idle30MB 목표는30,000,000bytes 기준으로 통과했다. 서버 전체가30MB라는 뜻이 아니다. OS cache는회수 가능하며 `MemTotal-MemAvailable`는 압박 추정치다. 시험 pool·준비·로그 cache도 VM 전체에 남기고 임의로 빼지 않았다.

CSV/JSON의 IOPS는Linux 서버의Docker data device `vdb`에서 `/proc/diskstats`를 읽은 값이다. 실제Mac NVMe IOPS와 구별한다. API IOPS를 디스크 IOPS로 대체하지 않았다. 각 API 창의 disk delta·CPU·PSI와 각 harness 전체의 commit/write-wrapper 비용을 별도로 보존했다.

## 커밋 비용

다음은C4 NFS 두 회차의 각1GiB harness를 평균한 값이다. namespace 준비·manifest/close·배경 작업이 포함될 수 있다. transaction commit은 overlay와 device commit을 포함하며, device commit은 pending/data/root/witness를 포함한다. 중첩 행을 더하지 않는다.

|단계|전 총 ms/1GiB|후 총 ms/1GiB|
|---|---:|---:|
|writer_admission|0.413|0.413|
|group_mutex_wait|0.087|0.080|
|overlay_apply|1101.523|1106.992|
|pending_write|2.729|2.501|
|payload_flush|2556.768|2770.315|
|root_publish|341.615|329.833|
|witness_a|340.074|333.235|
|witness_b|333.792|321.559|
|device_commit|3618.242|3800.408|
|transaction_commit|4725.100|4912.425|

예비 기준 실험:1GiB/1024회에commit4103회·sync16412회·Group write-wrapper102474회·요청 write bytes1,631,883,264(약1.52배)를 기록했다. 경과11.15초 중 transaction commit 누적5.15초, 그 안의data flush2.89초였다. 이는 대기와 준비를 포함한 경로 비용이지 독립 CPU시간 합계가 아니다. commit 밖의codec·payload append·RPC 경로도 크므로 flush 감소만으로10배를 예상하지 않는다.

후속10배 쓰기 목표는 상태/재생 순서를 보장한 준비·publish 분리, append-only durable commit log와 bounded checkpoint 병합 등 전체 직렬 경로를 다뤄야 한다. WAL/포맷 변경은 이번에 구현하지 않았다. WAL scratch/복구/GC와 메모리 예산을 별도로 검증해야 하며 fsync 생략이나 조기ACK로 성능을 만들지 않는다.

## 동일 조건·호스트 한계

- before는 원래 동작에 동일 volume 계측과CLI만 추가한 이미지, after는 수정+동일계측 이미지다. 동일 runtime base·Rust1.99.1 release·glibc allocator 설정을 사용했다. 이미지와 source hash를 JSON/원본에 남겼다.
- server4CPU/6GiB/200GiB, client별도4CPU/6GiB/20GiB VZ VM. app256MiB/PIDs64,proxy128MiB/PIDs128,testOIDC48MiB/PIDs16,native32MiB/cache2MiB,64KiB×2 buffers,모든기존 요청/worker/batch 한도 유지.
- 두 pool은동일 seed의 할당영역SHA256 `598c643a2b1930c260add7a4c4a1ce379ba87d212e555aea83adc78eb17208f7`에서 복제했고 각run전server VM을재시작했다.
- NFSv4.0·nconnect1·wsize/rsize65536·client O_DIRECT·hard/timeo100/retrans2·lookupcache none/actimeo0·strided; server backend는buffered positional I/O다.128MiB corpus,seed20261115를유지했다.
- S3/Registry 검증CA·localhost Host/SNI를 유지하고DNS만서버사설IP로라우팅했다.128MiB corpus/64object hotset/unique PUT를동일하게사용했다. mutation 자동재시도0.
- 10Hz proc/cgroup/PID-start identity·bootID·clock read bracket/보정값을보존했다. 직접 sample한값은순간상한보장이아니며 per-service peak를더하지않았다. 고정 counter의 실제 CPU오버헤드를독립측정한것은아니지만before/after에동일계측을적용했다.
- 이 task의build/test는부하중중단했다. 같은Mac에서별도Owlet compiler활동이관측되어host-iostat·50ms heartbeat·compiler log·guest PSI/CPU/I/O를함께보존했다. 다른프로젝트를중지하지않았다. 호스트는전용물리시험기가아니므로작은차이·NFS p99회귀의원인을완전히분리했다고주장하지않는다.
- closed-loop·두회차·작은working set의로컬VM검증이다. 장기간·TiB규모·물리NVMe하드웨어의10배성능보장은아니다.

## 기능·내구성·정리

- volume111·NFS77·S3/Registry82·app80개 테스트통과,해당 strictClippy통과. app의기존subprocess worker1개는ignored로두고그worker를호출하는crash검사2개가통과했다.
- before정상drain/reopen에서NFS128MiB와S3제출payload64슬롯·Registry성공표본12개를검증했다. before에서는과거timeout PUT가현재슬롯에관측될수있어latest-ack보존으로단정하지않았다.
- after는원래S3마지막성공64슬롯64MiB가모두예상payload와일치하고불명확한덮어쓰기0이었다. 충돌없는새1MiB키·Registry성공표본12개도확인했다.
- after에서drain없이Colima `stop --force`로guest를강제종료하고새bootID를확인했다. 재시작후S3동일snapshot·새proof키·Registry표본을재검증하고,NFS128MiB전체SHA256이부하후값과일치함을확인했다. 물리장치전원차단/거짓flush/다중페이지손상을qualify한것은아니다.
- 마지막정상drain(exit0)후시험컨테이너·볼륨·네트워크·mount·observer·임시clientVM·fixture credential·private target을정리한다. 후보이미지`gamja:throughput-after`와기존기준이미지는보존한다. 기존shared Cargo cache는지우지않으며BuildKit은이번생성한정확ID중unshared/reclaimable만대상으로한다. 정리결과는별도cleanup.json에보존한다.

before server 계측: 5565 samples, 10.000Hz, observer한코어 3.17%, acquisition p99 6.124ms,누락0.

after server 계측: 5005 samples, 10.000Hz, observer한코어 2.65%, acquisition p99 6.193ms,누락0.

정리 완료: 시험 컨테이너·볼륨·네트워크·mount·부하/계측 프로세스 잔여0. 임시client VM·fixture 인증자료·private target과이번소유BuildKit cache를제거했다. 서버VM은중지했고기존이미지와수정이미지,다른profile과기존shared cache를보존했다. 정리증거: `2026-11-16-throughput-cleanup.json`.
