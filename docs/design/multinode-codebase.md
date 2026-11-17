# 멀티노드 코드베이스와 구현 순서

상태: **M1 로컬 owner/read 계약 구현, 나머지 분산 경계 미구현**. [배치·정합성·비용 설계](multinode-architecture.md)가 기준이며 [M1 실제 범위](m1-local-owner.md)를 구분한다. 아래의 나머지 폴더는 구현 시 만드는 위치이고 빈 crate·daemon·설정 스켈레톤은 추가하지 않는다. `offset` 명명 검토와 실제 실행 파일/환경변수 이름 변경도 분리한다.

[내부 구조 검토](internal-architecture-review.md)는 `1876022`의 실제 호출·수명·의존성을 추적한 후속 설계다. 로컬 routing/반환 예산부터 정리하고 capability 전체의 owner 경계·protocol use case·NFS state·결정적 apply를 이식하는 순서와 완료 조건을 추가한다. 아래 목표 wire/schema를 현재 M1의 빌린 ReadRequest/ReadBody와 혼동하지 않는다.

## 1. 의존성과 프로세스

```text
model ← contracts
          ↑     ↑
       storage transport
          ↑       ↑
        node ← adapters(composition in apps)
       ↗  ↑  ↖
 cluster  pool  replication
    ↓      ↓
 replication  metadata / filesystem / kv / volume
```

`replication`은 합의 상태·순서·membership을 맡고 `pool`의 디바이스·주소를 직접 다루지 않는다. storage driver/peer transport 계약을 받는다. `transport`는 `ShardService`/peer 계약을 호출하며 `node`나 `pool` 구현을 import하지 않는다. `apps`가 실제 adapter를 연결한다. `pool/volume`은 S3·NFS·네트워크·클러스터 맵을 알지 않는다.

실행 role은 `embedded`, `gateway`, `storage`, `control`이다. 하나의 실행 파일에서 필요한 role을 조립할 수 있고, 같은 노드에서 co-locate하면 local adapter를 쓴다. physical device owner는 storage role 하나다. gateway만 실행하는 프로세스는 원격 device path·DB handle·Snapshot을 받지 않는다. 하나의 process에 role을 합쳤다고 memory budget을 role 수만큼 복제하지 않는다.

## 2. 기존 코드 재사용과 필요한 변경

| 현재 경로 | 재사용할 것 | 필요한 변경 |
| --- | --- | --- |
| `crates/model/src/lib.rs`, `object.rs`, `publication.rs` | 오류·조건·결정·receipt 의미 | cluster/authority/incarnation/term-qualified ID·RoutedReceipt, RequestId와 request/content binding |
| `crates/contracts/src/lib.rs`, `state.rs`, `frames.rs` | streaming·bounded state·idempotency·verified-frame 계약 | coarse ShardService, ReadRequest/ReplyStream, bounded mutation/FS plan, outcome query; raw transaction 노출 금지 |
| `crates/storage/src/upload`, `decision`, `recovery` | prepare→durable decision→통지/outbox, Unknown 처리 | cross-authority fallback으로 유지; same-authority는 owner 내부 결합 명령으로 과도한 RPC/commit 제거 |
| `crates/metadata/src/namespace`, `native`, `publication` | 조건부 Namespace·ledger·원자적 native 참가 | latest row+metadata fused describe; leader-chosen ID의 결정적 apply, authority scope |
| `crates/filesystem/src/data`, `directory`, `lifecycle` | sparse/base/delta·truncate·rename·orphan 의미 | 명령 입력/결과를 분리하고 native proof는 로컬에 유지; deterministic ID/time·replay 경계 |
| `crates/objects/src` | S3 객체와 shared filesystem의 의미 변환 | authority-aware plan으로 inode 왕복을 서버 내부로 이동; frontend가 세부 inode RPC를 반복하지 않게 변경 |
| `crates/pool/src/owner`, `protocol`, `blob`, `roots`, `gc` | 로컬 owner·압축/dedup·공유 Manifest·정확한 roots/GC | logical authority isolation, replicated IDs 입력, journal/snapshot/backfill roots·per-authority apply index |
| `crates/volume/src/device`, `transaction`, `budget`, `tree` | checked COW·네 장벽·generation·예산·drain | R0 그대로 재사용. R1에서 versioned journal/Pack·exact delta·checkpoint·read epoch 추가 |
| `crates/streaming/src` | 소유 payload·2-slot credit·drop/cancel 수명 | 동일 bytes의 replica fan-out과 frame credit/durable ACK 분리; lag peer의 bounded disk replay |
| `crates/transport/src/{client,server,wire}` | codec·오류·크기/동시성 검증·stream tests | 새 coarse/peer protocol, persistent multiplexing·mTLS·credit·epoch. 현재HTTP1/Bearer와TLS proxy 전제는 클러스터 wire로 그대로 쓰지 않음 |
| `crates/s3/src/object/{read,write,copy}`, `multipart` | SigV4/조건/range/ETag/multipart wire 의미 | GET의 head+stream을 owner read1회로, PUT의 Ready/stream/final를 명시한 coarse 호출로 연결 |
| `crates/registry/src/{upload,blob,manifest}` | owner/TTL/offset/SHA/quota·OCI 의미 | realm owner로 상태와 stored-source 검증/clone/cleanup 이동, gateway 임시 spool 이중복사 방지 |
| `crates/nfs/src/server/{compound,replay,batch}`, state/backend | XDR·검증·batch 조건·state/replay/grace | wire와 authoritative state 실행 분리, 동일 authority compound/batch를 한 owner 요청으로 보냄 |
| `crates/auth/src` | credential·policy·OIDC/STS·default deny | principal 전달과 peer identity 분리; authority-local policy apply와 revocation barrier |
| `apps/gamja/src/daemon/native` | 설정·role 조립·control·health·drain | 역할별 조립을 나누고 node-ready/shard-ready·leader transfer를 구분 |
| `deploy/{container,compose,helm}` | 이미지/템플릿·환경변수·Secret 참조 | 3-node fixtures, role/discovery, device claims, readiness/anti-affinity; 자동포맷·무조건rolling writer 금지 |

현재 `ObjectService`를 그대로 proxy하면 S3 `head_with_meta→stream_object`와 `MetadataPort/BlobPort`가 여러 번 왕복한다. 새 fast path는 public API 하나의 의미를 owner 내부에서 수행한다. 기존 계약은 embedded/reference/fallback에서 유지하고 새 capability는 **출력 전** 선택한다. 원격 실패 뒤 늦게 legacy 경로로 갈아타 동일 mutation을 중복 실행하지 않는다.

## 3. 새 책임 폴더

```text
crates/model/src/cluster/
  identity.rs          # ClusterId, AuthorityId, NodeId, ObjectRef
  epoch.rs             # map epoch / incarnation / term 별도 타입
  receipt.rs           # owner-qualified result, commit/apply reference
crates/contracts/src/shard/
  read.rs              # metadata + condition + range + stream 결과
  execute.rs           # bounded commands, outcome, request digest
  peer.rs              # replication/snapshot transport 계약
crates/cluster/src/
  map/                 # versioned active/desired map, feature compatibility
  placement/           # pure placement, failure domains, compact routing plan
  catalog/             # dataset/realm home, policy revision
  membership/          # join identity, learner readiness, reconfiguration 조율
crates/replication/src/
  group/               # 검증된 consensus engine adapter
  log/                 # durable index/term, contiguous-prefix 계약
  apply/               # ordered apply/outcome, bounded batch
  read/                # read-index fence and snapshot handoff
  recovery/            # crash, install-snapshot, repair
crates/node/src/
  owner/               # authority context, local Pool binding
  read/                # fused read plan / streaming
  execute/             # object / file / registry 명령 dispatch
  replica/             # portable logical command → 로컬 physical apply
  lifecycle/           # readiness, transfer, drain, GC barrier
crates/transport/src/
  shard/{client,server}/
  peer/{client,server}/
  tls/                 # 직접 TLS/mTLS, bounded sessions
  wire/                # framing/version/credit, 데이터 알고리즘 없음
crates/volume/src/
  journal/{record,segment,recovery}/
  delta/{lookup,run,merge}/
  checkpoint/          # base root + applied index + log cut
apps/gamja/src/daemon/roles/
  embedded.rs
  gateway.rs
  storage.rs
  control.rs
```

`cluster`의 control state machine과 data authority는 같은 consensus engine을 사용할 수 있지만 합의 그룹·로그·권한은 별도다. `node`에 codec·COW·protocol wire를 복제하지 않는다. `contracts`에 TCP 주소·파일 경로·DB transaction을 넣지 않는다. 새로운 crate는 실제 구현 단계에서만 workspace에 추가한다.

## 4. 이식 과정에서 반드시 고칠 경계

계약의 논리 입력/출력은 다음 형태로 동결한다. 이는 예정 schema이며 현재 Rust API가 아니다.

```text
Route      = cluster + authority + incarnation + map_epoch + leader_hint
Read       = selector + range_spec + conditions + principal + deadline
ReadReply  = object_metadata + selected_range + ReadEpoch + bounded_frames
Execute    = RequestId + semantic_digest + conditions + typed_command + body_stream
Outcome    = Pending | Committed(result) | Aborted | Unknown
LogEntry   = authority + term/index + RequestId + chosen_logical_ids
             + deterministic_effects + encoded_frame_refs/checksums
```

`range_spec`는 suffix/from/to 같은 논리 범위이며 HTTP header 문자열이 아니다. `semantic_digest`는 요청·내용·권한 주체를 묶되 변할 수 있는 node IP·map epoch·leader term을 포함하지 않는다. 정상 이동/선거가 같은 RequestId를 다른 요청으로 만들면 안 된다. authority incarnation은 shard 삭제/재생성 같은 identity 단절 때 바꾸며 단순 replica 이동에는 바꾸지 않는다.

`RejectedBeforeAccept`와 `AcceptedOrUnknown`을 구분한다. 전자는 본문 소비/게시 전 안전한 redirect가 가능하고, 후자는 같은 RequestId의 outcome을 먼저 확인한다. consumed stream을 rewind할 수 있다고 가정하거나 부분 응답 뒤 다른 backend로 자동 재실행하지 않는다. replay 결과를 반환할 때도 현재 호출자의 접근 권한을 확인한다.

**로컬 Pool 하나는 분산 authority가 아니다.** 현재 Pool은 user/system metadata·protocol records를 같은 root에 조립한다. 하나의 node에 여러 authority를 두려면 dataset뿐 아니라 reserved SYSTEM_DATASET·role table·outbox·operation allocator도 authority별로 격리해야 한다. 처음에는 검증된 keyspace view로 분리하고 key-prefix bytes·lookup/COW 추가 비용을 계측한다. R1의 authority root/segment directory로 그 비용을 줄일 때도 cache/worker를 authority별로 복제하지 않는다.

현재 operation/handle counter를 replica마다 독립 실행하면 적용 순서에 따라 다른 ID가 생긴다. leader가 논리 IDs·timestamps·조건·결정 순서를 command에 넣고 각 replica는 그 값을 적용한다. physical Address는 각 replica가 로컬에서 선택한다. `EncodedBlob.store_id`, cached Locator, Snapshot pin, AtomicBlockWriter는 portable command가 아니다.

encoded frame에는 codec/형식·logical/encoded 길이·content identity·checksum을 넣는다. 수신자는 길이와 codec window 등 메모리 상한을 할당 전에 검증한다. 압축 payload를 다시 인코딩하지 않으며, 다른 압축기 version이 우연히 같은 bytes를 낼 것이라고 가정하지 않는다. unsupported feature는 learner 단계에서 거부하고 모든 voter가 적용할 수 없는 새 command를 발행하지 않는다.

`PreparedReceipt`는 현재 local dataset/operation/hash/length만 담는다. 원격으로는 cluster/authority/incarnation·version/commit index가 붙은 envelope와 feature handshake가 필요하다. `ObjectCloning.domain_id()`를 cluster 전체의 단일 값으로 바꿔 cross-authority clone까지 같은-root라고 취급하지 않는다. 최초에는 same-authority 공유만 하고, cross-authority는 streaming copy+durable decision/outbox로 처리한다.

R1의 `ReadEpoch`는 base와 exact delta를 같은 committed index로 보여 줘야 한다. client read, NFS replay, outbox, GC, node snapshot/backfill이 모두 그 view를 사용한다. checkpoint가 됐다는 이유로 live payload/retained outcome을 log와 함께 지우지 않는다.

NFS state는 단순 `ObjectService`가 아니다. lease·replay·locks·permission과 file mutation을 분리 RPC로 만들지 않는다. filesystem executor와 protocol-state authority를 연결하는 typed command가 필요하다. first-error/seqid/grace/reclaim과 실제 blocking worker 종료를 기존 시험으로 보존한다.

후속 블록스토리지도 `ObjectService`에 억지로 맞추지 않는다. 실제 구현 시 `contracts`의 volume/extent 명령과 `node/execute`의 block executor를 추가하고, 외부 블록 프로토콜 adapter는 그 계약만 호출한다. 논리 Pool 정책·authority routing·replication·stream credit은 공통으로 재사용하며 `pool/volume`에 NFS XDR·블록 wire·CSI 코드를 넣지 않는다. 로컬에는 RPC adapter를 경유시키지 않는다. `Read/Write/Flush/Discard`, attachment generation/fencing, snapshot/clone과 정확한 GC를 함께 설계한 다음 별도 구현 gate를 둔다. M1은 현재 객체 명령/read capability만 구현하며 NFS state 이전이나 블록 API를 구현한 것으로 세지 않는다.

## 5. 구현 순서와 완료 gate

| 단계 | 작업과 산출물 | 다음 단계로 가는 조건 |
| --- | --- | --- |
| M0 | authority/ID·RPC·frame·sync 비용 계약, immutable model/costs | 강한 최신 읽기·dedup·rename·quota의 scope와 숫자가 모순 없음 |
| M1 | owner executor + local ShardService, fused describe/read, bounded protocol command | embedded의 기존 기능/내구성·C4/16/32 회귀 검증, 불필요 IPC0 |
| M2 | control map/catalog·join/mTLS·persistent NodeId·role composition | stale epoch·foreign device·unauthorized join 거부, map cache 경계 검증 |
| M3 | 3-replica R0 storage/transport adapter와 read-index·RequestId 결과 | 단절/old primary/재구성/응답 유실/전체 재부팅에도 ACK 손실·중복 mutation0 |
| M4 | gateway coarse RPC·직접 TLS·NFS authoritative state·all API 연결 | 실제 RPC/Ready/replication 계측이 모델과 일치, 기존 protocol suite·GC·reopen 통과 |
| M5 | R1 통합 Pack/log·exact disk delta·checkpoint·명시적 새 형식 | checksum/tail/flush/tear·backlog·log truncation/payload GC 증명, bounded RAM/space |
| M6 | learner snapshot/backfill→membership commit→ready, drain/leader transfer | 복구 중 SLO/IO budget·snapshot roots·last-ref 회수·CSI/fencing 실증 |
| M7 | 한 dataset 내부 namespace/data 분할 | exact global dedup·remote refs/GC·ordered LIST·cross-shard atomicity와 추가 비용을 구현한 뒤에만 활성화 |

M3의 R0는 correct baseline이지 고효율 제품 완료가 아니다. 별도 WAL에 bulk를 쓰고 현재 Pack/COW에 다시 쓰는 증폭을 기록한다. M5에서 줄이기 전 R0의 낮은 위험을 이유로 비용 증가를 숨기지 않는다. consensus 알고리즘 자체는 직접 개발하지 않고 검증된 구현의 protocol/storage adapter를 선택·검증한다.

M5는 기존 volume journal 연구와 통합하되 shared Manifest의 Blob feature2와 다른 형식 변경이다. 신규 source/target migration, old reader의 명시 거부, 원본 보존과 rollback 범위를 별도로 구현한다. 모든 단계는 main 기준과 격리한 branch/이미지에서 검증하고 사용자 데이터를 자동 변환하지 않는다.

## 6. 검증·운영 설정

현재 `GAMJA_CONFIG__` 타입 주입과 검증 구조를 확장한다. `roles`, cluster identity, seed/control endpoints, join-token/CA 참조, advertised address/failure domain, map/connection/replication/backlog 한도를 role별 필수 항목으로 검증한다. node 추가·device 초기화·위험한 membership 강제 변경은 구분한다. 이름은 예정이며 현재 지원되는 환경변수처럼 문서화하지 않는다.

replica3/quorum2는1-node 장애 모델에서 유도한다. topology·batch·timer 숫자는 기존 한도와 measured broadcast/fsync·memory/space 모델로 결정한다. Raft timer를 임의의 매우 작은 값으로 잡아 failover만 빠르게 보이지 않게 한다. frame64KiB×2·engine32MiB/cache2MiB 등 기존 프로필은 동일하게 유지한 실측 기준이다. 새 peer/role buffer를 예산 밖에 덧붙이지 않는다.

3-node Compose부터 정상/지연/단절/재기동과 all-protocol 부하를 검증하고 Helm으로 옮긴다. metrics에는 RequestId·authority/map/term/index, critical RTT와 background 통지, logical/store/virtual-device/physical IO를 구분한다. macro throughput·all-attempt p99, syscall/sync/byte counts, RSS/VmHWM 및 kernel/cache/TLS를 함께 보존한다. 실험 후 소유 container/network/volume/VM·credential·임시 빌드 자원을 정리한다.

현재 문서 변경으로 실행된 새 daemon·생성된 배포 리소스·변경된 저장 형식은 없다. 멀티노드 성능·30MB RSS·원자적 최신 읽기·장애복구는 위 gate를 통과하기 전에는 달성했다고 표시하지 않는다.
