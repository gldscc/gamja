# 멀티노드 저장 구조와 정상 경로 비용

상태: **분산 구조는 설계 채택안이며 미구현, M1 로컬 경계는 구현·기능/복구 검증 완료이며 성능 회귀 gate는 남음**. 기준은 `3ddf027`의 불변 Manifest 공유와 `08541f1`의 설계다. [M1 실제 범위와 실측](m1-local-owner.md)을 구분하며 디스크 형식·배포는 변경하지 않는다. 멀티노드를 원할 때 OSD 역할의 저장 데몬을 두는 것은 별도 `distributed` 배치이며, 기존 단일 노드에 외장 에이전트를 강제하지 않는다. `offset`은 제품/데몬 명칭 후보로만 취급하고 이 문서에서 실행 파일·crate를 일괄 변경하지 않는다.

목표는 **정상 데이터 요청의 control-plane RPC 0, gateway→primary 전달 최대1단계, 청크별 RPC 0, 같은 불변 구조·검증의 재사용, bounded RAM**이다. 최신 읽기의 quorum 확인과 쓰기의 복제·영속화는 비용에서 제외하지 않는다. 숫자는 비용 모델이며 성능 실측이 아니다. [코드베이스·구현 순서](multinode-codebase.md), [수치 모델](multinode-costs.json)을 함께 본다.

## 1. 먼저 고정할 정합성 영역

첫 분산 버전은 **authority shard 안에 Namespace·파일 메타데이터·Manifest·chunk index·본문·프로토콜 상태를 함께 둔다.**

| 프로토콜 | 최초 배치 단위 | 함께 유지할 상태 |
| --- | --- | --- |
| S3 | bucket이 속한 dataset | key/list index, multipart, publication result, quota, Blob |
| NFS | export/dataset | inode/directory/base/delta, lease/lock/replay/grace, Blob |
| Registry | tenant/registry realm | repository, upload/offset/intent/quota, tag/referrers, Blob |

여러 dataset은 고정 개수의 virtual authority shard에 배치할 수 있다. dataset 하나는 초기에는 분할하지 않는다. 따라서 현재의 dataset 내 정확한 dedup, 같은 export의 rename, ordered LIST, 같은 realm의 mount를 원격 분산 트랜잭션 없이 보존한다. 여러 dataset을 여러 노드로 분산·복제·이동하는 멀티노드는 가능하지만 **하나의 큰 bucket/export나 hot inode가 모든 노드로 자동 분산되는 단계는 아니다.** 그 확장은 12절의 별도 gate다.

이 선택은 의도적인 비용 절감이다. 객체별 hash sharding, dataset 전체의 정확한 dedup, 원격 존재 조회0을 동시에 가정하지 않는다. 같은 chunk가 다른 authority에 존재하는지 알려면 통신하거나 그 인덱스를 복제해야 한다. CRUSH 형태의 배치는 담당 위치를 계산할 뿐 존재 여부·바이트 동등성까지 증명하지 않는다. [Ceph PG/배치 설명](https://docs.ceph.com/en/latest/architecture/dynamic-cluster-management/).

```mermaid
flowchart LR
  C[S3 / NFS / Registry clients] --> G[Gateway: protocol and routing]
  G -->|one coarse owner request| P[Authority primary]
  P --> A[Namespace + protocol state + Blob]
  P -->|parallel append| F1[Replica 1]
  P -->|parallel append| F2[Replica 2]
  M[Control quorum: catalog and placement epochs] -.->|map updates only| G
  M -.-> P
```

Gateway와 primary가 같은 프로세스이면 내부 호출한다. 원격 primary이면 gateway가 직접 연결한다. 중앙 데이터 router, 별도 metadata proxy, per-chunk RPC를 사이에 넣지 않는다. TLS는 목표 구성에서 gateway/node가 직접 종료해 별도 TLS proxy 홉을 없애되 암호화·소켓 버퍼 비용은 유지한다. 기존 Caddy 구성은 호환·검증용으로 남기며 사용한 측정에는 그 홉을 반드시 더한다.

### 공통 Pool 경계와 후속 블록스토리지

사용자에게 보이는 분산 Pool은 배치·복제·failure-domain 정책과 논리 저장 공간의 단위다. 현재 `crates/pool`의 로컬 device/root 소유자와 구별한다. 이름이 같다는 이유로 로컬 Pool handle을 원격 노드에 노출하거나 별도의 Pool router 서비스를 추가하지 않는다. 경로는 `프로토콜 → 논리 Pool/authority 선택 → 해당 owner 실행 → 로컬 Pool`이다. 이미 owner-qualified handle을 받았으면 노드 전체 순회나 요청마다 placement 재계산 없이 cached map으로 owner에 도달한다. 같은 프로세스는 직접 호출하고, 원격 owner만 coarse RPC로 호출한다.

| 프런트엔드 | owner에게 전달할 의미 단위 | owner 안에 함께 둘 상태 |
| --- | --- | --- |
| S3 / Registry | 조건부 객체 읽기·게시·upload 명령 | namespace, Manifest, upload/결정/quota |
| NFS | 검증된 compound 또는 기존 조건을 만족하는 write group | inode/directory, 권한, lease/lock/replay/grace |
| 블록스토리지(후속) | volume-qualified `Read/Write/Flush/Discard` extent 명령 | 논리 extent map, volume generation, write ordering, flush/fencing 상태 |

세 경로는 placement·복제·bounded streaming·encoded storage·snapshot/GC 수명을 공유할 수 있다. NFS와 블록을 S3 객체 API로 변환하거나 파일 쓰기마다 `HEAD→GET→PUT`을 거치게 하지 않는다. 블록의 작은 덮어쓰기는 bounded extent/delta에 기록하고 snapshot/재작성 때 불변 데이터로 합치는 방향을 검증한다. 매 4KiB 쓰기마다 큰 범위의 CDC·압축·전체 Manifest 재작성을 강제하지 않는다. 이때 extent metadata·조각화·배경 merge의 I/O/공간 비용도 계상한다.

초기 블록 배치도 volume 하나를 한 authority에 둔다. 따라서 hot volume은 한 owner의 한계를 받는다. volume 내부 striping은 snapshot 일관성·cross-shard flush barrier·정확한 discard/GC를 포함한 별도 gate다. Flush/FUA의 durable ordering, attachment generation과 stale writer fencing을 보존하기 전에는 정상 동작이나 HA를 주장하지 않는다. discard는 snapshot/clone이 참조하는 바이트를 즉시 해제한다는 뜻이 아니다. 프로토콜·CSI 및 배포 방식은 아직 선정/구현하지 않았으며 M1에 새 블록 서비스나 원격 Pool 기능을 추가하지 않는다.

## 2. identity·배치·권한

전역 참조는 `ObjectRef(cluster, authority, dataset, object/version)`와 `BlobRef(authority, ManifestId, version)`다. authority는 고정 virtual shard의 ID이며 여러 dataset이 같은 authority를 공유할 수 있다. dataset마다 무제한 consensus group을 만들지 않는다. 파일/객체 내부 위치는 별도 `logical_offset`이다. `Address(device, segment, generation, physical_offset)`는 로컬 Pool에만 존재한다. 객체 이름을 물리 offset으로 쓰지 않는다.

```text
affinity  = stable(dataset or registry realm)
authority = H(affinity) mod S                 # 생성 때 고정해 catalog에 기록
replicas  = active_map[authority].members
primary   = leader_hint[authority]            # 실제 권한은 data-group term/quorum이 확인
```

home authority는 생성 시 catalog에 고정한다. 유효한 catalog cache/서명된 정보나 authority-qualified ObjectRef에서는 저장된 ID를 바로 사용하므로 다시 hash하지 않는다. catalog cache miss는 명시적 slow path다. 노드 수로 modulo하지 않는다. 노드가 늘어도 ObjectRef·ManifestId를 바꾸지 않고 placement epoch와 replica set을 바꾼다. `S` 변경은 단순 설정 수정이 아닌 reshard 작업이다.

weighted placement와 host/rack failure-domain 선택은 map 갱신 때 계산한다. 요청마다 모든 노드를 정렬하지 않는다. 정상 요청은 cached home/map 조회와 필요한 작은 hash1회 이내다. 지도 메모리는 object/chunk 수가 아니라 shard/node 수에 비례하며, map 크기 자체도 상한·generation별 double-buffer 비용을 계산한다.

**cluster-map epoch, authority incarnation, Raft term, object version, 로컬 Address generation은 서로 다른 값**이다. 배치상 첫 노드를 무조건 writer로 인정하지 않는다. stale map은 제한된 redirect 또는 map 갱신으로 처리하고 RequestId를 유지한다. partial output/결과 불명확 상태에서 무조건 재실행하지 않는다.

peer는 mTLS로 node/cluster identity를 검증한다. gateway가 전달한 principal·original client identity·request digest는 인증된 채널에 묶고 owner가 해당 authority의 최신 정책으로 권한을 확인한다. user SigV4/OIDC를 신뢰 없는 caller 주장으로 대체하지 않는다. 정책 변경·credential 취소는 affected serving authority에 적용/fence된 뒤 완료하며, 즉시 취소 보장을 임의의 TTL cache로 약화시키지 않는다.

## 3. 비용을 세는 단위

- `g`: gateway와 primary가 다르면1, 같은 프로세스이면0. 외부 client↔gateway 요청은 아래 내부 RPC 수와 별도로 센다. 단일 API는1회, Registry POST+PUT는2회이며 NFS group은 합친 client RPC 수를 따로 기록한다.
- `r`: data replica 수, `q=floor(r/2)+1`. 기본 설계는 host가 다른 r=3/q=2로1-node 장애를 허용한다. control quorum도3 voters를 기준으로 하되 데이터 요청에 매번 참여하지 않는다.
- `K`: 해당 API가 완료되기까지 필요한 committed append batch 수. TCP frame 수·청크 수·RPC connection 수와 다르다. 기존 API의 durable ACK 경계를 합쳐 없애지 않는다.
- `F`: 최신 상태 확인을 위한 quorum fence 수. 보수적 최신 읽기는F=1이다. 초기 leader의 current-term commit이 끝난 정상 상태를 센다.
- RPC는 **의미 있는 request/reply 교환**이다. bidi stream 하나에 Ready/본문/최종 응답을 넣어도 두 종속 교환이면2로 센다. frame·연결 수는 별도다.
- hop은 서비스 간 단방향 edge다. 네트워크 장비의 물리 hop 수는 배치별 실측 항목이다. 응답 방향도 반대 edge를 통과한다.

표의 owner 교환 수를 `G`라 하면 내부 합계는 `G + (r-1)(F+K)`다. `g`는 local/remote 여부이고 `G`는 Ready·여러 API/group까지 포함한 실제 횟수다. `F+K`는 각 단계가 직렬로 종속될 때의 peer round 상한이며, 서로 독립적인 progress의 pipeline을 막아 반드시 그만큼 기다리게 하라는 뜻이 아니다. persistent connection·유효 map을 전제로 하므로 cold DNS/TCP/TLS·catalog miss·redirect는 별도로 기록한다.

정상 예시는 r=3, 원격 gateway(g=1), 유효한 map·연결, leader 전환/재시도/replica catch-up 없음이다. **전체 데이터는 한 authority 안에 있다.**

| 정상 요청 단위 | owner 교환 | quorum read 교환 | replica append 교환 | 내부 RPC 합계 | 직렬 종속 peer round 상한 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 최신 GET/HEAD | g | 2 | 0 | g+2 = 3 | 1 |
| 같은 authority의 LIST 한 page | g | 2 | 0 | g+2 = 3 | 1 |
| 본문이 이미 admitted된 atomic publication, K=1 | g | 0 | 2 | g+2 = 3 | 1 |
| body 전 Ready를 요구하는 조건부 HTTP PUT, K=1 | 2g | 2 | 2 | 2g+4 = 6 | 2 |
| 큰 PUT, body 전 Ready 필요, progress E + final1 | 2g | 2 | 2(E+1) | 2g+2E+4 | E+2 |
| Registry POST + one-part final PUT, progress E | 3g | 2 | 2(E+2) | 3g+2E+6 | E+3 |
| 조건을 만족하는 NFS durable group1개 | g | 0 | 2 | g+2 = 3 | 1 |
| 동일 authority clone, K=1 | g | 0 | 2 | g+2 = 3 | 1 |
| 같은 authority의 rename/delete/truncate 명령, K=1 | g | 0 | 2 | g+2 = 3 | 1 |

peer에게2개를 병렬 전송하고 primary 자신의 durable log와 follower1개의 durable ACK 이상을 기다린다. 두 follower RTT를 직렬로 더하지 않는다. 위 replica append 수 외에 commit-index 통지가 batch당 최대2개 더 필요할 수 있다. 다음 append/heartbeat에 piggyback할 수 있지만 **통지 bytes나 idle 시 별도 전송이 공짜가 되는 것은 아니다.**

최신 GET의 forward quorum 경로는 `client→gateway→primary→peer`로 remote일 때3 edges, local gateway일 때2다. 본문은 `primary→gateway→client`의2 edges(remote) 또는1 edge(local)를 지낸다. quorum fence는 본문을 복제하지 않는다. write 본문은 primary에서 follower들로 병렬 fan-out한다.

atomic publication의3교환은 이미 admission/preflight를 통과한 owner 명령의 비용이며, 모든 HTTP PUT 전체 비용이 아니다. 엄격한 body 전 Ready가 필요하면6교환 행을 적용한다. `E=1`이면 Registry POST+PUT는 내부11교환, 큰 PUT는8교환이다. 실제1MiB가 CDC16개보다 많은 경우, 큰 객체·multipart·대기 중 중단/재개·기존 단계 검증은E/K를 늘린다. current code를 원격화하기만 해 이 숫자가 이미 나온다고 주장하지 않는다.

NFS의 application write1MiB도 RPC1회가 아니다. 현재 wsize64KiB면16 WRITE가 필요하고, 기존4개 group이 모두 가능하면 owner group/commit은 최소4, 불가하면16이다. 내부 owner 호출g×[4,16], replica append2×[4,16]로 센다. 기존 batch 조건·overlap 순서·replay·post attrs를 그대로 지킨다.

NFS application READ1MiB도 rsize64KiB 조건이면16개의 client RPC다. 별도 read grouping/fence coalescing이 없다면 원격 owner16교환과 peer fence32교환, 총48개의 내부 교환을 센다. 이를 S3 GET1MiB의 단일 stream과 같은 RPC 수로 표시하지 않는다.

## 4. 최신 읽기 경로

1. gateway가 wire 조건·인증을 처리하고 owner를 선택한다. owner에게 `Read(key or handle, range, conditions, principal)`을 한 번 보낸다. `head_object`와 `get_range`를 각각 원격 호출하지 않는다.
2. primary가 current-term leader임을 quorum read fence로 확인하고 applied index가 read index 이상일 때 하나의 ReadEpoch를 잡는다. partition된 old primary가 cached head로 최신 성공을 반환하지 못한다. [Raft §8](https://raft.github.io/raft.pdf)은 읽기에도 이 확인이 필요한 이유를 설명한다.
3. 같은 snapshot에서 Namespace record·조건·범위·Stage/retired/shared header를 검증한다. 최신 Namespace row에 있는 metadata를 다시 operation row에서 가져오지 않는 fused describe를 구현한다.
4. Manifest cursor→겹치는 Locator→payload를 스트리밍한다. 청크마다 map 조회·RPC·quorum 확인을 하지 않는다. 모든 데이터 frame은 같은 ReadEpoch/pin에 귀속한다.
5. 기존 chunk/whole hash·길이·terminal 검증을 유지하고 검증 종료 전 마지막 frame 보류 규칙도 유지한다.

read fence는 로그 append나 디스크 sync를 요구하지 않는 정상 quorum heartbeat다. lease 최적화는 bounded clock/suspend·fencing 증명이 추가로 필요하므로 최초 버전에 넣지 않는다. 같은 읽기의 후속 frame이 기존 fence를 재사용하는 것과, 다음 최신 GET이 오래된 fence를 재사용하는 것은 다르다.

동시에 도착한 read는 bounded fence batch로 묶을 수 있다. 단 요청을 받은 뒤 시작한 fence만 공유한다. 이미 보낸 heartbeat에 나중 요청을 얹어 freshness를 주장하지 않는다. 계측에서는 logical read 수와 실제 fence batch/RPC 수를 각각 기록한다.

## 5. 쓰기·prepare·게시

입력 허용 전 map/권한/조건/메모리·디스크 headroom을 확인한다. remote large PUT의 정확한 preflight는 owner Ready 교환과 필요한 read fence를 추가한다. 이 RTT를 숨기거나 실패할 본문을 먼저 해싱해서 준비해 두지 않는다.

primary만 CDC·dedup 결정·새 청크 압축을 한다. logical IDs와 변경 순서를 primary가 선택해 portable command에 넣는다. replica가 임의의 로컬 counter로 IDs를 다시 고르거나 Primary의 물리 Address를 적용하지 않는다. duplicate chunk는 기존 decoded bytes와의 정확한 비교를 유지한다.

replica는 bounded encoded frame·checksum·logical identity를 검증하고, 필요한 chunk decode/hash 검증을 수행한다. CDC·압축을 다시 하지 않는다. 기존 chunk 참조를 받았는데 local committed content가 없으면 missing-chunk recovery로 받아 검증한 뒤 durable ACK한다. primary의 hit가 모든 replica의 hit라고 가정하지 않는다.

각 append는 metadata·Namespace·quota·protocol 결정·replay를 같은 authority의 하나의 ordered mutation으로 적용한다. 기존 `StateStore.apply`·Blob·Namespace를 무조건 각각 RPC로 바꾸지 않는다. receiver 내부에서만 동일-root hook을 사용하고 transaction/FD/Snapshot을 네트워크에 노출하지 않는다.

Registry의 stored source SHA 검증은 현재 동작대로 durable prepare 뒤 실제 bytes에 수행한다. 최종 publish는 shared Manifest·namespace·완료/quota·private unlink를 같은 bounded owner 명령으로 묶는 것이 목표다. POST의 이미 ACK한 durable 생성이나 part ACK를 final PUT와 합쳐 없애지 않는다. bounds를 넘으면K를 늘리고 한도를 올리지 않는다.

RequestId는 authority·정규화 요청 조건·실제 content identity와 연결한다. ID가 같고 요청/내용이 다르면Conflict다. Outcome 조회는 결과를 반환할 수 있지만 일반 duplicate prepare의 body 검증을 임의로 생략하지 않는다. timeout은abort가 아니며, 성공 응답은 quorum durable commit과 primary의 읽기 가능한 apply 뒤에만 보낸다.

## 6. 디스크 I/O: 현재 재사용 기준선과 새 목표

`P=4096`, `m=로컬device수`, `f_cow=m+3`이다. 현재 `volume/device/commit.rs`는 payload에 모든 device를 flush하고 root·witnessA/B를 각각 flush한다. **4회는m=1일 때만**이다. write syscall 수,4KiB page 수,fdatasync 횟수,물리 NVMe IOPS는 서로 다른 단위다.

| 단계 | 본문 기록 | ACK 전 필수 durable work | 정상 전체 replica apply 뒤 sync | 상태 |
| --- | --- | --- | --- | --- |
| 현재 embedded COW | U+metadata | local K×f_cow | K×f_cow | 구현 |
| R0: replicated WAL + 기존 COW | replica당 WAL의U와Pack의U | qK log sync + primary K×f_cow | rK(1+f_cow) | 안전성·비용 기준선용 설계 |
| R1: authoritative Pack/Log 통합 | replica당 encoded U1벌+작은log metadata | qK×f_log + primary ReadEpoch apply | rK×f_log + checkpoint/segment/term 비용 | 새 형식·복구 증명 필요 |

r=3,m=1,K=1,f_log=1 예시에서 R0는 ACK 전 적어도6 sync 완료가 필요하고 정상 전체 apply까지15 sync다. R1은 ACK 전 적어도2 durable append 완료,3개 발행이 목표이며 checkpoint는 별도다. follower apply/heartbeat가 겹치므로 이 표는 실제 시간 창에서 발생한 모든 I/O 수가 아닌 **필수 work와 steady work**를 구분한 것이다.

R0를 최종 효율 구조로 배포하지 않는다. 현 Blob 준비·COW에 consensus WAL을 덧붙이면 encoded 본문을 두 번 기록하는 비용이 생긴다. R1에서는 encoded payload와 logical mutation log를 같은 durable segment에 쓰고, 읽기가 `COW base + exact disk delta`를 보게 한다. WAL이 ACK의 authority이며 COW는 지연 checkpoint가 된다. 현재 Store에는 이 기능이 없어 gateway RPC adapter만으로 구현할 수 없다.

`f_log=1`은 단일 durable unit에 데이터·명령·완전한 trailer가 들어가는 **검증할 목표**다. 여러 device, segment 할당,term/vote,tail certificate가 추가 sync를 요구하면 모두계상한다. 현 네 장벽을 그냥1회로 바꾸지 않는다. 기존 형식과 분리한 version·migration·tear/reorder/flush failure·전체 재기동 검증을 통과하기 전에는 R0/embedded 규칙을 유지한다. 손상된 tail을 마지막 valid record까지 조용히 잘라 ACK된 쓰기를 잃지 않으며 quorum/증거로 복구하거나 실패시킨다.

checkpoint당 현재 COW 장벽을 유지하면 정상 sync 총량은 `rK f_log + r N_checkpoint f_cow + F_allocate + F_term`다. checkpoint를드물게 하는 대신 log backlog·replay·disk 공간이 무한 증가해서는 안 된다. checkpoint/merge 처리율이 지속 입력률보다 부족하면 admission을줄인다. 노드/장치 수가 늘어도 모든 device flush가 자동으로 저렴해지는 것은 아니며 dirty-member 최적화는 별도 안전성 증명 대상이다.

### cold read·쓰기량 산식

`h`=한 tree path의 node page 상한, `a`=Namespace/Stage/retired/header 및 필요한 auth/schema 조회 수, `b`=접근 Manifest block 수, `l`=접근 Locator cache miss 수라 하면 보수적 cold read page 상한은 다음과 같다. `R_overflow`는 긴 key/value의 overflow page 읽기, `R_delta`는 R1의 disk-delta 조회/iterator merge 읽기를 별도로 센다.

```text
R_pages <= (a + 1 /* range seek */ + l) × h + b
           + R_overflow + R_delta
           + Σ ceil((payload_offset_i mod P + stored_bytes_i) / P)
```

Node/manifest cursor cache 공유를 제외한 상한이다. fused describe의 기본 data lookup은 Namespace1+Stage1+retired1+shared header 여부이며 auth/schema 지원 조회는 따로 계상한다. source file read syscall이 여러4KiB page를 한 번에 읽을 수 있으므로 이를 IOPS라고 부르지 않는다. 작은 range라도 기존 무결성 검증에 필요한 전체 compressed chunk를 읽을 수 있다. GET은 handle→Locator를 사용하며 chunk hash index를 매번 조회하지 않는다. dedup 쓰기는 hash index 조회와 hit의 Locator/bytes 검증이 필요하다.

R0에서 `R_delta=0`이다. R1은 base 조회 전에 최대L개 bounded disk run의 filter/index/data를 확인할 수 있다. lookup당 run probe page 상한을 `p_run`으로 두면 point 부분의 추가 상한은 `lookup_count×L×p_run`이며 range merge는 별도로 센다. L·merge 처리율·cache 예산을 정하지 않고 log write 효율과 GET p99를 동시에 개선했다고 주장하지 않는다. exact ReadEpoch와 일치하지 않는 filter로 부재를 판정하지 않는다.

신규 encoded bytes를 `U`, logical bytes를 `D`라 하면 정상 cluster 본문 네트워크는 ingress `(1+g)D`와 peer `(r-1)U`다. append/reply/digest·TLS·Ethernet overhead는 별도다. R0의 backend payload write는 정상 전체 apply까지 약`2rU`, R1 목표는 `rU`에 metadata/checkpoint를 더한다. ingress 임시 spool이 남으면 `T_spool` write와 `R_spool` read를 추가하며, R0의 기존 gateway spool을 비용에서 숨기지 않는다. R1의 spool0은 coarse streaming 이전을 마친 경로의 목표다.

dedup hit는 U=0으로 끝내지 않고 기존 encoded bytes 읽기·decode·byte 비교를 센다. Registry의 stored-source SHA 검증도 primary에서 해당 encoded span의 추가 read와 raw 해싱을 요구한다. page cache hit로 물리 read가 없어져도 논리 read·copy·CPU 작업이 사라진 것은 아니다. final live 공간은 `r×(U_live+M_live) + retained log/history + GC/backfill headroom`이다. 복제3개를 압축/중복제거율처럼 숨기지 않는다.

## 7. 계산·복사·stream credit

| 작업 | primary/gateway | follower/원격 경계 |
| --- | --- | --- |
| 위치 선택 | home/map cache와 작은 hash; placement는 map 변경 때만 재계산 | 현재 membership/term 검증 |
| protocol auth/digest | 현재 SigV4·SHA/체크섬의 필수 검증을 해당 ingress에서 수행 | mTLS/권한 context 검증 유지 |
| CDC | primary에서 D에1pass | 다시 수행하지 않음 |
| chunk/whole BLAKE3 | 서로 다른 message이므로 각각 필요 | 수신 chunk/기존 참조의 필수 검증 |
| dedup | shard-local 정확한 index와 hit byte 비교 | missing chunk/불일치면 repair; 무검증 ACK 금지 |
| 압축 | 신규 U만1회 인코딩 | encode는 반복하지 않음; 필요한 decode 검증은 남음 |
| Registry 최종 SHA | 현재처럼 durable source의 실제 읽기에서 검증 | metadata digest 문자열만으로 대체 금지 |
| clone | 공유 metadata 갱신; 현재 full-source 검증은 O(n) | 같은 committed Manifest identity 참조; lag peer는 catch-up |

같은 입력·알고리즘의 불필요한 중복만 줄인다. wire SHA256와 내부 BLAKE3, chunk hash와 whole hash, 입력 검사와 durable-source 검사를 같은 계산이라고 합치지 않는다. 현재 `transport::BlobClient.prepare`의 sender stream hash/receipt 검증도 독립적인 경계다. remote 모드에서 그 검증이 필요하면 gateway의 hash pass를 추가로 세고, 이미 있는 ingress 사실을 안전하게 재사용할 때만 중복 pass를 없앤다. R0는 기존 검증을 먼저 보존하고, typed verified proof가 동등성을 증명할 때만 제거한다.

primary는 한 encoded frame의 소유권을 복수 peer에 공유한다. peer마다 D-sized Vec를 만들지 않는다. 기존64KiB×2 credit은 생산/대기/소비 중 payload 전체에 귀속한다. frame의 receive/append credit과 quorum durable ACK는 다르다. receiver가 bounded frame을 append하고 credit을 돌려줘야 큰 batch도2slot으로 계속 흐른다. 최종 durable ACK는 trailer+sync 이후다. 느린3번째 replica의 무제한 RAM backlog는 금지하고 durable log에서 제한적으로 재전송한다. TLS/kernel copy는 남는다.

## 8. 메모리·공간·공유 수명

- node당 하나의 global budget을 사용한다. 현재 engine32MiB/cache2MiB·512operations/4MiB mutation과 기존 stream/admission을 기준으로 한다. shard/role마다 새32MiB budget·2MiB cache를 만들지 않는다.
- 여러 authority는 논리적으로 분리하되 같은 process의 cache/worker/log scheduler/peer connection을 공유한다. shard마다 thread·timer·mpsc payload buffer를 상시 할당하지 않는다. r개 전송은 bytes 공유이며 연결·TCP·TLS 메모리는 별도로 센다.
- map/node/shard 수, active stream 수와 peer connection 수에 따른 상한을 계산한다. 전체 object/chunk/log 이력을 RAM HashMap·전역 Bloom·refcount map으로 보관하지 않는다. exact delta/outcome index는 디스크에 두고 hot cache만 제한한다.
- memory admission은 body 수신·해시·압축·spool 전에 취득한다. control heartbeat/election이 data 포화에 굶지 않도록 작은 reserved control lane을 **같은 예산 안에** 두고 전체 peak 모델을 검증한다.
- 주 process idle RSS30,000,000B 목표를 새 역할에서도 재검증한다. reservation32MiB는 RSS·node 전체 메모리 보장이 아니다. role을 별도 process로 분리하면 node 합계도 따로 센다. sampled RSS/VmHWM/cgroup anon·file·kernel·sock/client를 구분한다.
- authority 내 shared ManifestId 수명은 현재의 정확한 GC를 재사용한다. replication log의 unapplied/prepared payload·pending snapshot/backfill도 root provider에 추가한다. Raft applied index가 올랐다는 이유만으로 payload가 들어 있는 log segment를 삭제하지 않는다.
- 논리 log compaction과 물리 payload GC를 분리한다. 마지막 logical ref가 사라지고 checkpoint·reader pin·recovery 의존성이 끝나야 회수한다. 초기에는 node별 offline drain/leader transfer GC로 제한한다.
- outcome/operation metadata retention도 기능 계약이다. 무기한 재시도를 보장하면서 이력을 TTL로 지우지 않는다. log 보존 상한에 도달하면 snapshot/catch-up/명시적 backpressure로 처리한다.

## 9. API별 기능 보존

NFS는 same-export state·permission·truncate visibility·rename/link·locks/replay를 owner에서 실행한다. gateway마다 독립 LockTable을 만들지 않는다. filehandle의 export/inode/generation은 node IP·device path와 독립적이다. 초기 leader failover는 검증된 server restart/grace/reclaim 의미를 사용한다. 세션이 끊기지 않는 transparent HA는 별도 state replication gate다. stable write·replay 결과는 해당 순서의 committed command와 연결한다.

S3의 If-Match/If-None-Match·range·metadata·multipart owner/ETag·quota·ordered LIST와 publication ledger를 같은 authority snapshot에서 처리한다. GetMeta+Body를 분리된 임의 시점의 RPC 결과로 조합하지 않는다.

Registry의 one-part/multipart·offset/range·TTL·owner·실제 SHA·mount/tag/referrers·quota는 같은 realm authority가 소유한다. gateway temporary spool을 owner로 streaming 이전하되 ingress 검증에 필요한 부분은 유지하고 추가 영속 spool 복사를 만들지 않는다. source/target이 같은 authority일 때 현재 native 공유를 사용한다. 다른 authority의 clone은 메모리상 pointer 공유가 아니며, 처음에는 인증된 snapshot-pinned streaming copy와 기존 prepare/decision/outbox로 처리한다.

## 10. join·장애·이동

1. 새 node는 persistent NodeId/device identity와 인증된 join 정보로 등록한다. 경로·Pod IP는 identity가 아니다. 기존 device를 자동 포맷하지 않는다.
2. control map의 desired placement를 계산하고 새 replica는 learner/catch-up으로 시작한다. 아직 데이터가 없는 node로 정상 요청을 넘기지 않는다.
3. logical snapshot·live payload·남은 log를 bounded stream으로 복구하고 checksum/feature/index를 검증한다. physical Address는 목적지에서 재구성한다.
4. data-group membership을 overlapping quorum 절차로 commit하고 새 primary/readiness를 공개한다. map의 희망 배치만 바꿔 old/new 두 quorum이 따로 쓰기 성공하지 못하게 한다.
5. old owner는 새 mutation을 거부한다. 실제 worker/stream/pin 종료와 lease/term·log 의존성 해소 후 retire한다. network timeout·lease TTL만으로 data를 free하지 않는다.

quorum이 없는 partition은 최신 읽기와 쓰기의 성공을 반환하지 않는다. disk full·corrupt log·schema mismatch·누락 chunk는 명시적으로 실패하거나 검증된 peer에서 복구한다. minority 지연은 정상 ACK의 필수 경로에서 빼되 그 데이터를 무제한 RAM에 남기지 않는다. local file lock/drain 검증과 실제 CSI/raw-device 물리 fencing 검증은 구분한다.

## 11. 측정·채택 기준

기준은 [shared Manifest 보고서](../../deploy/verification/2026-11-17-shared-manifest.md)다. C32 회귀와 같은 control 코드의 큰 진폭을 보존하며 멀티노드 추가가 해결했다고 간주하지 않는다. R0/R1, local/remote gateway, 단일/여러 dataset, 같은 inode hotspot을 분리한다.

trace에 RequestId·authority/map epoch/term·log index를 연결한다. routing/hash 계산 수, owner RPC·peer fence·append·redirect·frame/bytes, 기존 동일-tx work cache hit, 중복 parse/codec/copy, actual wrapper I/O·sync·write amplification을 센다. client·gateway·primary·각 replica의 CPU/RSS/VmHWM/cgroup를 분리하고 checkpoint/recovery 부하를 기록한다. nested timer를 더하지 않는다.

동일 하드웨어·데이터·한도에서1MiB C4/16/32를 재현하고 모든 attempt·오류·p50/p95/p99/p99.9를 보존한다. closed-loop와 open-loop saturation/backpressure를 구분한다. owner crash, quorum loss, stale map, 동시 reconfiguration, retry 중 본문 변경, ACK 후 전체 재기동, GC와 backfill, full disk/slow peer를 통과해야 한다. benchmark source/image/seed/map/config를 동결하고 실행 순서·host 경합을 분리한다. p99 평균·outlier 제외·한도 상향으로 통과시키지 않는다.

## 12. dataset 내부 확장의 후속 경계

첫 배치의 큰 dataset/hot inode 한계는 숨기지 않는다. 내부 분할을 활성화하려면 ordered namespace partition과 global dataset dedup의 home chunk authority, 참조 prepare/publish·정확한 remote GC, LIST snapshot 및 cross-partition rename/transaction을 추가한다. namespace와 data owner가 다르면 최소한 추가 owner/replication round가 필요하다. chunk를 hash home으로 보내면 owner별 batch RPC와 network fan-out이 증가한다. 작은 map의 O(1) 배치만으로 이 통신 의존성이 없어지지 않는다.

### remote data owner의 비용 하한

후속 분할에서는 Namespace/Manifest owner를 A, 한 bounded window에서 접근할 data owner 수를 u로 둔다. data owner는 dataset-qualified chunk hash에서 선택하고 owner별로 묶어서 전송한다. 물리 주소나 node IP를 Manifest에 고정하지 않는다. 아래는 owner가 모두 원격이고 각 group이 r=3인 보수적 비용이다.

| 후속 경로 | 내부 교환 수 | 추가 조건 |
| --- | --- | --- |
| 최신 GET: A가 remote data를 모아 stream | G + u + 2(1+u) | A와 각 data group의 read fence; remote pin/ReadEpoch 필요 |
| write: data prepare 뒤 A의 결정 commit | G + u + 2(K_A + ΣK_data) + 2F | data 준비 quorum과 Namespace 결정 quorum이 직렬 의존 |
| commit/ref-finalize 통지 | 최대u owner 교환 + 각 group 복제 | ACK 뒤 outbox로 보낼 수 있어도 비용·진행 상태를 기록 |

예를 들어 G=1,u=1,K_A=K_data=1,F=0인 admitted write도 내부6교환이다. 해당 remote GET은6교환이고 본문은 `data owner→A→gateway→client`의3 edges를 거친다. 여러 window, strict Ready, 새 leader, repair는 더 센다. exact immutable version의 read fence를 검증된 증거로 줄이는 최적화는 별도이며 기본값에 숨기지 않는다.

data prepare는 A의 transaction/ManifestId에 묶인 durable reservation을 반환한다. A는 receipts와 함께 Namespace·최종 결정을 quorum commit하고, data owner의 reservation은 commit/abort 통지가 지연돼도 보존한다. 현재 prepare/decision/outbox 의미를 확장하는 것이다. metadata ACK와 아직 data owner가 최종 상태를 적용하지 않은 경우에도 receipt가 읽기 가능해야 한다. timeout을 abort로 바꾸지 않는다.

remote GC는 A의 snapshot/read watermark·미해결 transaction과 data owner의 참조 원장을 알아야 한다. Namespace 삭제가 먼저 도착해 진행 중인 원격 읽기의 뒤쪽 window를 회수하지 못하게 해야 한다. leader 이전/실패의 reader fence, 마지막 참조 해제와 재시도까지 모델 검사하기 전에는 이 모드를 활성화하지 않는다. TTL이나 개별 노드의 로컬 root 열거만으로 원격 참조 부재를 판정하지 않는다.

cross-partition rename은 participant별 prepare/최종 적용과 durable coordinator 결정을 요구한다. in-doubt key는 결정을 확인하거나 기다리고 임의로 읽기 성공시키지 않는다. ordered LIST는 다중 partition의 일관된 page/snapshot을 요구한다. 이 비용을 지우기 위해 stale listing·부분 rename·중복 quota를 허용하지 않는다. 첫 버전이 dataset을 한 authority에 두는 이유다.

global quota도 scope를 명시한다. authority 내 exact quota는 local log에 함께 기록한다. 여러 authority의 global quota에는 durable escrow/credit를 쓸 수 있지만 잔액이 없을 때 조율하는 slow path와 crash reconciliation이 필요하다. 각 node가 전체 global 한도를 독립적으로 허용하거나 미사용 credit를 TTL만으로 중복 회수하지 않는다.

## 출처와 상태

Ceph의 PG/cluster map은 배치의 참고이며 동일 구현을 주장하지 않는다. control 합의와 data 합의는 역할을 구분하고 검증된 Raft 구현의 storage/transport adapter를 사용하는 방향이다. 합의 알고리즘을 새로 직접 만드는 것은 범위에서 제외한다. 현재 라이브러리·version 선정과3-node 실측은 미완료다.

- [Ceph: dynamic cluster management](https://docs.ceph.com/en/latest/architecture/dynamic-cluster-management/): 배치·peering·재배치.
- [Ceph: scalability/high availability](https://docs.ceph.com/en/latest/architecture/scalability-high-availability/): cluster map과 control 역할. Ceph Monitor의 Paxos와 이 설계의 Raft 선택을 동일하다고 하지 않는다.
- [Raft extended paper](https://raft.github.io/raft.pdf), 특히§5/6/7/8: durable state·membership·snapshot·retry·linearizable read.
