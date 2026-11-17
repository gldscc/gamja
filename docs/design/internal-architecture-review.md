# 내부 아키텍처 전면 검토 — 2026-11-18

검토 기준은 `1876022`다. **확장할 경계는 생겼지만, 현재 내부가 원격 authority 실행에 충분히 정리된 상태는 아니다.** M1 owner는 기존 객체 서비스를 감싸는 로컬 adapter이고, 프로토콜의 업무 결정·상태·수명은 여러 모듈에 남아 있다. 저장 엔진과 내구성 형식을 유지하면서 이 실행 경계를 먼저 정리하는 것이 맞다.

이번 산출물은 코드·의존성 검토와 변경 설계다. 제품 코드·저장 형식·한도·배포를 변경하거나 새로운 부하를 실행하지 않았다. [기존 M1 실측](../../deploy/verification/2026-11-17-m1.md)의 p99 회귀를 해소했다고 주장하지 않는다. [배치·정합성 설계](multinode-architecture.md), [분산 코드베이스 설계](multinode-codebase.md)는 유지하고 아래 내용을 원격화 전의 내부 정리 순서로 사용한다.

## 검토 근거와 결론

`cargo metadata --locked --offline --no-deps`로 21개 workspace package와 71개 내부 normal dependency를 확인했다. crate 의존성에는 순환이 없다. 중요한 읽기·쓰기·publication·NFS 실행·메모리·GC·drain 경로를 추적했으며, 발견 사항의 소스 38개·위치 48개와 SHA를 [검토 근거 JSON](internal-architecture-evidence.json)에 기록했다. 파일 크기는 탐색 자료이며 품질 점수로 쓰지 않는다. 전체 Rust 파일을 줄 단위로 모두 감사한 결과는 아니다.

유지할 기반은 다음과 같다.

- `storage`, `node`, gateway가 구체 DB·물리 주소 대신 ports를 사용한다. `node`의 runtime 내부 의존성은 contracts/model뿐이다.
- Snapshot·MemoryLease·PreparedBatch·frame credit이 실제 작업과 마지막 소유권까지 이어진다. 취소된 future와 실제 blocking 작업 종료를 구분한다.
- 동일-root native publication과 범용 prepare/decision/outbox를 구분한다. `OutcomeUnknown`을 abort나 안전한 재시도로 바꾸지 않는다. 기존 transport도 이 오류 종류를 보존한다.
- 물리 주소를 Pool 안에 두고 GET에서 Manifest/Locator를 사용한다. dedup hit의 바이트 검증·terminal 검증·정확한 GC roots는 보존할 기능이다.
- 한 프로세스의 명시적 조립과 직접 호출은 적절하다. 모듈 분리를 위해 IPC·범용 메시지 버스·새 상시 worker를 추가할 이유는 없다.

주요 개선 대상은 라우팅, 반환 결과의 예산 수명, owner의 전체 연산 범위, protocol use case의 실행 위치, 복제 가능한 결정과 로컬 준비 객체의 구분이다. crate 수나 폴더 이름만 바꿔서는 이 문제가 해결되지 않는다.

## 발견 사항

아래의 “원격화 선행”은 현재 로컬 제품의 보안 결함을 실증했다는 뜻이 아니다. 분산 권한·복제·여러 owner를 추가하기 전에 충족해야 할 구조적 조건이다. 성능 영향도 새 실측 전에는 가설로 구분한다.

### F01. 정상 라우팅에서 활성 목록을 복제하고 순회한다 — 로컬 우선

[Catalog Objects의 route](../../apps/gamja/src/daemon/native/catalog/objects.rs#L41)는 `containers(Share)`로 모든 share를 복제한 Vec를 만든 뒤 dataset을 찾는다. [containers/enter](../../apps/gamja/src/daemon/native/catalog/lifecycle/mod.rs)는 각각 목록 복제와 활성 dataset 순회를 한다. 동적 share이면 요청마다 새 FileObjects와 Arc도 만든다. 목록 상한이 있어 무한 증가하지 않지만, 정상 I/O에 필요한 작업은 아니다.

활성 개수를 A라 하면 현재 admission·route는 O(A) 순회와 O(A) 문자열/목록 복제를 포함한다. catalog 변경 시 dataset/slot/name의 관계를 유지하고, 요청은 dataset→route를 O(log A)로 조회하게 한다. 기존 dataset→Files 캐시를 통합해 활용할 수 있는지 먼저 확인하고, 두 번째 전체 Container 복사본을 만드는 방식은 피한다. 기존 RwLock·상한을 사용하고 RCU나 무제한 route cache를 먼저 도입하지 않는다.

route를 얻을 때 기존 admission lease와 revision을 함께 잡아야 한다. 생성·retire·reserved mountpoint 검사와 보조 인덱스 갱신은 같은 catalog 변경 경계에서 일관돼야 한다. alias/name 조회와 ordinary/legacy/dynamic share의 의미도 보존한다. 이것이 정상 요청에서 순회를 없애는 가장 작은 시작점이다.

### F02. 반환 Vec의 소유권과 메모리 예약이 분리된다 — 로컬 우선

[StateStore::load](../../crates/contracts/src/state/mod.rs)는 `Option<Vec<u8>>`를 반환한다. [Records::load_row](../../crates/pool/src/protocol/state/mod.rs)의 `_memory`는 읽기·검증 동안만 살아 있고 Vec를 반환할 때 해제된다. 따라서 호출자가 결과를 보유·decode하는 기간은 그 예약으로 계상되지 않는다. 최대 record 크기와 호출자 admission은 별도로 존재하지만, 이 API만으로 전체 retained-result 예산을 증명할 수는 없다.

소유해야 하는 큰 결과에는 예약을 함께 가진 `OwnedRecord` 같은 한정된 반환 타입을 사용하거나, 짧은 내부 소비 경로에는 callback/borrowed view를 사용한다. decode 결과와 원본이 동시에 살아 있는 기간도 계상한다. 모든 작은 값에 새 Box·Arc를 붙이지는 않는다. 기존 Vec API의 호환 경로와, 엄격한 예산이 필요한 authority 내부 경로를 단계적으로 이식한다.

이미 사용하는 `Bytes::from_owner`로 로컬 byte storage와 예약을 묶는 방법부터 검토한다. 이때 contracts가 volume::MemoryLease를 직접 import하거나 로컬 예약을 wire에 전달하도록 만들지 않는다.

이는 정적 수명 검토다. 16MiB 결과를 여러 개 보유하는 새 실험을 한 것도, 기존 28MB idle RSS 측정이 틀렸다는 뜻도 아니다. 검증은 결과를 보유한 상태에서 예약이 유지되고, drop·취소·decode 오류 뒤 반환되는지 확인해야 한다.

### F03. owner가 모든 기능의 검증 진입점은 아니다 — 원격화 선행

[LocalObjects](../../crates/node/src/objects/mod.rs)는 Put/Delete/Rename/List를 Owner.execute에 보내지만 head/get_range와 clone/publication/frame capability는 기존 backend에 위임한다. 현재는 [Catalog guard](../../apps/gamja/src/daemon/native/catalog/objects.rs), [ScopedObjects](../../crates/pool/src/protocol/objects.rs)의 scope 검사와 capability 미노출 등으로 각 로컬 경로를 제한한다. 그러나 미래에 Owner.execute에만 principal·term·incarnation 검사를 넣으면 직접 위임 경로가 그 검사를 거치지 않게 된다.

기능별 owner port가 동일한 검증 문맥을 사용하도록 한다. 요청마다 route·dataset·권한·admission을 한 번 해결하고, 그 문맥을 read session 또는 mutation 실행에 넘긴다. clone, put-once, outcome 조회, legacy immutable read도 대상이다. 읽기 frame마다 재인증하거나 Raft 확인을 반복하라는 뜻은 아니다. 읽기의 선택 버전과 pin 수명이 그 문맥을 이어야 한다.

현재 `ObjectService → shard() → Owner → ObjectService`의 호환 순환도 최종 구조로 고정하지 않는다. 실행 helper와 LegacyBody는 단계적으로 compat adapter로 모으고, 새 gateway는 명시적 owner port를 주입받는다. 상태에 따라 달라지는 frame 지원 여부는 여전히 **출력 전** 읽기 session에서 선택한다. 오류·부분 출력 뒤 fallback은 금지한다.

### F04. M1 read 계약과 Command/Reply는 로컬 호환 계약이다 — 원격화 선행

[ReadRequest/ReadBody](../../crates/contracts/src/shard/mod.rs)는 빌린 key, dyn Read/Write, Box body를 사용한다. 이것은 로컬 경로에서 유용하지만 wire DTO가 아니다. [S3 GET](../../crates/s3/src/object/read/mod.rs)은 metadata를 받은 뒤 ETag 조건과 range를 판단한다. 현재 계약을 그대로 원격화하면 metadata 왕복 뒤 별도 range/body 지시가 필요하거나, 읽지 않을 데이터를 먼저 보내게 될 수 있다.

gateway는 wire 문법을 검사하고, owner의 protocol service는 같은 선택 버전에서 metadata 의존 조건과 논리 range를 판단한다. 요청은 suffix/from/to 같은 범위 의미와 해당 프로토콜의 조건을 보존하고, 응답은 선택 범위·metadata·bounded stream을 포함한다. HTTP ETag를 내부 ObjectVersion으로 임의 치환하지 않는다. ReadBody·Snapshot·FrameCredit은 직렬화하지 않고, remote adapter가 별도의 stream/pin 수명을 소유한다.

또한 Put이 Object를, List가 Page를 받는 관계가 현재는 `Reply` variant를 runtime match로 검사된다. 기능별 typed method 또는 응답 타입이 고정된 명령으로 좁힌다. wire의 tagged enum·오류 검사는 유지할 수 있지만 로컬에서도 범용 Command/Reply bus를 통과할 필요는 없다. 로컬 요청에 serialization·새 task queue를 강제하지 않는다.

### F05. 프로토콜의 업무 결정이 frontend crate 실행에 남아 있다 — 원격화 선행

[Registry finish](../../crates/registry/src/upload/finish.rs)는 상태 전환·실제 stored-source SHA 검사·clone/copy·terminal 상태·private cleanup을 조율한다. [S3 multipart complete](../../crates/s3/src/multipart/native/complete.rs)도 part 상태와 durable publication 결과를 조율한다. 각 StateStore/ObjectService 메서드를 따로 RPC로 바꾸면 이 조율이 gateway에 남고 왕복과 실패 조합이 늘어난다.

우선 같은 crate 안에서 HTTP DTO/응답과 protocol service를 분리한다. Registry upload/manifest와 S3 multipart의 use case는 해당 realm/dataset authority에서 실행한다. 같은 authority의 quota·publication·replay 결정을 결합할 수 있게 하되, 현재 이미 ACK한 part·POST의 지속성 경계를 삭제하지 않는다. 기존 [Storage의 prepare/decision/outbox](../../crates/storage/src/upload/mod.rs)는 cross-authority와 reference 경로의 안전한 조율로 보존한다.

모든 프로토콜을 하나의 ObjectService나 범용 transaction callback에 맞추지 않는다. 새 coarse 명령은 실제 use case와 결과 불명확 상태를 표현해야 한다. same-authority 업무 이동과 여러 commit을 합치는 최적화는 별도 변경으로 검증한다.

### F06. NFS의 wire·상태·실행·잠금 경계를 분리해야 한다 — NFS 원격화 선행

[connection/process/dispatch](../../crates/nfs/src/server/mod.rs)는 수신·shape preflight·replay·State mutex·compound 실행을 연결한다. 일반 dispatch는 State guard 아래에서 [compound::run](../../crates/nfs/src/server/compound.rs)을 실행하고, 일반 mutation은 replay cache guard도 실행을 감싼다. 기존 batch fast path는 상태 잠금을 풀고 준비/게시하는 예외 경로가 있다. 이를 “전부 병렬화돼 있다”거나 “전부 state lock으로 직렬화된다”고 단순화할 수 없다.

NFS authority가 export의 lease/lock/replay/grace와 파일 변경을 소유하도록 나눈다. frontend는 RPC 인증/기록 framing을, authority executor는 한 bounded compound 또는 기존 조건을 만족하는 group을 실행한다. inode lookup/getattr/write마다 원격 호출하지 않는다. 소켓별 thread나 virtual shard별 actor를 추가하는 것은 선행 조건이 아니다.

중요한 호환 조건이 있다. 현재 compound는 유효한 앞 연산을 실행한 뒤 뒤의 BADXDR/오류를 반환할 수 있다. 전체 compound를 먼저 decode해 일괄 거부하면 이미 수행하던 앞 연산의 side effect가 사라질 수 있다. parsed plan을 쓰더라도 유효 prefix·최초 오류 위치·완료 개수를 보존해야 한다. 또는 bounded body를 authority에 전달해 현재 의미로 한 번 해석한다.

replay 전역 lock을 제거하려면 bounded in-flight/result 상태와 중복 mutation 실행 방지가 먼저 필요하다. 기존 batch의 max4·overlap 순서·순차 오류·replay·post attrs를 유지한다. decode 중복 제거와 backend I/O 동안 state lock 축소는 각각 따로 계측한다.

### F07. 논리 결정과 로컬 생성 ID·시간이 섞여 있다 — 복제 선행

[PreparedReceipt](../../crates/model/src/lib.rs)는 local dataset/operation/content를 표현한다. [SYSTEM_DATASET](../../crates/pool/src/protocol/mod.rs), metadata/system_metadata, protocol scope, Blob operation counter가 현재 Pool 전체 기준이다. [native prepare](../../crates/pool/src/blob/atomic.rs)는 로컬 transaction에서 ID를 고르고 [filesystem::Time/Node::touch](../../crates/filesystem/src/model/mod.rs)는 실행 시각을 읽는다.

replica마다 기존 메서드를 다시 실행하면 ID·시각·조건 판정이 갈라질 수 있다. primary가 논리 ID·시각·결정 순서를 선택하고, replica는 portable change를 적용하게 분리한다. hash/길이·수신 무결성 검증은 각 replica에서 여전히 필요하다. physical Address와 Store root generation을 authority term/applied index로 쓰지 않는다.

PoolId/AuthorityId/NodeId와 map epoch/incarnation/term/version을 별도 의미로 둔다. 초기 dataset/export/volume 하나는 한 authority에 유지한다. protocol records·outbox·counter·GC roots도 그 authority에 귀속시킨다. ObjectVersion이나 ManifestId를 노드 추가 때 다시 만드는 방식은 피한다. 정확한 원격 참조·GC 없이 dataset 내부를 바로 hash 분산하지 않는다.

### F08. 현재 예산은 node 전체가 아니라 Store마다 생성된다 — 여러 Store 구성 선행

[Store::new](../../crates/volume/src/transaction/mod.rs)는 독립 Budget과 cache를 만든다. 현재 한 Pool/Store에서는 의도대로 공유하지만, authority마다 Pool을 새로 만들면 설정상 32MiB 예산과 2MiB cache 상한이 각각 생긴다. 이는 시작 시 32MiB를 즉시 모두 할당한다는 뜻은 아니다.

논리 authority는 물리 Store와 분리하고 node의 공통 자원 소유자를 사용한다. 같은 Store의 여러 authority는 현재 cache·writer·read-view 상한을 공유한다. 여러 물리 Store가 필요한 경우에는 공통 parent 예산 안에서 자식 작업 공간을 계상하도록 설계한다. control 작업의 진행 여유도 같은 총 예산 안에서 확보한다. shard마다 worker/thread/timer/payload queue를 상시 만들지 않는다.

상한을 올리지 않고 authority 수·활성 stream 수를 늘려 총 예약과 실제 RSS를 각각 확인해야 한다. Store budget은 요청한 메모리 계상이며 RSS·커널/TLS 전체 상한이 아니라는 기존 구분을 유지한다.

### F09. 동일-root 준비 계획은 local driver 계약으로 격리한다 — 로컬 강화

[AtomicBlockPlan](../../crates/filesystem/src/data/atomic/mod.rs), [native metadata 참가](../../crates/metadata/src/native/mod.rs), EncodedBlob은 검증한 로컬 결합을 가능하게 한다. 이를 없애고 metadata·payload를 별도 서비스로 나누면 commit/RPC 비용을 되돌려 늘릴 수 있다. 이 내부 hook은 유지하되 gateway/wire 계약과 구분해야 한다.

[PreparedBatch](../../crates/filesystem/src/data/atomic/prepare.rs)와 [EncodedBlob/transaction 검사](../../crates/pool/src/blob/atomic.rs)는 Store UUID를 사용한다. 영속 UUID와 현재 실행 중인 정확한 Store instance는 다른 개념이다. 같은 UUID의 복제 이미지 간 memory-only plan 교환을 허용할지 계약을 명시하고, 원하지 않으면 생성자 제한·local owner token으로 거부한다. M1 Snapshot의 `belongs_to`는 이미 instance identity를 검사한다. 현재 write plan 오용/손상을 재현한 결과는 아니다.

로컬 plan은 Send를 유지해 blocking worker로 이동할 수 있지만, Serialize나 물리 주소를 담은 원격 receipt로 바꾸지 않는다. 원격 logical command와 로컬 prepared plan은 별도 타입이다. 같은-root Unit of Work의 final commit은 driver가 소유하며 긴 입력 수신·압축·원격 통신은 writer guard 밖에서 수행한다.

### F10. 앱이 조립 외에 catalog·lifecycle 업무를 소유한다 — role 분리 선행

[native main](../../apps/gamja/src/daemon/native/mod.rs)은 조립뿐 아니라 protocol 종료 순서·관리 작업·handoff·maintenance 결정을 연결한다. [Catalog](../../apps/gamja/src/daemon/native/catalog/mod.rs)는 실제 생성/삭제/retire와 active routing을 소유한다. [Maintenance](../../apps/gamja/src/daemon/native/lifecycle/mod.rs)는 protocol cleanup·orphan 회수·reconcile을 실행한다. gateway/storage role을 나누려면 이 업무가 어느 owner에 남을지 먼저 정해야 한다.

catalog와 owner lifecycle의 use case는 node 쪽으로, 구체 Pool/Store 조작은 native adapter로 정리한다. node가 Pool 구현을 import하도록 바꾸기보다 필요한 driver를 조립 시 주입한다. 앱에는 CLI·환경변수·socket/role 조립을 남긴다. 기존 관리 journal과 NFS handoff는 typed phase로 정리할 수 있지만 영속 문자열·형식·복구 의미는 보존한다.

현재의 listener stop→실제 maintenance/worker 종료→NFS 계획적 freeze/shutdown→protocol quiesce→Pool drain 관계를 보존한다. Timeout이 지났다고 worker/pin을 해제하거나 성공한 drain으로 바꾸지 않는다. 이를 위해 범용 workflow engine이나 임의의 shutdown task 병렬화를 도입할 필요는 없다.

### F11. 파일 서비스 계약과 telemetry adapter의 위치를 정리한다 — 후순위

WebDAV는 [auth::user::storage::Storage](../../crates/auth/src/user/storage.rs)를 파일 port로 사용한다. [dashboard NativeProvider](../../crates/dashboard/src/provider/mod.rs)는 구체 volume::Store를 가진다. 로컬 조립에서는 동작하지만 공통 파일 authority와 gateway-only/UI role을 만들 때 auth/UI 변경이 저장 계약 변경으로 번질 수 있다.

공통 파일 동작에 필요한 타입/port를 contracts의 file 책임으로 옮기고 auth는 identity·권한에 집중시킨다. WebDAV의 HTTP 인증 context 연결은 별도이므로 파일 port 이동만으로 auth 의존성이 전부 사라진다고 하지 않는다. dashboard는 bounded Provider/read model을 유지하고 NativeProvider의 구체 Store adapter를 앱/native 조립으로 옮기는 방향이 적합하다.

filesystem의 M은 현재 NamespacePort 전체를 요구하지만 production allocator 호출은 operation 할당이다. 이미 있는 OperationAllocator로 좁힐 수 있는지 확인한다. reference backend의 ID 할당 의미를 보존하고, NFS Attributes와 filesystem Attributes의 변환을 이름이 같다는 이유만으로 모두 제거하지 않는다.

### F12. frame 할당과 codec/reference 결합은 측정 후 줄인다 — 후순위

[FrameCredit](../../crates/contracts/src/frames/mod.rs)은 `Box<dyn Any + Send>`이며 [reserve_credit](../../crates/streaming/src/frame/mod.rs)는 frame마다 Box를 만든다. local-only credit을 구체적인 이동 전용 token으로 바꾸면 이 명시적 할당·downcast를 줄일 여지는 있다. 그러나 foreign credit 거부·정확히 한 번 반납·마지막 Bytes clone 수명·producer completion·terminal gate를 그대로 보존해야 한다. 현재 p99 회귀의 원인으로 실증한 사항은 아니다.

native Pool은 `blob`에서 CDC/codec을 재사용하면서 reference BlobStore와 같은 crate에 의존한다. codec 구현을 하나로 유지하고 먼저 모듈 경계를 선명하게 한다. package 의존성만 보고 reference 엔진 전체가 RSS에 올라온다고 판단하지 않는다. 새 codec crate/feature 분리는 실제 binary·build·역할 분리가 요구할 때만 한다.

codec 재사용을 위해 thread/authority마다 작업 공간을 상주시켜 idle 메모리를 늘리는 방식도 먼저 채택하지 않는다. 현재의 지연 생성·명시적 예약·요청 안의 context 재사용을 기준으로 실제 할당과 CPU 이득을 비교한다.

## 채택할 패턴과 적용 범위

| 패턴 | 적용할 곳 | 적용하지 않을 방식 |
| --- | --- | --- |
| Ports and Adapters | owner의 논리 연산, native/reference/remote 구현, 앱의 명시적 조립 | leaf helper마다 trait·Box·RPC 추가 |
| 기능별 command/query | read session과 publication, 파일/Registry/블록 명령의 결과 타입 고정 | 모든 프로토콜을 포괄하는 범용 Command/Reply bus |
| RAII·이동 전용 상태 | Snapshot·credit·OwnedRecord·PreparedBatch·admission·drain | future 종료만으로 실제 I/O 종료 선언, 모든 작은 값의 heap wrapping |
| Unit of Work | 같은 authority의 최종 metadata·본문 참조·결과 게시 | DB transaction·closure·physical Address의 네트워크 전달 |
| 명시적 상태 전이 | upload·publication·handoff·관리 journal | phase 문자열의 영속 의미를 무시한 일괄 형식 변경 |
| durable decision/outbox | cross-authority·reference 조율·통지 재전송 | 이미 ACK한 단계를 삭제하거나 timeout을 abort로 처리 |
| Adapter/의미 변환 | S3 객체↔파일, NFS/DAV 응답·오류와 파일 도메인 | 같은 이름의 타입을 근거 없이 한 구조체로 강제 통합 |
| bounded 실행 스케줄링 | 이미 있는 worker·credit·writer 예산, 필요한 fairness | virtual shard별 상시 actor/thread/mailbox, 한도 증가로 회귀 숨김 |

CQRS라는 이름으로 read DB를 하나 더 만들거나 모든 연산을 event sourcing으로 바꾸지 않는다. 복제 log/R1 형식은 별도 내구성 설계다. DI container·service locator·추상 factory 계층도 현재 수동 조립을 개선한다는 근거 없이 넣지 않는다.

## 목표 실행 구조와 코드 위치

아래는 목표이며 전부 구현된 경로가 아니다. 같은 프로세스에서는 직접 함수 호출한다.

```mermaid
flowchart TD
  G[Protocol frontend: wire and ingress auth] --> P[Feature port: object / file / registry / NFS / block]
  P --> L[Local owner service: direct call]
  P --> R[Remote adapter: bounded coarse RPC]
  R --> O[Destination owner service]
  L --> D[Local native driver: prepare and apply]
  D --> S[Local Pool / KV / Volume]
  O --> E[Destination native driver: prepare and apply]
  E --> T[Destination Pool / KV / Volume]
  B[Local node: shared budget and bounded work] -.-> L
  B -.-> D
  C[Destination node: own shared budget and bounded work] -.-> O
  C -.-> E
```

각 owner service가 use case와 검증한 authority 문맥을 실행한다. 로컬·목적지 node는 같은 실행 코드를 재사용하되 독립된 Store와 자원 소유자를 가진다. owner는 모든 도메인을 하나로 구현하는 거대 서비스가 아니라 검증 문맥과 실행 위치를 공유하는 경계다. 객체·NFS state·블록의 기능별 서비스는 분리한다. wire decode부터 tree lookup까지 virtual 호출을 겹겹이 추가하지 않는다.

| 현재 위치 | 목표 책임/위치 | 재사용할 것 |
| --- | --- | --- |
| `apps/.../catalog` | `node/catalog`: bounded routing·생성/retire workflow; native driver는 주입 | admission gate·catalog schema·retire 복구 |
| `apps/.../native/mod.rs`, lifecycle | `node/lifecycle`와 앱의 protocol 조립 | 실제 worker/pin 종료·NFS handoff·관리 journal |
| `node/{owner,objects}` | 기능별 owner executor와 legacy compat adapter | 직접 호출·현재 읽기 session·기존 ObjectService 호환 |
| `contracts/shard` | 논리 입력/결과와 local session 계약; wire schema는 transport에 별도 | 범위/버전 검증·bounded 결과·출력 전 capability 선택 |
| `s3/multipart`, `registry/upload` | 같은 crate의 protocol service와 HTTP adapter 분리 | stored SHA·quota·part ACK·publication ledger·cleanup |
| `nfs/server`, state | RPC 연결과 authority 실행/replay/state 경계 분리 | XDR·first-error·seqid·locks·grace·기존 batch 의미 |
| `filesystem`, `pool/filesystem` | 파일 의미와 native same-root participant 분리 유지 | sparse/base/delta·truncate·PreparedBatch·writer 밖 준비 |
| `pool/roots`, GC | 버전별 typed root 조합; 새 기능의 roots 등록을 검증 | 같은 snapshot·streaming mark·unknown format 실패·drain |
| `auth/user/storage`, dashboard provider | 공통 file port와 앱/native telemetry adapter | RBAC·protocol context·bounded UI snapshot |
| 후속 block | `contracts/block`, 기능별 executor, 별도 extent 의미 | Pool encoded storage·정확한 refs/GC·replication·credit |

이 표의 폴더를 지금 빈 상태로 만들지 않는다. 업무 이동을 한 번에 하나씩 수행하고 사용하지 않는 wrapper를 함께 제거한다. 기존 하위 폴더가 이미 한 책임을 맡으면 유지한다.

블록은 NFS 파일이나 S3 객체를 경유시키지 않는다. 작은 쓰기에 64KiB 파일 RMW·디렉터리·POSIX 잠금을 강제하지 않고 bounded extent/delta와 별도 논리 map을 사용한다. Read/Write/Flush/Discard·FUA·attachment generation/fencing·snapshot/clone을 함께 설계한다. 저장 엔진 재사용이 파일 metadata까지 전부 공유한다는 의미는 아니다. 초기 volume 하나는 한 authority에 두며 striping/다중 authority Flush는 별도 gate다.

## 연산·메모리·GC 불변식

1. 정상 route는 active dataset와 shard map의 작은 lookup이다. A개 활성 항목의 O(log A) 조회나 이미 선택한 owner의 직접 호출을 사용한다. 배치는 map 변경 시 계산하고 데이터 요청에서 모든 노드를 순회하지 않는다.
2. 큰 read/write의 메모리는 입력 크기 D가 아니라 admitted 작업 C·frame 크기 F·credit W·bounded codec 작업 공간으로 제한한다. 데이터 수에 비례하는 전체 chunk/namespace 인덱스를 RAM에 올리지 않는다. 실제 CDC/해시/검증의 O(D) 작업을 placement 계산으로 제거할 수는 없다.
3. 같은 payload는 준비·대기·소비·느린 replica 중 어디에 있든 한 예약과 소유권을 유지한다. `작업 예약 + 반환 결과 + queue의 소유 payload`를 같은 총 예산에 넣고 같은 bytes를 모델에서 두 번 더하지 않는다. 예산·allocator/RSS·cgroup·커널/TLS는 별도 계측한다.
4. 준비는 긴 writer/state guard 밖에서, 조건 재검사와 게시 순서는 authority 안에서 결정한다. 검증된 같은-generation 빠른 경로를 유지하되 새 root·owner/term 변경 시 재검사한다.
5. outcome/operation 이력이 남는 것과 body가 live인 것은 다르다. read pin·미해결 prepare·미적용 replication log·snapshot/backfill이 필요한 body는 살아 있어야 한다.
6. 새 block/replication 기능은 typed root provider와 format feature 검증을 함께 추가한다. 등록 누락이나 알 수 없는 record가 있으면 GC는 실패해야 한다. 배치 계산이나 TTL만으로 원격 참조가 없다고 판정하지 않는다.
7. 단일 물리 Store의 writer와 `m+3` durability 장벽은 유지한다. 더 적은 sync·Pack/log 통합은 R1의 새 형식·복구 증명을 통과하는 별도 작업이다.

## 실행 순서와 완료 조건

| 단계 | 변경 | 완료 조건 |
| --- | --- | --- |
| 1 | Catalog의 직접 dataset route·목록 복제 제거 | ordinary/legacy/dynamic share·reserved path·동시 retire 계약, hot route 목록 할당 0, 동일 active cap/예산 |
| 2 | 큰 state 결과의 예약 소유권·byte admission 정리 | 결과 보유 중 예약 유지, drop/cancel/decode 오류 회수, 여러 결과의 합산 예산·동시 작업 진행 검증 |
| 3 | 기능별 typed owner port와 전체 capability의 검증 경계 | clone/publication/outcome/immutable read를 포함해 policy·scope·admission 누락 없음; 로컬 IPC/RPC 0 |
| 4 | catalog/lifecycle·Registry·S3 use case의 실행 책임 이동 | 동일 영속 record/ACK/ledger/Unknown 의미, 앱 조립 단순화, coarse 경로의 왕복 수를 실제로 계산 |
| 5 | NFS authority 실행과 공통 file port 분리 | 유효 prefix/오류·replay·lock/grace·max4 batch·handoff 보존, wire parse/queue/state/IO 대기 분리 |
| 6 | 논리 ID·결정적 apply·authority scope·공통 node 자원 | 같은 command의 독립 replica 논리 결과 일치, 서로 다른 로컬 Address 허용, stale/foreign owner 거부, 여러 authority에서도 같은 총 예산 |

1·2는 각각 작은 독립 commit으로 시작할 수 있다. 3~6은 M2/M3의 전제와 맞춰 단계적으로 진행한다. 원격화를 위해 local prototype을 먼저 지우거나 완성되지 않은 새 backend로 일괄 전환하지 않는다. block과 R1 형식은 위 책임 경계를 사용하되 별도 구현 단계로 둔다.

변경마다 순수 위임 method 수를 따라 쓰는 테스트 대신 중요한 계약을 검증한다. 같은 snapshot/버전·최종 frame·실제 worker 종료·조건부 publication·ACK 후 복구·원본 삭제/GC·같은 UUID의 foreign instance를 포함한다. 테스트·fixture·환경변수·export·호출자를 함께 이식한다.

성능 변경은 고정 이미지/데이터/한도에서 S3·Registry·NFS 1MiB C4/16/32와 순서를 유지해 전후 비교한다. route lookup/할당, metadata 호출, handoff/queue 대기, 검증·codec CPU, wrapper bytes/sync, virtual/physical I/O의 범위를 분리한다. 기존 runtime에 없는 counter를 추정하지 않는다. idle30MB와 부하 RSS/VmHWM·client·프록시/커널을 구분하고, tail 회귀는 그대로 남긴다. 이전 fused-producer 실험의 회귀도 있으므로 “spawn을 하나 합치면 빠르다”를 전제하지 않는다.

## 이번 검토의 검증 범위

dependency metadata의 전체 normal graph, 발견 사항의 실제 symbol/행/SHA, 문서의 local link와 diff를 검사한다. 제품 코드가 바뀌지 않아 전체 테스트나 Docker/VM 부하는 다시 실행하지 않는다. 기존 M1의 644개 테스트와 실제 부하·GC·VM 재기동 증거는 해당 commit의 결과로만 인용한다.

성능 원인 확정, 새 프로토콜 적합성, 물리 전원 장애, 멀티노드 정합성은 이번 정적 검토로 검증되지 않았다. 이 문서의 설계 선택은 구현 완료 표시가 아니다.
