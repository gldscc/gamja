# 코드베이스와 모듈 경계

폴더·crate 이름에는 `gamja-` 접두어를 붙이지 않는다. `gamja`는 실행 파일 이름이다. 폴더는 책임을, 하위 폴더는 처리 단계를 나타낸다. 공개 API는 `lib.rs`/`mod.rs`에서 필요한 타입만 노출하고 구현끼리 경로·DB 핸들·네트워크 주소를 공유하지 않는다. native 성능 경로의 동일-root 트랜잭션은 명시적 내부 hook으로 한정한다.

## workspace

| 경로 | 책임 |
| --- | --- |
| `apps/gamja/src/command/native/` | native CLI 분기·관리·오프라인 객체 명령 |
| `apps/gamja/src/daemon/native/config/` | 설정·경로·한도 검증 |
| `apps/gamja/src/daemon/native/backend/` | 객체/파일 dataset 라우팅, 인증 provider 연결 |
| `apps/gamja/src/daemon/native/control/` | 로컬 Unix 관리 소켓 |
| `apps/gamja/src/daemon/native/lifecycle/` | maintenance의 시작·종료 |
| `apps/gamja/src/backend/nfs/` | 공통 FileSystem → NFS backend 변환 |
| `apps/block-csi/` | Block CSI Controller·Node(`block.gamja.io`), Redfish 전원 장애 복구, 온라인 lane 이전, 커널 맵 발행 및 장치 수명 관리 |
| `apps/control-plane/` | 독립 배치·토폴로지 제어면 바이너리(데이터 I/O 경로에서 조회하지 않음) |
| `apps/bench/` | 재현 가능한 native storage API benchmark와 결과 파일 |
| `crates/model/` | ID·receipt·객체 version·요청/결정·오류 |
| `crates/contracts/` | 스트리밍 storage/namespace/object/state/block 계약 |
| `crates/streaming/` | 동기 저장소 생산자와 HTTP·동기 소비자를 잇는 재사용 payload pool·소유권·예산 수명 |
| `crates/storage/` | prepare·commit·결정 조회·통지/outbox 조율 |
| `crates/node/` | M1 로컬 owner의 coarse read/execute와 ObjectService adapter; 네트워크·추가 scheduler 없음 |
| `crates/metadata/` | Namespace·조건부 공개·작업 결정·publication ledger |
| `crates/filesystem/` | inode·directory·sparse extent·파일 속성·복구 |
| `crates/objects/` | S3식 ObjectService ↔ FileSystem 의미 변환 |
| `crates/s3/` | SigV4·S3 요청/오류·multipart·체크섬 |
| `crates/nfs/` | ONC RPC/XDR·NFSv4.0·세션/lock/lease·handoff |
| `crates/webdav/` | 인증 HTTP 리스너의 `/dav/SHARE/` 프로토콜 어댑터, 영속 DAV lock, NFS와 동일 파일시스템 공유 |
| `crates/registry/` | OCI Distribution HTTP·blob upload·manifest/tag/referrers·repository 권한 계약 |
| `crates/auth/` | OIDC·권한 매핑·STS·단일 복구 admin |
| `crates/placement/` | Pool 용량·가중치·장치 정체성 기반 S3·NFS·Block 샤드 배치 계산과 발행 기록 |
| `crates/pool/` | native 소유자(단일 `gamja-native-pool` 포맷), 공통 승인 런타임(`pool::approval`), Block owner(`block::cold` 포함)와 각 논리 역할의 raw 연결 |
| `crates/kv/` | native `volume::Store` 위 typed table 인터페이스(`KVT1` 레지스트리·바이너리 코덱) |
| `crates/volume/` | 물리 디바이스·단일 포맷(packed tree page·banked witness·witnessed root)·checked 페이지·COW tree·예산·재사용·공통 승인 저널(`journal::approval`) |
| `crates/blob/` | 순수 스트리밍 FastCDC chunking 및 bounded Zstd/RAW compression codec |
| `crates/transport/` | 일반 Metadata/Blob·제어면·Block RPC 어댑터, native 기본 배치에서 외장 저장 에이전트로는 미사용 |
| `drivers/block/` | Linux 커널 `blk-mq`·kTLS Block 클라이언트 모듈, RCU 맵 교체·lane 정지/재연결·tracefs 지연 진단 |

`dashboard`는 별도 UI/API 모듈이다. native daemon에 연결되어 있는지와 독립 UI 구현 여부를 구분하고, 저장소 소유권을 맡기지 않는다.

## 내부 책임 분할

`volume/device`는 I/O와 디바이스 멤버십, `format`은 단일 온디스크 byte layout(packed tree page·banked witness·witnessed root), `space`는 free inventory, `tree`는 페이지 자료구조다. `transaction`은 read-view·writer·overlay·commit·maintenance 수명을 제어하고 `budget`은 예약을 집계한다. `journal/approval`은 고정 슬롯 충돌 스케줄러(`Schedule`), 디스패치 실행기(`Executor`), 세그먼트 승인 저널(`ApprovalJournal`)과 체크포인트·재생 경계를 소유한다. 디바이스 형식 코드는 IAM이나 파일 경로를 알지 않는다.

`pool/blob`은 native Chunk Index·공유 불변 Manifest·payload를 소유한다. `encoded`, `batch`, `atomic`, `stage`, `read`, `identity`를 구분한다. `pool/protocol/state`는 작은 record와 큰 snapshot의 pointer·본문 수명·cleanup을 관리한다. `pool/roots`는 한 고정 snapshot의 논리 참조만 열거한다. GC가 불완전한 enumeration을 근거로 회수하지 않게 callback 오류를 전달한다. `pool/block`은 COW Block 샤드 owner, `block/cold`(유휴 구간 히트 추적과 불변 Zstd 프레임 압축 sweep), 온라인 lane 이전을 소유한다. `pool/approval`은 세 프로토콜의 공통 승인 런타임과 워커 전달을 조율하고, `pool/owner`는 이 모듈들을 단일 `gamja-native-pool` 포맷의 같은 Store에 조립한다.

`filesystem/data`는 read/write/truncate/intent/atomic/sync, `directory`는 lookup/create/remove/rename, `object`는 stage/publish/metadata와 idempotent publication, `lifecycle`은 열린 inode와 orphan 회수다. 큰 업로드와 작은 NFS 수정이 같은 코드 경로를 무리하게 강제하지 않으면서 같은 inode 상태를 공개한다.

`s3/object`, `multipart`, `bucket`, `authentication`, `server`는 프로토콜의 역할별 폴더다. S3가 파일 경로를 직접 수정하거나 NFS stateid를 만들지 않는다. `nfs`의 backend 계약은 stable inode·논리 범위를 사용하고 Pack offset을 외부에 노출하지 않는다. `webdav/{request,filesystem,locking}`은 인증된 HTTP 리스너에서 NFS와 같은 파일시스템 포트를 공유하고 Pool 기반 영속 lock과 조건부 게시를 소유한다.

`placement`는 Pool 용량·가중치·backing device 정체성으로 S3·NFS·Block 배치 계획을 계산하며, `apps/control-plane`은 그 결과를 독립 토폴로지 권위로 보관하되 데이터 owner I/O 경로에 끼어들지 않는다. `apps/block-csi`는 Controller(`controller/`·`failover/`)와 Linux Node(`node/`·`kernel_map`)를 분리해 mTLS owner 라우팅, Redfish 전원 확인 기반 writer 차단, 온라인 lane 이전을 담당한다. `drivers/block`은 커널 `blk-mq`·kTLS 소켓으로 owner RPC를 직접 수행하고 RCU 맵 교체와 tracefs 지연 진단을 제공한다.

`registry/server`는 config/runtime/router/spool, `upload`는 start/append/finish/cleanup, `manifest`는 typed JSON과 발행/삭제, `discovery`는 bounded pagination을 담당한다. Storage 계약과 HTTP의 wire 오류·인증을 분리한다. `volume/tree/point`는 단일 페이지를 빌리는 조회, `node/key`·`node/value`는 읽기/쓰기에서 공유하는 descriptor codec이다.

`streaming/pool`은 payload slot과 메모리 예약을 소유하고, `writer`는 동기 생산자, `reader`는 async Receiver와 동기 Reader를 제공한다. S3 GET, registry GET과 registry 업로드 조립·mount가 이 구현을 공유한다. 인증·ObjectService·디바이스 경로는 알지 않는다. `Bytes::from_owner`로 payload 소유권을 넘기고 마지막 clone/slice가 해제되어야 slot을 재사용한다. producer·queue·소비자가 가진 frame을 합쳐 설정된 slot 수를 넘지 않는다.

`pool/blob/read`의 범위 요청은 encoded 입력 버퍼와 `blob/compression::Decoder`를 요청 안에서 재사용한다. RAW는 입력을 빌리거나 이미 가진 Vec 소유권을 넘기며 별도 decoded 복사본을 만들지 않는다. 압축 청크에만 Zstd context·출력 버퍼를 만들고 요청 종료 시 해제한다. 청크 크기·길이·해시 검사는 유지한다. HTTP 소유 payload로 옮기는 한 번의 복사와 디바이스·소켓 I/O는 별도이므로 전체 경로를 zero-copy라고 부르지 않는다.

## 의존 방향과 서비스 분리

`model → contracts` 위에 조율·게이트웨이·저장 구현을 놓는다. `storage`는 구체적인 MetadataStore·DB·로컬 파일을 알지 않는다. S3는 ObjectService/StateStore/credential provider, NFS는 filesystem backend/StateStore, registry는 ObjectService/StateStore/Authorizer를 호출한다. main만 구체 구현과 설정을 조립한다.

현재 **한 메인 + 내장 Pool + drain**이 `embedded` 기본 운영 구조다. 독립 배치 제어면(`apps/control-plane`), `crates/placement`, Block CSI(`apps/block-csi`)와 커널 클라이언트(`drivers/block`)는 구현되어 있으며, 외장 Storage Agent·자동 클러스터 발견·다중 복제본(`replication`)은 아직 미구현이다. 멀티노드 `distributed` 배치의 예정 경계는 [별도 코드베이스 설계](design/multinode-codebase.md)에 정리했다. `node`와 로컬 coarse ShardService는 M1에서 구현했으며 `cluster`·`replication`·원격 실행 서비스는 후속 단계다. 빈 crate나 실행 서비스를 미리 추가하지 않는다.

나중에 게이트웨이 등을 별도 서비스로 옮길 때는 계약에 request identity·인증·버전·bounded stream·결과 불명확 상태를 보존해야 한다. native 내부의 DB transaction이나 AtomicBlockWriter를 RPC로 노출하지 않는다. 원격 구현은 prepare/결정/outbox를 사용한다. 서비스 분리를 위해 모든 로컬 요청에 직렬화·IPC를 강제하지 않는다.

멀티노드 정상 경로는 기존 head/read·Metadata/Blob 메서드를 각각 RPC로 proxy하지 않는다. 같은 authority의 read·조건·본문, mutation·quota·replay를 owner 안에서 실행하는 새 capability를 두고, local adapter에서는 같은 함수를 직접 호출한다. replica apply는 primary가 선택한 논리 IDs를 적용하되 physical Address는 로컬에서 만든다. 현재 Pool의 SYSTEM_DATASET·role/counter는 authority scope로 격리해야 하며 Snapshot·EncodedBlob·동일-root hook을 portable command로 직렬화하지 않는다.

[M1 로컬 구현](design/m1-local-owner.md)은 `contracts/shard`의 ReadReply/consume-once ReadBody·Command와 `node/{owner,objects}`를 연결한다. NativeSmallObjects는 metadata를 decode한 Snapshot을 본문에 이동하고 FileObjects는 기존 version-checked 읽기를 재사용한다. native Routes/Catalog는 capability와 admission을 전달한다. S3/Registry는 read 슬롯을 open 전에 확보하고 metadata 조건/range를 검증한 뒤 본문을 한 번 소비한다. NFS state의 원격 실행·replication·cluster identity는 아직 이 경로에 없다.

[내부 아키텍처 검토](design/internal-architecture-review.md)는 이 상태에서 원격화 전에 정리할 책임을 구체화한다. 우선 Catalog의 목록 복제/순회를 직접 routing으로 바꾸고, 큰 반환 결과의 예약 수명을 보강하며, publication/clone을 포함한 owner 검증 경계를 정리한다. protocol use case·NFS authority·논리 ID/시각·공통 node 예산은 그다음 이식한다. 로컬 RAII·동일-root participant·범용 decision/outbox는 재사용하며 저장 형식 변경이나 전면 재작성으로 취급하지 않는다. 검토 문서의 목표 폴더와 계약은 아직 구현된 기능이 아니다.

## 수명과 오류

모든 큐·캐시·세션·결과·writer waiter에는 상한을 둔다. 입력·출력 전체를 `Vec`으로 읽는 편의 경로를 큰 객체에 쓰지 않는다. 압축·해시와 긴 stream은 제한된 worker에서 처리한다. 취소된 future가 끝났다는 이유로 실제 blocking worker가 종료되었다고 가정하지 않는다. `streaming` 예약은 버퍼 할당 전에 취득하며 writer·receiver·마지막 frame 소유권까지 모두 끝나야 해제된다. native S3와 registry는 같은 기본 32 MiB Store 예산을 사용한다. 길이가 짧으면 실제 필요한 버퍼 크기·개수만 줄이고, 부족한 예산을 별도 무제한 큐나 새 예산으로 우회하지 않는다. [상세 불변식](architecture.md#스트리밍-버퍼와-메모리-소유권)을 따른다.

작업 결정·publication result는 본문의 수명과 구분한다. COMMITTED 결정은 abort할 수 없다. outbox ACK가 실패하면 다시 통지하고, 이력 전체를 매번 시작 시 읽지 않는다. 파일 recovery backlog와 protocol body cleanup도 제한한다. 진짜 디스크 부족과 메모리/큐 포화는 다른 오류로 전달한다.

read snapshot은 잠깐 빌린 메모리뿐 아니라 물리 페이지 재사용을 막는 pin이다. drain/GC는 직접 디바이스 reader까지 확인한다. 해시 cache miss·signature 오류·truncated stream·unknown format을 빈 값이나 성공으로 바꾸지 않는다.

## 단일 native 온디스크 포맷

데이터 플레인과 제어면(`apps/block-csi`·`apps/control-plane`)의 구 파일/`redb` 저장소 의존성은 모두 제거하고 `volume::Store` 단일 엔진으로 통일했다. Gamja는 아직 미출시 단계이므로 온디스크 저장 형식은 단일 표준 포맷(packed tree page·banked witness·witnessed root·공유 불변 Manifest·`gamja-native-pool`)만 유지한다. `v1..v6` 포맷 버전 분기·구버전 호환·자동 형식 변환이나 마이그레이션 경로는 두지 않으며 규격과 맞지 않는 저장소는 명시적으로 거부한다.

## 추가 처리량 설계의 예정 경계

[추가10배 설계](design/throughput-10x.md#10-코드베이스-책임과-순서)는 NFS pipeline, FS prepare/publish, native publication/read plan, volume journal/delta/checkpoint, streaming frame credit의 책임을 나눈다. 공통 승인 경계는 `volume/journal/approval`과 `pool/approval`에 구현하며, 그 외 미구현 항목을 위한 빈 crate·폴더는 미리 만들지 않는다. 현재의 local atomic hook과 외부 서비스 계약을 구분하고, 단일 물리 writer·drain·같은 전역 메모리 예산을 유지한다.

## 준비·게시 및 frame 구현

`filesystem/data/atomic/prepare`는 owned one-shot 준비 객체와 게시 전 검증을 맡고, `pool/filesystem`은 native Snapshot pin·encoded plan·최종 Root 참여를 연결한다. `contracts/frames`는 optional object-aware source/sink 계약, `streaming/frame`은 payload 없는 credit pool·최종 frame gate·네트워크 수명을 담당한다. `pool/blob/read/owned`는 실제 chunk allocation/decoder 반환·두 loan·Snapshot/예산 수명을 맡는다. `objects`, `storage`, native Routes/catalog는 자신의 descriptor/권한/버전 경계를 검증한 뒤 위임한다. 내부 transaction·physical address를 외부 네트워크 계약으로 내보내지 않는다.

FS의 immutable export ID는 생성·열기에서 검증한 뒤 인스턴스의 고정 16바이트 필드에서 읽는다. protocol state의 빈 cleanup은 이웃 값 32개를 만들기 전에 작은 prefix probe로 판별하며, cursor lookahead로 최대 두 값을 읽을 수 있다. Registry GET의 worker handoff·fused producer 실험은 tail 회귀로 채택하지 않았고, Registry 전체 구현을 기준 코드로 복원했다. 한도·형식을 유지한 검증과 남은 성능 변동은 [측정 보고서](../dev/verification/2026-11-17-tail.md)에 남긴다.
