# M1 로컬 owner executor와 coarse read

상태: **로컬 구현·기능/복구 검증 완료, 성능 회귀 gate 남음**. 기준 코드는 `08541f1`, 기준 이미지는 shared Manifest feature2의 `435b303…`, 후보는 `34a5c882…`다. 디스크 형식·기존 동시성/메모리 한도를 변경하지 않는다. M2 cluster map·원격 통신·합의·M4 NFS state 이전은 구현하지 않았다. [실측 보고서](../../deploy/verification/2026-11-17-m1.md)를 함께 본다.

## 책임과 실제 호출

`crates/node`의 `Owner`는 이미 scope가 정해진 `Arc<dyn ObjectService>`를 받아 `ShardService::read/execute`를 실행한다. `LocalObjects`가 기존 ObjectService를 제공해 단계적으로 연결한다. runtime 의존성은 contracts/model이며 socket·HTTP·worker pool·별도 cache가 없다. 로컬 경로는 직접 Rust 호출이고 RPC·IPC·직렬화는0이다. 물리 Pool owner와 lifecycle은 기존 native main이 계속 소유한다.

```text
S3 GET / Registry GET
  → 기존 read worker permit 취득
  → local ShardService.read
  → scoped backend open_read
  → ReadReply { object, body }
  → 같은 object로 조건·range·metadata 검증
  → body.copy 또는 body.frames 한 번 소비
  → 기존 bounded stream / 마지막 frame 검증 gate

Put/Delete/Rename/List
  → LocalObjects → Owner.execute → 기존 scoped ObjectService
```

Put의 durable 준비·조건·결정, immutable receipt의 get_range, publication ledger, clone cap은 기존 구현에 위임한다. M1 write facade가 여러 기존 트랜잭션을 합치거나 sync를 삭제했다고 주장하지 않는다. 같은 프로세스의 메서드 분리는 네트워크 왕복이 아니다.

## 읽기 계약

`contracts/shard`의 `ReadRequest`는 dataset/key와 선택적 expected ObjectVersion을 받는다. `ReadReply.object`는 metadata 한 벌을 소유하고 `body`는 `Box<dyn ReadBody>`다. body는 consume-once copy/frames를 제공한다. ScopedObjects는 public key만 변환하고 metadata Vec를 복제하지 않는다.

이 body는 로컬 소유권 핸들이며 RPC wire DTO가 아니다. 현재 trusted local call에는 기존 gateway 인증이 적용된다. 아직 principal/deadline/authority incarnation/remote outcome protocol을 구현했다고 표시하지 않는다. 외부 네트워크에 이 trait를 그대로 노출하지 않는다.

`ObjectService.open_read`는 optional backend hook, `shard`는 optional owner capability다. NativeSmallObjects는 pinned read를 제공한다. threshold0/plain Storage 및 reference backend는 기존 immutable ObjectInfo 읽기 의미의 upfront fallback을 사용할 수 있다. 이 fallback을 native same-Snapshot fast path로 표시하지 않는다. capability 선택은 출력 전에 하며, 오류/부분 출력 뒤 두 번째 경로로 다시 읽지 않는다.

## Native snapshot과 fused describe

1. 기존 Store budget에서 bounded head 소유권을 예약한다.
2. Snapshot을 하나 취득한다. `MetadataStore::describe_at`가 이 Snapshot을 소비해 OBJECTS record와 application metadata를 함께 decode한다.
3. table/value guard가 끝난 뒤 `ReadTransaction::into_snapshot`이 같은 Snapshot을 반환한다. 남은 guard가 있으면 Conflict이며 permit을 추가 clone하지 않는다.
4. Snapshot과 선택한 receipt가 Native ReadBody로 이동한다. READ2MiB·Manifest4KiB와 native active guard도 기존 예산 안에서 귀속한다.
5. 본문은 같은 root의 Stage/retired/shared header/Manifest/Locator를 읽는다. overwrite/delete가 나중에 발생해도 다른 버전으로 바꾸지 않는다.

`NamespacePort::describe_object`의 기본 구현은 reference 호환을 위해 head+object_metadata다. MetadataStore의 override는 authoritative Namespace record에 이미 있는 metadata를 이동한다. Native logical get은 table registry1+OBJECTS row1로 검증했다. namespace·operation key identity/committed record 검사는 유지하며, 관계없는 operation-history 전체의 건전성을 GET마다 증명하는 API는 아니다. decision/history 조회는 해당 경로에서 계속 검증한다.

`Snapshot::belongs_to`는 같은 UUID만이 아니라 동일 Store의 Arc identity를 검사한다. 별도 복제 이미지에 같은 group UUID가 있어도 foreign Snapshot을 받아들이지 않는다.

## 수명·한도

read worker를 Snapshot 취득 **전** 확보해 대기 중인 요청마다 Snapshot/READ workspace를 만들지 않는다. OpenedRead는 read를 permit보다 먼저 drop한다. If-Match/range/metadata 오류나 취소에서도 Snapshot이 끝나기 전에 다른 요청에 read 슬롯을 돌려주지 않는다.

copy는 Snapshot1개를 기존 Manifest cursor에 이동한다. frames는 cursor의1개와 raw chunk loan Scope의1개로 기존 최대2개를 사용한다. max_read_views=1이면 frames 미지원으로 선언해 copy를 upfront 선택한다. 새 view를 추가하거나 한도를 올리지 않는다. frame의 마지막 clone까지 Snapshot/READ lease와 기존 read permit의 소유권을 유지한다. 일반 copy가 소유 버퍼로 데이터를 복사한 뒤에는 기존 소유권 규칙을 따른다.

body를 얻은 뒤 drain이 시작돼도 이미 취득한 Snapshot·active·lease로 소비할 수 있다. 새 Store admission을 다시 요구하지 않는다. drain/GC는 남은 직접 reader와 frame pin이 끝나야 진행한다. blocking worker future를 취소해도 실제 작업이 끝날 때까지 guard는 그 작업에 남는다.

## shared filesystem 경로

FileObjects의 read reply는 metadata를 한 번 반환하고 본문에는 FileReference·size·기존 FileSystem Arc만 보관한다. metadata 전체를 body에 복제하지 않는다. 추가 body/lease 소유권은 native Store의 기존 budget에 예약한다.

파일 본문은 기존 `read_version`과 base verified-frame 경로를 재사용한다. 부분 변경/희소 파일은 기존 bounded copy다. concurrent write로 버전이 바뀌면 Conflict를 반환하고 성공한 응답에 버전을 섞지 않는다. 이 경로는 Native Blob의 pinned namespace Snapshot과 같은 구현이 아니며, 기존 성공/충돌 의미를 유지한 version-checked source다. GET 범위 overflow는 output 전에 거부한다.

apps의 Routes와 Catalog guard는 open_read capability를 전달한다. Catalog의 dataset admission은 body의 실제 copy/frame 작업이 끝날 때까지 유지하고, 기존 owned frame의 physical pin과 read permit은 기존 stream 규칙을 따른다. reserved mountpoint 검사·권한·dataset retire 정책을 우회하지 않는다.

NFS는 기존 local FileSystem/backend·atomic group을 그대로 재사용한다. 새 RPC를 넣거나 gateway state를 분산 authority로 옮기지 않는다. 따라서 NFS 부하는 shared Store 변경의 회귀 검사이며 remote NFS executor 성능 결과가 아니다.

## 검증 범위

- 실제 native owner의 조건부 Put/CAS·Rename/List·삭제·immutable old receipt·재시작.
- metadata와 body의 같은 Snapshot, namespace overwrite/delete 후 이전 버전, foreign Store 거부.
- view1 copy·view2 loan·마지막 frame/drop·drain·lease 회수, 기존 physical/typed GC·publication fault.
- read2 슬롯으로 세 번째 open이 실행되지 않음, 조건/metadata/range 오류와 취소/late terminal 오류에서 정상 정리.
- FileObjects의 기존/새 읽기에서 concurrent mutation 시 Conflict, metadata 단일 소유와 service drop 뒤 읽기, range 오류 전 output0.
- S3/Registry 기존 API와 native daemon의 실제 조립을 포함한 workspace 통합·strict Clippy·fmt.

프로세스 idle30MB·peak RSS/VmHWM·cgroup/kernel/TLS는 별도 측정한다. 구조적 예약·읽기 수 감소를 실제 처리량/p99 개선으로 대신하지 않는다.

## 실제 부하 정의

고정 모집단은 S3 PUT/GET, Registry POST+PUT/GET, NFS durable WRITE/READ의6종이다. 각1MiB·C4/16/32·두 순서 `[4,16,32]`, `[32,16,4]`, cell당1024 attempts를 B-A-A-B로 수행한다. 총147456 attempts이며 protocol별 timer/단위는 구분한다. NFS는 application1MiB와 negotiated64KiB RPC를 혼동하지 않는다.

기준·후보는 같은 feature2 seed의 새 독립 복제본을 쓴다. engine32MiB/cache2MiB·active4/connection16/storage/read worker2·frame64KiB×2·app256MiB/proxy128MiB를 유지한다. client 메모리·CPU·검증 비용은 별도다. unique PUT, NFS의 제한된 address set에 매번 다른 generation을 쓰는 패턴도 유지한다.

이번 하네스는 명시적 preload에서 hotset을 만들고 GET cell은 HEAD로 존재/크기/digest만 검사한다. GET을 준비한다며 PUT하거나 STS를 매 cell 발급하지 않는다. per-run credential은 해당 working seed에서 갱신해 재사용하고 expiry를 검사한다. 양쪽에 동일하게 적용하며 API cell/timer/서명·body를 바꾸지 않는다. native counter의 command span과 실제 API wall anchor 기반 CPU/I/O window도 구분한다.

모든 원본 attempt·Root/sync/wrapper bytes·virtual IOPS/WAF·host/guest 경합·source/image/config/실패 증거를 보존한다. 최종 버전에서 GC/readback·fresh ACK 후 guest 강제 종료/재부팅을 검증한다. 원자료 secret scan/member SHA 확인 후 테스트 소유 자원을 정리하고 기존 image/cache/VM·shared target을 보존한다. 물리 NVMe 전원 장애를 검증했다고 표시하지 않는다.

## 실제 결과와 남은 gate

workspace 테스트644개 통과·실패0·ignored3, strict Clippy·fmt를 통과했다. 고정 B-A-A-B의147456 attempts는 모두 성공했다. source/종류/C별4096개 원본을 합쳐 p99를 계산했으며 느린 요청을 제외하지 않았다. 현재 Rust/Cargo530개 파일은 빌드한 후보 snapshot과 동일하다.

메인 프로세스의 부하 후 idle RSS는 기준 최대28.336MB, 후보 최대28.299MB로 목표30,000,000B 이내였다. OS VmHWM은 기준 최대30.683MB, 후보 최대30.712MB다. 프로세스 RSS·cgroup의 file/kernel/sock·TLS proxy·서버 VM·별도 client 메모리는 같은 지표가 아니다.

성능은 혼재한다. NFS WRITE C32 p99는651.164→612.512ms지만 NFS READ C32는202.368→322.570ms, Registry GET C32는120.373→158.976ms, S3 PUT C16은242.153→354.197ms다. 전반적인 성능 개선이나 p99 회귀 해소를 달성했다고 표시하지 않는다. 비슷한 쓰기량에서 flush 대기가 늘어난 구간과 같은 기준 코드의 큰 실행 간 변동을 보존했다. 이는 관측된 상관관계이며 회귀 전체가 호스트 원인이라는 증거는 아니다. 기존 runtime frame counter도 metadata 호출 counter로 해석하지 않는다.

최종 후보의 실제 부하 이미지에서 GC는974807→524361행을 정리했다. 새 Registry shared alias·현재 S3/Registry ACK 표본·NFS128MiB의 해시를 GC 후 검증했다. 별도 새1MiB ACK 뒤 owner drain 없이 해당 VM hostagent를 SIGKILL하고 새 boot ID를 확인한 후 다시 읽었다. NFS128MiB는 실제 부하 직후·GC 후·강제 재기동 후 해시가 같다. 원본 postcheck의 S3 기대값 domain 오류는 실패 증거를 남기고 별도 corrected readback으로 검증했으며 timed population을 다시 실행하거나 바꾸지 않았다.
