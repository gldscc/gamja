# 논리 Pool과 SSD별 Store

S3 버킷·객체 키·버전, NFS export·파일핸들, CSI 볼륨 ID·논리 오프셋은
그대로 사용한다. 논리 Pool은 이름과 배치 정책, 용량 및 장애 도메인을 묶는다.
로컬 Store의 장치는 기존 다중 SSD Group 또는 독립 SSD 한 개로 구성한다.
같은 논리 Pool에 두 구성을 함께 배치할 수 있다. 각 Store는 자신의 COW 루트,
writer, 체크포인트, 저널, GC, 장치 개방과 재시작 복구를 전담한다.

현재 `Pool::id()`는 온디스크 Store UUID다. 제어면에 별도의 `LogicalPoolId`
및 Store membership을 두고, 기존 라우트와 인증 증명의 Pool UUID는 계속 실제
Store를 가리키게 한다. 이미 공개된 논리 식별자는 카탈로그 레코드에서 기존
식별자와 연결한다. 드라이브 교체·샤드 이전에 따른 물리 위치 변경으로 논리
식별자를 다시 발급하지 않는다. [로컬 Pool](
../../crates/pool/src/owner/mod.rs) · [Block 라우트](
../../crates/contracts/src/block/relocation.rs)

## 권위와 정상 경로

| 상태 | 소유자 |
| --- | --- |
| 논리 Pool, Store 등록, 실제 장치·노드·장애 도메인, 예약 용량 | 제어면 배치 권위 |
| `(논리 Pool, 프로토콜, 리소스, 샤드)`의 게시된 Store와 epoch | 버전이 있는 배치 맵 |
| 데이터와 프로토콜별 일관성 단위, 승인 기록, 복구 가능한 로컬 루트 | 라우트가 지정한 Store |
| 현재 라우트 스냅샷과 연결 | 각 게이트웨이와 CSI 워커 |

기존 `placement::Request::plan`의 논리 단위, 가중치, 이동 바이트 예산,
라우트 CAS와 영속 이전 증명을 재사용한다. 기존 노드의 SSD 증설·제거는 노드 이름과 별개로 `growth.joining_stores`와
`drain_stores`로 지정한다. 배치기는 이를 기존 노드 선택자와 함께 Store
집합으로 해소한다. 인벤토리의 `backing_devices`에 Store의 모든 물리 장치
ID를 넣는다. 독립 SSD Store의 목록에는 ID가 하나만 들어간다. Store 단위
이동과 Block의 SSD 배치 제약은 모든 멤버의 ID를 대조한다.
인벤토리의 ID는 운영자가 확인한 물리 식별자로 입력한다. 같은 SSD를 공유하는
파티션·PVC·장치 별칭은 같은 ID다. [배치 계획](
../../crates/placement/src/lib.rs) · [라우트 게시](
../../crates/placement/src/publication.rs) · [장치 도메인](
../../crates/volume/src/device/queue.rs)

### 실제 장치 등록과 교체

제어면은 논리 Pool 안에서 Store UUID와 장치 집합을 함께 등록하고,
노드에서 확인한 실제 장치 집합이 등록과 일치해야 배치 대상으로 게시한다.
확인은 노드가 열어 둔 멤버와 저널의 핸들을 기준으로 한다. 장치 경로나
런타임 큐의 major/minor는 별칭과 재부팅에 따라 달라질 수 있다.
장치 식별을 마칠 수 없는 경우 물리 분리 승인을 보류한다.

기존 Group에 SSD를 멤버로 추가하는 작업은 기존 Store UUID를 사용하고
멤버 집합을 갱신한다. 새 독립 Store는 자기 UUID와 장치 집합을 등록한다.
기존 Group의 루트와 승인 상태를 재작성할 필요 없이 필요한 샤드만
이전한다. 새 목적지는 사용자 데이터와 프로토콜 메타데이터의 영속화,
원본 writer의 차단과 successor epoch가 모두 확인된 뒤 게시한다.
실행 중의 그룹 멤버 교체나 온디스크 상태 복구는 각 Store의 기존
내구성 계약을 따른다.

현재 인벤토리 입력 검사는 같은 물리 장치 ID를 명시한 배치 충돌을
검출한다. `gamja native info <config.toml>`은 열린 Group 멤버에서
관측한 `kernel_backing_devices`를 JSON 배열로 출력한다. Linux에서는 파티션을
상위 블록 장치로 정규화하며, ID는 커널이 보고한 WWID의 BLAKE3 해시로
표시한다. 멤버 중 하나라도 확인할 수 없으면 `null`이다. 이 ID는
커널의 블록 장치를 식별한다. NVMe namespace 여러 개가 같은 SSD를 공유하거나
게스트 장치 여러 개가 같은 호스트 장치를 사용할 수 있으므로, 물리 장치
분리는 별도로 확인한다. 로컬 Block·Files Store 이전 실행기는 계획과
승인의 장치 목록을 대조하고, 데이터를 옮기기 전에 실제 이전에 사용할
Group 멤버 핸들에서 동일한 WWID 기반 목록을 확인한다. 해당 Store의
저널 디렉터리도 승인된 장치 집합에 속해야 하며, 저널 파일은 확인한
디렉터리의 파일시스템에 있어야 한다. 실물 장치 증명과 다른 Store까지
포함한 제거 승인은 별도 단계다.
전용 S3 복제본의 서명된 Store 인스턴스 ID는 복제 절차에서 발급되며,
물리 장치 확인에는 열린 핸들에 대한 별도 증명이 필요하다.

### 정상 I/O

S3는 기존 로컬 키 범위 인덱스에서 샤드를 찾는다. NFS는 슬롯과 dataset
바인딩을 사용한다. Block은 기존 stripe와 lane 계산을 그대로 사용한다.
샤드를 정하면 게시된 `OwnerMap`의 슬롯에서 담당 Store를 찾는다. 동거
Store는 직접 호출하고, 원격이면 해당 owner에 한 번 호출한다. 범위 인덱스
검색과 별개로 owner 슬롯 조회 비용은 O(1)이다. 제어면 요청은 배치 갱신과
이전에 사용하며 정상 I/O 경로의 제어면 RPC는 0회다. [OwnerMap](
../../crates/contracts/src/routing.rs) · [커널 맵](
../../drivers/block/README.md)

SSD 수를 늘릴 때 노드 공통 요청·전송 크레딧과 메모리 총량은 유지한다.
`StoreId → Arc<Pool>` 등록부에서 Store를 한 번 열어 여러 어댑터가 참조하게
한다. 기본 캐시와 버퍼를 SSD 수만큼 중복 할당하지 않고, 합산 Store 메모리·캐시
및 read view·writer waiter 한도를 분할한다. 같은 물리 SSD를 공유하는 data
file과 journal sidecar에는 같은 장치 큐를 적용한다. 독립 SSD에는 각자의 큐,
루트, writer, 복구 상태를 둔다. [로컬 writer admission](
../../crates/volume/src/transaction/write/admission.rs) · [장치 큐](
../../crates/volume/src/device/queue.rs)

## 프로토콜 경계

- **S3**에서는 한 객체의 버전, 조건부 게시, multipart 완료와 해당 본문을
  같은 쓰기 권위에 둔다. 정렬 범위와 페이지 커서를 유지한다. 키 범위를 옮길
  때 원본을 차단하고 본문·메타데이터와 활성화 증명을 검증한 뒤 successor를
  게시한다. 전역 LIST는 관련 범위만 조회해 병합한다.
- **NFS**의 첫 도입 단위는 기존 Files dataset이다. inode, generation,
  export 인증 비밀과 세션·잠금 상태를 유지한다. 같은 Files dataset을
  공유하는 NFS와 S3는 동일 Store를 사용하며 이동 때 캐시와 라우트를 함께
  교체한다. 이 범위에서는 기존 atomic rename을 로컬 트랜잭션으로 유지한다.
  동일 export 안을 여러 Store로 분할하려면, 디렉터리·inode 사이의 rename과
  링크를 다루는 namespace 권위와 장애 복구를 먼저 구현한다. [NFS 핸들](
  ../../crates/nfs/src/server/operations/mod.rs) · [Files owner 전환](
  ../../apps/gamja/src/daemon/native/nfs_exports/placement.rs)
- **Block**의 lane 순서, PVC ID, writer generation, stripe geometry는
  유지한다. Store당 Block owner 하나에서 시작하고 같은 owner에 여러 볼륨의
  lane을 둔다. 현재 Sector journal binding은 Store 제어 이미지와 한 shard를
  영속 연결한다. 한 Store에서 여러 Sector shard를 열려면 독립 바인딩과
  sidecar 이름 공간이 필요하다. SSD 위치와 노드 anti-affinity를 각각
  평가한다. [Sector 바인딩](
  ../../crates/pool/src/block/journal.rs) · [lane 이전](
  ../../apps/block-csi/src/controller/control/relocation.rs)

Store 단위의 dedup과 압축을 유지한다. 기존까지 같은 Store에 있어 재사용하던
청크가 분할 뒤 다른 Store에 존재할 때는 추가 참조 모델이 필요하다. Store
사이에서 청크를 공유하려면 durable reference와 추적 가능한 GC 경계를 먼저
도입한다. 중복률이 배치 비교를 좌우하지 않도록 첫 실험은 서로 겹치지 않는
코퍼스를 쓰고, 중복 코퍼스의 공간과 처리량은 따로 측정한다.

## 필요한 곳에서만 조율

일반 S3 PUT, NFS WRITE, Block WRITE는 자기 Store의 승인 경계만 기다린다.
Block 볼륨 FLUSH는 제출자가 앞선 쓰기를 정리한 다음, 게시된 활성 lane의
고유 Store 집합에 barrier를 보내 모두 성공한 뒤 완료한다. 처음에는 현
`flush_targets`와 커널 fan-out의 보수적인 활성 lane 범위를 유지한다.
이전 중에는 원본이 그 lane의 앞선 승인·FLUSH를 끝내고 영속 fence를
남긴 뒤에만 새 route를 쓴다. 이전 epoch 요청은 원본에서도 차단한다.
중간 실패는 이미 승인된 다른 lane의 durability를 되돌리지 않는다.
[Block FLUSH](
../../crates/node/src/block/mod.rs) · [영속 이전 게시](
../../crates/placement/src/publication.rs)

여러 Store에서 실제 원자성이 필요한 namespace 변경은 해당 참여 Store에
준비와 idempotent 결정 기록을 남기고, 그 작업의 namespace 권위에서만
커밋 결정을 내린다. 준비된 효과는 결정과 연결해 노출한다. 참여 Store의
writer는 원격 응답을 기다리는 동안 점유하지 않는다. 재시작은 영속 결정을
기준으로 완료하거나 정리한다. 일반 data write는 그 결정 경로를 거치지
않는다. 초기 도입은 원자성 범위를 한 Store에 배치한다.

장치가 동일한 다중 멤버 Group의 commit은 Group writer 하나 아래 멤버를
차례로 동기화한다. 독립 Store는 다른 SSD의 FLUSH 완료를 기다릴 이유가
없다. 다만 가장 바쁜 SSD나 공통 NIC·CPU·메모리 크레딧이 포화되면 합산
처리량도 그 자원의 상한을 받는다. SSD가 물리적으로 사라졌을 때 단일
복사본으로 데이터 무손실을 약속할 수 없으며, 해당 범위는 복구 가능한
owner가 확인될 때까지 차단한다. [Group 루트 게시](
../../crates/volume/src/device/commit.rs)

## 같은 장치 세트에서 검증할 비교

| 셀 | 배치 |
| --- | --- |
| A | 전용 물리 SSD D0…Dk를 한 Group으로 열고 공유 writer를 사용 |
| B | 같은 D0…Dk를 SSD별 single-member Group으로 열고 논리 Pool에서 샤드를 배치 |
| 대조군 | 같은 실물 SSD의 독립 파일이나 파티션에 두 Store를 열어 writer 분리와 SSD 병렬화 효과 분리 |

운영 중인 다중 SSD Group의 증설은 별도 셀로 비교한다. A는 새 SSD를
기존 Group의 멤버로 추가하고, B는 기존 Group을 열어 둔 상태에서 같은
SSD를 독립 Store로 등록한 다음 이동 바이트 예산에 해당하는 샤드만
옮긴다. 각 비교의 기준 상태는 동일한 승인 데이터에서 시작하고, 같은 PVC와
export·버킷 식별자로 작업을 재개한다.

두 구성에서 실제 SSD ID·성능·용량, 총 메모리와 cgroup 제한, 작업자 수와
크레딧, 초기 사용량과 조각화, 데이터·압축·요청 순서와 내구성 설정을
동일하게 한다. S3 범위, NFS dataset, Block lane별 owner 매핑과 SSD별 실제
payload·metadata·proof·FLUSH I/O를 기록한다. A의 Group 할당 결과가 B의
목표 위치와 달라지면 부하 배치 차이를 분리해서 보고한다. guest 장치나
PVC 이름만으로 독립 물리 SSD를 판정하지 않는다.

- 고정 제공률의 무추적 ABBA·BAAB에서 S3 PUT/GET, NFS READ/안정 쓰기,
  Block READ/WRITE/FLUSH의 성공 처리량·p99·거절·재시도를 비교한다.
  셀마다 엔진과 장치 카운터를 구분한다. write amplification은 측정부터
  drain까지 모든 SSD에 발생한 기록 바이트를 동일 구간의 승인 논리 바이트로
  나눈다. 체크포인트, 증명, GC와 이전 기록도 구간에 포함한다.
- 각 SSD 단독으로 지속 가능한 성공 처리량을 재고, 별도의 제공률 증가
  실험에서 혼합 부하 포화점과 단독 합산 대비 효율을 측정한다.
- 요청 ID를 연결하는 진단을 무추적 비교와 분리해서 실행한다. Store writer
  대기, 같은 장치 큐 대기, 게스트 syscall, 호스트 스케줄링을 구분하고,
  각 SSD의 쓰기 승인과 여러 Store를 횡단하는 FLUSH에 장애를 주입한다.
- WRITE 승인 직후와 FLUSH 뒤 강제 종료해 같은 식별자로 다시 읽는다. 소스
  차단 전후, 목적지 게시 전후 및 게시된 뒤 재시작에서 이전 writer·오래된
  경로가 거부되는지 확인한다. 테스트 Store·볼륨·네트워크·자격 증명을
  정리하고 실제 장치 배치와 재현 조건을 남긴다.

## 현재 근거와 검증 범위

현재 호스트의 `diskutil list physical`에는 내부 물리 장치 `/dev/disk0`
하나만 확인됐다. 이번 Linux VM의 Store 이미지도 같은 ext4 게스트 장치에
있었다. 따라서 위의 **복수 SSD A/B 수치는 미측정**이다.

기존 [같은 SSD의 Files Store 분리 ABBA](
../../dev/verification/2026-11-21-linux-nfs-files-placement-mixed-abba.json)는
NFS만 독립 Store로 옮기고 S3·Block은 원래 Store에서 실행했다. 한 guest
ext4 장치와 합산 Store 32 MiB, cgroup 256 MiB, 요청 크레딧 4를 고정했다.
낮은 제공률 반복의 성공 요청 p99 중앙값은 Block 5.58→18.45 ms,
NFS READ 7.08→20.81 ms, NFS WRITE+FLUSH 13.82→27.52 ms,
S3 PUT 22.31→50.74 ms였다. 게스트 쓰기 바이트 대비 승인 바이트의
중앙값은 1.326×→1.321×였다. Block과 NFS READ의 실제 제공률 편차가
2% 기준을 넘겼으므로 이 값으로 지속 처리량 상한이나 독립 SSD 효과를
판정할 수 없다. 완료된 요청의 프로토콜 재시도는 0건이었다.

[같은 SSD의 실제 커널 CSI 비교](
../../dev/verification/2026-11-22-kubernetes-csi-lane-shared-pool-mixed.json)도
공유 Store와 독립 Store의 대조 근거다. 제공률과 프로토콜 조합을 맞췄으나,
같은 SSD에서 다른 Store를 사용했고 복수 SSD의 물리 병렬화는 검증 범위
밖이다.

[커널 PVC와 미사용 Group 멤버의 FLUSH 비교](
../../dev/verification/2026-11-23-kernel-pvc-group-member-flush.json)에서는
같은 배치에서 쓰기가 없는 두 멤버의 FLUSH를 생략해 공유 Store의 커밋당
FLUSH가 3회에서 1회가 됐다. 두 owner를 강제 종료한 뒤 같은 PVC를 다른
워커에 붙여 데이터를 확인했고, 두 owner 모두 이전 writer를 차단했다.
