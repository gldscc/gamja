# 분산 블록 스토리지와 Kubernetes CSI

블록 데이터 경로의 초기 구현이 있다. 첫 출시에서는 하나의 PVC 안의 서로 다른 논리 범위를 여러 저장 노드에 배치하고, Kubernetes 워커에 PVC당 독립 Linux 블록 장치를 노출한다. 사용자 데이터는 소유 장치 한 곳에 저장한다. 볼륨·배치·연결 권한을 관리하는 제어 상태에는 별도의 합의가 필요하다. 클라우드 백업과 복구 구현은 후속 범위다.

단일 버킷과 단일 export 분산에도 같은 논리 Pool과 owner 맵을 쓴다. [S3·NFS 분산 설계](distributed-s3-nfs.md)

블록 접수와 커널 블록 장치 큐는 노드 예산에서 S3·NFS와 함께 관리한다. 장치별 제출 한도, FLUSH 완료 몫과 PVC별 물리 격리 조건은 [공유 자원과 p99 격리](shared-resource-isolation.md)에 정의한다.

## 현재 구현

- `VolumeLayout`과 `BlockFrontend`는 정렬된 요청을 스트라이프 경계에서 분할하고, 로컬 owner 맵에서 각 대상을 선택한다. 기본 동기 호출은 조각 순서대로 실행한다. 배치 스케줄러가 재사용할 수 있는 범위 분할과 FLUSH 대상 계약도 제공한다. [블록 계약](../../crates/contracts/src/block/mod.rs) · [프런트엔드](../../crates/node/src/block/mod.rs)
- `NativeBlockShard`는 기존 Volume COW를 이용해 쓰기·폐기 및 writer 세대 변경을 영속화한다. `gamja native block`은 기존 Pool에서 샤드를 준비하고 연결·차단하거나 직접 RPC를 기동한다. [Volume owner](../../crates/pool/src/block/mod.rs) · [native 블록 명령](../../apps/gamja/src/command/native/block.rs)
- 원격 블록 RPC는 인증된 owner와 직접 통신한다. 원격 모드는 mTLS의 클라이언트 인증서에서 writer identity를 확인하고, 전송 가능 크기를 시작 시 확인해 캐시한다. 두 실제 Pool에 걸쳐 한 볼륨을 읽고 쓰며 잘못된 writer 차단, FLUSH와 재오픈을 테스트한다. [블록 RPC](../../crates/transport/src/client/block.rs) · [두 owner 통합 테스트](../../crates/transport/tests/owner_paths.rs)

- CSI Controller는 독립 COW owner 두 곳에 용량을 예약하고, writer 부여·회수와 삭제 의도를 별도 PVC의 ledger에 영속화한다. CSI Node는 Linux 커널 블록 드라이버(`drivers/block`, `/dev/gamja-block-control`·`/dev/gamja{minor}`) 장치를 연결하고 kubelet에 원시 블록 장치로 게시한다. [CSI 설치](../../deploy/helm/charts/block-csi/README.md)
- 현재 CSI는 PVC당 두 owner의 고정 스트라이프와 단일 워커 쓰기를 지원한다. 기존 PVC의 온라인 라우트 변경, Filesystem 모드, 확장, snapshot은 후속 범위다.

Linux 혼합 ABBA는 같은 실행 파일과 한도에서 COW와 실험용 Block
저널 파이프라인을 비교했다. 4 KiB WRITE+FLUSH의 승인당 내구성
호출은 3.00회에서 2.05회로 줄었다. 처리량은 두 비교 쌍에서
1.68–2.02배였고 성공 p99는 40–47% 낮았다. 같은 조건에서 S3 PUT
처리량은 7–11% 감소했고 공유 장치의 내구성 슬롯 점유율은 84–85%에서
91–92%로 높아졌다. 네 셀 모두 SIGKILL 후 Block·NFS·S3 승인 데이터를
확인했다. 저널 롤오버는 관찰되지 않았다.
[Linux 원본과 복구 기록](../../dev/verification/2026-11-21-linux-block-pipeline-abba.json)

후속 Linux ABBA는 같은 16,255건의 사전 쓰기·FLUSH를 양쪽에 적용해
파이프라인에서 측정 셀당 롤오버를 한 번씩 발생시켰다. 파이프라인의
Block p99는 18.17–18.38 ms였고 COW는 42.52–60.46 ms였다. 다만 약
129번째 요청에서 파이프라인 최대 지연이 285.75–312.60 ms로 늘었다.
한 셀에서 응답 지연은 주로 WRITE에, 다른 셀에서는 같은 경계를 지난
FLUSH에도 나타났다. 전체 p99가 이 꼬리를 포착하지 못하므로 재사용
카운터와 경계 요청을 함께 확인한다. 모든 셀에서 SIGKILL 뒤 이전 사이클
데이터와 마지막 승인 데이터를 읽고 drain했다.
[롤오버 측정 원본](../../dev/verification/2026-11-21-linux-block-rollover-abba.json)

링 재사용은 이제 전체 사이클을 복사하는 대신, 체크포인트의 참조를
한 번 읽어 실제 데이터가 남아 있는 슬롯을 표시한다. 16,383개 슬롯의
비트맵은 2 KiB이며 기존 Store 메모리 예산에 계량한다. 한 번의 승인에
현재 쓰기 예산이 허용하는 이전 증인만 읽고, 증인의 키가 여전히 그
슬롯을 가리킬 때만 본문을 옮긴다. 참조가 없는 구간은 건너뛴다.
새 재사용 위치는 본문 이전이 영속화된 뒤 기록하므로, 실패하면
이전 위치 또는 검증된 새 위치에서 재개한다. 물리 파일 끝을 넘는
순차 병합은 단건 처리로 넘긴다. 참조가 조밀한 경우에는 한 번에
처리하는 데이터가 제한되는 만큼 재사용 커밋이 더 자주 발생한다.
재사용 위치가 한 사이클의 배수가 아닐 수 있으므로 이전 바이너리는
부분 재사용이 기록된 저널을 열 수 없다.

마지막 재배치 배치와 재사용 경계는 동일한 COW 루트에 게시한다.
writer가 체크포인트 커서를 읽어 정확히 일치하는지 확인한 뒤 빌린
본문과 경계를 적용한다. 합친 작업이 쓰기 예산을 초과하면 작은 배치로
진행하고, 커밋 결과가 불확실하면 재개방 전에는 슬롯을 덮어쓸 수 없다.
단위 장애 시험은 마지막 배치와 경계가 함께 복구되는 것을 확인했다.
동일한 두 블록을 옮기는 격리 시험에서 동기화 호출은 두 커밋의 6회에서
한 커밋의 3회로 줄었다. 혼합 Linux ABBA의 재사용 시간은 A1/B1/B2/A2
순으로 8.02/12.97/2.27/9.71 ms였다. 두 비교 쌍에서 방향이 달랐으며,
모든 셀은 SIGKILL 후 이전 사이클 블록과 검증용 승인 데이터를 읽었다.
[마지막 배치 병합 측정](../../dev/verification/2026-11-21-linux-block-fused-reuse-abba.json)

기존 파이프라인과 부분 재사용을 비교한 고정 한도 ABBA에서 첫 재사용
경계의 최대 지연은 A1/B1/B2/A2 순으로 273.36/11.81/17.47/310.62 ms였다.
네 셀에서 재사용 1회를 확인했고 SIGKILL 뒤 이전 사이클 블록과 새
승인 데이터를 검증했다. 새 경로의 B1 후반에는 FLUSH 중심의 228.82 ms
요청이 남았고 B2의 전체 p99와 처리량은 A2보다 나빴다. 이 측정은 첫
랩 경계의 개선을 확인했으며, 전체 부하에서의 일관된 개선까지 입증하지
않는다. [부분 재사용 원본](../../dev/verification/2026-11-21-linux-block-prefix-reuse-abba.json)

`commit-metrics`는 기존 재사용 사이클 수에 더해 영속 경계, 현재
owner의 승인 횟수, 마지막 재사용의 시작 시각·시간·이전한 페이지 수를
함께 반환한다. 재사용 때만 기록하므로 정상 Block 요청마다 시계를
읽는 비용은 없다. 재시작 후 영속 경계는 유지되고 승인 계수는 초기화된다.

새 native Pool은 Packed tree page와 banked witness를 기본으로 쓴다.
Packed는 정확히 4 KiB인 값을 페이지 한 장에 담고 트리 참조에 해시를
보관한다. 기존 Pool을 다시 열 때는 장치의 저장된 포맷을 사용한다.

실험용 grouped Block 저널의 연속 두 섹터 WRITE는 한 승인 레코드로
동시에 공개한다. 단건 4 KiB는 기존 승인 계약을 사용한다. 백그라운드
체크포인트가 켜져 있으면 롤오버에 접근할 때 이미 내구성 있는
체크포인트 구간의 참조를 고정 뷰에서 읽어 둔다. 스캔은 Block 실행
락을 풀고 수행한다. 설치 시 재사용 경계가 바뀌었으면 폐기한다.
승인 경계에서 준비된 구간만으로 재사용할 수 있으면 이후 요청을
앞당겨 체크포인트하지 않는다. 해당 구간의 살아 있는 본문과
재사용 경계는 기존 절차에 따라 같은 COW 커밋에서 공개한다.

## Block shard의 Pool 간 이전

기존 writer에서 FLUSH를 끝내고 detach한다. 두 owner를 중지한 다음 두 Pool 장치를 독점 접근할 수 있는 환경에서 아래 명령을 실행한다. 두 설정의 논리 shard ID는 같아야 하며, 목적지에 해당 볼륨이 없어야 한다.

```sh
gamja native block move-volume source.toml target.toml <volume-32hex> <source-epoch>
```

양쪽 설정에 각 Pool의 실제 저장 방식과 저널 경로를 지정한다. COW와 sector 저널을 사용할 수 있다. 목적지를 준비 상태로 등록한 뒤 원본 쓰기를 차단하고, 저널은 승인된 위치까지 체크포인트한다. 할당된 섹터만 기존 쓰기 예산 안에서 옮긴다. 저널 참조는 원본 Pool에서 읽고, 목적지에는 해당 섹터의 본문을 게시한다.

두 Pool의 정렬된 섹터 스트림을 비교한 뒤 원본을 영속적으로 retire하고, 기존 attachment 세대를 보존한 목적지를 다음 owner epoch로 연결 가능하게 만든다. 성공 시 출력되는 epoch로 클라이언트 라우트를 바꾸고 더 높은 attachment 세대로 연결한다.

중단 후에는 같은 두 Pool과 원본 epoch로 같은 명령을 재실행한다. 복사했던 바이트가 일치하면 건너뛰고, 원본이 이미 retire된 경우에도 목적지의 준비 데이터를 다시 검증한다. 공간 부족으로 중단되면 원본 데이터와 펜스가 유지되므로 목적지 용량을 확보한 뒤 재시도한다. 원본 장치 제거는 이 Pool에 남아 있는 다른 볼륨과 참조까지 운영자가 확인한 뒤 진행한다.

## 논리 Pool과 용량 배치

논리 Pool에는 여러 노드의 로컬 Pool과 장치를 등록한다. 각 물리 장치는 한 저장 프로세스가 소유한다. 350 GB 장치가 달린 네 노드 중 한 곳에 2 TB SSD를 더하면 원시 용량은 3.4 TB다. 장치별 usable bytes에서 메타데이터, 재작성, 장애 없이 이동하는 데 필요한 여유를 빼고 예약 가능 용량을 계산한다. 3.4 TB는 원시합이다.

| 장치 구성 | 원시 용량 | 원시 용량 기준 배치 비중의 예 |
|---|---:|---:|
| 350 GB × 4 | 1,400 GB | 장치당 약 10.3% |
| 2 TB SSD × 1 | 2,000 GB | 약 58.8% |

제어면은 장치의 예약 가능 용량을 가중치로 삼아 가상 샤드를 배치한다. 볼륨 생성 시에는 레이아웃이 차지할 논리 바이트를 샤드별로 계산해 실제 예약 가능 용량과 대조한다. 디바이스 대역폭과 현재 부하를 배치 비용에 넣을 수 있다. 장치 가중치와 예약은 서로 다른 문제다. 바이트 배치가 맞아도 한 장치의 IOPS나 flush가 먼저 포화될 수 있다.

블록을 최초 쓰기에 물리적으로 할당한다. 공간 보장을 위해 볼륨 생성 때 논리 용량과 메타데이터·재작성 여유를 먼저 예약한다. 해제나 재배치는 별도의 영속 상태 전환으로 예약을 반환한다. 풀에 남은 원시 공간이 있어도 목표 레이아웃의 서로 다른 노드와 장치에 예약을 성립시킬 수 없으면 프로비저닝에 실패한다.

## 주소 계산과 직접 I/O

볼륨에는 고정 ID, 용량, 논리 섹터 크기, 스트라이프 크기, 레인별 가상 샤드 ID를 부여한다. 워커가 연결 시 이 디스크립터와 유효한 Pool 배치 맵을 가져와 캐시한다. 레인은 볼륨 오프셋에서 산출하는 슬롯이다. 샤드 ID와 볼륨의 논리 레이아웃은 유지하고, 맵에서 샤드의 물리 owner를 갱신해 이동을 처리한다.

스트라이프 크기 `S = 2^b`, 레인 수 `K = 2^k`로 두면 바이트 오프셋 `x`의 위치는 다음과 같다.

```text
stripe      = x >> b
lane        = stripe & (K - 1)
shard_id    = layout[lane]
local_offset = ((stripe >> k) << b) | (x & (S - 1))
owner       = active_map[shard_id]
extent_key  = (volume_id, local_offset)
```

배치 맵은 warm 경로에서 배열 또는 페이지 배열로 조회한다. 요청마다 rendezvous 점수를 계산하거나 모든 노드를 검색할 필요가 없다. 그 계산은 제어면이 배치 맵을 만들 때 실행한다. v1 레이아웃은 첫 두 스트라이프가 서로 다른 저장 노드에 속하도록 생성하고, 재배치 때도 해당 제약을 유지한다. 예를 들어 `S = 4 MiB`이면 하나의 PVC가 최소 8 MiB에 해당하는 두 스트라이프를 가질 수 있도록 프로비저닝 용량을 정한다. CSI 용량 상한이 이 조건을 허용하지 않으면 명시적으로 실패한다. 스트라이프와 레인 수는 초기 실측에서 정할 값이다.

| 정상 경로 | 원격 요청 비용 | 저장소 실행 |
|---|---|---|
| 단일 샤드 READ | owner 직접 1 RPC 왕복 | extent 인덱스 조회와 해당 데이터 읽기. 권한 있는 owner가 확인한 미할당 범위는 0으로 반환 |
| 단일 샤드 WRITE 또는 FUA WRITE | owner 직접 1 RPC 왕복 | 해당 범위의 데이터와 인덱스·결정 영속화 후 완료 |
| 여러 샤드 READ/WRITE | `k`개 대상 샤드에 최대 `k` RPC 왕복을 병렬 실행 | 경계에서 분할하고 owner별 credit 안에서 병렬 처리. 동일 owner의 여러 shard는 같은 연결을 사용 |
| FLUSH | 이번 장벽에 포함된 owner에 병렬 RPC | 쓰기 순서 장벽을 닫고, 앞선 성공 및 진행 중 결과와 각 owner의 durable watermark 확인 |
| 워커와 owner가 같은 프로세스 | 해당 샤드 네트워크 0 | 같은 블록 명령 계약의 로컬 호출 |

정상 데이터 경로에는 Catalog나 중앙 게이트웨이 RPC가 없다. 권한 만료, 캐시 갱신과 stale route 오류는 제어 경로다. 맵 변경으로 다시 보낼 때는 아직 수락되지 않은 요청과 결과가 불확실한 요청을 구별한다. 이미 수락됐을 수 있는 쓰기는 동일한 요청 ID와 바이트 해시로 원래 owner의 결과를 확인한다. `k`개의 샤드 작업을 완료해야 하는 요청에서 가장 느린 조각이 지연을 결정한다. 자원 한도 때문에 한 웨이브에 모두 실행할 수 없으면 웨이브별 대기도 포함한다.

파일·객체 경로와 공유하는 부분은 저장 장치 소유권, 로컬 COW, 바이트 예산과 내구성 검증이다. 블록 덮어쓰기는 정렬된 범위를 직접 수정하는 계약으로 둔다. v1에서 4 KiB 덮어쓰기를 큰 객체 읽기와 재압축으로 풀지 않는다. 저널과 COW 메타데이터가 동시에 증가하는 실제 쓰기 증폭은 별도 측정한다.

Ceph의 PG와 캐시한 클러스터 맵은 제어면 주소 질의를 정상 I/O에서 빼는 참고 사례다. Gamja 블록의 단일 데이터 소유권과 볼륨 레이아웃은 위의 별도 계약을 사용한다. [Ceph의 PG 배치와 클러스터 맵](https://docs.ceph.com/en/latest/architecture/dynamic-cluster-management/#mapping-pgs-to-osds)

## CSI와 워커 장치

v1은 Linux 워커에 커널 블록 드라이버(`drivers/block`) 장치를 열고 Kubernetes CSI raw block 경로로 게시한다. `NodeStageVolume`에서 볼륨당 하나의 호스트 장치(`/dev/gamja{minor}`)를 생성하거나 동일 연결을 재사용한다. `NodePublishVolume`은 장치 경로를 kubelet이 지정한 target에 노출한다. PVC는 `volumeMode: Block`을 사용하고 컨테이너는 `volumeDevices`로 받는다. StorageClass는 Pool을 지정하며, `WaitForFirstConsumer`는 사용 가능한 워커의 스케줄링 제약을 먼저 반영한다. topology는 커널 블록 드라이버와 Pool 연결을 제공하는 워커를 표현한다. [CSI 명세](https://github.com/container-storage-interface/spec/blob/v1.11.0/spec.md) · [Kubernetes raw block](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#raw-block-volume-support) · [StorageClass 바인딩](https://kubernetes.io/docs/concepts/storage/storage-classes/#volume-binding-mode)

| CSI 경계 | 제품 책임 |
|---|---|
| `CreateVolume` | Pool 예약과 안정된 볼륨 ID·레이아웃을 영속화. 이름 재시도는 같은 결과 반환 |
| `ControllerPublishVolume` | 지정 워커에 단일 writer 연결 발급. 안정된 볼륨·워커 identity와 attachment generation을 node 플러그인에 전달 |
| `NodeStageVolume` / `NodePublishVolume` | 연결 권한과 맵 검증, 커널 블록 장치(`/dev/gamja{minor}`) 열기 및 kTLS 소켓 인계, 지정 target 노출. 같은 연결·target에 대한 재시도는 멱등 |
| `NodeUnpublishVolume` / `NodeUnstageVolume` | target 접근 차단, 큐 접수 종료, 진행 중 I/O·FLUSH 완료 후 장치 해제 |
| `ControllerUnpublishVolume` | 기존 writer의 권한 철회와 owner별 fence 확인. 중단된 워커의 디바이스 경로만 정리한 사실로 권한을 이전하지 않음 |
| `DeleteVolume` | 연결이 끊기고 관련 owner의 삭제 결정이 영속화될 때까지 해당 ID와 예약을 보호 |

커널 `blk-mq`의 queue depth와 버퍼 한도는 워커 예산에서 차감한다. CSI RPC와 커널 데이터 경로는 역할이 다르며, CSI 컨트롤러는 I/O를 전달하지 않는다. v1 제품 검증에는 목표 Linux의 커널 블록 모듈·kTLS 기능, 장치 권한, kubelet mount namespace에서 raw 장치 게시와 해제를 포함한다. 파일시스템 volume, 온라인 확장, snapshot·clone, 멀티 writer는 각 후속 계약으로 둔다. [Linux blk-mq](https://docs.kernel.org/block/blk-mq.html)

### 커널 직결 경로의 배치 계약

CSI Node는 볼륨 연결과 게시, 연결 해제, 인증된 owner 연결과 배치 갱신을
관리한다. 커널 장치는 연결 시 받은 볼륨 ID, 용량, 스트라이프 크기,
순서가 있는 논리 샤드, 샤드별 owner와 epoch, writer 세대를 보유한다.
정상 I/O는 현재 배치 스냅샷을 고정한 뒤 기존 `VolumeLayout`과 같은
시프트와 마스크로 볼륨 오프셋을 샤드와 로컬 오프셋에 대응시키고,
활성 owner 연결에 직접 제출한다. 배치 탐색과 가중치 계산은 게시 전에
실행한다.

현재 Node의 스테이징 경로는 grant의 lane 순서와 각 owner epoch를 검증해
가변 길이 맵을 구성한다. 동일 볼륨과 동일 lane 집합에서는 epoch 합이
맵 버전이다. 한 owner의 영속 이전 승인 때 해당 lane epoch가 정확히 하나
증가하므로 맵 버전도 하나 증가한다. writer 세대는 별도로 검증한다.
CSI Controller는 현재 두 lane을 배치한다. 연결 중인 장치의 이전은
볼륨 전체를 hold한 뒤 두 owner의 writer를 차단하고 재연결한다.

커널 전송은 기존 owner의 READ·WRITE·FLUSH 계약과 동일한 접근 검사를
사용한다. 관리 프로세스가 연결을 넘긴 뒤 커널 모듈은 유효한 배치와
연결의 수명을 소유한다. 관리 프로세스가 중단되면 기존 연결로 진행할 수
있고, 새 연결과 새 배치 게시에는 관리 경로가 필요하다. 소켓 단절이나
owner 전환으로 결과가 불확실해진 WRITE는 단순 재전송 전에 기존 owner의
결과 확인 또는 안전한 실패가 필요하다.

첫 전송 후보는 blk-mq 태그로 요청을 추적하고, 관리 경로에서 인증한
owner 소켓을 커널에서 사용하는 방식이다. kTLS를 적용하면 핸드셰이크
이후 송수신 데이터는 커널에서 처리할 수 있다. TLS 1.3 KeyUpdate로
수신이 멈추는 조건도 있으므로 CSI Node 종료 검증에는 키 갱신과 연결
단절을 포함한다. 재연결이나 키 갱신이 필요한 장치는 이전 연결을
무기한 사용하지 않는다. [Linux blk-mq](https://docs.kernel.org/block/blk-mq.html) · [Linux kernel TLS](https://docs.kernel.org/networking/tls.html)

### 온라인 샤드 이전의 전환 경계

온라인 이전은 원본이 I/O를 처리하는 동안 COW 읽기 스냅샷으로 먼저
복사한다. 목적지는 다음 epoch의 staging 상태로 본문과 완료한 복사 경계를
영속화한다. 다음 회차에서는 같은 Store의 두 스냅샷을 비교해 바뀐 쓰기와
삭제만 전송한다. prefix delta는 두 스냅샷이 공유하는 COW 페이지 주소와
자식 키 범위가 일치하면 그 하위 트리를 읽지 않는다. 한 Store에서 행
16,384개를 생성하고 값 교체·삭제·삽입을 각각 한 건 적용했을 때, 페이지
캐시를 끈 상태의 비교에서 페이지 읽기 호출이 1,746회에서 22회로 줄었다.
비용은 두 스냅샷의 변경 경로와 그 부모의 자식 수에 좌우된다. 큰 범위를
다시 쓴 경우에는 변경된 페이지를 순회한다. 이 수치는 Store 읽기 호출 수이며
장치 쓰기량이나 이전 시간은 별도로 측정한다.

현재 Block 엔진은 두 COW Pool 사이에 사전 복사와 변경분 반영을 제공한다.
원본의 복사 세션은 로컬 Pool과 별도 mTLS owner에 동일한 staging 계약으로
접근한다. 각 배치는 최대 32섹터이며 목적지는 변경된 본문·삭제와 연속
번호·배치 해시를 한 트랜잭션에서 기록한다. 목적지의 영속 복사 세대가
이전 시도의 쓰기와 게시를 거부한다. 전환은 원본을 `MovingOut`으로 게시한 뒤 마지막
스냅샷을 복사하고 읽기 검증을 마친 다음, 원본을 `Retired`로 전환하고
목적지의 grant 발급을 허용한다. 이전 프로세스가 사라지면 고정된 원본
스냅샷이 없어지므로 새 시도가 staging과 현재 원본을 비교해 재개한다.

같은 로컬 SSD의 임시 COW 이미지에서 4 KiB 섹터 256개를 채우고 마지막에
덮어쓰기와 삭제를 한 건씩 적용했다. 대상 Store의 전환 구간 쓰기는
전체 복사에서 2,318,336 B, 사전 복사에서 57,344 B였다. 사전 복사를
포함한 총 쓰기는 각각 2,318,336 B와 2,363,392 B였다. 전환 직전,
원본 차단 직후, 원본 퇴역 직후에 프로세스를 SIGKILL하고 Pool을 다시
열어 승인 데이터, 삭제 범위, 옛 writer 차단을 검증했다.

별도 mTLS 목적지 프로세스를 강제 종료한 뒤 staging부터 재개하는 시험에서
현재 승인 데이터가 보존됐고, 일반 writer 인증서·전송 순서를 건너뛴 배치·
이전 복사 세대가 거부됐다. 재시도는 동일 배치가 이미 영속화됐음을 확인하고
재개 시에는 목적지의 기존 섹터를 인덱스와 해시로 비교한다. 원본 데몬의
관리 명령은 같은 계약을 사용한다. Linux 커널과 CSI Node는 lane 단위로
정지·교체·재개한다. CSI Controller는 Node가 반환한 정지 확인을 받은 뒤
원본을 차단하고 목적지 writer를 활성화하며, 새 경로와 게시 증거를 같은
ledger 트랜잭션에 기록한다. Controller가 재시작하면 동일 요청으로 완료
전 단계를 재개한다. 실제 Kubernetes PVC에서 이를 검증했다.
[PVC 이전과 Controller 재시작 측정](../../dev/verification/2026-11-22-kubernetes-csi-lane-controller.json)

혼합 부하에서는 고정 lane을 S3·NFS와 같은 native Store의 mTLS Block
엔드포인트에 연결하고, 이동 lane의 원본과 목적지만 별도 Pool에 둔다.
실제 PVC의 두 이전에서 고정 lane을 유지한 채 사전 복사와 맵 전환을
실행했다. 전후 구간은 전경 I/O를, 이전 구간은 사전 복사 및 진행 중인
체크포인트까지 포함한다. 이 배치는 혼합 경합을 관측하는 시험 구성이다.
[공유 Store 혼합 부하와 복구 측정](../../dev/verification/2026-11-22-kubernetes-csi-lane-shared-pool-mixed.json)

#### 실행 중인 Block owner의 관리 명령

목적지의 mTLS `admin_identity`가 신뢰하는 인증서로 접속하도록 원본의
`native block serve` 설정에 목표 Pool을 지정한다. 원본에도 관리 요청을
받는 mTLS `admin_identity`와 기존 RPC 워커 슬롯 두 개 이상이 필요하다.

```toml
[rpc.relocation_target]
address = "10.0.10.12:19080"
pool = "222222222222222222222222222222bb"
token_file = "/run/gamja/target-token"
ca_file = "/run/gamja/owner-ca.crt"
certificate_file = "/run/gamja/target-admin.crt"
key_file = "/run/gamja/target-admin.key"
```

명령에 전달하는 `client.toml`에는 최상위 `shard`와 원본의 주소·Pool·
관리 자격 증명을 담은 같은 필드의 `[source]`를 둔다. 하나의 이전에 같은
이전 ID, 볼륨 ID, 현재 owner epoch, writer 세대와 ID, 목적지 Pool ID를
사용한다. `relocate-cow`의 첫 인수 다음에 아래 단계 이름과 해당 값을
순서대로 넘긴다.

1. `prepare`로 원본이 쓰기를 받는 동안 사전 복사한다.
2. `status`로 현재 단계를 확인하고 필요하면 `catch-up`을 호출한다.
3. 이동하는 lane의 새 제출을 멈추고 선행 쓰기와 FLUSH를 정리한다.
4. `finish`로 원본을 차단하고 마지막 변경분을 검증한 뒤 목적지를 게시한다.

준비 상태는 원본 프로세스당 한 건이다. 마지막 준비·따라잡기 이후 10분이
지나면 원본의 스냅샷을 해제한다. `abort`도 원본을 차단하기 전 준비 상태를
해제한다. 프로세스가 재시작하면 같은 이전 정보로 `prepare`를 다시 호출해
목적지 staging을 재사용한다. 차단 이후에는 같은 목적지에서 이전을 완료해야
한다. 목적지에 다음 writer를 연결하기 전에는 재시작 뒤의 `status`도
원본의 퇴역과 목적지의 영속 게시 증거를 대조한다.
[별도 원본·목적지 데몬의 명령 및 복구 검증](../../dev/verification/2026-11-22-native-cow-relocation-control.json)

staging의 저장 단위는 이전 ID, 원본 epoch, 스냅샷 세대와 연속 batch
번호를 가진 논리 섹터 묶음이다. 대상은 저장된 본문과 삭제 범위를 검증하고
진행 위치를 같은 영속 경계에서 전진시킨다. 재시도는 같은 묶음이면 기존
승인을 반환하며, 이전 세대의 묶음으로 최신 데이터를 덮을 수 없다. 원본에서
압축 프레임을 재사용하는 섹터도 동일한 논리 섹터 바이트로 검증한다.
초기 복사 검증은 전경 I/O가 계속되는 동안 진행하며, 최종 정지 구간에는
마지막 delta와 그 완료 경계만 검증한다.

최종 전환은 이동하는 lane의 새 제출만 보류하고 이미 접수한 요청과 관련
FLUSH를 정리한다. 원본 owner도 해당 lane의 승인 경계를 잠그고 최종
스냅샷을 확정한다. 이 경계 이후 쓰기가 승인되면 이전을 재개하기 전에
그 쓰기를 대상에 반영해야 한다. 대상이 최종 본문과 논리 주소를
영속화했음을 확인하고 원본의 쓰기 권한을 영속적으로 차단한 후 새 owner
epoch를 게시한다. 다른 lane의 owner와 소켓은 유지한다. 같은 워커의 샤드
이전과 새 워커로 writer 권한을 넘기는 절차는 서로 다른 상태 전이다.
writer 전환에는 모든 관련 owner의 fence가 여전히 필요하다.

FLUSH의 앞쪽 요청은 접수 시점의 제출 순서로 결정한다. 보류된 lane을
포함하는 선행 쓰기가 있으면 해당 FLUSH도 기다린다. 맵과 연결은 이를
사용 중인 요청이 끝날 때까지 보존한다. 응답을 잃은 WRITE는 새 owner로
재전송하지 않는다. 원본 차단 전 재시작은 같은 staging으로 복사를 재개하고,
차단 후 재시작은 영속된 이전 의도와 검증 결과로 같은 전환을 완료한다.
이 전환은 이동하는 lane의 정지 시간과 나머지 lane의 p99를 각각 검증해야 한다.

커널 구현 검증은 공통 레이아웃과 동일한 offset 분할과 경계 조건,
CSI Node 종료 뒤의 I/O, 같은 PVC를 통한 실제 샤드 이전, 교체 중
FLUSH와 이전 fence, 강제 종료 뒤 ACK 데이터 보존을 포함한다. 시험은 같은
SSD·부하·메모리·동시성에서 직접 owner RPC 기준선과 처리량·p99를 비교한다.

## 내구성과 writer 이동

세 종류의 세대를 분리한다. Pool 맵 epoch는 라우팅을, shard owner epoch는 저장 권한을, attachment generation은 PVC의 writer 권한을 나타낸다. 데이터 요청은 워커 identity와 현재 owner·attachment 세대를 함께 보낸다. owner는 접수할 때와 영속 상태를 게시할 때 권한을 확인한다. 캐시된 오래된 라우트나 토큰만으로 쓰기를 완료할 수 없다.

CSI publish context에는 연결 ID와 generation을 전달한다. 워커는 인증된 제어 연결에서 해당 attachment의 범위가 제한된 grant를 얻는다. 데이터 채널의 peer identity를 grant의 워커와 대조한다. owner는 이번 shard와 volume에 적용된 영속 fence와 grant의 만료를 로컬에서 검증한다.

v1 WRITE의 성공은 조각의 데이터와 참조 상태가 owner에서 안정화됐음을 뜻한다. FUA도 그 쓰기의 성공 전에 같은 내구성 조건을 만족한다. 워커는 FLUSH가 시작되면 그 앞에 접수한 쓰기 집합을 고정하고, 완료 상태를 대조한 다음 이번 장벽에 포함된 샤드의 영속 위치를 병렬 확인한다. 장벽 뒤 쓰기를 앞선 FLUSH에 포함시켜 지연을 무제한 늘리지 않는다. 접수한 조각 가운데 실패·불확실 상태가 남으면 그 사실을 성공으로 반환하지 않는다. 서로 다른 샤드에 걸친 WRITE는 단일 트랜잭션 가시성을 제공하지 않는다. 커널에 광고하는 캐시와 FLUSH/FUA 기능은 구현이 제공하는 조건과 일치시킨다. [Linux 블록 writeback·FUA 계약](https://docs.kernel.org/block/writeback_cache_control.html)

워커 이동의 진행 순서는 다음과 같다.

1. 제어면이 이전 연결을 철회 중으로 만들고 새 writer grant를 보류한다.
2. 해당 볼륨의 모든 고유 샤드 owner가 이전 세대의 신규 쓰기를 차단한다. 이미 접수한 작업의 결정을 끝내고 이전 세대의 영속 위치를 확인한 뒤 fence를 내구성 있게 기록한다. 이전 워커가 죽어 dirty set을 잃었을 때도 모든 관련 샤드를 확인한다.
3. 모든 관련 owner의 fence와 FLUSH가 성공한 뒤에만 새 attachment generation을 확정하고 워커에 발급한다.
4. 새 워커가 장치를 게시한다. 이전 워커가 살아나더라도 기존 토큰은 owner에서 거부된다.

어느 owner의 fence나 내구성 확인을 받을 수 없으면 신규 연결을 보류한다. 단일 writer와 예측 가능한 내구성을 보존하는 조건이다.

## 장애와 증설

- **소유 노드가 일시 중단됨.** 해당 샤드 I/O는 제한된 재시도 뒤 오류를 반환한다. 해당 볼륨은 `NotReady` 상태로 표시하고 신규 attach를 보류한다. 기존 장치가 장애를 확인하면 새 쓰기를 차단한다. 정상 장치의 기존 데이터가 영향을 받은 범위의 대체 데이터로 나타나지 않게 한다.
- **디스크를 잃음.** 해당 샤드의 유일한 복사본을 잃으면 그 샤드가 포함된 볼륨을 손상 상태로 표시한다. 정상 writer 서비스에 복귀시키려면 별도 복구 결정이 필요하다. 유효한 다른 물리 데이터를 같은 extent로 취급하거나 미할당 0으로 해석하지 않는다.
- **같은 매체로 재시작.** 장치와 샤드 identity, 내구성 있는 루트, 마지막 fence를 검증한다. 맵에서 여전히 같은 epoch의 owner인지 확인한 뒤 해당 범위를 제공한다.
- **노드 및 장치 증설.** 새 노드를 후보로 등록하고 목표 가중치와 기존 예약을 계산한다. 이동할 샤드의 기존 owner를 제한적으로 drain하고, 최종 durable 위치의 데이터와 인덱스를 대상에서 검증한다. 이전 owner의 권한 종료를 영속 기록한 뒤 더 높은 owner epoch를 맵에 게시한다. 재시작한 이전 owner도 그 기록으로 요청을 차단한다. 이동 중 임시 사본을 만들 공간을 먼저 예약한다. 검증과 전환이 완료되면 이전 위치를 회수한다. 볼륨 ID, PVC와 PV 연결, 오프셋 레이아웃은 유지된다.

## 코드베이스와 순서

| 위치 | 책임 및 재사용 |
|---|---|
| `crates/model/src/block/` · `crates/contracts/src/block/` | volume ID, layout, extent 명령, 요청 ID·세대·오류, FLUSH/내구성 계약. 기존 `contracts::shard`의 local/remote 경계 패턴을 재사용 |
| `crates/cluster/src/{map,placement,block}/` | 예정 제어면. 장치 예약과 가중치, layout, owner 전환, attachment 상태. 기존 멀티노드 맵 설계와 통합 |
| `crates/node/src/execute/block/` | 같은 명령의 로컬 owner 실행. 현재 `owner`의 Pool 소유권과 drain을 재사용 |
| `crates/pool/src/block/` | extent 인덱스, 작은 덮어쓰기, 정확한 hole과 버전. `volume`의 주소·트랜잭션·예산·복구를 재사용 |
| `crates/transport/src/block/` | 인증된 직접 RPC와 bounded multiplexing. 현재 codec·오류·credit 패턴을 재사용 |
| `apps/block-csi/` · `drivers/block/` | CSI Controller/Node와 Linux 커널 `blk-mq`/kTLS 블록 클라이언트. 로컬 맵·queue·장치 수명 소유. 엔진에 kubelet 경로를 전달하지 않음 |
| `deploy/helm/charts/block-csi/` | 별도 CSI 드라이버 배포, Controller와 워커 Node 플러그인, StorageClass. 기존 Gamja Helm이 자체 디스크를 받는 경로는 기존 구성으로 실행 |

1. 로컬 Volume 위에서 정렬·부분 덮어쓰기·hole·FUA·재시작 및 오류 계약을 만든다.
2. 가중 Pool·layout과 저장 노드 두 곳에 걸친 직접 블록 RPC를 연결한다. warm 정상 경로의 Catalog RPC 0과 owner별 바이트·메모리 한도를 확인한다.
3. 커널 블록 드라이버(`drivers/block`)와 CSI Controller·Node를 붙이고 같은 PVC 하나의 실제 I/O가 두 저장 노드 이상에 도달하는지 검증한다. Raw Block, idempotency, 워커 이동, stale writer와 FLUSH를 포함한다.
4. 노드 다운·디스크 손실·연결 분할과 live rebalance를 검증한다. 데이터, volume ID, 세대와 예약이 일치하는지 확인한다. 단일 저장 노드만 쓰는 초기 release는 이 v1 완료 조건을 만족하지 않는다.


### Packed 기본화와 롤오버 사전 스캔 검증

같은 Linux arm64 ext4 게스트 장치에서 32 MiB Store, 256 MiB
컨테이너 한도와 기존 요청 한도를 유지했다. S3 PUT 25건/s,
Block WRITE+FLUSH 100건/s, NFS READ·WRITE+fsync 각 50건/s를
제공했다. COW AB와 BA, 저널 ABBA를 각 셀 15초로 실행했다.
저널 셀은 16,255건을 먼저 승인한 뒤 첫 롤오버를 통과했다.
쓰기는 같은 장치의 호스트 쓰기 바이트를 세 프로토콜의 성공
쓰기 바이트 합으로 나눴다. 사전 채우기와 나중에 실행하는 별도
오프라인 GC는 이 혼합 부하 분모·분자에 포함하지 않았다.

| 혼합 조건 | 기준 | 후보 |
|---|---:|---:|
| COW 쓰기 증폭 | 1.493–1.498× | 1.461–1.484× |
| COW Block WRITE+FLUSH p99 | 7.04–8.29 ms | 4.10–46.89 ms |
| 롤오버 쓰기 증폭 | 1.309–1.316× | 1.315–1.323× |
| 롤오버 Block WRITE+FLUSH p99 | 3.59–16.16 ms | 3.11–13.46 ms |

후보 저널 셀 두 개 모두 사전 스캔을 실제 설치했다. 루트 쓰기 수
비교 테스트는 인증된 재사용 구간으로 다음 쓰기 공간을 열 때
더 새로운 승인까지 체크포인트하지 않고 재개방하는 것을 확인했다.
혼합 쓰기 증폭에는 이 최적화의 뚜렷한 절감이 나타나지 않았다.

정방향 COW 후보 셀에서는 모든 프로토콜의 p99가 함께 뛰었다.
게스트 누적 flush 시간은 1,257 ms에서 3,655 ms로 늘었고 실제
제출률도 낮아졌다. 역순 후보에서는 같은 튐이 재현되지 않았다.
순서별 차이와 동시 부하의 변동이 있어, p99가 유지된다는 결과로
해석하지 않는다. S3와 NFS의 성공률·p99는 셀별 측정에 기록했다.

총 26,517건이 성공했다. 기준 저널 첫 셀에서 Block 한 건과 S3
다섯 건이 입장 제한으로 거절됐고 재시도는 없었다. 여덟 셀 모두
SIGKILL 후 승인한 S3·NFS·Block 데이터를 확인하고 drain했다.
격리 Linux loop 장치에서 Packed v4 포맷과 비어 있지 않은 장치의
재포맷 거부도 확인했다. [셀별 측정](../../dev/verification/2026-11-22-packed-journal-mixed.json)
