# 공통 스토리지 엔진의 배치와 이전

S3, NFS, CSI는 같은 Pool 저장 엔진 위의 프로토콜 어댑터다. 객체의 키와 버전, 파일의 inode와 잠금, 볼륨의 논리 오프셋과 writer 세대는 각 인터페이스가 해석한다. 프로토콜은 `Pool::user_objects`, `Pool::filesystem`, `Pool::block_owner`에서 필요한 저장 뷰를 연다. 하위 계층이 맡는 것은 Pool 식별, 논리 샤드의 배치, 장치 용량 예약, 이전과 복구다. 전경 I/O는 게시된 owner를 직접 사용한다. 배치기는 데이터 본문이나 요청별 커밋에 개입하지 않는다.

| 경계 | 소유 코드 |
|---|---|
| 데이터, 파일, 객체, 블록의 저장 및 내구성 | `crates/pool`, `crates/volume` |
| 공통 위치 산정과 이전 계획 | `crates/placement`, 제어면의 `plan` 명령 |
| 전경의 owner 조회 | `contracts::routing::OwnerMap`과 각 타입의 경량 라우팅 뷰 |
| 프로토콜에서 관측하는 게시 시점과 상태 | S3 게이트웨이의 원자적 route 교체, Files 바인딩, CSI detached ledger |

Block의 64 KiB 스트라이프, S3의 정렬된 키 범위, NFS의 안정적인 파일핸들은 유지한다. 기존 데이터를 다시 해시해서 단번에 경로를 바꾸면 읽기가 새 owner로 잘못 갈 수 있다. 배치 결과는 목표 위치이며, 실제 라우팅은 이관이 끝났다는 증거를 적용한 뒤 바뀐다.

논리 Pool 아래에 SSD별 Store를 배치하는 구성과 물리 장치 비교 조건은
[논리 Pool과 SSD별 Store](logical-pool-local-stores.md)에 정의한다.

## 합류 계획

`control-plane plan <inventory.json>`과 `gamja native plan-placement <inventory.json>`은 같은 계획기를 호출한다. 기존 인벤토리에 `growth`를 주면 노드 추가 계획을 생성한다.

```json
{
  "growth": {
    "joining_nodes": ["storage-c"],
    "max_move_bytes": 1073741824
  }
}
```

- Pool마다 고정 정수 `weight`를 1~32에서 설정한다. 논리 단위 키와 Pool UUID를 해시하고, 가중치만큼의 해시 중 최댓값을 사용하는 가중 rendezvous 방식이다. 동일한 구성원이 유지되면 구성원 사이의 순위는 변하지 않는다. 같은 가중치의 Pool 하나를 늘릴 때, 모든 후보가 적격인 경우 새 Pool이 선택될 기대 비율은 전체 Pool 수의 역수다.
- 현재 owner보다 순위가 높고 용량과 배치 제약을 충족한 최종 후보가 합류 노드일 때만 기존 단위를 옮긴다. 기존 노드끼리의 이동은 명시적 drain 작업에서 처리한다. 이전 바이트를 제한하고 복사 중에는 원본과 목적지 용량을 동시에 계상한다.
- Block 인벤토리의 `lane`은 볼륨 안의 고정 스트라이프 순서다. `id.shard`는 owner 엔진에서 사용되는 기존 논리 샤드 번호다. 합류 Pool의 `block_shards`에 같은 번호가 있어야 이전 대상이 되며, 한 볼륨의 두 레인은 서로 다른 노드로 배치한다. CSI의 `controller.rendezvous`를 켜면 새 볼륨에도 같은 가중치와 레인 키를 사용한다. 이 모드에서는 각 CSI 대상의 `node`를 명시해야 하며, 같은 물리 노드의 Pool을 두 레인에 함께 선택할 수 없다.
- NFS의 현재 이전 단위는 독립 Files dataset 또는 export다. S3 범위와 Block 레인도 각 타입의 이전 계약에 따라 수행한다. 다른 프로토콜이 같은 장치에서 실행되더라도 배치기는 장치 I/O나 durable commit 순서를 공유 락으로 직렬화하지 않는다.

### 같은 노드의 Store 증설과 드레인

노드를 그대로 두고 저장 장치를 추가할 때는 `growth.joining_stores`에
인벤토리의 영속 Store UUID를 넣는다. 제거하려는 Store는 `drain_stores`로
지정한다. 노드 선택자와 Store 선택자는 합집합으로 처리하고, 해소된 증설과
드레인 집합이 겹치면 요청을 거부한다. `backing_devices`에 Store의 모든
Group 멤버 장치 ID를 선언한다. 독립 SSD Store에는 ID를 하나 넣는다. Store 범위
이동에는 양쪽 장치 목록이 필요하고, 공통 장치가 없어야 한다.
Block 스트라이프는 형제 lane의 노드와 모든 물리 장치 예약을 유지한다.
로컬 Block·Files Store 이전을 실행할 때는 `gamja native info`의
`kernel_backing_devices`에 관측된 WWID 기반 ID를 인벤토리에 사용한다.
실행기는 Store UUID와 epoch를 대조하고, 이전에 사용할 Group 멤버
핸들에서 양쪽 장치 집합을 다시 확인한다. 하나라도 확인할 수 없거나,
승인과 다르거나, 양쪽에 공통 장치가 있으면 이전을 거부한다.
외부 저널은 승인된 Group 장치 집합에 속해야 한다. 커서 재생이나 복구
전에 실제 저널 디렉터리를 확인하고 파일은 해당 디렉터리를 기준으로
연다. 세그먼트가 다른 파일시스템에 있으면 개방을 거부한다. 새 Block
저널의 owner 바인딩과 초기 커서는 같은 트랜잭션으로 영속화한다.

Store 범위의 이전은 정확한 원본·목적지 Store UUID와 epoch를 승인에 담는다.
Block 목적지는 해당 shard를 선언해야 한다. 전용 S3 owner의 새 복제본은
별도 Store 인스턴스 ID를 영속화한다. 서명된 이전 기록은 그 ID와 논리 owner를
함께 고정하고, 목적지는 활성화와 재시작에서 자기 기록과 대조한다.
Store 단위 자동 배치에 연결하려면 목적지 이미지와 저널이 승인된 물리
장치에 있는지 검증해야 한다. 실행기는 이 확인이 필요한 기존 S3 범위의
Store 단위 게시를 거부한다.

## 실행과 게시

`gamja native execute-placement <inventory.json> <approval.json>`은 승인된 계획의 항목만 실행한다. `growth`를 쓴 승인 항목에는 기존 설정 파일과 함께 아래 값을 포함한다. 인벤토리 revision, 목록, source와 successor가 모두 일치해야 한다.

```json
{
  "source": {"pool": "01000000000000000000000000000000", "epoch": 7},
  "destination": {"pool": "02000000000000000000000000000000", "epoch": 8}
}
```

Store 범위 이전의 승인 파일 최상위에는 `plan-placement` 출력의
`backing_devices` 맵을 넣는다. 각 키는 Store UUID이고 값은 기대하는
Group 멤버 장치 ID 배열이다. 같은 revision에서도 목록이 바뀌면 다시
승인해야 한다. 커널 WWID 대조는 두 Store와 이전 중 그 Store에서 여는
저널을 대상으로 한다. 장치 제거 전에는 실물 SSD 매핑과 같은 장치를 쓰는
다른 Store 및 제어 Pool을 별도로 확인한다.

S3는 원본 owner를 차단한 뒤 복사본을 검증하고 서명된 활성화 증거를 사용한다. 대상 서비스 주소도 게이트웨이가 검증한다. 서명은 이전되는 논리 Pool의 정체성을 보존한다. 인벤토리의 물리 노드 및 용량 Pool 귀속은 운영자가 공급하는 배치 정보다.

Block은 기존 볼륨을 flush·detach한 상태에서 양쪽 Pool을 독점해 옮긴다. 원본 owner를 영속적으로 retire한 뒤에만 목적지가 successor epoch의 detached 상태로 열린다. CSI 컨트롤러를 중지한 상태에서 양쪽 라우트를 설정에 남겨 두고, 새 owner의 관리 RPC를 기동해 CSI ledger에 게시한다.

```sh
gamja-block-csi publish-relocation /path/controller.toml /path/move.toml
```

`move.toml`은 `volume`과 `[source]`, `[destination]`으로 구성되며 각각 CSI `owners.route`와 같은 `shard`, `pool`, `address`, `epoch`를 지정한다. CSI는 여전히 detached인지 확인하고, 인증된 목적지 RPC에서 source Pool, successor epoch, 용량, 이전 writer generation과 일치하는 영속 증거를 확인한 뒤 기존 레인 한 개만 교체한다. 재시작 시 상대 레인, 볼륨 ID와 writer generation이 보존된다.

Files는 기존 콜드 이전을 사용한다. NFS export는 drain과 재개방을 거쳐 바인딩을 넘기며 inode와 파일핸들은 유지한다.

열린 CSI 볼륨은 이동 lane만 보류한 채 COW 대상으로 전환할 수 있다.
[Sector 원본의 실제 커널 PVC 검증](../../dev/verification/2026-11-23-kernel-csi-sector-relocation-mixed.json)을 참고한다.
노드 발견부터 원격 복사, 컨트롤러 drain과 새 라우트 게시까지 무인으로
이어지는 reconciler와 단일 NFS namespace의 다중 원격 owner 이전은 남아 있다. 이 단계의 계획기를 사용하려면 관리 경로에서 합류 인벤토리와 실제 이전 작업의 승인·증거를 공급해야 한다.

## 공통 Pool 혼합 부하

기준 이미지와 후보 이미지에서 같은 게스트 장치, 32 MiB Pool 예산,
256 MiB 컨테이너 제한으로 비교했다. 제공률은 초당 S3 PUT 40건,
NFS READ·WRITE+fsync 각 60건, Block WRITE+FLUSH 100건이었다.
ABBA와 BAAB에서 15초씩 총 8개 셀을 실행했고, 각 셀 다음에 SIGKILL
후 승인한 S3·NFS·Block 데이터를 확인했다.

| 요청 | 기준 p99 범위 | 후보 p99 범위 |
|---|---:|---:|
| S3 PUT | 9.62–157.56 ms | 19.89–112.07 ms |
| NFS READ | 6.52–48.07 ms | 21.69–91.92 ms |
| NFS WRITE+fsync | 8.16–81.76 ms | 33.46–74.17 ms |
| Block WRITE+FLUSH | 5.81–47.85 ms | 19.17–41.36 ms |

완료된 요청에는 실패나 재시도가 없었다. 셀별 제공률과 지연 변동이
있었고 모든 프로토콜에서 후보의 셀별 p99 중앙값이 높았다.
이 실험의 타임드 구간에서는 이전을 실행하지 않았다. 정상 부하에서도
p99 유지가 입증되지 않았으며, 이전 중 보장할 수 있는 대역폭도
미측정이다. [셀별 측정](../../dev/verification/2026-11-22-placement-steady-mixed.json)

재현에는 `dev/benchmarks/mixed/lab.py`에서 같은 설정으로 빌드한
`--image`와 `--candidate-image`를 지정한다. `--mixed-only --seconds 15`와
`--block-offered-rate 100 --s3-offered-rate 40 --nfs-read-offered-rate 60
--nfs-write-offered-rate 60`을 양쪽 순서에서 사용한다.
