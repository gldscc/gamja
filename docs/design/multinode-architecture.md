# 멀티노드 저장 구조와 정상 경로 비용

현재 구현에는 M1 로컬 경계, 분산 owner 경로, 클러스터 배치 계획, S3 온라인 배치와 게이트웨이 엔드포인트 퇴역, Block과 독립 NFS export의 오프라인 배치가 포함된다. 전체 노드 등록·퇴역의 일괄 적용은 설계 범위다. 초기 기준은 `3ddf027`의 불변 Manifest 공유와 `08541f1`의 설계다. [M1 실제 범위와 실측](m1-local-owner.md)

목표는 **정상 데이터 요청의 control-plane RPC 0, 게이트웨이와 owner 간 직접 호출, 범위·파일별 권한, bounded RAM**이다. 조율이 필요한 다중 owner 요청의 비용도 계산한다. 아래 3복제 수치는 해당 정책의 비용 모델이다. 첫 분산 출시의 범위와 단일 복사본 Pool 조건은 [S3·NFS 분산](distributed-s3-nfs.md)과 [분산 블록·CSI](distributed-block-csi.md)에 정의한다. [코드베이스·구현 순서](multinode-codebase.md) · [복제 수치 모델](multinode-costs.json)

## 0. 스케일아웃 계약

### 클러스터 배치 계획과 실제 전환

`gamja native plan-placement inventory.json`은 S3 키 범위, NFS export, Block shard의 새 배치와 노드 drain으로 필요한 이전을 계산한다. 입력의 `revision`은 배치를 읽은 제어면 버전이다. `pools`에는 실제 Pool UUID, 노드 ID, 지원 프로토콜, 사용 가능한 용량과 이미 제외할 바이트를 넣는다. `units`에는 논리 단위별 예약 크기와 기존 owner·epoch를 넣는다. 기존 owner가 없는 단위만 신규로 취급한다.

```json
{
  "revision": 7,
  "pools": [
    {
      "pool": "a1000000000000000000000000000000",
      "node": "storage-a",
      "capacity_bytes": 1000000000000,
      "unavailable_bytes": 50000000000,
      "protocols": ["s3", "nfs", "block"]
    }
  ],
  "units": [
    {
      "id": {"protocol": "block", "resource": "pvc-1", "shard": 0},
      "bytes": 107374182400,
      "current": null
    }
  ],
  "drain_nodes": []
}
```

메타데이터와 복구 여유, 다른 워크로드가 차지한 공간은 `unavailable_bytes`로 먼저 뺀다. 입력에 포함한 단위는 `units`에서만 차감한다. 신규 단위와 drain 대상 단위를 예약 크기 내림차순으로 처리하고, 지원 프로토콜과 Pool의 잔여 용량을 만족하는 후보에서 배치 후 노드 점유율이 가장 낮은 곳을 선택한다. 동률이면 Pool 점유율과 UUID로 결정한다. 비율은 128비트 정수 교차곱으로 비교한다. 같은 리비전과 인벤토리에서 입력 순서가 바뀌어도 결과가 같다. 증설 시 기존 배치는 보존하고, drain 시에는 원본 예약을 그대로 둔 채 목적지 공간을 추가로 계산한다. 한 단위라도 배치할 수 없으면 전체 계획을 거부한다. 최대 128 Pool과 4,096 단위를 대상으로 관리 명령에서 계산한다.

실제 전환은 권한을 가진 제어면이 최신 리비전과 원본 epoch를 CAS로 확인하고 목적지 공간을 예약한 뒤 진행한다. 원본 쓰기 admission을 닫고 ACK·FLUSH를 기준으로 복구 지점을 고정한다. 준비된 목적지에서 데이터와 메타데이터를 검증하고, 원본의 쓰기 차단을 영속화한 뒤 successor epoch를 게시한다. 전환이 불확실하면 영속된 결정과 양쪽 상태를 다시 읽는다. 모든 단위의 전환과 참조 해제를 확인한 뒤 노드를 제거할 수 있다. 단일 복사본에서 원본 장치가 물리적으로 소실되면 이 계획만으로 복구할 수 없다.

#### 오프라인 계획 실행

`gamja native execute-cold-moves inventory.json approval.json`은 동일한 인벤토리에서 계획을 다시 계산한다. 승인 파일은 인벤토리와 같은 `revision`, 그리고 계획된 각 `id`에 대한 `source_config`와 `target_config`를 `moves` 배열에 담는다. 상대 경로는 승인 파일 디렉터리 기준이다. Block 리소스 ID는 32자리 볼륨 ID이며, NFS는 숫자 dataset ID와 shard 0을 쓴다.

기존 Block shard, 독립 NFS root export, 서명된 S3 owner 이전의 승인 형식을 전부 확인한 뒤 시작한다. 각 이전에서 실제 Pool UUID를 대조하고, Block은 원본 epoch와 shard, NFS는 현재의 영속 Files 바인딩을 확인한다. 이전 성공 건마다 결과를 출력한다. 실패하면 동일한 인벤토리와 승인 파일로 재실행한다. 완료된 이전은 이전 경로의 영속 증거로 재확인한다. Block 클라이언트 라우트에는 출력된 새 epoch를 적용해야 한다. NFS 주 Pool의 바인딩은 이전 명령이 게시하며 새 설정으로 재기동한다.

S3 이전은 기존 서명된 활성화 증거를 사용한다. 승인 항목의 `s3`에 `gateway_socket`, `authorization`, `source_public_key`, `target_address`를 넣고, `target_config`로 게이트웨이 후보 설정을 지정한다. 리소스 ID는 숫자 dataset ID다. 기존 전용 owner가 사용하던 논리 Pool UUID는 유지된다. 실행 결과에서 `destination_pool`은 활성 owner UUID, `capacity_pool`은 계획이 배정한 물리 용량 단위다.

`gamja native execute-placement inventory.json approval.json`은 새 단위 배치도 실행한다. 신규 Block과 독립 root NFS는 중지된 Pool에서 초기화한다. 신규 S3는 리소스 ID로 버킷 이름을 쓰고, 승인에 `s3_new`의 `gateway_socket`, `dataset`, `target_address` 및 `target_config`를 넣는다. 게이트웨이는 예약된 빈 전용 owner의 Pool UUID와 전체 키 범위, epoch를 인증된 RPC로 확인한 뒤 버킷과 라우트를 함께 영속화한다. 새 S3 버킷은 게이트웨이 재시작 없이 사용한다.

승인 파일의 선택 필드 `retire_s3_endpoints`에 `gateway_socket`과 `address`를 지정하면, 계획의 모든 작업이 끝난 뒤 S3 엔드포인트를 퇴역시킨다. 퇴역 상태도 게이트웨이에 영속화하며, 아직 연결된 범위가 있으면 거부한다. 온라인 등록한 빈 버킷의 마지막 이름을 삭제할 때는 연결 해제를 같은 카탈로그 커밋에 기록한다. 전체 노드 퇴역을 결정하는 제어면은 모든 게이트웨이·NFS·Block의 영속 라우트, 활성 연결과 예약을 함께 확인해야 한다. [Block 이전 절차](distributed-block-csi.md#block-shard의-pool-간-이전) · [NFS 이전 절차](distributed-s3-nfs.md#독립-nfs-export의-콜드-이전)

### 정상 요청 경로

독립 요청의 정상 경로에는 클러스터 전체를 직렬화하는 서비스나 자원을 두지
않는다. 게이트웨이, 저장 노드, 장치, 네트워크 대역폭을 함께 늘렸을 때 같은
분포의 부하를 노드 수에 비례해 늘릴 수 있어야 한다. 구현 완료 기준에는
**여러 dataset과 큰 단일 bucket·export 각각의 확장**을 포함한다. 동일 키나
inode를 동시에 수정하는 경우에는 조건부 쓰기·락 순서에 필요한 직렬화가 남는다.

Ceph에서 가져오는 원리는 안정된 논리 그룹, 로컬 맵을 이용한 결정적 배치,
그룹별 재배치다. Gamja의 gateway는 관리 quorum에 객체 위치를 질의하지 않고
유효한 맵에서 owner를 골라 직접 연결한다. Ceph도 객체별 위치 표 대신 PG와
CRUSH 배치를 사용하고, 배치와 실제 데이터가 준비된 Acting Set을 구분한다.
[Ceph 배치·peering·리밸런스](https://docs.ceph.com/en/latest/architecture/dynamic-cluster-management/)

| 경계 | 운영 계약 |
| --- | --- |
| 라우팅 | warm 요청은 키의 작은 해시 또는 참조에 저장된 shard ID를 사용한다. 범위 분할 모드는 로컬 범위 인덱스로 authority를 식별한다. authority ID를 얻은 뒤 활성 route page에서 슬롯을 읽는 비용은 O(1)이다. 저장 노드나 dataset 전체를 순회하지 않는다. |
| 합의 | 요청 상태와 데이터는 해당 shard가 소유한다. shard별 quorum 크기는 노드 증설과 무관하다. membership·정책·전역 관리 조회는 별도 경로에서 처리한다. |
| 로컬 쓰기 | 서로 다른 authority는 append·게시·체크포인트 상태를 공유 writer 하나로 직렬화하지 않는다. 같은 peer의 shard 스트림은 연결을 공유하고, quota·credit은 요청과 byte 기준으로 차감한다. |
| 워커·RAM | 노드 안 worker, cache, route page, peer session, replication buffer는 프로세스 예산을 공유한다. shard마다 스레드·캐시·소켓을 만들지 않는다. 로컬과 원격 모드는 같은 owner 계약을 사용한다. |
| 장애·이동 | quorum을 유지하는 shard만 계속 처리한다. catch-up과 회수는 shard별로 진행하며 장치·peer·NIC별 여유 예산에서 실행한다. |

### 처리량과 재배치의 하한

부하 분포를 고정한다. 자원 `c`와 노드 `i`에서 전체 논리 요청 한 건당 평균
소비량을 `a[i,c]`, 지속 가능한 잔여 용량을 `C[i,c]`로 두면 성공 처리량
`T`에는 `T ≤ min(C[i,c] / a[i,c])`가 적용된다. `c`에는 CPU, 장치
bytes/IOPS, 동기화 처리량, NIC 송수신을 포함한다. 랙 링크나 gateway처럼
공유되는 자원에도 같은 부등식을 적용한다. 균등 배치로 `a[i,c]`가 `1/N`에
비례하고 공유 자원의 용량도 같이 증가한다면 이 상한은 노드 수에 비례한다.
가장 바쁜 shard의 비중, 복제 수, 네트워크 단면, 한 디렉터리의 직렬 mutation은
각자 상한을 낮춘다. 이 식은 용량 상한이며 p99를 추정하려면 실측이 필요하다.

복제 수 `r=3`을 고정하면 승인된 PUT의 primary가 전송하는 새 인코딩 바이트는
정상 전체 복제에서 `2U`다. `U`는 중복 제거·압축 후 바이트다. durable ACK는
primary와 follower 한 곳의 내구성 완료를 기다린다. peer 단계는 병렬이다.
단일 복제본에 해당하는 고유 데이터 총량이 `D_live`이고 동급 빈 노드 `k`대를
기존 `N`대에 추가한다면, 완전 균등화를 위해 새 노드가 받아야 할 복제본 데이터는
대략 `r * D_live * k / (N + k)`다. 실제 이동은 shard 크기, failure domain,
기존 복제본 재사용, metadata와 log catch-up에 따라 달라진다. 회복 시간의 하한은
이동 바이트를 foreground 이후 남은 병목 링크·디스크 용량으로 나눈 값이다.

## 1. 먼저 고정할 정합성 영역

authority는 해당 권한 범위의 버전·결정·로컬 데이터를 소유한다. 첫 분산 출시에는 단일 버킷과 단일 export 내부의 분산이 포함된다. 개발 중의 단일 owner M1 검증은 로컬 기능 및 내구성 기준이다. 범위·inode를 넘어가는 요청은 영향을 받는 owner 사이에서 조율한다.

| 프로토콜 | 최초 배치 단위 | 함께 유지할 상태 |
| --- | --- | --- |
| S3 | 한 bucket 안의 정렬 키 범위 | 한 키의 버전·조건, multipart, publication result와 Blob |
| NFS | 한 export 안의 디렉터리와 inode | 디렉터리 엔트리 또는 동일 inode의 본문·상태·쓰기 순서 |
| Registry | tenant/registry realm | repository, upload/offset/intent/quota, tag/referrers, Blob |

한 bucket과 export의 범위가 여러 권한에 걸쳐도 파일 하나의 본문은 v1에서 inode owner에 둔다. 여러 owner에 걸친 LIST, rename과 공유 namespace의 비용은 [S3·NFS 분산 설계](distributed-s3-nfs.md)에 명시한다.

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

블록 v1은 한 PVC의 오프셋 범위를 여러 저장 노드에 분산한다. 워커가 로컬 배치 맵에서 owner를 계산해 직접 I/O를 보낸다. 블록 데이터는 단일 복사본이며, 제어 상태의 합의와 writer fencing을 별도로 적용한다. PVC 연결, 가중치 배치, 여러 샤드의 FLUSH와 장애 동작은 [분산 블록과 CSI 설계](distributed-block-csi.md)에 정의한다. 객체·파일의 M1과 구분되는 구현 범위다.

## 2. identity·배치·권한

전역 참조는 `ObjectRef(cluster, authority, dataset, object/version)`와 `BlobRef(authority, ManifestId, version)`다. authority는 고정 virtual shard의 ID이며 여러 dataset이 같은 authority를 공유할 수 있다. dataset마다 무제한 consensus group을 만들지 않는다. 파일/객체 내부 위치는 별도 `logical_offset`이다. `Address(device, segment, generation, physical_offset)`는 로컬 Pool에만 존재한다. 객체 이름을 물리 offset으로 쓰지 않는다.

```text
affinity  = stable(dataset or registry realm)
authority = H(affinity) mod S                 # 생성 때 고정해 catalog에 기록
replicas  = active_map[authority].members
primary   = leader_hint[authority]            # 실제 권한은 data-group term/quorum이 확인
```

home authority는 생성 시 catalog에 고정한다. 유효한 catalog cache/서명된 정보나 authority-qualified ObjectRef에서는 저장된 ID를 바로 사용하므로 다시 hash하지 않는다. catalog cache miss는 명시적 slow path다. 노드 수로 modulo하지 않는다. 노드가 늘어도 ObjectRef·ManifestId를 바꾸지 않고 placement epoch와 replica set을 바꾼다. `S` 변경은 단순 설정 수정이 아닌 reshard 작업이다.

weighted placement와 host/rack failure-domain 선택은 배치 갱신 때 계산한다.
epoch별 로컬 route page는 `shard ID → replica set·incarnation`을 담는다.
gateway는 hot page와 작은 맵 디렉터리만 고정 예산으로 보관하며, 큰 지도는
디스크 페이지나 부분 갱신으로 공급한다. cache miss는 정상 hot 경로와 구분해
최대 로컬 읽기·갱신 비용을 계측한다. active/previous page가 함께 살아 있는
메모리도 같은 예산에 넣는다. warm path를 O(1)로 만들기 위해 전역 맵을 모든
노드의 RAM에 상주시킬 필요는 없다. 맵 발행 대상은 갱신한 topology와 route
page이며 데이터 요청마다 갱신하지 않는다.

고정 크기 한 세대의 virtual shard로 시작하고, 증설로 shard 밀도가 한계에
다가갈 때 범위나 hash prefix를 새 논리 shard로 나눈다. 기존 참조의 의미를
보존하는 split map과 이전 epoch의 drain을 사용한다. 노드 수를 바꾸는 작업과
논리 범위 분할은 별도다. active group 상태는 해당 replica에만 두고, peer
heartbeat 전송을 묶되 샤드 수에 비례하는 term·commit 진행 정보와 재전송을
계상한다.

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

`P=4096`, `m=로컬device수`, `f_cow=m+3`이다. 직접 Group 커밋 비용 모델은 payload에 모든 device를 flush한 뒤 root·witnessA/B를 각각 flush한다. 일반 app-data 커밋은 root와 payload를 함께 flush해 `m+2`회를 사용한다. **4회는m=1일 때만**이다. write syscall 수,4KiB page 수,fdatasync 횟수,물리 NVMe IOPS는 서로 다른 단위다.

| 단계 | 본문 기록 | ACK 전 필수 durable work | 정상 전체 replica apply 뒤 sync | 상태 |
| --- | --- | --- | --- | --- |
| embedded 직접 Group 커밋 모델 | U+metadata | local K×f_cow | K×f_cow | 구현 |
| R0: replicated WAL + 기존 COW | replica당 WAL의U와Pack의U | qK log sync + primary K×f_cow | rK(1+f_cow) | 안전성·비용 기준선용 설계 |
| R1: authoritative Pack/Log 통합 | replica당 encoded U1벌+작은log metadata | qK×f_log + primary ReadEpoch apply | rK×f_log + checkpoint/segment/term 비용 | 새 형식·복구 증명 필요 |

r=3,m=1,K=1,f_log=1 예시에서 R0는 ACK 전 적어도6 sync 완료가 필요하고 정상 전체 apply까지15 sync다. R1은 ACK 전 적어도2 durable append 완료,3개 발행이 목표이며 checkpoint는 별도다. follower apply/heartbeat가 겹치므로 이 표는 실제 시간 창에서 발생한 모든 I/O 수가 아닌 **필수 work와 steady work**를 구분한 것이다.

R0를 최종 효율 구조로 배포하지 않는다. 현 Blob 준비·COW에 consensus WAL을 덧붙이면 encoded 본문을 두 번 기록하는 비용이 생긴다. R1에서는 encoded payload와 logical mutation log를 같은 durable segment에 쓰고, 읽기가 `COW base + exact disk delta`를 보게 한다. WAL이 ACK의 authority이며 COW는 지연 checkpoint가 된다. 현재 Native S3 segmented journal은 이미 승인된 payload를 세그먼트에서 직접
참조하고, bounded pending window 뒤에서 COW를 실행한다. R1은 이 경로를
재사용하되 보류 window의 원본 승인 상태를 디스크에서 정확히 조회 가능한
shard별 인덱스로 확장한다. 새 데이터는 승인된 descriptor와 payload로 읽고,
COW는 개별 PUT을 재생하기보다 불변 인덱스 run을 묶어서 정리한다. 같은
commit index로 namespace, dedup, 참조 수명을 노출하는 것과 GC에 안전한
checkpoint cursor를 검증해야 한다. 복제된 R1과 exact disk delta는 설계
목표다.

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
- 애플리케이션의 노드당 메모리 예산에는 고정 runtime, 직접 보유한 shard
  상태, cache, active/previous route page, peer session, frame·batch 예약을
  합산한다. 로컬 shard가 늘면 shard metadata가 소모하는 바이트만큼 다른
  용량을 줄이거나 배치를 거부한다. 다른 노드나 디스크에 저장된 객체의 수를
  과정의 메모리 항목으로 두지 않는다. 커널·TLS는 실제 서버 한도와 별도로 대조한다.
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

블록·S3·NFS가 같은 자원을 쓰는 경우 [공유 자원과 p99 격리](shared-resource-isolation.md)의 혼합 부하 기준을 적용한다. 논리 Pool의 개수, 실제 장치와 커밋 범위는 별도로 기록한다.

기준은 [shared Manifest 보고서](../../dev/verification/2026-11-17-shared-manifest.md)다. C32 회귀와 같은 control 코드의 큰 진폭을 보존하며 멀티노드 추가가 해결했다고 간주하지 않는다. R0/R1, local/remote gateway, 단일/여러 dataset, 같은 inode hotspot을 분리한다.

trace에 RequestId·authority/map epoch/term·log index를 연결한다. routing/hash 계산 수, owner RPC·peer fence·append·redirect·frame/bytes, 기존 동일-tx work cache hit, 중복 parse/codec/copy, actual wrapper I/O·sync·write amplification을 센다. client·gateway·primary·각 replica의 CPU/RSS/VmHWM/cgroup를 분리하고 checkpoint/recovery 부하를 기록한다. nested timer를 더하지 않는다.

동일 하드웨어·데이터·한도에서1MiB C4/16/32를 재현하고 모든 attempt·오류·p50/p95/p99/p99.9를 보존한다. closed-loop와 open-loop saturation/backpressure를 구분한다. owner crash, quorum loss, stale map, 동시 reconfiguration, retry 중 본문 변경, ACK 후 전체 재기동, GC와 backfill, full disk/slow peer를 통과해야 한다. benchmark source/image/seed/map/config를 동결하고 실행 순서·host 경합을 분리한다. p99 평균·outlier 제외·한도 상향으로 통과시키지 않는다.

## 12. dataset 내부 확장

단일 bucket·export의 독립된 범위·키·파일에 부하가 퍼질 때 여러 owner가
실제로 저장하고 처리하는 것을 첫 분산 출시에서 확인한다. 아래 표는 범위의
역할을 요약한다. 전체 dataset의 exact dedup과 한 inode 본문의 원격 분산은
참조·회수 계약을 갖춘 후속 범위다.

| 프로토콜 | 기본 분할 | 조율 비용이 남는 작업 |
| --- | --- | --- |
| S3 | bucket의 정렬된 키 범위를 분할한다. 한 key의 조건·버전·Manifest는 같은 metadata authority에서 결정한다. | LIST는 요청에 필요한 범위만 fence하고 정렬해 병합한다. continuation은 범위 상태와 snapshot의 수명을 표현한다. 동일 키의 쓰기 순서는 한 곳에서 정한다. |
| NFS | 독립된 directory subtree와 inode 그룹을 나눈다. 이미 발급된 filehandle은 node 주소와 독립적으로 resolve한다. | cross-shard rename/link, 같은 inode의 lock·쓰기 순서, 같은 디렉터리의 일관된 열거에는 참여 shard 조율이 필요하다. 큰 파일의 body 분할은 NFS 메타데이터 순서와 독립된 게이트다. |
| Registry | repository namespace를 나누고 digest의 본문 소유권을 stable shard로 연결한다. | cross-repository mount의 ref/삭제·quota, 이름의 조건부 게시에 durable 결정이 필요하다. |
| 블록스토리지 | `(volume, stripe index)`에서 extent owner를 선택한다. 단일 stripe I/O는 해당 그룹에서 실행한다. | FUA는 해당 쓰기의 내구성을 요구한다. Volume Flush와 snapshot은 해당 epoch에 참여한 shard에 fence를 걸고 완료를 기다린다. Discard와 GC는 그 세대의 참조를 추적한다. |

분할된 namespace가 중앙 writer로 다시 합쳐지는 것을 막는다. cross-shard 작업의
결정은 영향을 받은 authority에 영속화한다. 전체 exact dedup을 유지하는 모드는
청크의 안정된 home과 범위 단위 prepare/post-commit 통지를 사용한다. 그 모드의
추가 데이터 RPC·GC·네트워크 비용은 아래 식에 넣는다. 단일 authority에 데이터가
있는 경로에는 이 RPC를 부과하지 않는다.

v1의 순서 있는 namespace partition은 LIST snapshot 및 cross-partition rename 거래를 사용한다. 후속 global dedup은 home chunk authority, 참조 prepare/publish와 정확한 원격 GC를 추가로 요구한다. namespace와 data owner가 다르면 추가 owner 왕복이 필요하다. chunk를 hash home으로 보내면 owner별 batch RPC와 network fan-out이 증가한다.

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

cross-partition rename은 participant별 prepare/최종 적용과 durable coordinator 결정을 요구한다. in-doubt key는 결정을 확인하거나 기다린다. ordered LIST는 다중 partition의 일관된 페이지를 요구한다. v1의 완료 조건에 이 조율과 복구를 포함한다.

global quota도 scope를 명시한다. authority 내 exact quota는 local log에 함께 기록한다. 여러 authority의 global quota에는 durable escrow/credit를 쓸 수 있지만 잔액이 없을 때 조율하는 slow path와 crash reconciliation이 필요하다. 각 node가 전체 global 한도를 독립적으로 허용하거나 미사용 credit를 TTL만으로 중복 회수하지 않는다.

## 13. 확장성 검증 기준

고정된 복제 정책과 동일 노드 사양으로 3→6→12대를 비교한다. 별도 클라이언트와
충분한 NIC·장치 대역폭을 우선 확인한다. 각 규모에서 노드당 같은 offered load로
p99를 비교하고, 사전에 정한 p99와 성공률 조건 안에서 포화 직전의 최대 성공
처리량 `T(N)`을 측정한다. 첫 실험 gate는 균등 부하에서 스케일 효율
`T(N) / ((N / 3) * T(3)) ≥ 0.8`, 같은 노드당 부하의 p99는 3대 기준
`1.10×` 이하다. 이 숫자는 초기 채택 목표이며 Ceph 보장값이나 실측치가 아니다.

여러 dataset, 큰 단일 dataset의 독립 범위, Zipf 편향, 단일 hot key/inode,
재배치·한 노드 장애를 각각 보고한다. p99에는 timeout·backpressure를 별도
성공률 지표와 함께 기록하고 retry와 복구 bytes를 숨기지 않는다. 메모리는
embedded idle RSS ≤30 MB를 회귀 gate로 사용한다. distributed는 프로세스 RSS와
노드 cgroup 전체를 분리하고, 같은 노드의 로컬 shard·peer 수 또는 데이터 크기를
늘릴 때 예약 상한과 idle/loaded RSS가 어떻게 변하는지 측정한다. 분산 노드의
30 MB 실측은 별도 목표로 두고 합의·TLS·커널 메모리도 보고한다.

## 출처와 상태

Ceph의 PG/cluster map은 배치의 참고이며 동일 구현을 주장하지 않는다. control 합의와 data 합의는 역할을 구분하고 검증된 Raft 구현의 storage/transport adapter를 사용하는 방향이다. 합의 알고리즘을 새로 직접 만드는 것은 범위에서 제외한다. 현재 라이브러리·version 선정과3-node 실측은 미완료다.

- [Ceph: dynamic cluster management](https://docs.ceph.com/en/latest/architecture/dynamic-cluster-management/): 배치·peering·재배치.
- [Ceph: scalability/high availability](https://docs.ceph.com/en/latest/architecture/scalability-high-availability/): cluster map과 control 역할. Ceph Monitor의 Paxos와 이 설계의 Raft 선택을 동일하다고 하지 않는다.
- [Raft extended paper](https://raft.github.io/raft.pdf), 특히§5/6/7/8: durable state·membership·snapshot·retry·linearizable read.
