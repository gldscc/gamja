# Chunk Index·메모리·I/O·p99 설계

> 기록 참고: 초기 설계 및 크기 모델링 문서다. 데이터 플레인의 구 file-pack/redb reference 백엔드는 제거되었으며 현재 구현은 `crates/pool` + `crates/volume` 단일 native COW 엔진을 따른다.

상태: native 구현과 후속 비교 계획. 현재 `pool/blob`은 FastCDC·BLAKE3·Zstd, 정확한 dataset별 Chunk Index, 짧은 handle Manifest와 범위 읽기를 구현한다. 인덱스는 자체 raw COW tree에 상주하며 bounded 페이지 캐시를 사용한다. Bloom/partitioned filter와 공정한 I/O scheduler는 아직 도입하지 않았다. 기본 운영은 하나의 내장 Pool과 drain이며 외장 Storage Agent는 없다.

목표는 제한된 RAM에서 데이터 공간 절약률을 높이면서 명시한 부하 범위의 p99를 예측 가능하게 유지하는 것이다. 데이터가 늘어도 RAM을 무제한 늘리지 않는다. 대신 cold lookup I/O, 처리량, admission control과 지연시간의 관계를 측정한다. 같은 메모리로 임의의 용량·부하에서 동일 p99를 보장하지 않는다.

## 1. 개념과 크기 계산

Chunk Index의 논리 키는 `(DatasetId, BLAKE3(uncompressed chunk))`이며 값은 Pack 위치·길이·codec·generation 등이다. hash는 전체 32바이트를 보존한다. 데이터셋을 넘어선 중복 제거는 초기 범위에 없다. Pack 위치는 Blob 내부 값이며 Core에는 청크 ID를 노출한다.

동일 키가 있으면 이미 영속화된 청크를 재사용하고 없으면 준비 중인 stage에 데이터를 기록한다. 동시에 같은 청크가 들어오면 최종 Blob index 트랜잭션에서 다시 검사한다. 물리 중복이 잠시 발생할 수 있어도 참조와 내구성은 유지하며 고아 레코드는 회수한다.

평균 청크 크기 64 KiB, 고유 데이터 기준의 단순 모델:

```text
청크 수 = 고유 데이터 크기 / 평균 청크 크기
원시 인덱스 = 청크 수 × (32 B hash + 8 B pack + 8 B offset + 8 B length/state)
```

| 고유 데이터 | 청크 수 | 청크당 56 B인 원시 인덱스 |
| --- | ---: | ---: |
| 1 TiB | 16,777,216 | 896 MiB |
| 10 TiB | 167,772,160 | 8.75 GiB |
| 100 TiB | 1,677,721,600 | 87.5 GiB |

DatasetId, 실제 추가 필드, DB 페이지·내부 노드, 여유 공간, 버전·삭제 기록은 제외한 계산이다. 최종 디스크 형식을 56 B로 확정한 것이 아니다. 중복 데이터가 아니라 고유 청크 수가 인덱스 용량을 결정한다.

청크를 작게 하면 변경 재사용의 단위가 세밀해질 수 있지만 중복 제거율이 항상 높아지는 것은 아니다. 입력 특성·CDC 경계·압축률에 따라 달라진다. 인덱스와 Manifest 항목 수·hashing/lookup 호출은 늘 수 있으므로 같은 데이터셋에서 비교한다.

## 2. 기본 조회 경로

```text
bounded admission → (DatasetId, hash)
  → DB block cache
  → cache miss 시 디스크 index page 조회
  → 전체 키 확인 + 유효한 stage/Pack generation 확인
  → 필요하면 Pack 읽기 또는 새 청크 준비
```

별도 무제한 hash→위치 HashMap을 만들지 않는다. native 경로는 Store의 제한된 페이지 캐시를 사용한다. 추가 application cache는 DB cache와 중복 보유하는 메모리까지 포함해 효과가 확인될 때만 도입한다.

존재 여부와 재사용 가능성은 다르다. 손상·폐기 중인 위치, ABORTED stage, 아직 영속화되지 않은 레코드를 존재한다는 이유만으로 재사용하지 않는다. PREPARED 청크를 다른 작업이 공유한다면 새 작업의 보호 참조를 먼저 영속화해야 한다. 그 절차가 없다면 다른 stage의 준비 데이터는 재사용하지 않는다.

GC가 위치를 바꾸면 cache entry는 generation으로 검증하거나 무효화한다. 조회한 위치를 읽을 때는 Blob의 read pin으로 이전 Pack이 먼저 삭제되지 않게 한다. authoritative index를 캐시가 대체하지 않는다.

## 3. Bloom Filter와 파티션 필터

필터는 정확한 존재 검사의 대체물이 아니라 없는 키를 걸러내는 보조 구조다. 유효한 filter snapshot에 포함된 집합에 대해서만 false negative가 없다고 말할 수 있다. 양성 결과는 항상 실제 인덱스를 확인한다.

독립·균등 hash와 최적 hash 개수를 가정한 Bloom Filter 근사식은 다음과 같다.

```text
m = -n × ln(p) / ln(2)^2   # bit 수
k ≈ (m/n) × ln(2)         # hash 개수
```

1억 키·목표 오탐률 1%이면 약 9.585 bit/key, 비트 배열 약 114.3 MiB, k는 약 7이다. 헤더·정렬·partition directory는 별도다. 기존 설계의 10 bit/key·125 MB는 약 119.2 MiB이며 같은 단위가 아니다.

동일 조건에서 신규 키 비율이 90%, 오탐률이 1%라면 정확 조회 후보 비율은 이상적으로 `0.1 + 0.9 × 0.01 = 10.9%`다. 이것은 전체 물리 I/O나 지연시간이 89.1% 줄어든다는 뜻이 아니다. 필터 자체 cache miss와 DB 쓰기 경로의 재검사도 I/O를 발생시킬 수 있다.

### 유지·복구 규칙

- generation과 covered index epoch를 가진 snapshot에 대해서만 부재 판정을 허용한다.
- snapshot 이후 추가된 청크는 제한된 delta 구조에서 함께 확인한다. delta가 예산을 넘으면 쓰기 조절·필터 재구성 또는 정확 조회 fallback을 사용한다.
- crash·손상·epoch 불일치·재구성 중에는 정확 조회로 fallback한다. 필터 오류로 읽기 정합성이 달라지면 안 된다.
- 일반 Bloom Filter의 bit를 청크 삭제 시 임의로 지우지 않는다. 삭제는 false positive를 남길 수 있고 재구성으로 제거한다.
- 필터 snapshot 공개, 추가 키 delta 전환과 index 공개의 경쟁 조건을 시험한다. 최종 신규 삽입은 authoritative index 트랜잭션에서 uniqueness를 다시 검사한다.

**앱 바깥에 Bloom Filter를 하나 추가한다고 redb의 신규 삽입 I/O가 반드시 감소하지는 않는다.** 삽입 시 B+Tree 탐색이 다시 필요할 수 있다. 엔진 내부 filter와 외부 filter의 실제 cache miss·read 수를 비교해 채택한다. 현재 native/reference 기준선 모두 외부 필터 없이 동작한다.

### Partitioned Filter 후보

논리 hash 구간 또는 엔진이 제공하는 table/block 단위로 filter를 나누고 필요한 partition만 byte-bounded cache에 적재하는 방식을 비교한다. 필터 miss는 '키 없음'이 아니며, filter block을 읽거나 정확 인덱스로 바로 fallback한다.

```text
키 → bounded routing metadata
   → filter partition cache hit: filter 판정
   → filter partition cache miss: filter I/O 또는 정확 조회
   → 음성: 유효 snapshot + delta 검증 후 사전 조회 생략 후보
   → 양성/불확실: 정확 인덱스 조회
```

이때 partition directory, filter block, delta, 동시 로드 작업 모두 메모리 예산에 포함한다. 동시에 같은 partition을 읽는 작업은 합치되 대기열을 제한한다. 무작위 키가 넓게 분포하면 cache thrashing과 filter 추가 I/O 때문에 이득이 사라질 수 있다. 전체 상주 filter와 partitioned filter, filter 없음의 세 경우를 비교한다.

redb/fjall에 외부 partition filter를 얹는 것이 이미 지원된다고 가정하지 않는다. 채택한 버전의 API로 가능한 구현과 엔진 내부 기능을 구분한다. 독자적인 filter/인덱스 결합 구조가 필요하면 별도 구현 비용과 복구 시험을 먼저 산정한다.

## 4. 인덱스 후보와 선택 기준

아래는 설계상 비교 관점이며 실제 성능 결과가 아니다.

| 후보 | 기대하는 이점 | 검증할 비용·조건 |
| --- | --- | --- |
| B+Tree / redb 기준선 | point lookup과 정렬·범위 조회, COW 트랜잭션 | random page write·sync, 내부 노드와 leaf cache, 단일 writer 대기 |
| LSM / fjall 비교 | 순차적 쓰기·batch, 엔진 내부 filter 활용 가능성 | read/write/space amplification, compaction·write stall·memtable 예산 |
| disk Hash Index | 고정 hash 키의 point lookup 특화 가능성 | 충돌·overflow·resize·부하율, 삭제·복구·GC 위치 변경, 범위 순회 부재 |

Namespace는 이름·디렉터리 순회가 필요하고 Chunk Index는 point lookup 중심이므로 최종 엔진이 같을 필요는 없다. 현재는 bounded raw COW tree를 선택해 메타데이터와 물리 소유권을 하나의 root에 연결했다. redb는 reference 경로이고 fjall은 미도입이다. Hash Index·LSM 전환은 같은 RAM·내구성·실제 trace의 비교에서 유리함이 확인될 때 검토한다.

선택 결과에는 p99뿐 아니라 전체 디스크 크기, write amplification, 복구 시간, operational complexity를 포함한다. MetadataPort/BlobPort는 유지하고 typed KV facade는 raw/reference 테이블 동작을 공통화한다. 임의 엔진을 연결하는 플러그인 프레임워크는 아니다.

## 5. 쓰기·읽기·스케줄링

Pack은 active 상태에서 append-only이고 sealed 이후 불변이다. 기존 payload를 제자리 수정하지 않는다. 예외인 불완전 active tail 복구와 마지막 Pack 삭제는 명시한 recovery/GC 경로에서만 수행한다.

| 영역 | 정책 |
| --- | --- |
| 쓰기 batch | 최대 작업 수·byte·대기 시간으로 제한. 대형 요청이 무제한 batch를 점유하지 못함 |
| Group commit | Blob 데이터 준비와 Metadata 결정은 각 소유 서비스에서 sync 공유. 하나의 전역 sync로 취급하지 않음 |
| 읽기 | cache 우선, miss는 제한된 I/O worker를 사용하고 결과만 async 경계로 반환 |
| GC·병합 | foreground보다 낮은 우선순위와 byte/IOPS/in-flight 예산. 필요한 최소 진행량은 확보 |
| 공정성 | 대형 업로드와 작은 읽기, 데이터셋별 admission을 구분하고 긴 작업을 제한된 단위로 나눔 |
| 포화 | 대기 시간·queue·stage·메모리·공간 한도에서 backpressure 또는 명시적 거절 |

GC를 영원히 굶기면 공간 고갈과 큰 지연이 생긴다. 낮은 우선순위만 적용하지 말고 최소 진행량과 backlog 상한을 함께 둔다. CPU·디스크가 이미 포화된 상태에서 무제한 요청을 받아 p99를 유지할 수는 없다. 허용 부하와 거절 정책도 SLO의 일부로 기록한다.

native Blob은 고정 64개 operation stripe와 bounded 작업 수를 사용한다. 이는 동일 작업의 동시 재시도를 보호한다. 서로 다른 작업이 같은 hash를 삽입하는 경쟁은 최종 index 트랜잭션의 재검사로 처리한다. hash별 mutex를 구현한 것으로 해석하지 않는다. 고정 수 stripe를 hash로 선택해 lock 메모리를 제한하고, 실제 contention이 있을 때 적용한다. 전역 DB writer 직렬화를 제거하지 않으며 서비스 간 동시성의 정확성도 보장하지 않는다. 최종 generation·uniqueness 검사는 영속 트랜잭션이 담당한다. 긴 stream을 보유한 작업 수를 제한하고 포화 시 대기열을 늘리지 않는다. 최종 raw writer를 잡은 채 사용자 stream을 읽지 않는다.

## 6. p99와 I/O의 연결

같은 cache miss라도 DB page 수, filter miss, NVMe queue, sync·GC 부하에 따라 비용이 달라진다. 단일 NVMe의 명목 IOPS로 사용자 요청 p99를 예측하지 않는다.

측정할 주요 원인은 다음과 같다.

- LSM compaction·write stall, B+Tree writer queue·COW page 쓰기
- Pack GC·NFS 병합과 foreground의 디스크 경쟁
- NVMe queue saturation·writeback·sync 대기
- lock contention, allocator·codec workspace 비용
- 큰 작업의 head-of-line blocking
- 서비스별 RPC 대기·재시도와 두 영속화 경계의 비용

Chunk lookup, Blob prepare, Metadata commit, 전체 S3/NFS 요청의 latency histogram을 각각 측정한다. 단계별 p99를 더해 전체 p99라고 계산하지 않는다. 동일 요청의 trace와 end-to-end 분포로 판단한다.

필수 계측은 cache/filter hit·miss, 실측 false positive, key당 index/filter 물리 read, queue 대기, lock 대기, batch 크기·대기, sync 시간, GC·compaction backlog다. 필터 cache까지 합한 RAM을 고정한 뒤 처리량·지연시간·디스크 증폭을 함께 비교한다.

## 7. 코드 소유권과 완료 기준

`pool/blob`의 keys/read/batch는 disk lookup과 위치·Manifest 갱신, stage는 작업 상태를 소유한다. 물리 주소·세그먼트 수명은 volume, 논리 root와 청크 회수는 pool/gc가 담당한다. 필요하면 filter 모듈이 snapshot·partition cache·재구성을 소유한다. Metadata/Core에 필터 상태를 복제하지 않는다. 향후 모듈을 별도 서비스로 옮겨도 filter miss마다 Core가 여러 번 RPC를 왕복하지 않고 Blob에서 조회를 끝내야 한다. 현재 기본 배치는 내장형이다.

| 시점 | 완료 기준 |
| --- | --- |
| M1 | filter 없는 정확한 on-disk index, bounded batch, sealed Pack 불변성, 동시 중복 삽입·복구 검증 |
| M3 | foreground와 GC 예산, 위치 cache 무효화와 reader 보호, backlog·여유 공간 기준 |
| M4 | redb/fjall 비교, filter 없음/상주/partitioned 비교 가능성 검토와 가능한 실험, memory·I/O·p99 결과에 따른 선택 |

필터를 도입한다면 rebuild·삭제·crash·동시 삽입·generation 전환의 correctness 시험을 통과해야 한다. 1억 이상 키에서 고정 메모리로 실험하지 못했다면 그 규모의 p99는 미검증으로 남긴다. filter와 hash 기반 전용 구조는 미리 확정한 성능 보장이 아니다.
