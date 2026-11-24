# 메모리·디스크 최소화를 위한 구조 연구

2026-11-13. 논문과 수학적 모델을 검토한 연구 노트다. 아래 후보는 기존 코드베이스 설계를 대체하는 확정안이 아니며, 이 연구에서 코드·캐시 설정을 변경하지 않았다.

2026-11-14 구현 현황: 아래의 짧은 Manifest handle과 디스크 상주 인덱스·allocation 상태 방향은 native Pool에 반영했다(이후 데이터 플레인의 구 file/redb reference 백엔드는 제거됨). 현재 기준선은 raw COW tree다. Static base+delta hash index와 Bloom/MPHF는 채택하지 않았다. 아래 redb 언급과 당시 채택 판단은 연구 시점의 역사적 비교 기록이며, 최신 배치·실험 상태는 [아키텍처](architecture.md)와 [로드맵](roadmap.md)을 따른다.

목표는 idle RSS 30,000,000 bytes 이하를 지향하면서 공간 효율과 부하 중 p99를 함께 개선하는 것이다. 한 지표를 최소화한 구조가 다른 지표도 최적이라는 가정은 두지 않는다. RAM·디스크·I/O의 실제 비용을 분리하고, 저장 데이터의 분포와 내구성 조건을 고정해 비교한다.

## 1. 최소화할 대상을 먼저 분리한다

```text
N = 고유 청크 수
R = 모든 살아 있는 Manifest의 청크 참조 수
U = 가능한 digest 값의 수 (= 2^256)
C = 평균 청크 크기

디스크 = 압축 payload
       + 고유 청크당 hash/index/location/record 비용 × N
       + 참조당 비용 × R
       + Namespace/Manifest 구조
       + journal·미완료 작업·GC 중간 공간

상주 RAM = 런타임·연결·worker 기본값
         + 제한된 page/filter/routing cache
         + 엔진의 비캐시 상태(N에 따라 증가할 수 있음)
         + 진행 중인 작업·버퍼
```

중복률이 높으면 R이 N보다 훨씬 커진다. 따라서 고유 청크의 인덱스를 몇 바이트 줄이는 것과 모든 파일 참조에서 몇 바이트를 줄이는 효과가 다르다. payload와 metadata를 합산해야 하며 한쪽에서 제거한 정보를 다른 표나 Pack header에 다시 넣은 비용을 빠뜨리면 안 된다.

## 2. 정확한 해시 집합의 정보량 하한

임의의 N개 digest 집합을 정확히 구별하는 독립 자료구조는 가능한 집합 `binomial(U, N)`개를 구분해야 한다. 따라서 최악의 경우 필요한 bit 수는 다음 이상이다.

```text
log2 binomial(U, N)
≈ N × (log2 U - log2 N + log2 e), N << U
```

이는 직접적인 counting argument다. RAM에 모두 저장해야 한다는 뜻은 아니다. 데이터 payload에서 digest를 재계산하거나 Pack에서 검증하는 구조는 정보를 다른 저장 영역과 추가 I/O로 옮길 수 있다. 또한 임의 집합의 최악 조건이며 특정 규칙적 집합의 압축률을 제한하는 식은 아니다.

| N | hash당 근사 하한 | 독립 집합 표현 근사 하한 | 32 B 원문 hash |
| --- | ---: | ---: | ---: |
| 1억 | 230.87 bit ≈ 28.86 B | 2.886 GB | 3.2 GB |
| 10억 | 227.55 bit ≈ 28.44 B | 28.443 GB | 32 GB |

따라서 무작위 256-bit hash를 일반 압축으로 몇 바이트까지 줄인다는 접근은 성립하지 않는다. N=1억에서는 독립 집합 표현만으로 약 10%의 차이다. 위치·갱신·복구 정보는 여기에 추가된다. 반면 정렬된 hash의 공통 prefix 생략은 이 차이에 접근하는 방법 중 하나다.

[FKS perfect hashing 논문](https://www.cs.dartmouth.edu/~ac/Teach/CS105-Winter05/Handouts/fks-perfecthash.pdf)은 후보 슬롯에서 실제 key를 비교하는 정적 dictionary 구성을 설명한다. 논문의 저장 단위와 bit 단위를 혼동하지 않는다.

## 3. MPHF는 membership database가 아니다

Minimal Perfect Hash Function은 미리 아는 N개 key를 서로 다른 `[0, N)` 슬롯으로 배치한다. 큰 universe에서 함수 표현의 알려진 점근적 하한은 약 `log2 e = 1.443 bit/key`다. 이것은 전체 key 집합이나 위치 정보를 저장하는 비용이 아니다. 집합 밖의 key도 어떤 슬롯으로 계산될 수 있다.

| 표현 | 1억 key | 10억 key | 별도 필요한 것 |
| --- | ---: | ---: | --- |
| MPHF 함수 하한 근사 | 18.03 MB | 180.34 MB | membership 검증, 값, 갱신 |
| Bloom, 오탐률 1% 근사 | 119.81 MB | 1,198.13 MB | 정확한 key/index, 값 |

MPHF도 전체를 RAM에 두면 엄격한 고정 메모리 요구에 맞지 않는다. 디스크에 partition별로 두는 방식과 작은 routing cache를 연구해야 한다. static 함수의 생성·갱신 비용, 미완료 생성 결과의 공간, 외부 정렬·재생성의 최대 RAM도 포함해야 한다.

[PTHash](https://arxiv.org/abs/2104.10402)는 함수의 정의와 하한을 설명한다. [RecSplit](https://arxiv.org/abs/1910.06416)은 bucket을 재귀 분할하는 정적 함수 구성이며 1.56 bit/key 구성을 보고한다. 두 연구 모두 우리 서비스의 membership 정확성·동적 갱신·p99를 자동으로 보장하지 않는다.

짧은 fingerprint만 일치했다고 dedup을 확정하지 않는다. 후보의 전체 digest를 검증해야 하며, byte 단위의 절대 동일성까지 요구하면 원문 비교도 필요하다. cryptographic digest에 의존하는 실용적 무결성 모델과 충돌 확률 0의 모델을 구분한다.

## 4. 작은 전역 Bloom Filter는 효과가 거의 없을 수 있다

Bloom의 근사 오탐률은 다음과 같다.

```text
p ≈ (1 - exp(-kN/m))^k
m = bit 수, k = 양의 정수 hash 개수
```

1억 key를 대상으로 전체 filter에 4 MiB만 주면 최적 정수 k는 1이고 p는 약 94.92%다. 없는 key의 약 5%만 걸러낸다. 8 MiB도 p가 약 77.47%다. 1%를 목표로 하면 bit 배열만 약 114.26 MiB가 필요하다.

partition filter를 디스크에서 읽는 비용도 계산해야 한다. 없는 key의 직접 인덱스 조회가 1 I/O인데 filter miss로 1 I/O 후 오탐 시 추가 조회한다면 기대 비용은 `1 + p`로 더 나쁠 수 있다. 반대로 filter가 캐시에 있고 정확 조회가 여러 I/O라면 이득이 커진다. 따라서 저메모리에서는 전역 filter를 작게 축소하는 것보다 filter를 생략하거나 유효한 hot partition에만 배정하는 것이 후보가 된다.

filter가 상주한다고 가정한 단순 모델에서, partition i의 음성 조회 확률 w_i, 회피할 I/O 비용 c_i, key 수 n_i, 배정 bit m_i라면 다음 문제를 풀 수 있다.

```text
a = (ln 2)^2
min Σ w_i c_i exp(-a m_i / n_i)
subject to Σ m_i <= M, m_i >= 0

p_i = min(1, λ n_i / (a w_i c_i))
```

이는 Lagrange multiplier로 유도한 근사이며 연속적인 최적 hash 개수·상주 filter·고정 비용을 가정한다. hot하고 작으며 miss 비용이 큰 partition에 더 많은 bit/key를 주고, 이득이 낮은 곳은 filter를 생략한다. 실제로는 정수 k, cache miss, 재구성 비용과 workload 변화를 추가해야 한다.

[Monkey](https://nivdayan.github.io/monkeykeyvaluestore.pdf)는 LSM의 특정 비용 모델에서 filter 메모리 배분을 최적화한다. 이 연구를 전체 RSS나 p99의 보편적인 최적해로 해석하지 않는다.

## 5. 디스크 절약의 큰 후보: 작은 내부 청크 ID

현재 설계의 hash 기반 Manifest를 다음 후보와 비교할 가치가 있다.

```text
콘텐츠 식별/중복 확인: 전체 digest
Manifest 참조: Dataset-local 64-bit ChunkHandle
물리 위치: ChunkHandle → Pack location
```

참조 한 개를 32 B에서 8 B로 바꾸면 R당 24 B를 절약한다. 참조 10억 개에서는 참조 영역만 32 GB → 8 GB, 즉 24 GB 차이다. 반면 ID→위치 매핑, ID 영속 할당, generation과 추가 조회의 비용이 생긴다. ID 재사용으로 과거 참조가 다른 청크를 가리키는 일을 막아야 한다.

연속된 handle의 run encoding, 논리 범위 길이의 delta/varint 표현, Manifest page별 압축도 비교한다. 랜덤 접근을 위해 page별 재시작 지점을 두고 전체 파일을 decode하지 않도록 한다. 실제 handle이 연속적이라는 가정은 workload로 확인한다.

전체 digest를 Pack와 hash index와 Manifest에 반복 저장하는 대신 정본 위치와 검증 경로를 명시한다. 가능한 두 후보는 다음과 같다.

- 인덱스에 전체 key를 저장: lookup 결과만으로 digest 일치 확인. index 공간이 크지만 후보 검증을 위한 추가 Pack I/O를 피할 수 있다.
- 작은 index와 Pack의 전체 key를 결합: candidate ID와 짧은 fingerprint만 index에 저장하고 Pack에서 검증. 공간을 줄일 수 있지만 추가 I/O와 충돌 처리가 필요하다.

후자는 독립 membership 자료구조의 정보량 하한을 깨는 것이 아니라 검증 정보를 Pack으로 옮긴다. ID mapping과 Pack header를 합한 총량으로 판단한다.

## 6. 가장 유력한 연구 후보

목표 후보는 **디스크에 있는 partitioned immutable base + byte-bounded mutable delta + 작은 routing cache**다. base 표현은 압축 정렬 테이블과 MPHF 기반 테이블을 비교한다.

```text
키 → bounded routing/page cache
   → 작은 변경 영역의 최신 상태
   → 해당 partition의 불변 base
   → 필요하면 Pack에서 전체 key 검증

수정 → 제한된 journal/delta → partition별 병합 → 새 base 공개
```

조건:

1. 전체 partition directory·filter·allocator bitmap·파일 핸들을 상주시키지 않는다. directory와 할당 상태도 페이지 단위로 접근한다.
2. RAM의 변경 영역은 byte 기준으로 제한하고, 디스크의 delta run 개수도 제한한다. 한도에 도달하면 병합 또는 admission 제한이 필요하다.
3. partition 분할·병합·인덱스 구축도 제한된 fan-out과 외부 정렬로 수행한다. steady-state RAM만 작고 구축 시 전체 N개 key를 올리는 구현은 제외한다.
4. 한 lookup이 검사하는 run과 page 수를 계측한다. hash bucket overflow나 recursive split의 평균 비용을 최악 비용으로 오인하지 않는다.
5. 새 base 공개는 버전·checksum과 원자적 root 전환을 사용한다. 진행 중 reader와 Metadata의 생존 root를 기존 서비스 계약에 연결한다.
6. 병합에는 임시 디스크 공간과 재작성 I/O가 필요하다. 디스크를 100% 채운 상태에서도 COW 갱신을 보장한다고 약속하지 않는다.

이 방향은 자체 인덱스 엔진 개발 비용이 크다. paged B+Tree 기준선보다 나은지를 입증해야 채택한다. static base는 단순하지만 delta와 회수가 추가되면 LSM과 유사한 tradeoff가 다시 생긴다.

현재 redb는 cache 외에 region별 allocator 상태를 메모리에 읽어들이는 구조다. 따라서 엄격한 N-독립 RAM을 요구한다면 stock redb 하나를 무한히 키우는 방식은 맞지 않는다. 크기 제한 DB partition과 열린 DB 수 제한 또는 paged allocation 상태를 사용하는 엔진을 비교해야 한다. 프로세스를 나누는 것만으로 이 상태가 사라지지는 않는다.

## 7. 기존 연구에서 가져올 것과 가져오지 않을 것

| 연구 | 유용한 점 | 우리 조건에 바로 적용할 수 없는 점 |
| --- | --- | --- |
| [SILT, SOSP 2011](https://www.pdl.cmu.edu/PDL-FTP/Storage/sosp11_silt.pdf) | 변경 log와 compact static store를 분리, entropy-coded trie | 보고된 0.7 B/key도 1억 key면 70 MB. 평균 1.01 flash reads는 p99 보장이 아님 |
| [Data Domain, FAST 2008](https://www.usenix.org/legacy/event/fast08/tech/full_papers/zhu/zhu_html/index.html) | stream locality로 관련 fingerprint를 함께 캐시, full index fallback | backup locality가 약한 랜덤 NFS 작업에서도 같은 효과가 난다고 할 수 없음 |
| [Sparse Indexing, FAST 2009](https://www.usenix.org/legacy/event/fast09/tech/full_papers/lillibridge/lillibridge.pdf) | sampling으로 유력 segment만 비교 | 일부 중복을 놓쳐 추가 payload를 저장. 정확한 전체 dedup의 대안이 아님 |
| [RUM, EDBT 2016](https://openproceedings.org/2016/conf/edbt/paper-12.pdf) | 읽기·갱신·공간 증폭을 함께 비교하는 관점 | 일반적인 불가능성 정리가 아닌 conjecture. 현재 설계가 이미 최적이라는 뜻도 아님 |

Sparse Indexing을 사용하더라도 데이터 내용이 손상되는 것은 아니다. 대신 dedup 누락으로 공간 효율이 달라진다. 최대한 적은 디스크가 우선이면 이 손실을 명시적으로 허용하기 전에는 정확 조회를 대체하지 않는다.

## 8. p99에 대한 수학적 한계

제한된 RAM은 가능하더라도 임의의 유입량을 모두 받아 일정한 성공 지연시간을 유지할 수는 없다. 예를 들어 Poisson 도착·독립 exponential 처리 시간을 가정한 M/M/1 모델에서는 전체 체류시간의 p99가 다음이다.

```text
T99 = ln(100) / (μ - λ), λ < μ
```

가상의 처리율 μ=100,000/s일 때 utilization 90%에서는 약 0.46 ms, 99%에서는 4.61 ms다. 이 값은 NVMe 예측이나 제품 수치가 아니라 포화에 가까워질수록 대기가 커지는 간단한 예시다.

제품에서는 byte-bounded admission, 요청 크기별 공정성, background 최소 진행량과 제한을 함께 적용해야 한다. queue timeout으로 실패시킨 요청을 제외해 p99가 좋아졌다고 주장하지 않는다. 실제 장치의 최악 service time 상한이 없으므로 page 접근 횟수 상한만으로 wall-clock p99를 증명하지 않는다.

## 9. 비교 실험과 판정 순서

1. 대표 corpus에서 C별 고유 청크 수 N, 참조 수 R, 압축 payload 크기를 측정한다. 이 분포 없이 유일한 최적 청크 크기를 수학적으로 정할 수 없다.
2. 전체 hash 참조와 작은 handle 참조를 비교한다. 모든 mapping·header·Manifest·GC 임시 공간을 포함한다.
3. 작은 cache의 paged B+Tree를 기준선으로 삼고, partitioned sorted base와 MPHF base를 비교한다.
4. filter 없음·hot partition filter·디스크 filter의 실제 I/O와 RAM을 비교한다. 1억 key는 합성 index 시험부터 시작하되 실데이터 결과와 구분한다.
5. cold/warm idle, active peak, 구축 peak, 병합 peak를 모두 측정한다. 합성 작은 DB의 idle만으로 30 MB를 달성했다고 하지 않는다.
6. 중복률·랜덤 조회·변경률을 바꾸며 raw metadata bytes/key, bytes/reference, I/O/op, write amplification, p99와 거절률의 Pareto frontier를 만든다.

우선 연구할 가설은 “짧은 Manifest 참조로 중복 정보를 제거하고, 모든 N-비례 상태를 디스크로 옮기면 30 MB idle과 작은 총 metadata를 함께 추구할 수 있다”이다. 아직 성능·공간 수치로 입증하지 않았다. 이 구조도 더 많은 I/O나 병합 비용을 지불할 수 있으므로 실험 없이 기존 redb를 대체하지 않는다.

## 10. 현재 native byte layout의 비용 점검

2026-11-14 소스 기준으로 `pool/blob/keys`의 공통 prefix는 14 B다. inline key descriptor는 3 B, inline value descriptor는 5 B다. 따라서 leaf payload 안의 Hash Index 한 행은 key 55 B + handle 8 B + descriptor 8 B = 71 B이고 Locator 한 행은 key 31 B + value 66 B + descriptor 8 B = 105 B다. 합계 **고유 청크당 176 B**이며 페이지 header·branch·빈 공간·COW 이력·Manifest·stage는 별도다. 처음의 56 B 가정이나 hash 집합의 정보량 하한을 현재 구현 크기로 표시하면 안 된다.

Manifest는 16개 참조를 묶는다. 가득 찬 block은 194 B value와 47 B key, descriptor 8 B로 leaf payload 249 B, 참조당 약 15.56 B다. 8 B handle과 4 B 논리 길이 외에 block key/framing이 분담된다. 마지막 block과 작은 객체의 비용은 더 크다. 같은 구조의 hash 참조를 8 B handle로 바꾼 차이는 참조당 24 B이며, 참조가 많은 중복 데이터에서 효과가 크다.

다음 최적화의 우선 후보는 sorted leaf의 공통 prefix 생략과 짧은 handle key encoding이다. 현재 반복하는 역할 prefix·dataset을 페이지마다 한 번 저장하면 고유 청크당 수십 바이트를 줄일 여지가 있다. digest 중복 저장을 없애려면 읽기 무결성의 정본과 추가 I/O 경로부터 정해야 한다. prefix 생략을 적용해도 무작위 hash의 정보량 하한이나 위치 정보 자체가 사라지는 것은 아니다. 이 계산은 source byte layout 점검이며 실제 disk amplification 측정을 대신하지 않는다.

GC의 정확한 생존 집합도 정보와 공간이 필요하다. 현재 후보 구현은 25 B key + 점유 tag + 6 B counter의 32 B slot을 디스크에 두고, 50% 이하 부하율로 예약한다. scratch는 데이터에 비례해 커질 수 있지만 RAM은 고정 페이지 단위다. 충분한 새 metadata·scratch·복사 공간이 없으면 무리하게 진행하지 않고 거부한다. 영구 공간만 최소화하면서 GC 중간 공간을 0으로 만드는 것을 달성했다고 하지 않는다.

무기한 idempotency도 무료가 아니다. 과거 요청을 구별하고 원래 결과를 재전달하려면 작업 이력 정보를 보존하거나 명시적으로 재시도 보장 기간을 끝내야 한다. 현재 operation/publication 결과는 디스크에 보존하고 과거 본문은 GC 대상에서 분리한다. 더 작은 총 사용량을 목표로 할 때 이력 retention과 expired request 오류 계약까지 함께 설계해야 한다.
