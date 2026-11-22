# 불변 Manifest 공유와 반복 작업 제거

상태: **G1 공유·명시적 이미지 변환 구현·로컬 기능/복구 검증 완료, 성능 채택 보류**. [실측 보고서](../../dev/verification/2026-11-17-shared-manifest.md)에 초기 구현·공학적 최적화·동일 형식/파일 진단을 구분했다. 전체 처리량 개선은 입증하지 못했고 C32 p99 회귀가 남아 있다. G2 검증 proof, locator 인덱스 교체, 증분 GC, journal/commit 형식 변경은 미구현이며 각각 후속 단계다. 한 메인·내장 Pool·drain, 기존 메모리·worker·transaction 한도를 유지한다.

## 근거와 우선순위

[2026-11-17 Registry 검증](../../dev/verification/2026-11-17-registry-put.md)에서는 잠금 안의 upload 조회를 3회에서 1회로 줄여도 성능이 악화돼 후보를 전부 복원했다. 비용 항목 감소와 p99 개선은 별개다. 측정 단위는 POST + final PUT 한 업로드이며, 1 MiB 입력은 요청마다 고유하다. 128 MiB 읽기 corpus를 PUT 작업집합으로 해석하지 않는다.

현재 `pool/blob/clone.rs`는 payload를 복사하지 않지만 source Manifest를 순회하고 각 Locator를 읽은 뒤 `prepare_encoded_in`으로 새 operation의 Manifest를 다시 쓴다. Registry는 그 전에 실제 source bytes를 읽어 SHA-256도 검증한다. 공유가 제거할 대상은 **Manifest 재생성과, 유효한 검증 증거가 있을 때의 중복 순회**다. 업로드 수신·해싱·무결성 검증을 O(1)로 바꾼다는 뜻은 아니다.

CRUSH의 결정적 배치처럼 답을 저장·탐색하던 부분을 규칙으로 대체하되, 현재 단일 로컬 Pool에 분산 배치기를 추가하지 않는다. 이 설계에서는 먼저 동일한 불변 구조를 다시 만들지 않는다. [CRUSH 원문](https://ceph.io/assets/pdfs/weil-crush-sc06.pdf), [공식 설명](https://docs.ceph.com/en/latest/rados/operations/crush-map/).

| 순서 | 변경 | 제거 대상 | 남는 비용 |
| --- | --- | --- | --- |
| 1 | 독립 Manifest identity와 공유 | clone마다 Manifest block 재작성·descriptor Vec | authoritative source/target 검사·트리 갱신·영속 장벽 |
| 2 | 실제 읽기에서 얻은 검증 proof 전달 | 같은 source Manifest/Locator의 재검증 순회 | 최초 실제 읽기·SHA/BLAKE3·pin 수명 |
| 3 | 숫자 handle 전용 locator 구조 비교 | 범용 트리의 키 비교·탐색 | 디스크 페이지 읽기·COW/세대·이동 관리 |
| 4 | 정확한 참조 변경분과 GC 요약 | 매번 전체 도달 가능성 순회 | journal/요약 갱신·복구·기존 무결성 검증 |

## 비용 모델

`n`은 Manifest의 청크 수, `r`은 원본 외 공유 clone 수, `B(n)`은 한 Manifest의 block key/value 총 bytes, `H`는 독립 header/key 비용, `ΔS`는 공유 clone의 Stage에 추가되는 참조 bytes다. 최초 생성자의 direct Stage는 기존 크기를 유지하고 ManifestId를 생성 OperationId에서 유도한다. 현재 block은 최대 16개 `(handle:u64, length:u32)`와 2-byte header를 기록한다.

```text
현재 Manifest 부분       = (1 + r) × B(n)
공유 도입의 추가분 포함  = B(n) + H + r × ΔS
순수 encoding 절약       = r × B(n) - H - r × ΔS

clone의 Manifest 갱신량: n개 청크 기술자 → 고정 개수의 참조/Stage 갱신
```

실제 G1 encoding은 `B(n) = 47 × ceil(n/16) + 2 × ceil(n/16) + 12n`, `H = 39 + 49 = 88`, `ΔS = 16` bytes다. 최초 clone의 손익분기는 `B(n) > 104`다. n=4는97로 기존 direct 복제, n=5는109로 공유를 선택한다. Stage key를 포함한 최초 clone 추가량은 n=4 direct197B, n=5 direct209B/shared204B다. 이미 공유 중인 body의 후속 clone에는 header를 다시 쓰지 않는다. clone이 없는 객체에는 header를 만들지 않는다.

이는 트리·allocator·COW 페이지·마이그레이션 여유 공간을 제외한 식이다. 참조 갱신도 현재 트리에서 O(log N)일 수 있다. 실제 write amplification·disk 사용 감소는 별도로 계측한다. raw encoding의 손익분기만으로 p99나 물리 공간 절약을 보장하지 않는다.

고정 RAM은 전체 Manifest map을 올리지 않고 기존 page cache·read view·작업 예산을 지켜 달성한다. 저장량 증가 시 디스크 인덱스·GC 시간까지 고정된다는 주장은 하지 않는다.

손익식은 원본과 clone들이 공존하는 시점의 비교다. 원본을 삭제하고 GC한 뒤 공유 alias가 하나만 남으면, 기존 direct 한 벌에 비해 header88B와 alias참조16B가 더 남을 수 있다. 따라서 Registry의 private source 정리 전·GC 후·여러 alias 공존 상태를 구분해 계측한다. 이 구현은 단일 alias를 GC에서 다시 direct로 바꾸는 정규화까지 수행하지 않는다.

## identity와 수명

G1은 기존 direct record와 새 shared record를 다음과 같이 구분한다.

```text
Stage(dataset, OperationId)
  └─ BodyReference → ManifestId

Manifest(dataset, ManifestId)
  ├─ 상태: mutable prefix / sealed
  ├─ logical bytes / chunk count / whole BLAKE3
  └─ offset → bounded block(handle, length)

Locator(dataset, handle) → generation을 포함한 물리 Address
```

직접 body는 기존61-byte `NBS1` Stage와 원래 Manifest block을 유지한다. 공유 promotion에서만 독립49-byte header를 만들며, 새 clone은 canonical ManifestId16 bytes를 덧붙인77-byte `NBS2` Stage를 기록한다. canonical ID는 원본 OperationId와 수치가 같을 수 있지만 원본 Stage를 따라 읽는 alias가 아니다. 원본 Stage·retired marker가 사라져도 독립 header와 공유 body가 수명을 결정한다. 공유 body를 새 explicit operation으로 덮지 못하도록 ID 선택·claim도 보호한다.

첫 구현은 header를 `b` family에 뒀지만, 큰 `i` hash index·`l` Locator 영역과 `m/o/s` Manifest/counter/Stage 영역 사이의 COW 경로 비용을 늘렸다. 같은 seed의 복제 대조 진단에서 조회 작업은 줄었어도 최초 clone 쓰기량은 평균33,536→35,328B로 늘었다. header를 `n`으로 옮긴16-source 진단에서는33,024B였다. root/4-sync와 검증은 같다. 큰64-source 진단에서도 copy45,760/45,824B 대비 n-share45,568/45,440B(first/repeat)였다. 이를 전체 HTTP p99 개선으로 해석하지 않는다.

`shared-manifest=2` feature marker는 `n` 배치를 명시한다. 초기 실험의 `shared-manifest=1`/`b` 이미지는 새 reader가 거부한다. 명시적 migration은 원래 v1에서만 수행하고 초기 실험 이미지를 조용히 재해석하지 않는다. 낮은 수준의 COW·transaction 작업 진단은 `pool`의 ignored `direct_seed_copy_vs_shared` probe가 생성하는 고유 본문 16개로 재현한다. 호스트 wall time과 CPU 시간은 구분한다.

반복 청크에서는 기존 copy plan이 distinct hash에 대해서만 index를 확인하는 반면 초기 share loop는 같은 handle의 Locator/index를 매번 조회했다. 64KiB 반복 입력 진단에서 평균 transaction 작업 수가 copy33.94에 비해 초기 share42.69로 늘었다. 최종 경로는 writer를 잡은 한 clone 안에서만16-slot direct-mapped Locator cache를 사용한다. payload는1,536B이며 container와 보수적 로컬 여유도 기존4KiB 예약 안임을 정적으로 검사한다. handle이 정확히 일치한 hit만 재사용하고 슬롯 충돌은 miss로 처리한다. loop가 Locator/index를 변경하거나 외부 callback을 호출하지 않으므로 같은 transaction 안의 검증 증거만 재사용한다.

각 entry의 길이·offset·총 길이·count 검사는 hit에서도 수행한다. cache-hit entry의 길이 손상은 별도로 거부 시험한다. 같은 반복 진단에서 최종 share 작업 수는21.56으로 줄었고, unique 진단 작업 수·쓰기량은 캐시 전후 동일했다. 전역 cache·heap payload·새 worker·예산 상향은 없다. 이 진단은 HTTP p99나 실제 CPU 시간의 대체 지표가 아니다.

- ManifestId는 dataset 안의 재사용하지 않는 identity다. 내용 hash가 같다는 이유만으로 다른 Manifest를 같은 identity로 취급하지 않는다. 최초 생성 operation ID에서 주입적으로 유도하는 안을 먼저 검토해 별도 ID 할당 커밋을 피한다. 이후 원본 operation의 생존 여부에는 의존하지 않는다.
- PENDING prefix는 생성 작업만 수정하고 공유하지 않는다. PREPARED 시점에 최종 길이·청크 수·hash와 내용을 seal한다. COMMITTED 통지 지연 중인 PREPARED source도 기존 authoritative Namespace 조건을 만족하면 읽을 수 있어야 한다.
- clone은 새 OperationId·receipt·namespace version을 유지하고 sealed ManifestId를 직접 참조한다. clone의 clone도 같은 ManifestId를 가리킨다. alias chain이나 원본 Stage를 따라가는 재귀 해석은 금지한다.
- 원본 삭제·abort cleanup은 다른 operation이 공유하는 sealed block을 삭제하지 않는다. 원본의 retired-body 상태와 공유 Manifest의 물리 수명은 분리한다. 현재 `stage.rs`의 bounded aborted cleanup도 함께 바꿔야 한다.
- 서로 다른 pool/domain·dataset의 공유는 거부한다. empty object, PENDING 재개, retired-body receipt와 통지의 idempotency를 별도 검사한다.

처음에는 foreground 영속 refcount를 추가하지 않는다. 현재의 정확한 오프라인 tracing GC가 공유 수명을 판정하게 해 쓰기 증폭과 실패 경우를 한꺼번에 늘리지 않는다. operation/history의 존재 자체가 본문 root는 아니다.

## 검증을 생략하지 않는 fast path

현재 `ObjectCloning`은 exact source version과 target condition을 같은 writer에서 검사하지만, 이미 읽은 source의 검증 proof를 받지는 않는다. `ObjectInfo`의 과거 hash·크기·metadata만으로 fast path를 선택할 수 없다.

첫 단계의 공유 clone은 기존 source Manifest·Locator 검증을 유지한다. 이 단계의 목표는 **metadata 쓰기와 할당 감소**이며, 읽기 순회가 O(1)이 됐다고 표시하지 않는다. 두 번째 단계에서 다음 proof를 전달할 때만 재순회를 제거한다.

1. Blob owner가 실제 source 읽기의 길이·Manifest 연속성/terminal·Locator·chunk/whole digest를 검증한다. Registry의 SHA-256 확인도 같은 실제 bytes에 대해 끝나야 한다.
2. proof는 owner incarnation/domain·dataset·ManifestId·seal identity와 유효한 snapshot/물리 세대 보호에 묶인다. hash가 같은 별도 target의 검증 증거로 전용하지 않는다.
3. proof가 살아 있는 동안 검증된 Manifest/Locator/payload의 이동·재사용을 막는다. Manifest가 불변이어도 Locator는 GC로 이동할 수 있으므로 ManifestId만 비교해서는 부족하다.
4. writer는 최신 source version·body reference·retirement·target condition을 재검사한다. proof가 그 exact source를 보호할 때만 공유 참조를 게시한다. stale/expired proof는 mutation 전에 기존 검증 경로로 보내거나 명시적으로 거부한다.
5. source 검사·새 Stage/namespace·operation counter를 같은 native transaction에서 공개하고 기존 payload/root/witness 장벽 완료 뒤 ACK한다. 결과 불명확 이후 재실행은 기존 decision/idempotency 규칙을 따른다.

proof는 active 작업 수로 제한하고 payload 전체를 보유하지 않는다. snapshot/read permit·잔여 metadata 예약은 소비/오류/drop/drain까지 귀속한다. 새 전역 proof cache나 무제한 lease 목록을 만들지 않는다. 순회를 줄이기 위해 read-view·worker 한도를 늘리지 않는다.

pin과 generation은 owner의 이동·덮어쓰기를 막는 증거이며, 검증 이후 발생한 매체의 silent corruption이 없다는 증거는 아니다. 검증과 게시 사이의 Manifest/Locator 손상도 시험한다. 기존에 필요한 재검사를 proof로 보장할 수 없으면 그 순회를 유지하고 O(1) 검증 목표를 채택하지 않는다. hash나 seal을 다시 읽는 것만으로 전체 하위 bytes가 여전히 정상임을 증명했다고 취급하지 않는다.

공유 이후에는 Manifest metadata의 손상 범위도 공유 객체들에 걸친다. 현재 clone의 별도 metadata 사본이 우연히 제공하던 장애 분리를 그대로 보장하지 않는다. checked page의 손상은 명시적으로 실패해야 하며, 독립 metadata 사본/복구가 요구된다면 그 정책과 공간·쓰기 비용을 채택 전에 포함한다. 이를 숨긴 채 기존 장애 특성과 완전히 같다고 주장하지 않는다.

## GC와 복구

첫 공유 구현은 기존 drain 전제의 정확한 GC를 확장한다.

1. 기존 root 열거로 live operation을 판정한다. 현재 Namespace, inode/base/delta/orphan/private state, PENDING/PREPARED 보호와 DecisionReplay의 구분을 유지한다.
2. 각 operation의 receipt와 Manifest header 일치를 검사한다. exact disk mark의 ManifestId key로 공유 body를 한 번만 순회한다. 최초 생성 operation이 root가 아니어도 body를 보존한다.
3. 도달 가능한 Manifest의 모든 block·chunk·hash-index 관계와 기존 unique chunk digest 검증을 수행한다. 검증된 것으로 가정하고 payload 읽기를 생략하지 않는다.
4. rewrite는 operation별 retired-body와 Manifest 생존을 따로 판정한다. 도달 가능한 Manifest는 한 벌만 남기고, 사라진 header/block·다른 dataset·길이/count 불일치는 전체 수집을 실패시킨다.
5. 기존 reader 종료·root 퇴역·inventory 게시·주소 generation 변경 순서를 유지한다. 부분 수집이나 불완전한 mark로 공간을 해제하지 않는다.

현재 scratch 상한 모델 `S + 3L`에는 stage와 locator 관련 exact mark가 들어간다. 독립 Manifest mark `M`개를 추가하면 보수적 모델은 `S + M + 3L`로 갱신한다. 기존 25-byte key/32-byte slot 표현을 유지할 수 있다면 half-load page 예산은 `ceil(2 × (S + M + 3L) / 126)`이다. 새 record/header validation과 실제 key layout을 확인한 뒤 적용하며 scratch 한도가 부족하면 기존처럼 거부한다. 전체 visited set을 RAM으로 옮기지 않는다.

증분 GC는 별도 단계다. root/subtree identity가 같아도 Locator 이동과 외부 root 집합 변화가 있으면 physical reachability가 같다고 단정할 수 없다. 정확한 참조 변경분·물리 세대·복구 journal까지 설계한 뒤 검토한다. 기존 GC의 unique live payload 검증 범위를 줄이는 것은 이 최적화에 포함하지 않는다.

## 모듈 경계

| 위치 | 책임과 변경 범위 |
| --- | --- |
| `pool/blob/format`, `keys`, `stage`, `batch`, `atomic` | Manifest identity·seal·영속 표현·생성/재개·공유 |
| `pool/blob/read`, `clone` | shared Manifest 해석·기존 검증·proof 생성/소비 |
| `pool/gc/{trace,rewrite}`, `pool/roots` | operation/body root 분리·정확한 mark·retirement |
| `metadata/native`, `pool/objects/clone` | authoritative source/target 검사와 같은-root 게시 |
| `contracts` | 필요한 시점에 owner-scoped 검증/공유 capability 계약 |
| `registry/upload/finish` | 실제 SHA 검증과 capability 사용, 기존 quota/TTL/cleanup 유지 |

기존 책임 폴더 안에서 나누고 빈 crate나 서비스 스켈레톤을 추가하지 않는다. gateway가 raw Store·DB transaction·물리 Address를 받지 않는다. proof의 in-process pin과, 추후 별도 서비스의 owner-issued bounded ticket은 구현을 구분하되 검증·수명·만료 의미를 계약에 명시한다. 프로세스 간 Snapshot/FD 전달을 가정하지 않는다. owner 재시작은 임시 proof를 무효화할 뿐 durable receipt를 만료시키지 않는다. 외장 Storage Agent는 추가하지 않는다.

## 도입 순서와 통과 조건

### G0. 표현과 비용 동결

실제 Stage/header/key bytes와 위 손익식을 계산한다. 0/1/16/128 chunk, clone 0/1/여러 회의 disk·COW·operation 예산을 비교한다. 작은 값에 공유를 강제해 디스크를 늘리는 표현은 채택하지 않는다. 128-chunk/1-MiB clone, 기존 transaction·cache·memory 한도를 상향하지 않는다.

### G1. 독립 identity와 공유, 기존 검증 유지

read·write·resume·cleanup·stats·root enumeration·GC를 함께 구현한다. source 삭제 후 clone 읽기, clone의 clone, 마지막 live reference 회수, PENDING 재개, dataset 격리, retired/DecisionReplay, seal/header/block/Locator 손상, commit fault와 reopen을 작은 이미지로 검사한다. 검증되지 않은 v1 alias shortcut은 넣지 않는다.

### G2. 검증 proof와 재순회 제거

proof lifecycle·stale source/condition·GC 이동/fencing·drain·reply loss를 검사한다. 검증 없는 clone은 기존 검증 경로를 사용한다. 검증된 경로의 청크 수별 read/scan 호출·metadata bytes·할당을 계측해 실제로 제거된 항목을 증명한다. 해시 문자열 비교나 작은 시간차만으로 O(1) fast path를 선언하지 않는다.

### G3. 명시적 형식 전환과 실제 전후 검증

shared Manifest는 native Blob schema 변경이다. 기존 v1 open에서 새 의미를 추측하거나 자동 변환하지 않는다. Blob schema 버전과 별도 연구 중인 volume journal v3 버전을 혼동하지 않는다. 기존 reader가 새 형식을 명시적으로 거부하도록 한다.

drain 후 읽기 전용 원본에서 새 대상으로 bounded 변환한다. v1 body별로 stable ManifestId를 부여하고 원래 operation/receipt·stage progress·namespace·quota·retired/replay 의미를 유지한다. live source bytes 검증과 중단 후 재실행을 통과한 뒤 장치 전환한다. 원본과 새 이미지·scratch가 함께 필요한 peak disk 공간을 계산하며, 실패 시 원본은 그대로 남긴다. 사용자 데이터를 자동 마이그레이션하거나 기존 형식에서 검증 없이 켜지는 환경변수는 두지 않는다.

같은 한도에서 기존 1-MiB·동시 4/16/32 POST+PUT 조건을 기준으로 비교한다. 논리 데이터/clone 작업량, cache·파일 할당·실행 순서·호스트 경합·별도 client 상한을 기록한다. process idle RSS < 30,000,000 bytes, load RSS/예약 peak, app+proxy cgroup anon/file/kernel/sock, 처리량·all-attempt p99, virtual device IOPS와 물리 장치 구분, root/flush 수·write amplification·migration peak disk를 보존한다. 새로운 clone 크기/회수 실험은 기존 PUT 모집단과 섞지 않는다.

범위 밖 S3/NFS 경로도 형식 reader·공유 receipt·재시작/GC 호환성은 검사한다. 성능 개선은 실제 차이가 검증된 경로에만 표시한다. 공유만으로 커밋 수나 전체 처리량이 10배 줄어든다고 약속하지 않는다. raw 결과와 재현 스크립트는 비밀정보 제거 후 보존하고, 테스트 소유 이미지·volume·container·VM·임시 자격증명은 정리한다.

## G1 이미지 전환 명령

```sh
gamja native migrate-manifest-image INACTIVE-v1.img NEW-v2.img
```

현재 명령은 단일 멤버의 regular image만 지원한다. 원본은 read-only FD의 exclusive lock을 잡아 활성 owner를 거부하고, 목적지는 `create_new`로 열어 기존 파일을 덮지 않는다. 64KiB 입력·64KiB readback 버퍼로 전체 논리 길이를 읽으며 zero block은 새 sparse 목적지에 쓰지 않는다. nonzero block readback·동기화 뒤 legacy Stage/Manifest/index/Locator/chunk를 검증하고, 복사본의 schema만 원자적으로 바꾼다. typed Pool 유지보수 열기도 통과해야 성공한다.

source는 여는 과정에서도 Group recovery를 실행하지 않아 원본 복구 기록을 변경하지 않는다. 논리 용량 전체를 읽는 setup 비용과 실제 destination 할당량은 따로 기록한다. 실패한 목적지는 불완전한 것으로 취급하고 활성화하지 않는다. 원본을 보존한 채 원인을 확인한다. 두 이미지를 같은 운영 Pool로 동시에 기동하지 않는다. 다중 멤버·raw block 장치의 마이그레이션과 물리 NVMe 전원 장애 검증은 후속 범위다.

## 후속 분기

locator 산술 주소는 `page = handle / entries_per_page`, `slot = handle % entries_per_page`가 출발점이다. 그러나 COW page directory, 단조 handle의 삭제 hole, 재사용 generation과 snapshot 보호 비용을 포함해야 한다. 정확한 hash→handle membership과 collision 검사는 남는다. 동일 예산의 현재 B+Tree와 비교하기 전에는 교체하지 않는다.

커밋 통합은 [추가 처리량 설계](throughput-10x.md)의 별도 작업이다. 같은 authority/원자적 커밋 도메인에서 통합 가능한 게시만 다루고, 분리 서비스 사이의 영속 결정·outbox를 생략하지 않는다. Manifest 공유의 성공과 커밋 장벽 감소의 성공은 각각 증명한다.
