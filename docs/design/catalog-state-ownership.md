# Catalog 직접 라우팅과 상태 결과의 예산 소유권

Catalog 직접 라우팅과 상태 결과의 예산 소유권을 구현했다. 변경 전 코드는 `33db0b8`, 실행 이미지는 `34a5c882…`이며 최종 후보 이미지는 `40abeb95…`다. [내부 구조 검토](internal-architecture-review.md)의 F01·F02에 해당한다.

## 직접 라우팅

기존 경로는 admission에서 활성 dataset을 순회하고, 객체 route에서 전체 share를 Vec로 복제해 다시 찾았다. managed share의 FileObjects와 Arc도 요청마다 만들었다.

변경 경로는 하나의 active-set lock 아래에서 kind/name·dataset·slot 인덱스를 함께 관리한다. 이름별 원본 Container는 Arc로 공유하며 정상 bucket/share/slot/reserved 조회는 빌린 키로 직접 찾는다. dataset의 현재 binding과 같은 시점의 route를 기존 gate lease와 함께 선택한다. FileObjects는 filesystem cache entry에서 한 번 만들고 재사용한다. 목록 Vec 생성은 명시적 열거 API에만 남긴다.

private 객체 경로는 구체 admission::Lease를 스택과 read body에 이동해 guard Box 할당도 없앤다. 동적 Directory port 경계에서만 필요한 Box를 만든다. body/service의 실제 작업이 끝나기 전에 admission이 먼저 풀리지 않게 소유권·drop 순서를 유지한다.

활성 개수를 A라 하면 정상 조회는 O(log A)다. 데이터 객체/청크 수에 비례하는 인덱스를 RAM에 추가하지 않는다. 기존 active/filesystem 상한과 64개 gate를 유지한다. 인덱스 메모리는 활성 설정 수에만 비례한다. 전체 I/O 경로의 모든 할당이 0이라는 뜻은 아니다.

여러 bucket 이름이 같은 dataset을 가리키는 기능과, 기본 NFS export를 bucket에도 연결하는 기능은 유지한다. 현재 생성 규칙과 맞지 않는 id/name·share dataset·slot 충돌은 열기/갱신에서 거부한다. 과거 충돌을 이름 순서로 재해석하는 분기는 두지 않는다. durable record 반영과 메모리 인덱스 공개 순서를 검증하며, route를 보유한 실제 연산의 admission이 끝나기 전에 dataset을 retire하지 않는다.

## 상태 반환값

`StateStore::load`는 `Option<StateValue>`를 반환하며 `StateValue`는 기존 bytes 의존성의 `Bytes`다. 이전 Vec 반환 API나 별도 호환 adapter는 남기지 않는다. 모든 구현과 raw-value 호출자를 같은 계약으로 이식한다. wire 응답·영속 record bytes·CAS 해시의 의미는 바꾸지 않는다.

inline 결과는 이미 예약을 소유한 volume::Value를 그대로 사용한다. 완전한 envelope·길이·내용 해시를 확인한 뒤 투명한 InlineOwner로 감싸 본문만 노출한다. 같은 row pointer를 유지하므로 두 번째 payload Vec 할당·복사·예약이 없다. volume::Value는 Vec와 MemoryLease만 소유하며 Snapshot이나 Store를 붙잡지 않는다.

큰 pointer-backed 결과는 본문을 읽어야 하므로 별도 bounded 버퍼를 사용한다. 두 경로의 수명은 다음과 같다.

```text
inline: 기존 leased row → envelope/길이/hash 검증 → 같은 row를 Bytes owner로 이동
large:  pointer 검증 → 예산 예약 → bounded Vec/backing read → 길이/hash 검증 → Bytes owner
        → 마지막 clone/slice 해제 시 소유 버퍼와 예약 반환
```

owner의 bytes를 예약보다 먼저 해제한다. 반환 결과는 Store·Snapshot·I/O admission을 보유하지 않는다. 따라서 이미 복사한 상태 bytes는 drain·GC·Store 종료 뒤에도 읽을 수 있고, 물리 페이지 회수를 불필요하게 막지 않는다. slice가 원본 할당 일부만 보더라도 원본 allocation의 예약은 마지막 소유권까지 유지한다.

큰 backing read에는 선언 길이를 넘겨 Vec가 커지지 않는 writer를 사용한다. overlong·truncated·해시 불일치·backing 오류는 성공으로 바꾸지 않고 예약을 반환한다. 큰 상태 결과를 보유하면 다음 작업은 같은 32MiB 예산에 따라 대기/거부돼야 하며 별도 무제한 메모리나 높인 한도로 우회하지 않는다.

이 예약은 반환 raw bytes와 owner를 대상으로 한다. 호출자가 명시적으로 복제한 Vec, decode한 업무 객체, 열거 결과의 문자열, allocator/RSS·커널/TLS 전체를 자동으로 계상한다는 주장은 하지 않는다. async auth helper와 NFS persistence 등 중간 함수도 StateValue를 유지해 예약을 즉시 떨어뜨리지 않는다.

검증한 빈 값은 owner Box 없이 빈 Bytes를 반환한다. 큰 결과의 actual capacity와 예약이 같으면 resize를 생략한다. 최대 상태 크기16MiB와 Store32MiB 한도는 바꾸지 않는다. 잠긴 Bytes1.12.1의 shared-owner layout이 Volume의 기존128B result 여유 안에 드는지 크기·정렬을 컴파일 시 검사한다. 이는 요청한 layout의 계상이며 allocator/RSS 전체의 상한 증명은 아니다.

## 검증 조건

- Catalog: 현재 bucket alias·기본 export·managed share, borrowed lookup·cached Arc 재사용, create/delete/재오픈, reserved path, 잘못된 Catalog 거부, 활성 route/admission과 retire의 관계.
- State: 원본·clone·slice의 마지막 drop까지 예산 유지, 여러 큰 결과의 byte admission, empty/missing, 오류/손상/과다 출력, read-view 추가 pin 없음, drain/GC/재오픈과 실제 bytes 보존.
- 전체 호출자: auth·S3 multipart·Registry CAS/publication·NFS state/handoff·WebDAV·UI fixture가 같은 상태 형식과 오류 의미를 유지하는지 검사.
- 전체 workspace 테스트·strict Clippy·fmt 후 소스를 고정하고 Linux 이미지를 빌드한다. 실제 부하 구간에는 컴파일이나 제품 코드 수정을 겹치지 않는다.

첫 후보는 workspace656개 통과·실패0·ignored3, strict workspace Clippy/all-targets·fmt·diff 검사를 통과했다. 16MiB 결과의3바이트 slice를 보유하면 전체 결과 예약이 유지되고, 같은 예산에서 다음16MiB 결과는 큰 버퍼 할당을 시도하기 전에 거부됐다. slice 보유 상태의 GC와 Store 종료도 검증했다.

첫 후보의 일반 부하 147,456건은 모두 성공했으나 성능 회귀가 남았다. 이후 inline row의 중복 버퍼를 확인해 기존 버퍼를 반환 결과로 옮기도록 개선했다. 최종 native State 테스트 12개는 실제 row pointer+42와 결과 pointer의 일치, 상속한 예약 유지, 추가 payload Vec 할당 0건을 확인했다. 큰 결과의 예산 거부와 오류·GC·종료 테스트도 통과했다. 최종 workspace 테스트는 657개 통과, 3개 무시였으며 strict Clippy와 fmt도 통과했다.

## 고정 부하와 비교

기본 비교는 M1과 같은 S3 PUT/GET·Registry POST+PUT/GET·NFS durable WRITE/READ, 각 1MiB다. 동시 4/16/32와 역순으로 cell당1,024건씩 B-A-A-B를 수행한다. 총147,456건이며 source/종류/동시성별4,096개 원본을 합산한다. 시작/부하 후 idle은 각각60초다.

중간 후보 147,456건, 최종 기본 비교 147,456건, 관리형 공유 비교 24,576건을 완료했다. 총 319,488건에서 요청 오류는 0건이었다.

별도 Catalog 비교에서는 기존 console API로 managed share64개를 만들고, 그중 실제 slot이 있는 dataset을 새 S3 bucket에 연결한다. 64개1MiB hotset을 한 번 preload한 뒤 같은 동시성·순서·cell 수의 GET-only B-A-A-B를 수행한다. 총24,576건, source/동시성별4,096건이다. 기본 부하와 합산하지 않으며 추가한 활성 Catalog 설정 수를 결과에 명시한다.

engine32MiB/cache2MiB·storage/read worker2·active4·connection16·64KiB frame2개·app256MiB/proxy128MiB를 유지한다. NFS nconnect1·rsize/wsize64KiB·O_DIRECT·매 쓰기의 새 generation을 유지한다. GET cell 중 preload PUT·STS 발급을 하지 않는다. 모든 원본 지연·오류를 보존하며 p99 평균·표본 제외·자동 재시도는 사용하지 않는다.

RSS/VmHWM·client·app/proxy cgroup·커널/TCP/cache를 구분한다. IOPS는 guest 가상 디스크와 실제 물리 장치를 구분하고, wrapper 쓰기량·sync·쓰기 증폭의 범위도 기록한다. 읽기 전용 보조 부하의 쓰기 증폭은 정의하지 않는다. 구조적 순회 제거와 실제 처리량/p99 향상은 별도로 판단한다.

최종 후보에서 GC 후 데이터 해시, 새 ACK 직후 VM 강제 종료와 새 부팅 후 해시, 정상 drain을 확인했다. 시험의 장애 범위는 VM 강제 종료다.

최종 기본 비교의 유휴 RSS 최대는 28.22→29.36 MB, 부하 중 표본 최대는 30.46→31.22 MB였다. 동시 32 S3 GET p99는 259.08→196.97 ms, NFS READ p99는 264.93→407.54 ms였다. 관리형 공유에서 S3 GET p99는 동시 4에서 18.50→15.03 ms, 동시 16에서 92.40→124.01 ms, 동시 32에서 199.86→233.98 ms였다. 전체 RSS·IOPS·p99·쓰기 증폭과 정리 기록은 [실측 보고서](../../deploy/verification/2026-11-18-route-state.md)에 있다.
