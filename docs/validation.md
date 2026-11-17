# 벤치마크·장애 검증 계획

이 문서는 실행 계획이다. native/reference 저장·복구, raw root write/flush/torn-write 주입, 실제 자식 프로세스 강제 종료, HTTP S3·OIDC/STS와 TCP NFS, 내장 메인 drain·계획적 상태 교체 테스트가 있다. macOS debug RSS 한 표본은 기록했으나 대규모 성능·30 MB 달성·실제 전원 장애·CSI 검증은 아직 없다. 기준 실행은 내장 Pool이며 외장 Storage Agent 시험은 계획하지 않는다.

## 테스트 유지 기준

데이터 무결성·복구·인증·프로토콜·자원 반환의 관측 가능한 계약을 검증한다. 공용 모듈의 동일 검사를 각 wrapper에서 반복하거나, 컴파일 시 보장되는 식·설정 파일의 문자열·단순 기본값을 다시 고정하는 검사는 추가하지 않는다. 부하 도구는 결과 집계·오류 은폐·비밀 유출을 검사하고 실제 서버 성능 측정과 구분한다.

## 비교 조건

OS·kernel·CPU·RAM·NVMe 모델과 firmware·filesystem·mount option·여유 공간·도구 버전·commit 또는 소스 식별자를 기록한다. macOS 개발 결과를 Linux 배포 성능으로 해석하지 않는다. 전원 장애 내구성은 장치의 flush 보장과 파일시스템 동작까지 포함해 검증한다.

DB 비교는 버전·키/값 크기·데이터 수·cache/memtable 합계·영속화 설정을 고정한다. 프로세스 종료와 전원 장애는 다르다. kill 테스트 통과만으로 power-loss safe라고 표시하지 않는다.

캐시가 찬 경우와 cold-start를 나눠 보고한다. 데이터 크기는 메모리보다 작을 때와 충분히 클 때를 모두 사용한다. cgroup 전체 메모리와 RSS·페이지 캐시를 함께 기록하고 OOM과 쓰기 거절도 결과에 포함한다.

## 워크로드

| 대상 | 실험 |
| --- | --- |
| Chunk Index | 100만 → 1천만 → 1억 키, 무작위 hit/miss와 혼합, hot/cold 분포 |
| 순차 저장 | 작은 파일 다수, 큰 파일, 압축 가능/불가능, 중복률 변화 |
| 읽기 | 전체 순차, 4 KiB/64 KiB 랜덤 범위, 청크 경계를 넘는 범위 |
| 수정 | 4 KiB/64 KiB overwrite, append, sparse, truncate 혼합 |
| Namespace | 큰 디렉터리, 긴 키, listing, rename·삭제·조회 동시 실행 |
| 백그라운드 | GC·병합·DB 정리와 foreground I/O 동시 실행 |
| 포화 | 동시성 증가, 제공 부하 증가, 거의 찬 디스크, 메모리 압박 |

인덱스만 채우는 합성 실험과 실제 데이터 Pack·Manifest를 포함한 실험을 구분한다. 평균 청크 크기 16/64/256 KiB를 비교하고 최대 크기·compression level·작업자 수를 기록한다. 짧은 burst와 공간 회수가 진행되는 steady state를 구분한다.

Chunk Index 비교는 filter 없음/전체 상주/partition cache를 같은 총 RAM으로 실행한다. 엔진/API상 구현 가능한 후보를 구분한다. 신규 키 비율과 중복 키 비율, 균등 random과 hot partition 편중, filter cache thrashing, 대형 업로드와 작은 읽기의 혼합, batch 최대 대기, GC 최소 진행량을 시험한다. Sharded Lock은 도입 전후 contention과 단일 writer 병목을 별도로 측정한다.

## 수집 지표

- IOPS·bytes/s, 제공 부하와 실제 완료량, timeout·오류·거절률
- p50/p95/p99/p99.9, histogram 범위·정밀도와 표본 수
- client 대기부터 응답까지의 지연, 내부 queue 대기와 처리 시간
- RSS peak, cgroup memory.current, 익명 메모리·페이지 캐시, allocator 계측
- 요청당 물리 read/write 횟수와 byte, sync 횟수·시간
- 압축률, 중복 제거율, live logical bytes와 실제 할당 공간
- journal·DB·Pack·고아 데이터·GC 임시 공간별 크기와 회수 전 peak
- GC 회수 속도, 병합 backlog, 재시작·replay 시간
- cache/filter hit·miss, false positive, filter/index별 물리 read, filter directory·delta까지 포함한 메모리
- lock·writer queue·compaction 대기, batch 크기·최대 대기, 요청 크기별 head-of-line blocking

Chunk lookup·Blob prepare·Metadata commit·전체 요청의 histogram을 분리한다. 단계별 p99를 더해 end-to-end p99라고 보고하지 않는다.

가능하면 open-loop 도착률로 포화 시 대기 시간을 측정한다. closed-loop 결과를 쓰면 생성기 모델을 표시하고 coordinated omission 영향을 설명한다. 실패한 요청이나 느린 timeout을 지연 통계에서 숨기지 않는다. 저장 공간은 apparent size와 실제 할당량을 구분한다.

## 장애 검증

부모 테스트 프로세스가 응답 완료 목록을 별도로 보관하고 자식 저장 엔진을 지정한 지점에서 종료한다. 재시작 뒤 성공 응답 데이터·Namespace·청크 참조·공간 회수 상태를 확인한다. 완료 전 요청은 이전 또는 새 상태를 가질 수 있지만 찢어진 공개 상태는 허용하지 않는다.

필수 주입 지점:

1. Pack header/payload 일부 기록과 append 완료 전후
2. Pack sync 전후, 새 Pack 파일·디렉터리 동기화 사이
3. 인덱스·Manifest·Namespace 커밋 전후와 응답 직전
4. 변경 저널 기록·sync·맵 공개·병합 교체·이전 기록 삭제 사이
5. GC의 새 Pack 생성·인덱스 교체·reader 해제·기존 Pack 삭제 사이

서비스 계약에는 Blob의 PREPARED 응답 유실, Metadata COMMITTED 응답 유실, Blob 확정 통지 유실, 한 서비스만 재시작, 네트워크 단절, 중복 요청·같은 ID의 다른 payload, read lease 갱신 실패, 미완성 mark epoch를 추가한다. timeout이 ABORTED로 해석되지 않는지, 결정 조회 불가 시 준비 데이터와 참조 데이터가 보존되는지 확인한다. 동일한 계약 시험을 local port와 RPC adapter에 적용한다.

추가 시나리오는 short write, Interrupted, sync 실패, ENOSPC, malformed 길이, bit flip, 알 수 없는 버전, 동시 중복 삽입, 동일 inode의 overwrite/truncate다. retry는 무한 반복하지 않는다. 오류 반환 뒤 기존 데이터가 유효한지도 확인한다.

필터 도입 시 stale snapshot·index epoch 불일치·delta 전환·재구성 도중 종료·동시 추가·삭제를 시험한다. 불확실한 필터는 정확 조회로 fallback하고, 필터 음성 결과가 authoritative uniqueness 검사를 우회하지 않는지 확인한다. 위치 cache가 GC 이동 전의 Pack을 가리키는 경우에도 pin·generation 확인으로 데이터가 보존되어야 한다.

Pack parser에는 길이 상한·정수 overflow·checksum·잘린 레코드의 자동 생성 테스트를 둔다. 범위 갱신은 작은 기준 모델과 property test로 비교한다. 실제 장비의 전원 장애 시험은 별도로 수행하며 결과와 조건을 남긴다.

## 결과 기록

각 결과에 소스/lockfile 식별자, 실행 명령, 설정, 데이터 생성 seed, warmup·측정 시간, 동시성·도착률, 반복 횟수와 원시 histogram을 남긴다. 용량이 부족해 1억 키 실험을 못 했으면 미검증으로 표시한다. 수치가 없는 설계 가정을 측정 결과처럼 기록하지 않는다.

## 내장 메인 drain 검증

실제 binary를 자식 프로세스로 실행하고 별도 클라이언트가 NFS open/stateid/lock과 재전송 순서, STS 자격 증명을 유지한다. 계획적 freeze→drain 응답 뒤 기존 디바이스를 새 메인이 독점하여 열고 token을 한 번 소비한다. 이후 기존 NFS state와 SigV4 요청이 유지되는지 확인한다. drain 중 read view·느린 body·취소된 blocking worker를 남겨 성공 ACK가 앞서 나가지 않는지 확인한다.

현재 macOS 임시 이미지 테스트와 Linux raw PVC 검증은 구분한다. RWO/RWOP의 attach 동작, 비정상 old owner의 실제 fencing, 노드 장애·전원 차단·주소 전환·client 재연결은 배포 환경에서 별도로 검증한다. 일반 rolling update 설정만으로 무중단을 주장하지 않는다.
