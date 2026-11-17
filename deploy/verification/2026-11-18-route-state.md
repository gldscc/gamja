# Catalog routing · StateValue 소유권 개선 검증

Catalog에서 이름·dataset·slot 인덱스로 바로 조회하고 관리형 공유의 객체 경로를 재사용한다. `StateValue`는 마지막 clone이나 slice가 해제될 때까지 버퍼 예약을 보유한다. Inline 상태는 `volume::Value`의 버퍼와 예약을 그대로 넘겨 추가 할당과 복사를 제거했다.

최종 일반 부하 147,456건과 관리형 공유 부하 24,576건은 모두 성공했다. S3 GET의 p99는 동시 4·16·32에서 줄었다. NFS READ 동시 32와 관리형 공유 GET 동시 16·32는 회귀했다. 초기 구현의 147,456건까지 포함해 전체 요청 오류는 0건이다.

## 실험 조건

- 기준: Git `33db0b8`, M1 이미지 `34a5c882…`. 중간 후보 `a2c70384…`, 최종 후보 `40abeb95…`. 정확한 이미지 ID와 source SHA는 JSON과 원자료에 보존했다.
- 본 실험: 1 MiB, C4/16/32 및 역순, 각 cell 1,024건, B–A–A–B. 종별·C·source마다 실제 raw 4,096건을 nearest-rank로 pooling했다. p99 평균·표본 제외·보정 지연시간을 사용하지 않았다.
- NFS 1 MiB 애플리케이션 I/O는 wsize/rsize 64 KiB, nconnect=1, O_DIRECT 및 128 MiB 주소 집합을 사용했다. 쓰기는 매 요청 새로운 generation/body다. S3 PUT은 단일 요청, Registry upload는 POST202+final PUT201 한 트랜잭션 지연시간이다.
- GET hotset은 한 번 preload하고, 측정 전 HEAD로 존재·길이·digest를 검증했다. HEAD 준비의 command-span counter와 실제 API CPU/IO window는 구분했다.
- 서버와 별도 클라이언트 VM은 각각 4 CPU/6 GiB. 앱 256 MiB, proxy 128 MiB, 엔진 32 MiB, 엔진 페이지 캐시 2 MiB, worker2/active4/connection16/frame64KiB×2를 유지했다.
- 단일 장치의 payload→Root→witness A→witness B 네 장벽과 하나의 authoritative Root를 유지했다.

## 최종 본 실험

| API | C | 기준 MiB/s | 후보 MiB/s | 기준 p99 ms | 후보 p99 ms |
|---|---:|---:|---:|---:|---:|
| NFS READ | 4 | 195.47 | 221.40 | 38.272 | 29.592 |
| NFS READ | 16 | 182.86 | 224.07 | 204.412 | 120.828 |
| NFS READ | 32 | 217.89 | 189.01 | 264.933 | 407.539 |
| NFS WRITE | 4 | 83.06 | 84.43 | 115.821 | 114.739 |
| NFS WRITE | 16 | 71.32 | 84.83 | 386.105 | 364.768 |
| NFS WRITE | 32 | 84.74 | 88.07 | 571.168 | 617.099 |
| Registry GET | 4 | 402.50 | 398.91 | 14.151 | 15.380 |
| Registry GET | 16 | 375.71 | 384.00 | 90.723 | 84.133 |
| Registry GET | 32 | 354.15 | 376.08 | 152.385 | 132.852 |
| Registry upload (POST+final PUT) | 4 | 51.95 | 53.05 | 161.587 | 159.727 |
| Registry upload (POST+final PUT) | 16 | 44.41 | 54.42 | 752.684 | 625.343 |
| Registry upload (POST+final PUT) | 32 | 46.96 | 55.70 | 1262.176 | 1070.442 |
| S3 GET | 4 | 366.96 | 387.98 | 21.285 | 16.374 |
| S3 GET | 16 | 340.72 | 382.20 | 194.191 | 82.640 |
| S3 GET | 32 | 375.29 | 396.29 | 259.082 | 196.970 |
| S3 PUT | 4 | 86.37 | 79.12 | 95.481 | 151.434 |
| S3 PUT | 16 | 63.20 | 82.13 | 490.745 | 355.774 |
| S3 PUT | 32 | 70.18 | 78.70 | 1715.161 | 1770.323 |

## 관리형 공유 경로: 별도 추가 실험

기존 본 실험 catalog와 분리된 seed에서 기존 공개 API로 관리형 공유 64개를 만들었다. dataset `9223372036854775808`, slot `1`을 `managed-read` bucket에 연결해 실제 비정적 Catalog/FileObjects 경로를 검증했다. 64×1 MiB immutable hotset을 한 번 preload한 뒤 같은 한도와 Cell/timer로 GET만 측정했다. 24,576건, source·C마다 4,096건이며 본 실험과 합산하지 않았다.

| C | 기준 MiB/s | 후보 MiB/s | 기준 p99 ms | 후보 p99 ms |
|---:|---:|---:|---:|---:|
| 4 | 383.92 | 384.21 | 18.505 | 15.034 |
| 16 | 375.48 | 347.89 | 92.401 | 124.008 |
| 32 | 390.24 | 369.61 | 199.861 | 233.981 |

## 메모리와 비용 해석

| 최종 본 실험 | idle sampled VmRSS MB | load sampled VmRSS MB | lifetime VmHWM MB |
|---|---:|---:|---:|
| before | 28.217 | 30.462 | 30.519 |
| after | 29.360 | 31.216 | 31.363 |

30 MB 유휴 목표는 서버 프로세스의 표본 RSS 기준으로 충족했다. JSON은 앱·프록시의 동시 cgroup 사용량, anon/file/kernel/sock, 클라이언트 메모리와 VmHWM을 담는다. IOPS는 Linux 게스트의 가상 디스크 `vdb`에서 관측한 읽기·쓰기 완료 수를 표본 시간으로 나눠 계산했다. 쓰기 증폭은 wrapper 및 가상 디스크 쓰기 바이트를 각각 논리 입력 바이트로 나눈 값이다.

동시 32의 쓰기 증폭은 NFS 약 1.572배, S3 약 1.377배, Registry 약 1.710배로 전후 비슷했다. 같은 조건에서 NFS WRITE 네 구간의 flush 호출은 65,772→65,764회, batch fallback은 34→39회, 버퍼 거부는 양쪽 모두 0건이었다. 초기 후보의 한 구간에서 관측한 fallback 922회는 최종 후보에서 같은 규모로 재현되지 않았다. NFS READ 동시 32 p99 회귀의 원인은 이번 계측으로 특정하지 못했다.

## 중간 구현과 실패 증거

관리형 공유 시험의 사전 준비에서 role 정책 403과 HEAD 헤더 대소문자 오류를 확인해 각각 테스트 정책과 검증 스크립트를 수정했다. 두 실패 모두 부하를 보내기 전에 발생했다. 진행 중 턴이 중단돼 최종 일반 비교의 순서 제어 프로세스도 종료됐다. 두 번째 후보의 해시 검증과 정상 종료를 확인한 후 마지막 기준 실행부터 재개했다. 관련 로그와 당시 진행 상태를 원자료에 보존했다.

## 기능·GC·복구

- 최종 후보 A2 실제 데이터와 새로운 1 MiB 공유 alias로 offline GC를 실행했다. shared manifest 6,338개를 mark했고, rows 974,802→524,374. GC sampled RSS peak 10.871 MB. 이후 공유 blob와 현재 Registry/S3/NFS 본문 SHA를 다시 검증했다.
- 별도의 새 1 MiB 쓰기 ACK 직후 테스트 VM의 VZ hostagent를 SIGKILL했다. 새 Linux boot ID, 해당 blob의 전체 SHA와 S3·NFS readback을 확인한 뒤 정상 drain 및 종료했다.
- 최종 workspace 657 passed / 0 failed / 3 ignored, strict workspace Clippy all-targets, fmt, diff PASS. 자세한 로그와 source freeze는 raw archive validation에 포함한다. retained clone/slice·large StateValue charge·Snapshot 비보유·오류·drain/GC/reopen focused 검증은 그 테스트 범위로 구분한다.

## 산출물

- 요청 원본으로 p99를 재계산하고 실행별 계측으로 처리량·RSS·IOPS·쓰기 증폭을 교차 확인했다. JSON 78행과 CSV 39행의 집계가 일치했다. [JSON](2026-11-18-route-state.json) · [CSV](2026-11-18-route-state.csv)
- 원자료 아카이브 해시와 비밀값 검사 기록. [아카이브 검증](2026-11-18-route-state-archive.json)
- 테스트 자원 정리 결과. [정리 기록](2026-11-18-route-state-cleanup.json)
