# S3·NFS·Registry 실제 부하 비교

**전체 p99·RSS 개선을 주장할 수 없다.** 정상 조건에서도 개선과 회귀가 함께 관측됐다. 기본 allocator의 부하 후 idle RSS는 **51.90→53.12 MB**로 30 MB 목표를 통과하지 못했다. 기존 선택 glibc 프로필은 별도 재부하 후 **21.25 MB**로 관측 목표를 통과했다.

주 비교는 빌드당 60조건이다. 같은 소스 사본에서 직전 hot path 변경만 되돌린 이미지와 수정 이미지를 만들고, 각각 새 128 GiB native Pool에서 같은 seed·부하 순서·설정으로 실행했다. 초기 32 GiB 실행은 용량 부족으로 제외했다.

[전체 JSON](2026-11-15-protocol-comparison.json), [136조건 CSV](2026-11-15-protocol-comparison.csv), [정제 원본·재현 소스](2026-11-15-protocol-comparison-raw.tar.gz), [원본 SHA256](2026-11-15-protocol-comparison-raw-manifest.json)에 기록을 보존한다.

## 64 KiB·동시 4의 주 비교

API IOPS는 성공한 논리 호출/초다. Registry PUT 하나는 POST session 생성과 final PUT을 포함한다. p99는 모든 시도이며 아래 여섯 행의 오류는 모두 0이다. RSS는 해당 구간 메인 프로세스의 관측 최댓값, block IOPS는 메인 컨테이너 cgroup의 guest vdb read/write 요청/초다.

| 조건 | API IOPS 전→후 | p99 ms 전→후 | RSS MB 전→후 | block IOPS 전→후 |
| --- | ---: | ---: | ---: | ---: |
| S3 PUT | 315.1→378.0 | 32.49→16.74 | 45.30→46.10 | 3,437.6→4,040.2 |
| S3 GET | 858.0→752.4 | 10.38→10.28 | 45.30→46.10 | 69.0→57.9 |
| NFS durable WRITE | 263.7→218.9 | 24.24→38.31 | 46.67→47.88 | 2,790.7→1,817.5 |
| NFS READ | 782.8→659.5 | 6.61→12.13 | 47.96→48.28 | 204.3→204.7 |
| Registry PUT | 27.9→22.9 | 241.56→382.86 | 48.46→48.69 | 4,599.2→3,708.5 |
| Registry GET | 1,080.0→943.4 | 8.47→7.03 | 48.31→48.51 | 85.6→108.4 |

IOPS 증가와 backend block IOPS 감소는 같은 뜻이 아니다. S3 PUT은 완료량이 늘어 block IOPS도 증가했다. 요청당 block 수와 write bytes, 성공/실패 모집단, 표본 수는 CSV/JSON에 함께 보존한다. 이 수치는 guest 블록 계층이며 호스트 NVMe/NAND write amplification이 아니다. 백그라운드 작업·파일시스템 writeback·healthcheck도 측정 범위에 포함된다.

## 같은 저장 볼륨의 읽기 재검사

주 시험은 같은 초기 데이터와 종료 규칙을 사용하지만, 쓰기 완료량이 달라 이후 인덱스·파일 상태가 완전히 같지는 않다. 이 영향을 구분하려고 수정 후 생성한 같은 Pool/corpus에 이전·수정 바이너리를 차례로 열어 읽기만 재측정했다. 두 실행의 storage group이 동일하고 corpus 본문을 덮어쓰지 않았다.

각 시작 전 멈춘 테스트 이미지 파일에만 POSIX_FADV_DONTNEED를 요청했다. 이는 cache hint이며 cold cache 보장은 아니다. 전역 VM cache를 비우지 않았고, NFS는 재시작 grace 이후에 시작했다. S3 GET은 기존 64개 hotset이고 나머지는 1 GiB corpus의 범위 읽기다.

| 같은 볼륨 64 KiB·동시 4 | API IOPS 전→후 | p99 ms 전→후 | RSS MB 전→후 | block IOPS 전→후 |
| --- | ---: | ---: | ---: | ---: |
| S3 GET | 589.5→669.3 | 9.55→9.38 | 18.95→18.05 | 15.4→21.7 |
| S3 RANGE | 449.6→545.0 | 12.50→9.67 | 20.19→20.17 | 1,025.6→1,252.4 |
| Registry RANGE | 588.8→630.3 | 8.42→7.28 | 21.04→20.75 | 1,532.3→1,672.7 |
| NFS READ | 444.7→577.6 | 16.25→8.53 | 24.23→23.91 | 810.1→966.1 |

네 읽기 조건은 오류 0이고 각각 1,000개 이상을 관측했다. 이 재검사에서는 읽기 개선이 관측됐지만 단일 순차 A/B다. 주 쓰기 시험의 회귀를 무효로 만들거나 모든 부하의 p99 개선을 증명하지 않는다.

## Idle 30 MB 판정

초기 관측 전에 실제 HTTPS 관리자 로그인과 압축 경로를 사용하는 smoke를 수행했다. 각 idle 구간은 별도 사용자 I/O 없이 60초 동안 약 100 ms 간격으로 수집한 **main PID RSS 최댓값**이다. 기준은 30,000,000 bytes다. NFS renew·운영 sampler 같은 정상 백그라운드 작업은 유지했다.

| 조건 | 이전 MB | 수정 MB | 판정 |
| --- | ---: | ---: | --- |
| 기본 allocator: 초기 로그인·smoke 후 | 36.84 | 37.39 | 양쪽 미달성 |
| 기본 allocator: 세 프로토콜·1 GiB scale 부하 후 | 51.90 | 53.12 | 양쪽 미달성 |
| 선택 glibc 설정: 수정 바이너리 재부하 후 | — | 21.25 | 이 관측 구간 통과 |

선택 프로필은 프로세스 시작 전에 다음 값을 주입했다. 제품 기본값은 변경하지 않았다.

```sh
GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072
```

같은 수정 이미지와 이미 적재된 Pool에서 64 KiB·동시 4의 S3/Registry PUT·GET·RANGE와 NFS READ·durable WRITE 8조건, 31,860회 모두 성공한 뒤 판정했다. 기본 설정과 분리된 운영 프로필이다. 이 프로필의 kernel VmHWM은 32.11 MB이므로 idle 통과를 전 수명 30 MB 이하로 해석하면 안 된다. idle cgroup memory.current는 약 268.20 MB로, page cache·kernel 등을 포함하는 값과 main RSS는 다르다.

## 조건·오류·한계

- 같은 Linux VM: CPU 4 / RAM 6 GiB / sparse disk 200 GiB. 컨테이너 256 MiB, native requested budget 32 MiB, cache 2 MiB, S3 storage/read worker 2/2, registry worker 2, stream 64 KiB×2, S3/Registry active 4를 양쪽에 유지했다. TLS proxy와 테스트 OIDC fixture는 별도 프로세스이며 main RSS에 합산하지 않는다.
- 처음 128 MiB corpus를 사용하고 각 프로토콜에서 1 GiB scale 읽기를 추가했다. I/O 크기는 4 KiB/64 KiB/1 MiB, 주 동시성 1/4/16이다. Registry의 동시 16은 명시적 압력 조건이다.
- HTTP는 실제 CA 검증 TLS와 SigV4/STS 또는 외부 JWT Basic이다. NFS는 Linux kernel v4.0 AUTH_SYS UID501, nconnect1, O_DIRECT client, rsize/wsize64 KiB다. server buffered backing-file cache까지 우회하지는 않는다.
- closed-loop에서 각 셀은 최소 8초와 1,000 표본을 함께 목표로 하고 60초 admission 상한을 둔다. 입력 생성·내용 검증 CPU는 client wall throughput에 포함한다. 생성기가 병목이 될 수 있어 client/server CPU와 완료량도 보존한다. throughput 차이로 쓰기 이력량도 달라진다.
- 주 비교 490,534회 중 이전 18,953회, 수정 17,306회가 Registry 동시 16의 HTTP429였다. 이를 삭제하거나 성공으로 재시도하지 않았다. 해당 행은 all-attempt와 successful-only p99를 함께 보존한다. 그 외 조건의 오류, 내용 검증 실패, setup/close/cleanup 실패와 모든 profile의 OOM kill은 0이다.
- 표본 목표 미달: 이전 Registry 1 MiB PUT 동시4 981건, 이전 NFS 1 MiB durable WRITE 동시4 936건, 수정 NFS 같은 조건 654건. 60초 상한에서 정상 종료한 관측치이며 작은 tail 표본으로 표시한다.
- cgroup io.stat와 guest vdb stat를 별도로 수집했다. Host HTTP client 시각은 persistent SSH echo로 VM 시각에 맞추었고 NFS client는 observer와 같은 VM 시각이다. 약 100 ms 샘플 경계의 오차가 있다.
- Foreground 시험 중 offline GC는 실행하지 않았고 invalid COPY도 이 행렬에는 없다. 그 두 개선의 비용 감소를 이 결과로 증명하지 않는다. 단일 VM의 짧은 closed-loop 결과이며 open-loop SLO, SSD steady-state 또는 전원 장애 내구성 인증이 아니다.

## 용량 부족 실행 제외와 정리

첫 32 GiB Pool은 실제 34,255,912,960 bytes가 할당되어 한도에 도달했다. VM filesystem에는 여유가 있었으므로 native Pool 공간 부족이었다. NFS 준비 caller를 중단하고 unmount/drain/exit0 및 프로젝트 정리를 마친 뒤, 전후 모두 새 128 GiB Pool·200 GiB VM disk로 다시 실행했다. 첫 실행의 모든 행은 비교에서 제외하고 원본은 별도로 보존했다. GC 없는 COW/unique write 이력의 공간 증가를 capacity 계획에 포함해야 한다.

유효 실행은 정상 unmount → durable drain → owner exit0 순서로 닫았다. Docker 프로젝트 컨테이너·볼륨·테스트 네트워크는 0개다. Private key/JWT/STS/password·source scratch·VM 보고서·이미지 캐시와 VM 정리의 최종 상태는 JSON cleanup에 기록한다.

최종 정리 확인: 테스트 컨테이너·볼륨·NFS 마운트·네트워크·observer/부하 프로세스는0개다. JWT/STS/개인키/비밀번호와 private runtime·복제 소스·VM 보고서·임시 Compose 실행 파일을 삭제했다. 이전 테스트 이미지2개와 명시적 build cache2개를 제거하고 검증 이미지 `gamja:hotpath-after`만 유지했다. VM 파일시스템의 미사용 영역에 trim을 수행했고 전용 VM을 중지했다. 확장한 sparse disk의 설정 용량200GiB는 유지되며, 정리 후 VM Docker filesystem 사용량은 약2.7GiB였다. 기본 Docker context와 다른 VM 상태는 유지했다. [최종 정리 JSON](2026-11-15-protocol-comparison-cleanup.json)에 기록했다.
