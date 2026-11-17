# NFS tail: 호스트 정체 분리와 고정 메모리 경로 개선

2026-11-15 macOS/Colima 전용 `gamja` VM에서 검증했다. 한도·allocator·on-disk format·4개 내구성 barrier는 변경하지 않았다. 단일 공유 호스트의 closed-loop 실측이며, 물리 NVMe나 open-loop SLO 검증은 아니다.

최종 1 MiB/C4 각 이미지 6,000건을 모두 포함한 p99는 **257.76 → 278.42 ms**였다. 세부 반복과 나쁜 결과도 아래에 보존한다. 메모리 수치는 주 프로세스 RSS의 decimal MB이며 cgroup의 파일 캐시는 별도로 해석한다.

| 최종 지표 | 기준선 | 변경 후 |
|---|---:|---:|
| 전체 6,000건 p99 (ms) | 257.76 | 278.42 |
| 6개 cell p99 중앙값 (ms) | 238.22 | 259.44 |
| API IOPS 중앙값 (1 MiB durable write/s) | 31.69 | 36.39 |
| CPU ms / 성공 API 중앙값 | 17.57 | 13.51 |
| guest block 쓰기 증폭 중앙값 | 2.57 | 2.57 |

API IOPS는 `pwritev + fsync` 1회 단위다. 각 1 MiB API는 64 KiB NFS WRITE 16회로 분할된다. guest block IOPS는 cgroup의 가상 디스크 read/write 완료 수이며, syscall 수나 호스트 물리 SSD IOPS와 다르다.

**확인한 코드 비용과 수정**

- Segment header 검증 기록 1칸이 metadata/data 및 old/current segment 교대에서 반복 축출됐다. 고정 2칸 MRU identity로 바꾸었다. cache당 24→32 B(+8 B), 32-device directory당 +256 B이며 기존 16 KiB view 예약 내다. 저장 데이터 크기에 따라 커지는 map이나 페이지 버퍼를 추가하지 않았다.
- 두 segment를 번갈아 128회 검증하는 causal test에서 header pread가 128→2회였다. 실패 CRC는 memo에 넣지 않고, generation/bounds/free-bank/rollback/replacement 검증을 유지했다. 별도 C1 trace의 433,376 pread 중 header 후보가 280,141회(64.64%)였지만, 이 trace 모델은 실제 전체 디스크 읽기 감소율이 아니다.
- 대기자가 없는 Store permit 해제와 NFS compound 해제에서 무조건 condvar wake를 보냈다. 같은 mutex 아래 writer-waiter/draining, paused+last-active 조건에서만 알리도록 바꾸었다. 실제 blocked writer·drain·freeze가 마지막 작업 해제로 깨어나는 회귀 검증을 추가했다.
- TCP_NODELAY의 reply marker/body 두 출력은 stack IoSlice의 vectored write로 결합했다. 부분 쓰기/Interrupted/WriteZero/flush 오류를 검증했고, payload 추가 복사는 없다. syscall 수가 줄어도 TCP packet 수를 보장하지 않는다.
- 서버 lease 만료 검사는 가장 가까운 만료 시각까지 full scan을 생략하되 외부 public expire는 항상 검사한다. 복구·freeze/resume·sequence 변화는 hint를 무효화한다. decoded WRITE COMPOUND 16,000건 mock에서 scan 16,000→1은 알고리즘 증거이며 네트워크 p99 실측이 아니다.
- B-tree batch에서 사용하지 않는 branch 경계 복사와 inline value 중간 Vec를 줄였다. external value는 길이가 달라도 이전 overflow CRC 검증을 유지했다. 물리 tree shape와 ACK 조건은 그대로다.

**동일 조건과 자격**

4 vCPU/6 GiB/200 GiB VM을 매 실행 재시작했다. 주 container 256 MiB/pids64, native32 MiB/cache2 MiB, storage worker2/active4/blocking4, stream64 KiB×2와 glibc 정책은 동일하다. 한도·timeout·NFS wsize를 올리지 않았다.

128 GiB 논리 capacity의 sparse pool과 실제 128 MiB NFS corpus, Registry preload/canonical layer, S3 객체를 사용했다. 초기 dense seed는 1,000건 warm write 후 정상 drain했다. 첫 비교 뒤 STS가 만료되어 별도 seed copy에서 STS만 갱신하고(사용자 객체 write0) 다시 drain한 뒤 최종 네 sparse copy를 만들었다. 원래 seed·첫 비교도 보존한다. 최종 네 copy의 source-extent SHA256은 같고 파일 소유권을 실제 uid10001로 검사했다. 새 STS record 때문에 두 라운드를 하나의 동일 초기 물리 상태로 합치지 않는다.

최종 ABBA는 A3(before)→B3(after)→B4(after)→A4(before)다. 매 실행 1 MiB/C4 1,000건×3 +64 KiB/C4 1,000건. NFSv4.0 TCP/nconnect1/hard/rsize·wsize65536/O_DIRECT, worker별 strided250건, 동일 offset·generation·payload specification, 재시도0. 모든 attempt·error·close/verification 결과와 WRITE 요청/전송/timeout을 검증했다. 최종 NFS whole-corpus hash와 work signature는 네 실행에서 동일하다.

| 실행 | 1 MiB p99 0/1/2 (ms) | API IOPS 중앙값 | block WA | cold/post idle RSS MB | RSS peak MB | kernel HWM MB |
|---|---|---:|---:|---|---:|---:|
| A3 before | 178.97 / 210.84 / 175.79 | 29.80 | 2.57 | 19.14 / 20.91 | 21.28 | 21.39 |
| B3 after | 195.56 / 291.80 / 160.94 | 38.61 | 2.57 | 19.35 / 21.24 | 21.47 | 21.47 |
| B4 after | 237.24 / 281.64 / 304.42 | 34.53 | 2.57 | 19.19 / 21.31 | 21.54 | 21.55 |
| A4 before | 270.58 / 334.16 / 265.60 | 33.14 | 2.57 | 19.15 / 21.10 | 21.32 | 21.43 |

각 idle 수치는 관리·준비 작업 후와 부하 후의 60초 구간에서 관측한 최대 RSS다. 30 MB 목표는 이 주 프로세스 RSS로 평가하며, 전체 deployment·cgroup pagecache·모든 데이터 규모에 대한 엄격한 상한으로 해석하지 않는다.

**호스트 정체·공유 I/O와 앱 처리의 분리**

두 이미지에 동일한 독립 host/guest 50ms heartbeat, proc-only PSI/TCP observer, 같은 filesystem의 4KiB fsync 1Hz canary를 붙였다. canary는 application cgroup 밖의 별도 파일이며 st_dev 일치를 검사하고 완료 후 삭제한다. host iostat의 첫 since-boot 행은 제외하고 나머지는 개략적인 보조 정보로 보존했다. canary 자체도 관측 부하를 추가한다.

Heartbeat의 200ms 이상 gap과의 겹침은 실행 전후 clock echo에서 관측한 drift/uncertainty와 각 API의 측정 구간 밖 wall anchor를 반영해 분류했다. 주요 p99에는 모든 attempt를 남기며, 지연을 빼는 「보정 p99」는 만들지 않는다. gap 미검출이 더 짧은 스케줄링·IO 지연의 부재를 보장하지는 않는다. 1Hz canary는 짧은 stall을 놓칠 수 있다. 공통 spike도 공유 guest FS/virtualdisk/backing 경로와의 상관이며, host 물리 disk나 외부 부하가 원인이라고 단정하지 않는다.

| 이미지 | 전체attempt p99 ms | heartbeat gap 미검출 집단 건수 | 같은 집단 p99 ms（진단용） |
|---|---:|---:|---:|
| before | 257.76 | 6000 | 257.76 |
| after | 278.42 | 6000 | 278.42 |

| 실행 | canary fsync p99/max ms | host heartbeat max gap ms | guest max gap ms |
|---|---|---:|---:|
| A3 | 3.73 / 4.00 | 81.53 | 60.66 |
| B3 | 8.23 / 28.63 | 265.08 | 274.31 |
| B4 | 3.44 / 5.03 | 103.69 | 60.28 |
| A4 | 3.99 / 5.18 | 106.55 | 60.21 |

PSI·TCP·canary와 각 top30 API의 실제 구간 겹침 및 최근 1초 probe를 JSON에 저장했다. TCP는 namespace 단위 계수이며 NFS socket 전용이 아니다. identity 변경/counter reset/누락은 invalid로 표시하고 0으로 대체하지 않는다. memcg 회수의 발생만으로 tail 원인을 단정하지 않는다.

**성능 측정과 분리한 syscall 진단（각10×1 MiB）**

| 실행 | pread64 | futex | reply sendto/writev | pwrite64 | fsync |
|---|---:|---:|---|---:|---:|
| A3 | 11261 | 1667 | 328 / 0 | 4164 | 640 |
| B3 | 4881 | 0 | 0 / 164 | 4164 | 640 |
| B4 | 4896 | 6 | 0 / 164 | 4164 | 640 |
| A4 | 11390 | 1658 | 328 / 0 | 4164 | 640 |

Pointer/count만 기록하는 intrusive trace로 payload/credential bytes는 출력하지 않는다. 여기서 측정한 시간은 일반 p99에 사용하지 않는다. pread는 pagecache hit를 포함한 syscall이며 physical read 횟수가 아니다. 640 fsync=160 WRITE×4로 ACK barrier를 유지했다.

**기각한 가설과 첫 비교**

첫 writev/expiry/lazy-writer만 적용한 ABBA에서는 전체 6,000건 p99가 254.27→797.55ms로 악화됐다. host gap을 검출하지 않은 집단도 악화됐으므로 host 정체만을 이유로 제외하지 않았다. 첫 비교의 모든 결과는 [2026-11-15-nfstail-round1.json](2026-11-15-nfstail-round1.json)과 raw archive에 남겼다.

분리 진단용 4MiB hotset/C4의 무추적 진단 1,000건에서 p99는 175.95→264.31ms, 실제 bridge TCP 재전송은 8→6이었다. 회수 pages는 563,520/607,617이지만 memory PSI full 합계는 63/69ms로, 건수만으로 수백 ms tail의 주원인이라고 결론 낼 수 없다. 이 진단은 128MiB primary와 workset 및 초기 pagecache 상태가 다르다. ptrace를 붙인 C4에서는 p50이 약 4배가 됐고 fsync 최대는 7/15ms였으며 200ms 이상 read는 workload 전 idle이었다. 추적이 main tail을 재현했다고 해석하지 않는다.

빈 큐에서 자동 full-GC/전체 index 분석은 발견하지 못했다. 1초 FS reconcile의 recovery write-lock, 5초 dashboard geometry의 group mutex, backlog가 있을 때의 cleanup은 경합 후보지만, 측정하지 않은 원인으로 단정하지 않는다. 이번에는 sync_all→sync_data, pagecache advice, lock 해제, 상한 증가는 적용하지 않았다.

**기능·복구·검증 범위**

전체 workspace 520tests PASS, nfs/volume 전체 targets strict Clippy(--no-deps -D warnings) PASS, benchmark client 8tests와 observer/canary/분석 fixture 검증 PASS. 전체 workspace Clippy는 첫 실행에서 변경하지 않은 filesystem 6곳의 too_many_arguments로 실패했다. 해당 file은 before/final byte-identical이며 관련 없는 API는 변경하지 않았다.

S3 SigV4/gzip byte preservation, Registry canonical body, NFS 초기 attrs/전체 body와 종료 후 whole SHA를 검증했다. 정상 unmount→drain→exit0→같은 pool 재open→S3/Registry/NFS 재조회→drain exit0을 모든 case에서 실행했다. OOM0. fault/GC/replace/replay/freeze/lease 검증을 포함한다. 물리 power-cut/device-failure/대규모 chunk 수·다수 client에 대한 보장은 아니다.

상세: [JSON](2026-11-15-nfstail-round2.json), [CSV](2026-11-15-nfstail-round2.csv), [원본 데이터와 재현 소스](2026-11-15-nfstail-raw.tar.gz), [archive 검증](2026-11-15-nfstail-archive.json), [자원 정리 기록](2026-11-15-nfstail-cleanup.json). Archive는 실제 fixture의 credential/JWT/privatekey/password 일치를 검사하고 전체 member SHA256 readback 후 비공개 자원을 삭제한다. cleanup 기록을 정리 완료의 근거로 삼는다.
