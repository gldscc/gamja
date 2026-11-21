# 혼합 부하의 하드웨어 실험 우선순위

기준은 단일 ext4 장치의 Linux arm64 VM 실측이다. 서버 4 vCPU, 부하 VM 3 vCPU, 공통 요청 크레딧 4개, Store 32 MiB, cgroup 256 MiB, 내구화 슬롯 1개를 사용했다. 혼합 부하의 Block 4 KiB WRITE+FLUSH, NFS 64 KiB READ·WRITE+fsync, S3 1 MiB PUT의 비율과 성공 p99를 보존하는 조건이다. 현재 환경의 읽기 전용 장치 조사에서는 Apple M5 macOS 호스트의 내부 물리 디스크 한 개를 확인했다. IORegistry에 호스트 블록 읽기·쓰기 카운터가 있으며 Gamja VM은 중지 상태였다. 이번에는 기존 VM을 시작하거나 장치를 쓰지 않았다. [혼합 실측](2026-11-20-mixed-capacity.md)

| 자원 | 기준과 실측점 | 현재 비용·경로를 유지할 때의 처리량 상한 |
| --- | --- | ---: |
| 내구화 슬롯 | 기준 부하에서 서비스 시간 91–92% | 1.09–1.10배 |
| VM 간 TCP 업로드 | 기준 페이로드 약 212 MiB/s, 네 연결 실측 약 520 MiB/s | 약 2.45배 |
| 서버 CPU | 기준 약 1.7–1.8코어, VM 4 vCPU | 2.22–2.35배 |
| S3 입력 생성과 SHA256 | 기준 201.57 PUT/s, 클라이언트 프로브 약 1,038건/s | 약 5.15배 |

각 값은 해당 자원만 포화한다고 가정한 낙관적 상한이다. 10배는 요청당 내구화 슬롯 점유를 약 10.9–11.0%로 줄이고, 동일 바이트의 VM 업로드를 약 2,121 MiB/s로 늘려야 한다. CPU만 줄이거나 논리 Pool만 분리해도 다른 제약은 남는다. Block의 내구화 서비스 시간 비중은 52.7%였으므로, 다른 클래스 비용이 같다면 Block 점유를 전부 없애도 슬롯 상한은 약 2.3배다. [내구화 서비스 구성과 VM 프로브](2026-11-20-mixed-capacity.md)

## Linux 페이지 캐시

NFS 클라이언트의 O_DIRECT 사용과 서버 이미지 파일의 버퍼드 I/O는 독립적이다. 서버의 반복적인 읽기·인덱스·활성 저널은 기준 정책을 사용하고, 실험 분기에서는 한 번만 읽기로 한 닫힌 범위에서만 이미 소비한 정렬 페이지에 `POSIX_FADV_DONTNEED`를 적용한다. 대상은 읽기 전용의 별도 cold 백업 데이터 또는 안정화가 끝난 유지보수 입력이다. 활성 꼬리와 공유 hot 범위는 후보에서 제외한다. Linux에서 힌트는 강제가 아니며 부분 페이지는 무시한다. 기존 flush 이후에만 적용하며 힌트 때문에 동기화를 추가하지 않는다. [Linux fadvise](https://man7.org/linux/man-pages/man2/posix_fadvise.2.html) · [Volume I/O 구현](../../crates/volume/src/device/io.rs)

ABBA에서 동일한 hot 읽기 요청을 고정하고, 반복 hot 읽기만 수행하는 대조 셀과 hot 읽기에 1회 cold scan이 섞인 셀을 각각 실행한다. 현재 Pool GC는 drain을 요구하므로 GC 대조 셀은 같은 입력의 유지보수 시간과 재개방 후 hot 읽기를 따로 기록한다. 온라인 GC를 가정한 혼합 결과로 합치지 않는다. 기존 observer의 cgroup `file/anon/file_dirty/file_writeback`, `workingset_refault_file`, `pgscan/pgsteal`, memory·I/O PSI와 `io.stat`을 구간별로 비교하고 각 프로토콜의 성공 p99와 재시도도 대응시킨다. refault와 hot 디스크 읽기가 실제로 줄어드는지가 판단 기준이다. `file` 피크 감소만으로 읽기 경로의 개선을 판정하지 않는다. [기존 observer](../benchmarks/common/observe.py) · [Linux cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)

## SSD 수명 혼합과 쓰기 증폭

Gamja의 세그먼트는 64 MiB다. 할당은 데이터와 메타데이터 클래스 경계를 이미 사용하는 경우가 있지만 저장 수명에 따른 데이터 분리는 실측으로 확인해야 한다. 현재 Pool GC는 살아 있는 청크의 저장 바이트와 전체 저장 바이트를 구해, 기본 임계치 50% 미만인 세그먼트를 한 개씩 고른다. 이때 저장 크기 기준 생존율이 `f`라면 생존 페이로드를 전부 옮기는 비용은 순수 회수 바이트당 `f/(1-f)`다. 예를 들어 40% 생존은 회수 1바이트당 약 0.67바이트를 이동한다. 이 모델에는 루트·인벤토리·스크래치 기록과 SSD 내부 이동이 포함되지 않는다. 기존 Linux VM repack 실험에서도 Pool 할당은 134,651,904→31,301,632바이트로 줄었지만 74,000회 완료 시간은 약 21→34초였다. 이는 공간 절약과 성능의 별도 지표다. [할당 및 GC](../../crates/volume/src/device/allocation.rs) · [repack 결과](2026-11-20-raw-pool-repack.json)

같은 초기 점유율과 데이터·요청 순서에서 A는 현 배치, B는 수명 정책으로 고른 두 append 영역을 쓴다. 짧은 덮어쓰기·삭제와 오래 사는 전역 참조를 같은 장치에서 반복하고, 채운 직후와 여러 회수 주기 뒤를 구분한다. 중복 제거와 압축 결과, 총 여유 공간, discard 정책, 온도와 장치 가비지 컬렉션이 비교 중 다르지 않도록 기록한다. 각 구간에서 논리 승인 바이트, Gamja의 재기록·메타데이터 바이트, 호스트 블록 바이트, 가능하면 물리 미디어 바이트를 모두 수집한다. 계산은 `호스트 쓰기 / 논리 승인 바이트`, `NAND 쓰기 / 호스트 쓰기`, `NAND 쓰기 / 논리 승인 바이트`를 구분한다.

기존 VM의 `/sys/block/vdb/stat`은 게스트 블록 층이다. macOS의 IORegistry 카운터는 호스트 블록 층이다. 물리 Linux NVMe 실험에서는 독립 테스트 장치와 읽기 전용 `nvme smart-log`의 호스트 `Data Units Written` 델타를 사용한다. OCP C0 또는 제조사가 문서화한 별도 물리 쓰기 카운터를 지원해야 NAND 증폭을 계산할 수 있다. 장치별 카운터 갱신 간격을 덮는 구간으로 반복하고 유휴 델타를 따로 측정한다. 이번 호스트에서 NAND 쓰기량은 검증되지 않았다. [libnvme SMART 필드](https://github.com/linux-nvme/libnvme/blob/master/doc/rst/types.rst) · [OCP 물리 쓰기 필드](https://www.opencompute.org/documents/datacenter-nvme-ssd-specification-v2-7-final-pdf-1/)

## 같은 커밋 루트의 GC reachability

Pool의 drained GC에서 먼저 `trace::roots`가 locator 전체를 읽어 세그먼트별 저장 바이트를 계산하고, Manifest에서 유일한 live 청크를 검증하며 live 바이트를 기록한다. 이어서 후보 선택과 후보 복사량 계산이 locator prefix를 각각 다시 읽는다. 가장 작은 후보는 검증 중에 세그먼트별로 `Σ(stored_bytes + PAGE_BYTES)`도 계산해, 후보를 고른 뒤의 `copy_bound` 전수 스캔을 셀 하나의 조회로 대체하는 것이다. 기존 수치와의 오라클 대조를 먼저 한다. [GC 추적과 복사 예산](../../crates/pool/src/gc/trace.rs)

`GCMARK01`의 실제 값은 48비트다. 32+32 패킹은 맞지 않는다. 낮은 26비트에 live 바이트를 보존하고 높은 22비트에 개수를 넣되 개수 포화 시 기존 스캔으로 돌아가는 scratch 전용 인코딩을 비교할 수 있다. 바이트 합은 64 MiB에서 헤더를 제외한 크기 안에서 검사하고, 개수는 포화 전에 검사한다. 별도 mark 도메인에 복사량을 쓰는 안은 정확하지만 유일 청크당 mark read-modify-write와 scratch 크기가 증가한다. 두 안 모두 기존 ACK 경로에 쓰기나 flush를 추가할 필요가 없다. [GC mark의 디스크 폭](../../crates/pool/src/gc/mark/mod.rs)

두 번째 후보는 재작성된 root에 살아남은 물리 주소 집합을 그 root와 함께 전송해 물리 수집 시 locator prefix를 한 번 덜 방문하는 것이다. 재배치 대상의 옛 주소는 버리고 새 위치를 넣으며, 보존된 비마킹 locator도 최종 트리에 물리 주소를 남긴 경우 포함한다. 입력 세대와 결과 root 주소 또는 digest, 장치·세그먼트·세대 키를 묶고 불일치 시 기존 전체 검사로 돌아간다. 세그먼트 bitset만 넘기는 경우에도 기존 개별 extent 주소·길이 검증을 집합 생성시에 증명해야 한다. 그렇지 않다면 bounded scratch에 정확한 범위를 남겨 물리 수집의 기존 검증을 재사용한다. 트리·overflow 페이지 순회, 과거 두 root slot의 은퇴, 직접 읽기 pin 해제, 비활성 free bank 기록 및 selector 게시 순서는 유지한다. 이 후보는 locator 조회를 줄이며 살아 있는 재배치 청크의 물리 쓰기는 계속 필요하다. [재작성](../../crates/pool/src/gc/rewrite.rs) · [물리 수집](../../crates/volume/src/device/gc/mod.rs)

Block에는 별도의 wrap 경계가 있다. GJPIPE03 rolling 64 승인 묶음의 6초 단독 ABBA 중앙값은 6,393→5,548건/s, 성공 p99는 3.75→4.10 ms였다. 256 묶음과 인접 proof 읽기 결합도 단독 6,492→5,855건/s, 2.08→2.86 ms였고 혼합 Block은 488→457건/s, 13.59→16.70 ms였다. 이 부하는 두 번째 wrap 인근에서 시작했으며 첫 512 요청 구간은 rollover 구간 자체를 계측한 것이 아니다. 현재 제품은 전체 순회 방식 GJPIPE02를 사용한다. [rolling 반복 원시 결과](2026-11-20-native-rolling-reuse.json)

GJPIPE02에서 reverse live extent 집합을 추가한다면, journal 커서·정방향 매핑과 동일한 COW 컷에서 이전 extent를 빼고 새 extent를 넣어야 한다. 기존 16,383개 슬롯 × 최대 2 payload 위치의 비트 집합은 약 4 KiB지만, 비트만으로 현재 owner 키를 알 수 없으므로 같은 incarnation·cut의 승인 레코드에서 후보 키를 읽고 그 키의 현재 extent가 정확히 일치하는지 검사해야 한다. 역방향 키 레코드를 쓰면 이 proof 검색을 줄이는 대신 COW 페이지를 더 쓴다. 기존 checkpoint와 정말 같은 트랜잭션에 들어가는 동안에만 추가 sync가 없다. 기존 `reuse_cycle`의 전체 prefix value-header scan을 제거할 수 있지만, 다음 순회에서 덮어쓸 영역에 계속 사는 4 KiB 데이터는 같은 배치 한도에서 재배치해야 한다. 직접 읽기 핀은 기존 요청 경계에서 만료되어야 하며 cut 게시 전후, 다음 덮어쓰기 직전, free bank 공개 전후 및 오래된 root/pin 보존을 장애 주입으로 비교한다. [Block reuse 구현](../../crates/volume/src/journal/index/pipeline/reuse.rs)

최소 계측 항목은 후보별 prefix rows/pages, 기존 forward 조회와 추가 RMW, 실제 기록한 scratch·COW·재배치 바이트, proof 읽기, root 및 flush 수와 소요 시간이다. 기존 스캔과 live 집합·복사량을 동일 cut에서 shadow 대조하고 false-empty를 허용하지 않는다. 별도 진단 실행에서 wrap 시작·종료·회수 차를 태깅하고 무추적 장시간 혼합 ABBA의 프로토콜별 p99와 분리해서 분석한다. 승인 이후 강제 종료에서 바이트와 메타데이터를 재확인한다.

### 같은 COW 루트의 회수 커서 재사용

GJPIPE02에서 기존 방식은 승인 접두부를 체크포인트한 뒤 최대 24 페이지의 재배치 배치마다 새 스냅샷에서 prefix 위치를 탐색했다. 적용한 후보는 체크포인트 직후의 불변 스냅샷과 정렬 커서를 배치 사이에 유지한다. Block 요청 gate가 이 인덱스의 동시 변경을 막고, 고정된 스냅샷은 COW 중 이전 트리 페이지를 보호한다. 기존 상한 안에서 커서와 writer를 함께 예약할 수 없고 Store가 fenced 상태가 아니면 스냅샷을 놓고 기존 방식으로 이어간다. 이미 인라인된 페이지는 다시 옮기지 않는다. 커서와 스냅샷은 물리 슬롯 재사용 허가 전에 반환한다.

캐시 0, journal live 144개 페이지와 이미 인라인된 144개 페이지를 섞은 고정 fixture에서 Volume의 positional read 호출은 **67 → 55회**였다. 양쪽 모두 770,048바이트를 쓰고 flush 14회, 게시 세대 7회를 사용했다. 재개방 뒤 288개의 값이 모두 일치했다. 카운터는 Volume read wrapper를 세며 양쪽에 공통인 저널 payload 읽기 144회와 물리 장치 IOPS는 집계 범위 밖이다. 복사한 데이터, 인덱스 검증, 승인 proof의 쓰기 순서는 동일하다. [구현 및 검증 fixture](../../crates/volume/src/journal/index/pipeline/reuse.rs)

로컬 재현은 `cargo test --locked -p volume --features journal-pipeline-experiment --lib pinned_reuse_reads_fewer -- --nocapture`다. Linux 단독·혼합 비교는 rolling 기록의 두 번째 wrap 직전 시드를 사용하고 A·B 모두 GJPIPE02의 256 MiB 파일과 동일한 시드·초기화 절차를 적용한다. A는 `reuse_cycle`에서 바로 `reuse_with_short_views`를 호출하는 빌드다. B는 pinned cursor를 먼저 사용한다. 새로 만든 Linux 서버·클라이언트 프로필에만 fixture가 접근하도록 별도 Docker context 및 label을 사용한다. 기존 기록의 VM 클라이언트와 fixture는 정리돼 있었다. [rolling 재현 자료](2026-11-20-native-rolling-reuse.json)

### Linux 단독·혼합 ABBA

두 Linux arm64 게스트의 ext4 Docker 볼륨에서 별도의 지속 부하 비교를 실행했다. 동일한 바이너리 베이스에 `pool/journal-pipeline-experiment`를 활성화해 A와 B 이미지를 따로 만들고 이미지 ID가 다른지 확인했다. 각 실행은 새 Pool에서 Block 4 KiB 랜덤 WRITE+FLUSH 단독과 Block·S3·NFS 혼합을 각각 30초 수행했다. 기존 `mixed/lab.py --coverage --order ABBA`의 `block-random`, `mixed-random`만 사용했고, 두 이미지 모두 `GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL=true`와 실험용 `GAMJA_CONFIG__BLOCK__JOURNAL_DIRECTORY=/var/lib/gamja/data/block-journal`을 설정했다. 이 비교는 wrap 직전 시드를 사용하는 고정 실험과 별개다.

| 실행 | Block 단독 성공/s | 단독 p99 | 단독 회수 횟수 | 혼합 Block 성공/s | 혼합 p99 | 혼합 회수 횟수 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| A1 | 3,058 | 3.67 ms | 5 | 510 | 13.47 ms | 1 |
| B1 | 1,478 | 6.66 ms | 2 | 494 | 14.30 ms | 1 |
| B2 | 412 | 12.04 ms | 0 | 312 | 21.36 ms | 1 |
| A2 | 522 | 10.50 ms | 0 | 335 | 21.16 ms | 1 |

B의 지속 처리량이나 p99 개선은 확인되지 않았다. B2와 A2의 단독 구간은 회수를 한 번도 실행하지 않았는데도 p99가 달랐다. 단독 A1→B2의 Block DurableWrite 평균 서비스 시간은 114→1,147 μs였으므로 회수 코드만으로 처리량 차이를 설명할 수 없다. 혼합의 Block 성공당 내구화 호출은 모든 실행에서 2.064–2.075회, 게스트 쓰기 증폭은 1.252–1.295였다. 혼합 서버 RSS 피크는 24.89–25.69 MiB였다. 역할별 성공·거절·unknown, RSS와 cgroup 표본, read 제출·기록·flush 계측은 결과 파일에 있다.

네 실행 모두 SIGKILL 뒤 같은 Pool에서 Block과 파일 프로토콜의 승인 sentinel을 검증하고 drain했다. 실험용 컨테이너·볼륨과 두 VM을 삭제했다. 후보는 기존 옵트인 실험 경로에 둔다. 물리 SSD NAND와 지속 속도 개선을 검증하려면 별도의 제어된 실험이 필요하다. [ABBA 결과](2026-11-20-block-reclaim-pinned-linux-abba.json)

## 벡터 I/O와 SIMD

현재 append는 최대 64개 iovec와 장치 전송 한도 안에서 기존 슬라이스를 직접 사용한다. Linux의 `pwritev2(RWF_DSYNC)` 성공 경로와 지원되지 않을 때 `pwritev` 후 동기화하는 경로를 분리해 측정한다. 읽기의 `preadv` 후보는 물리적으로 인접하고 검증 경계가 같은 슬라이스에 한정한다. 분리 오프셋에서 읽어 건너뛸 바이트까지 가져오면 I/O 증폭이 syscall 절감 효과를 상쇄할 수 있다. 우선 기존 COW 또는 승인당 flush·DurableWrite 수, short I/O와 재시도, 실제 읽고 쓴 바이트를 동일 성공 단위로 정규화한다. [벡터 쓰기](../../crates/volume/src/device/frame_io.rs) · [positional 읽기](../../crates/volume/src/device/io.rs)

현재 BLAKE3 1.8.7은 little-endian aarch64 기본 빌드에서 NEON을 켜며 FastCDC 구현은 이미 여덟 바이트를 펼쳐 스캔한다. CPU-only 비교는 같은 4 KiB·64 KiB·1 MiB 입력의 해시·CDC·복사 비용을 비교하고, 제품 실행에서는 진단용 cycles·instructions·cache misses와 요청당 CPU 시간을 따로 기록한다. BLAKE3를 더 최적화하기 전에 동일 데이터의 중복 해시·복사와 호출 횟수를 먼저 센다. 준비된 요청만 승인에 합치는 후보는 기존 ACK 순서를 보존한다. 앞선 Block 추적에서 아직 인계되지 않은 모든 기회를 쓰더라도 내구 쓰기 호출 절감 모델은 약 2.23%였고, 추적을 켜면 처리량과 p99가 움직였다. 이를 근거로 ACK를 보류하지 않는다. [FastCDC 스캔](../../crates/blob/src/chunking/scan.rs) · [BLAKE3](https://github.com/BLAKE3-team/BLAKE3) · [Block 승인 겹침](2026-11-20-block-proof-overlap.md)
