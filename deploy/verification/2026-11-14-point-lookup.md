# 인덱스 조회 비용 축소 — 2026-11-14

키 하나를 조회하면서 전체 노드의 키·값과 상위 경로를 힙 객체로 만드는 비용을 제거했다. 체크섬·전체 필드 형식·정렬·부모 경계·레벨·주소 순환 검사는 유지했다. 이후 작은 조회 결과까지 최대 64 KiB로 예약하던 방식과, 초기화 때 버려지는 cursor 경로 선할당도 제거했다.

[전체 관측 JSON](2026-11-14-point-lookup.json) · [NFS CSV](2026-11-14-point-lookup.csv) · [관측 원본](2026-11-14-point-lookup-raw.tar.gz) · [정리 기록](2026-11-14-point-lookup-cleanup.json)

## 구조 변경

- 읽기 전용 조회는 4 KiB 페이지의 inline 필드를 빌려 읽고, 고정 크기의 필드 offset 배열로 이진 탐색한다. 선택한 값만 소유하는 버퍼로 만든다.
- 상위 페이지·모든 entry를 보관하지 않고 다음 자식의 최소/상한 key와 최대 64개 조상 주소만 유지한다. 큰 key/value의 overflow·digest 검증은 기존 공통 코드로 수행한다.
- point lookup의 요청 힙 scratch 예약은 **2 MiB → 32 KiB**다. 최대 외부 key scratch 2개·overflow 주소 목록·inline 경계·여유분을 포함하는 컴파일 시 검증식을 둔다. backend 16 KiB, read view 16 KiB, 결과 값·cache는 별도다.
- 결과는 검증된 실제 길이만큼 **본문 할당 전에** 예약한다. 작은 결과와 miss에 64 KiB를 미리 예약하지 않는다. 새로운 snapshot을 포함해 80 KiB만 남긴 조건에서 작은 조회/miss가 성공하고 큰 결과는 할당 전에 거부되는 것을 검증했다. 큰 key/value 조회는 256 KiB 여유 조건에서 성공한다.
- cache hit의 snapshot 검증은 유지한다. cache miss는 backend read가 같은 검증을 수행하므로 중복 검증을 제거한다.

이 예약량은 요청 메모리 회계의 상한이며 RSS 감소 배수가 아니다. cache·전체 memory budget·writer 내구성 barrier·온디스크 형식은 변경하지 않았다. 원자적 쓰기와 cursor는 기존 2 MiB 작업 상한을 유지한다.

## 같은 코퍼스의 실제 NFS 비교

격리된 Linux ARM64 Colima VM(4 CPU, 6 GiB), main container 256 MiB, engine budget 32 MiB/cache 2 MiB, 동일 glibc 설정을 사용했다. 128 MiB 코퍼스를 전체 생성·fsync·SHA256 검증한 뒤 raw 이미지를 복제했다. 각 서버에서 전체 코퍼스를 다시 읽어 검증·예열하고, 읽기 행렬을 쓰기보다 먼저 실행했다. kernel NFSv4.0, nconnect 1, 정렬된 O_DIRECT preadv/pwritev를 사용했다. 서버 이미지의 Linux page cache는 사용한다.

| 조건 | 성공 IOPS 이전 → 개선 | p99 이전 → 개선 |
| --- | ---: | ---: |
| 4 KiB READ, 동시 1 | 982.4 → 1,093.1 | 2.30 → 1.32 ms |
| 4 KiB READ, 동시 16 | 1,062.0 → 1,225.0 | 27.01 → 16.87 ms |
| 64 KiB READ, 동시 1 | 753.4 → 821.3 | 2.98 → 2.14 ms |
| 64 KiB READ, 동시 16 | 918.6 → 1,137.0 | 26.01 → 21.10 ms |
| 1 MiB READ, 동시 1 | 54.5 → 62.7 | 22.23 → 20.25 ms |
| 1 MiB READ, 동시 16 | 64.8 → 81.0 | 308.19 → 218.11 ms |
| 64 KiB durable write, 동시 1 | 260.7 → 299.8 | 8.16 → 6.42 ms |
| 64 KiB durable write, 동시 16 | 309.1 → 352.5 | **72.11 → 79.74 ms** |

양쪽 16개 조건, 합계 **77,864회 호출에서 오류 0**이었다. 마지막 행의 p99 회귀도 그대로 보존했다. 읽기 트리는 같은 준비 이미지에서 시작한다. 쓰기 단계는 처리량에 따라 성공한 입력·이력량이 달라지므로 같은 물리 사용량의 실험은 아니다.

정상 unmount 후 60초 idle RSS 최댓값은 **12.91 → 12.89 MB**였다. idle 개선은 미미하다. 이 프로필은 NFS 전용이며 앞선 S3·NFS·관리자 로그인 혼합 프로필의 23.38 MB와 직접 비교하지 않는다. guest block IOPS/flush와 프로세스·cgroup 수치는 JSON에 보존했으며 호스트 물리 NVMe IOPS로 해석하지 않는다.

NFS 측정 이미지는 JSON에 기록한 `348f13…`와 `d9be2f…`다. 이 배포 비교에는 이전 이미지 이후의 다른 소스 변경도 포함된다. 뒤이어 추가한 실제 결과 길이 예약과 lazy cursor 선할당 제거는 별도 회귀 검증 대상이며 이 NFS 개선 배수에 단독 기여한 것으로 해석하지 않는다.

## 공통 조회 경로의 분리 비교

같은 release 빌드 조건의 macOS ARM64 바이너리를 이전/개선/개선/이전 순서로 실행했다. fixture 페이지와 질의는 같고 각 질의를 미리 검증했다. 16,384개 32-byte key/56-byte value, 100,000회 half hit/miss 조회에서 실행별 p99의 중앙값은 **18.75 → 14.04 µs**, 전체 소요 시간 중앙값은 **1.472 → 1.276초**였다. 양쪽 page read는 300,000회로 같다. 메모리 할당·디코딩 비용을 줄인 결과이며 디스크 읽기 횟수 감소 결과는 아니다.

8 KiB key와 64 KiB value 프로필도 같은 입력으로 검증했다. 짧은 반복의 잡음과 특성이 다르므로 일반적인 처리량 배수로 확장하지 않는다. 이 실험은 메모리 page source의 CPU/latency 비교이며 NVMe·server RSS·수억 key·장시간 p99 검증이 아니다.

재현 도구는 [point_lookup example](../../crates/volume/examples/point_lookup.rs)이다. `GAMJA_BENCH_INDEX_KEYS`, `LOOKUPS`, `KEY_BYTES`, `VALUE_BYTES`를 지원하며 실제 변수명·범위는 [측정 도구 설명](../benchmarks/README.md)을 따른다.

## 정리

관측 원본 44개 파일을 압축하고 SHA256 readback과 임시 비밀번호 값 미포함을 검증했다. 양쪽 소유자 durable drain/exit 0, NFS 정상 unmount 후 테스트 볼륨 2개·네트워크·VM 보고서·private 실행 폴더와 비밀번호를 삭제했다. VM은 이어지는 레지스트리 검증을 위해 일시 유지한다. 이후 검증도 같은 정리 정책을 따른다.
