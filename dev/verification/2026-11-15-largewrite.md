# 1 MiB Registry·NFS 쓰기 경로: CPU·디스크 작업 감소와 전후 검증

동시성·메모리·전송 크기 한도를 유지하고 실제 저장 경로의 중복 작업을 줄였다. 각 이미지를 같은 조건에서 새로 부팅한 VM과 새 Pool로 실행했다. 최종 수치와 초기 후보의 회귀, 별도 CPU 진단을 모두 보존한다.

[전체 JSON](2026-11-15-largewrite.json), [16조건 CSV](2026-11-15-largewrite.csv), [고정 소스·정제 원본](2026-11-15-largewrite-raw.tar.gz), [member SHA256](2026-11-15-largewrite-raw-manifest.json), [archive 검증](2026-11-15-largewrite-archive.json), [자원 정리](2026-11-15-largewrite-cleanup.json).

## 확인한 병목과 수정

- 첫 후보는 I/O 호출을 줄였으나 NFS 1 MiB p99 중앙값이 450.44→1,755.07 ms로 악화됐다. 두 번째 반복 p99 4,227.42 ms, 최대 7,185.69 ms도 숨기지 않았다. 이 비교는 JSON `previous_comparison`과 archive `attempt-1/`에 있다.
- 별도 사용자 CPU 프로파일 5,799개에서 BLAKE3 portable 함수 self 71.63%, tree codec decode inclusive 53.75%를 확인했다. 두 비율은 같은 호출 경로가 겹치므로 합산하지 않는다. 원본 관측기의 수초 공백도 조사했으나, 별도 heartbeat 진단의 최대 공백은 호스트 약 300 ms·VM 약 307 ms였다. 모든 긴 지연을 VM 정지로 단정하지 않았다.
- Linux 이미지에서 glibc arena를2개, mmap/trim 기준을128KiB로 명시했다. 큰 작업 공간 해제 뒤 heap 보관을 제한하며 배포 환경변수로 덮어쓸 수 있다. 인증 Argon2의19MiB 작업 공간·해싱 비용, native 메모리·캐시·요청 한도는 유지한다.
- 7개 crate와 bench의 BLAKE3 `pure` 강제를 제거했다. 지원 플랫폼의 라이브러리 기본 최적화와 fallback을 사용하며 해시 알고리즘·결과·저장 형식은 유지한다. Workspace 전체 feature graph와 ARM NEON 빌드를 확인했다.
- 불변 페이지의 최초 checksum·envelope 검증 결과만 기존 캐시에 보관한다. opaque VerifiedPage는 검증 없이 만들거나 바이트를 바꿀 수 없다. 매 hit의 snapshot 범위·세대·segment/inventory 확인, Node key/order/parent bounds 검증은 유지한다. 미커밋 페이지는 매번 검증하고 CRC 실패는 proof로 승격하지 않는다. 증명 크기를 같은 2 MiB 예산에 포함하므로 슬롯 수가 자동으로 줄어든다.
- Tree 갱신 writer도 기존 committed page cache를 재사용한다. Pending page는 직접 읽는다. 검증 오류를 직접 읽기로 우회하지 않는다.
- 완전한 payload 페이지들을 입력 slice에서 한 번에 쓴다. 4 KiB 임시 버퍼 복사와 페이지별 pwrite를 줄이고 partial tail packing은 유지했다. I/O 오류 fencing과 fault injection의 기존 페이지별 경계, root의 네 영속화 배리어는 유지한다.
- 신뢰된 작은 입력은 slice CDC로 처리해 256 KiB Reader window 초기화·복사를 피한다. 입력 전체와 길이까지 일치하는 단일 청크는 이미 계산한 BLAKE3를 재사용한다. 빈 입력과 다중 청크는 기존 전체 해시 계산을 유지한다.
- Clean EOF가 확인된 마지막 Blob batch에서 payload/index/manifest와 PREPARED 결정을 같은 root에 쓴다. 중간 batch는 PENDING이며 EOF 오류·생산자 panic은 성공 receipt로 바뀌지 않는다.
- Registry는 실제 원본 전체 SHA256 검증 뒤 fresh operation·manifest로 native clone을 게시한다. 1 MiB 본문 버퍼나 물리 payload 복사를 추가하지 않는다. Source는 terminal 성공 뒤 cleanup까지 보존하고 source version/domain/scope/target CAS를 writer 안에서 확인한다. 기존 원자 처리 상한 내의 단일 part만 적용하며 다중 part·초과 크기·지원하지 않는 backend는 기존 streaming 경로다. 이전 최종 복사도 dedup hit이면 payload를 다시 저장하지 않았으므로 절감 대상은 재청킹·중복 조회·읽기·metadata commit이다.

## 최종 1 MiB · 동시 4

각 프로토콜·이미지에서 정확히 1,000건씩 3회 실행했다. 아래 중앙값은 세 개 반복의 통계이며 pooled p99는 실제 3,000개 지연시간을 합쳐 다시 계산했다. Registry 작업 한 건은 POST+final PUT, NFS는 O_DIRECT pwrite+fsync이다.

| 경로 | p99 중앙값 ms 전→후 | pooled p99 ms 전→후 | 처리량 중앙값 회/초 전→후 |
| --- | ---: | ---: | ---: |
| registry | 317.60→190.30 | 434.97→254.84 | 18.79→30.97 |
| nfs | 470.12→290.18 | 484.74→426.34 | 11.25→17.88 |

| 이미지 | 경로 | 반복별 p99 ms | 반복별 처리량 회/초 |
| --- | --- | --- | --- |
| before | registry | 298.34, 317.60, 482.53 | 20.36, 18.79, 15.75 |
| before | nfs | 356.86, 517.36, 470.12 | 13.43, 11.25, 10.56 |
| after | registry | 177.47, 190.30, 298.03 | 33.31, 30.97, 25.52 |
| after | nfs | 229.89, 290.18, 476.60 | 20.52, 17.88, 14.34 |

NFS 3차 반복의 p99는470.12→476.60ms로약1.4% 증가했다. 최종 pooled p99는484.74→426.34ms로 개선됐으나, 모든 반복이 개선된 것은 아니다. 아래 NFS block write amplification도4.77→5.20으로 증가했다. syscall 감소가 모든 물리 쓰기량 감소를 보장하지 않는다는 한계와 함께 기록한다.

| 경로 | 가상 block IOPS 중앙값 전→후 | block 작업/성공 중앙값 전→후 | block write bytes/payload 중앙값 전→후 |
| --- | ---: | ---: | ---: |
| registry | 3031.92→3105.64 | 166.42→103.98 | 2.86→2.45 |
| nfs | 1811.56→2699.57 | 161.21→156.93 | 4.77→5.20 |

64 KiB 대조군은 이미지별 한 번씩 실행했다. 전체 행의 최대 지연·모든 시도·가상 block IOPS·작업당 block 수·write amplification은 JSON과 CSV에 남겼다. Block IOPS는 cgroup v2 가상 장치 계수이며 클라이언트 처리량이나 실제 NVMe IOPS와 구분한다.

## 독립 syscall 진단

각 경로의 고엔트로피 1 MiB 작업 10건에 별도 strace를 붙였다. 이 지연시간은 위 성능 수치에 포함하지 않았다. 아래는 10건 합계이며 strace CPU time을 fsync wall latency로 해석하지 않는다.

| 경로 | root commit 전→후 | fsync 전→후 | pread 전→후 | pwrite 전→후 |
| --- | ---: | ---: | ---: | ---: |
| registry | 222→141 | 888→564 | 2864→1285 | 3888→1150 |
| nfs | 160→160 | 640→640 | 4903→2783 | 5066→2749 |

## 메모리와 내구성

| 이미지 | 측정 RSS peak MB | cold idle peak MB | 부하 후 60초 idle peak MB | 30 MB 목표 |
| --- | ---: | ---: | ---: | --- |
| before | 25.67 | 18.35 | 17.10 | 통과 |
| after | 26.78 | 19.87 | 23.06 | 통과 |

MB는 1,000,000 bytes이며 RSS와 page cache를 포함한 cgroup 메모리를 혼동하지 않는다. 최종 비교는 arena2·mmap/trim128KiB 정책을 두 이미지에 동일하게 명시했다. 이는 새 이미지의 기본값이며 환경변수로 덮어쓸 수 있다. 기존 allocator 기본값의 별도 비교도 JSON default_allocator_comparison과 archive attempt-2-default에 보존한다. 그 비교는 p99 중앙값 Registry373.41→227.55ms·NFS452.79→282.15ms, RSS peak53.65→53.49MB, 부하 후 idle48.02→53.49MB였다. 이 idle 증가를 숨기지 않고 반환 정책을 별도로 검증했다.

고정 소스 workspace 테스트 493개와 all-target Clippy `-D warnings`가 통과했다. 최종 부하 16,000건은 실패·자동 재시도 없이 완료해야 결과 생성이 성공하도록 검증했다. 모든 NFS 1 MiB 셀은 WRITE 16,000 RPC·재전송 0·COMMIT 0을 확인했다. 1 MiB가 64 KiB WRITE 16개로 나뉘는 조건과 RPC별 FILE_SYNC 의미를 유지했다.

각 phase에서 정상 unmount→drain→exit0→동일 Pool 재시작→데이터 검증→최종 drain/exit0을 수행했다. 수정 전 phase의 재시작에는 수정 후 이미지를 사용해 저장 형식 호환성도 확인했다. 128 MiB NFS 파일의 전체 페이지 검증과 SHA256 일치, Registry 1 MiB 본문, S3 기존 객체를 확인했다. 물리 전원 차단 시험과 동일한 증거로 간주하지 않는다.

## 환경과 재현 범위

동일 4 vCPU·6 GiB·200 GiB Colima VM, 새 128 GiB Pool, 256 MiB 컨테이너·pids64, native 예산 32 MiB·cache 2 MiB, storage worker2·active4·blocking4, stream64KiB×2를 유지했다. NFSv4.0 TCP nconnect1/rsize65536/wsize65536이며 corpus128MiB·seed20261115·각 셀1000건이 같다. 전후 각각 동일 allocator 정책으로 VM을 재시작하고 free extents를 trim했다. 빌드·장애 테스트·CPU profiler는 최종 측정에서 분리했다.

Heartbeat는 호스트·VM 각 로컬 파일에 기록하고 client/observer 시계 offset을 보존했다. 블록 계수는 observer 경계 샘플과 시계 변동에 따른 근삿값이다. closed-loop 부하에는 coordinated omission이 있을 수 있으며, 공유 macOS·가상 디스크의 순차 A/B이다. 대규모 동시 사용자·open-loop 과부하 SLO·실제 NVMe·장기 p99 상한을 보증하지 않는다.

재현 절차는 archive의 `repro/reproduce.txt`, 실행기는 `repro/paired.py`와 `repro/run_phase.py`에 있다. 실제 JWT·개인키·비밀번호·STS credentials와 raw perf 바이너리는 보존하지 않는다. Compose label로 소유한 테스트 자원만 정리하고 최종 검증 이미지 하나를 유지했다.
