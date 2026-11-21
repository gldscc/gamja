# Volume shard 저널과 COW 체크포인트 분리 검증

같은 Linux arm64 Colima VM에서 1 MiB 요청 512개를 실행했다. 대기 슬롯 16개와 실행 워커 두 개를 사용했다. 컨테이너는 4 vCPU·256MiB, Store는 기존 32MiB 메모리 예산이다. COW → 저널 → 저널 → COW와 저널 → COW → COW → 저널 두 순서를 실행했다. 두 경로에서 같은 payload와 체크섬 검증을 사용했다.

COW 제어군은 요청마다 데이터와 locator를 하나의 v4 트랜잭션으로 커밋한다. 저널은 두 shard에 데이터와 게시 증거를 안정화한 뒤 응답한다. shard별로 16건을 승인한 뒤 COW 체크포인트를 수행한다. 처리량의 경과 시간에는 이 작업도 들어간다. p99에는 워커 대기 시간이 포함된다. 이 수치는 Volume 내부 비교이며 Native S3와 MinIO의 HTTP 성능 비교는 별도다.

| 실행 | 경로 | MiB/s | p99 ms | Store 예산 peak MiB | 프로세스 peak MiB |
|---|---|---:|---:|---:|---:|
| a | cow | 129.40 | 231.44 | 5.17 | 5.00 |
| b | journal | 554.01 | 46.51 | 4.45 | 4.38 |
| c | journal | 520.00 | 46.65 | 4.45 | 4.25 |
| d | cow | 578.66 | 42.85 | 5.17 | 5.00 |
| e | journal | 581.98 | 39.90 | 4.45 | 4.38 |
| f | cow | 544.53 | 122.75 | 5.17 | 5.00 |
| g | cow | 510.08 | 80.11 | 5.17 | 4.88 |
| h | journal | 567.16 | 50.06 | 4.45 | 4.12 |

총 4,096개 payload의 본문을 재개방 뒤 대조했다. shard 테스트 9개와 관련 Rust 테스트 268개, strict Clippy를 통과했다. 장애 테스트는 게시 전 data sync, 단일 증거 페이지 손상, 승인 payload 누락, 저널 슬롯 재사용, COW 체크포인트 전후 장애, exact-key 조회와 tombstone, drain을 포함한다.

Native Pool의 namespace·Manifest·청크 중복 제거·물리 GC에는 새 shard 인덱스를 배선하지 않았다. 저널 슬롯은 체크포인트 후 재사용하지만 payload extent의 회수는 별도 소유권 검증이 필요하다. [구현 경계](../../crates/volume/src/journal/README.md)

[수치 JSON](2026-11-19-volume-shard-journal-probe.json) · [원자료 목록](2026-11-19-volume-shard-journal-probe-archive.json) · [정리 기록](2026-11-19-volume-shard-journal-probe-cleanup.json)
