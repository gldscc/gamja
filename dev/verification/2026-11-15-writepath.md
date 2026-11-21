# Registry·NFS 쓰기 경로 개선과 실제 부하 재검증

기존 한도를 유지하고 불필요한 커밋·조회·복사·잠금 범위를 줄였다. **64 KiB·동시 4 쓰기 3회 반복에서 두 프로토콜 모두 처리량과 p99가 개선됐다.** 다만 모든 크기·단일 구간의 회귀가 사라진 것은 아니며, 기본 idle 30 MB 목표도 아직 미달이다.

[전체 JSON](2026-11-15-writepath.json), [전후 42조건 CSV](2026-11-15-writepath.csv), [재현 소스·정제 원본](2026-11-15-writepath-raw.tar.gz), [원본 SHA256](2026-11-15-writepath-raw-manifest.json)에 기록을 보존한다. 최종 비교에서 제외한 첫 후보의 부하 원본도 archive의 `after-first/`에 남겼다.

## 병목과 변경

- Registry의 protocol 객체는 기존 단일 root SmallObjects 경로를 우회하고 있었다. `system_metadata` 기반 저장소를 그 경로로 감싸되 기존 scope/dataset 격리와 큰 객체의 streaming fallback, publication ledger 위임을 유지했다. 64 KiB 경계와 메모리 한도를 올리지 않았다.
- Upload part 게시와 finalizing 전환을 같은 CAS에 넣고, 마지막 cleanup의 quota/cursor 변경과 GC marker 삭제를 같은 CAS에 넣었다. 마지막 GC 키는 필요할 때만 만들며 mutation 배열은 스택에 둔다. 빈 업로드와 기존 버전 marker 정리도 유지했다.
- 최종 실제 복사의 SHA256 검증은 유지하고, 생산 코드에서 소비하지 않던 ingress SHA256 계산을 제거했다. EOF/error/잘못된 digest는 최종 namespace 공개 전에 실패한다.
- 최종 게시와 terminal 상태 커밋까지는 repo 잠금을 유지한다. 그 후에는 업로드 고유 private part의 삭제·quota 정리까지 repo 잠금을 잡지 않는다. Cleanup 실패 시 durable GC marker가 남아 재개된다.
- 작은 inline protocol 상태는 불변 committed Snapshot에서 바로 읽는다. 큰 body 참조는 serialization 잠금 획득 후 row를 다시 읽어 기존 retire/cleanup 보호와 크기·해시 검증을 유지한다.
- NFS native WRITE는 이미 payload·extent·inode를 한 root에 커밋하고 있었다. 추가 durable barrier를 제거하지 않았다. Marker 없는 truncate 완료 처리의 writer 진입을 읽기 사전 검사로 피하고, 실제 marker 처리의 writer 재검사는 유지했다.
- 전체 블록은 입력 slice를 빌려 64 KiB 초기화·복사를 없앴다. Partial 블록만 이전 데이터를 읽어 병합하며 최대 두 edge 블록만 별도로 예약한다. Receipt의 hash/length/dataset/operation ID 검증은 유지한다.
- Native transaction의 committed get/scan/reverse가 기존 고정 2 MiB 페이지 캐시를 재사용한다. Overlay가 우선하고 pending payload는 캐시에 넣지 않는다. Cache hit에서도 Snapshot bounds·세대 검증을 수행한다. 새 큰 cache는 만들지 않았다.

NFS replay/state 전역 잠금과 단일 TCP 연결의 순차 RPC 처리 경계는 변경하지 않았다. 잠금을 단순 해제해 중복 WRITE·CLOSE·lease·unlink·freeze 보장을 약화시키지 않았다.

## 실제 커밋·syscall 계수

실제 Linux main PID에 별도 `strace -f -c`를 붙였다. 표의 수치는 성공한 64 KiB 작업 **10건의 합계**다. 이 진단의 지연시간은 성능 결과에서 제외했다. Registry 입력은 고유 SHAKE 데이터이고 NFS는 값이 서로 다른 반복 바이트 블록이므로, syscall 증거를 아래 고엔트로피 성능 행렬의 개선율로 직접 환산하지 않는다. 정확한 syscall 표는 JSON `profiles[].counts`에 있다.

| 경로 | root commit 전→후 | fsync 전→후 | 의미 |
| --- | ---: | ---: | --- |
| Registry upload | 240→80 | 960→320 | 요청당 root 24→8, fsync 96→32 |
| NFS durable WRITE | 10→10 | 40→40 | 요청당 root 1, fsync 4 유지 |

첫 후보 진단에서 Registry pread는 3,662→908회, NFS는 440→199회로 줄었다. 최종 후보의 원본 계수도 JSON에 별도 보존한다. Root publish의 data/root/two-witness 장벽과 성공 ACK 순서는 변경하지 않았다.

## 같은 양의 작업으로 전후 비교

앞선 시간 기반 비교에서는 빠른 이미지가 더 많은 쓰기 이력을 남겼다. 이번에는 각 셀을 **정확히 1,000건**으로 맞췄다. Registry는 reserved claim 수, NFS는 max-attempts를 함께 제한했다. S3 control도 같은 수를 사용했다. 각 조건에서 초기 corpus와 seed·offset/generation 규칙은 같다. 동시 worker 스케줄에 따라 NFS generation의 offset 배정은 달라질 수 있으므로, 최종 파일 내용이 빌드 간 완전히 같다고 주장하지 않는다. 각 빌드의 재시작 전후 파일 해시는 완전히 같아야 한다.

전후 각각 새 128 GiB Pool, 동일 4 CPU/6 GiB VM·200 GiB sparse disk·256 MiB main 컨테이너를 사용했다. Native requested budget 32 MiB, shared cache 2 MiB, stream 64 KiB×2, Registry worker 2, S3/Registry active 4, 최대 blocking worker 4를 유지했다. 기본 GNU libc를 사용했으며 GLIBC_TUNABLES로 수치를 맞추지 않았다.

Registry 4/64 KiB 동시 1/4와 1 MiB 동시4, NFS 4/64 KiB 동시 1/4/16와 1 MiB 동시4, NFS 읽기와 S3 PUT/GET control을 실행했다. 64 KiB·동시4 쓰기는 별도로 3회 반복했다. API IOPS는 성공한 논리 작업/초이고 Registry는 POST+final PUT 전체를 한 upload로 센다. HTTP는 CA 검증 HTTPS/1.1, SigV4/STS 또는 OIDC JWT Basic이다. NFS는 kernel v4.0 AUTH_SYS UID501, nconnect1, client O_DIRECT, rsize/wsize64 KiB다.

## 64 KiB·동시 4 반복 3회

각 반복은 1,000건이고 오류는 0이다. 중앙값은 개별 반복 지표의 중앙값이며, 합친 p99는 raw latency 3,000개를 다시 정렬해 구했다.

| 지표 | Registry 전→후 | NFS durable WRITE 전→후 |
| --- | ---: | ---: |
| API IOPS 중앙값 | 26.5→38.0 | 163.3→198.4 |
| 개별 p99 중앙값 | 381.93→212.47 ms | 45.48→30.52 ms |
| 3,000건 합친 p99 | 398.12→213.27 ms | 50.77→34.30 ms |
| 관측 최대 지연 | 555.30→292.20 ms | 144.89→57.23 ms |
| 반복별 p99 범위 | 371.27–449.90→182.26–218.55 ms | 43.29–61.09→29.14–37.87 ms |

Registry p99 중앙값은 약44%, NFS는 약33% 감소했다. API IOPS 중앙값은 각각 약43%, 약21% 증가했다. 단일 VM에서의 세 반복이며 장기 p99/SLO 보장은 아니다.

## 남아 있는 회귀와 tail 분석

개선된 반복만으로 모든 조건이 빨라졌다고 판단하지 않는다. 대표적으로 단일 NFS 64 KiB·동시4 구간은 p99 16.64→86.17 ms, Registry 1 MiB·동시4는 368.05→827.94 ms, NFS 1 MiB·동시4는 480.20→753.82 ms로 악화됐다. Registry 4 KiB·동시1도 38.61→136.26 ms였다. 전체 행을 CSV에 남겼다.

중간 후보의 느린 NFS 반복을 client raw row·mountstats·observer로 대조했다. 1 MiB API는 64 KiB WRITE RPC 16개로 처리됐고 COMMIT RPC/재전송/major timeout/CPU quota throttle은0이었다. 큰 tail은 client fsync가 아니라 pwrite/WRITE RPC 구간이었다. 느린 반복에서 guest flush 평균 지연과 weighted I/O time이 증가하고 server CPU 사용 비율이 낮아져 VM/backend I/O stall과의 상관이 있었다. 집계 상관으로 개별 fsync의 원인을 확정하지 않는다. 상세는 raw archive의 `repro/nfs-tail-analysis.md`에 보존했다.

Root/IO 감소는 입증됐지만 C4 tail이 일관되지 않아 첫 후보에 짧은 상태 조회의 HOL 제거와 terminal 이후 cleanup 잠금 범위 축소를 추가하고 최종 이미지를 다시 측정했다. 첫 후보의 데이터를 삭제하거나 최종 수치와 합치지 않았다.

Block IOPS는 main cgroup의 guest vdb read/write 요청 수이며, host NVMe/NAND 성능 수치가 아니다. 약50 ms 간격의 관측을 host–VM clock echo 보정 후 API 시간 구간에 합쳤다. 짧은 셀의 샘플 경계 오차, background writeback·healthcheck와 client 준비·검증 비용을 함께 고려해야 한다. Client syscall/검증/CPU와 backend block I/O를 API IOPS로 대체하지 않았다.

## 메모리·기능·내구성

기본 allocator에서 부하 중 관측 최대 RSS는 **56.16→54.07 MB**, 60초 post-load idle의 최댓값은 **56.16→53.96 MB**였다. Native/cache/buffer/worker 한도는 같고 OOM kill은0이다. 메모리 효율은 유지됐지만 **기본 idle 30 MB 목표는 여전히 미달**이다.

정확한 최종 frozen 소스로 전체 Rust 테스트 **452개**, 변경 component183개와 NFS/S3 protocol61개 검사, whole-workspace/all-target Clippy(`-D warnings`)가 통과했다. 이 숫자는 중복 실행을 합친 테스트 개수가 아니다. 기록한 성능 이미지에는 동시에 진행되던 다른 기능 변경을 섞지 않았다.

검사는 EOF·digest·owner/scope·quota·offset·resume·완료 재시도·OutcomeUnknown, cleanup 실패 후 GC 재개, same-repo manifest/blob DELETE 경합, concurrent inline state의 완전한 값, large pointer retire와 재조회, old snapshot bounds와 GC 세대·abort 주소 재사용을 포함한다. FS full/partial/disjoint 쓰기·truncate·reextend와 receipt mismatch 검증도 유지했다.

모든 최종 42조건은 각각1,000건을 완료했고 내용/설정/close/cleanup 오류는0이었다. 각 이미지에서 정상 unmount·drain·exit0 후 같은 volume을 다시 열었다. NFS 128 MiB 전체 파일의 page 내용과 SHA256가 재시작 전후 일치했고, Registry의 이미 ACK한 64 KiB blob과 S3 객체·gzip·지속 credentials도 재검증했다. VM 재시작/프로세스 종료 검증을 물리 전원 장애 보장으로 해석하지 않는다.

테스트 startup에서는 동시 수정 중인 deployment 설정 키와 OIDC fixture 준비 시점 문제가 있었다. 측정 전 환경값을 고정했고, 재시작 후 IdP가 준비된 뒤 검증을 완료했다. 이 준비 단계의 실패를 성능 시도에 섞거나 제품 데이터 손상으로 분류하지 않았다.

## 자원 정리

정제 원본·소스·각 파일 SHA256 readback과 비밀값 검사를 마친 뒤, 테스트 컨테이너·네트워크·volume·NFS mount·JWT/STS/개인키/비밀번호·소스/target scratch·VM 보고서를 제거한다. 최종 상태와 보존 이미지·VM 중지 상태는 [JSON](2026-11-15-writepath.json)의 cleanup에 기록한다. 다른 프로젝트와 기본 Docker context는 변경하지 않는다.

최종 정리 완료: 테스트 컨테이너·volume·network·NFS mount·observer/strace/client 프로세스는0개다. Private runtime의 JWT/STS/비밀번호/개인키·소스복제·격리Cargo target과 VM 보고서·trace를 삭제했다. 이전/중간 이미지와 명시적 build cache4개를 지우고 검증 이미지 `gamja:writepath-after`만 유지했다. 미사용 VM extents에 trim을 수행하고 전용 gamja VM을 중지했다. 기본 Docker context와 다른 VM은 유지했다. [정리 기록](2026-11-15-writepath-cleanup.json)에 최종 상태를 보존했다.
