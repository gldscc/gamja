# 기존 깊은 Pool의 drain·GC 실제 검증

[전체 JSON](2026-11-15-gcrewrite.json), [CSV](2026-11-15-gcrewrite.csv), [소스·재현·원본](2026-11-15-gcrewrite-raw.tar.gz), [member SHA256](2026-11-15-gcrewrite-raw-manifest.json), [archive 검증](2026-11-15-gcrewrite-archive.json), [정리 결과](2026-11-15-gcrewrite-cleanup.json).

## 비교 방법

현재 코드에서 트리 분할 부분만 과거 greedy 구현으로 복원한 이미지로 실제 S3·Registry·NFS 데이터를 저장했다. NFS128MiB corpus에1MiB/C4 고정1000건을 쓴 후 정상 unmount→drain→exit0으로 정지했다. 실제 root level8·91433행의 깊은 Pool을 만들었고, 파일의 sparse extent와 메타데이터 fingerprint가 같은 두 복사본을 확인했다.

한 복사본은 현재 코드로 재시작만 하는 sham/noGC, 다른 복사본은 기존 `native gc /etc/gamja/native.toml`의 기본값으로 전체 논리 GC·dense rewrite를 수행했다. GC 후의 Pool을 다시 복사해 조회 최적화 조건을 만들었다. 따라서 noGC→GC는 같은 이미지의 유지보수 효과, GC→optimized는 같은 GC snapshot의 코드 효과다. 세 파일을 동시에 서비스하지 않고 순서대로 실행했다.

## 실제 GC 결과

GC는 root level8→2, 메타데이터91433→60419행으로 재구성했다. Source와 두 초기 복사본의 메타데이터 digest 일치, GC/optimized 두 복사본의 digest 일치를 확인했다. 일반 갱신만 한 noGC 트리의 부하 후 깊이도 따로 기록한다.

기본 GC는 단순 rewrite 외에 도달성 prune과 최대 한 segment의 재배치를 한다. 아래 실제 통계에 이를 분리해 보존했다. Free segment는 엔진에서 재사용 가능한 공간이며, Pool 파일의 호스트 할당량이 같은 만큼 즉시 줄었다는 뜻은 아니다.

```text
Stats { source_generation: 19910, published_generation: 19911, input_rows: 91433, output_rows: 60419, marked_operations: 2180, marked_chunks: 4566, scratch_pages: 1530, pruned_manifest_blocks: 16141, pruned_locators: 9561, pruned_hash_entries: 21445, retired_operations: 16132, copied_chunks: 2, copied_bytes: 143658, physical: CollectionStats { free_segments: 56, retained_segments: 14, generation: 19914 } }
```

GC 관측 RSS peak 10.75MB, kernel VmHWM 10.75MB. 관측기는 CLI 시작 직후 붙었으므로 시작 전 수 ms의 샘플은 없으며 HWM과 cgroup 한도도 보존했다. Native32MiB/cache2MiB·컨테이너256MiB를 유지했고 scratch1530pages는 디스크 mark 공간이다.

## 1 MiB · 동시4 · 1000건씩3회

| 조건 | p99 중앙값 ms | pooled3000 p99 ms | 처리량 중앙값 회/초 | block 쓰기 증폭 | process 쓰기 증폭 |
| --- | ---: | ---: | ---: | ---: | ---: |
| plain | 953.81 | 951.37 | 21.93 | 4.173 | 4.173 |
| gc | 223.41 | 223.41 | 27.72 | 2.516 | 2.516 |
| optimized | 756.18 | 747.62 | 22.75 | 2.516 | 2.516 |

| 조건 | 반복별 p99 ms | root level 전→후 | idle RSS peak MB 전/후 | 측정 RSS peak MB |
| --- | --- | ---: | ---: | ---: |
| plain | 953.81, 910.99, 956.87 | 8→8 | 18.98/21.20 | 21.49 |
| gc | 223.41, 190.51, 242.51 | 2→3 | 18.19/19.92 | 20.56 |
| optimized | 759.86, 756.18, 241.76 | 2→3 | 18.16/19.77 | 20.59 |

모든1MiB 셀은 WRITE16000 RPC·재전송0·COMMIT0·API1000건 성공을 확인했다. 64KiB 대조군과 모든 실패·최대 지연·CPU·가상 block IOPS는 JSON/CSV에 보존한다. Block 계수는 가상 장치253:16으로, 실제 호스트 NVMe IOPS가 아니다.

## 추가 조회 최적화 실험: 미채택

전용 NFS dataset에서 대부분 비어 있는 STAGES 테이블의 음성 row 조회를 매 getattr마다 하고 있었다. 같은 read snapshot의 table count가0일 때만 row 조회를 생략한다. 비어 있지 않을 때의 stage 숨김과 count/get 오류 전파는 유지한다. Native/reference 가시성·동일 snapshot 회귀 테스트와 candidate 전체 검증은 통과했다. 그러나 반복 부하에서 일관된 p99 이득을 확인하지 못해 해당 두 파일을 원래 구현으로 되돌렸다. 배포/유지하는 이미지는 current이며, optimized는 실험 자료다. WAF 직접 절감 원인으로 주장하지 않는다.

한 TCP의 순차 RPC 처리와 mutating replay/state 보호는 유지했다. 중복 WRITE·lease·CLOSE·permission 보장을 깨뜨리는 잠금 해제나 worker/전송 한도 증가는 하지 않았다. 추가 최적화의 p99 효과는 GC만 적용한 조건과 비교해 판단해야 하며, 단일 수치 차이를 일반화하지 않는다.

## 입력·기능·내구성

각 조건은 같은 seed·worker당250건의 strided 배분이다. 세 조건의 sample/offset/generation SHA256과 최종128MiB NFS 파일 SHA256이 일치해야 보고서가 생성된다. GC 직후의 최초 전체 NFS hash와 inode/mode/uid/gid/nlink/size/mtime/ctime도 seed와 비교했다. Registry1MiB canonical body와 S3 객체를 각 재시작 전후에 검증했다. Native operation ID·worker 간 실행 순서·물리 COW 배치까지 완전히 동일하다는 뜻은 아니다.

실험 candidate의 전체 workspace496tests와 all-target Clippy-Dwarnings를 검증했다. 첫 병렬 통합 실행의 짧은408 timeout을 원본에 남겼고, 단독 재확인 및 test-threads2 전체 재실행이 통과했다. 제품의 요청 timeout·메모리·concurrency 한도는 변경하지 않았다. 기존 GC root publication/freebank/torn-write/재개방 회귀 검증도 포함한다. 이번 실제 CLI GC 실행은 정상 성공·재개방 시험이며 물리 전원 차단 시험과 같지 않다.

환경은4vCPU/6GiB/200GiB 전용 VM, native32MiB/cache2MiB, main256MiB/pids64, worker2/active4/blocking4,64KiB stream×2, NFSv4.0 nconnect1/rsize65536/wsize65536다. 기존 glibc arena2/mmap·trim128KiB를 모든 조건에 유지했다. 각 측정 전 동일 VM을 재시작하고 free extents를 trim했으며, 빌드·회귀 테스트·GC 작업은 주 부하에서 분리했다.

MB는1000000bytes, RSS는 page cache를 포함한 cgroup 사용량과 다르다. 공유 macOS·가상 디스크 closed-loop 부하이며 장기 open-loop SLO·실제 NVMe 상한을 보증하지 않는다. 기존 깊은 Pool에는 자동 shrink를 약속하지 않으며 maintenance 전 drain/단일 owner/공간 여유가 필요하다.

재현 소스·초기/최종 tree fingerprint·GC 세부 통계·모든 요청·관측·hash를 archive에 보존한다. 테스트 자원·임시 자격증명·복사 Pool·관측·빌드 캐시를 정리하고 검증 이미지 하나를 유지했다.

## 호스트 정체와 idle-sleep 방지 재측정

첫 optimized 구간에는 호스트와 VM의 독립 로컬 heartbeat 모두 같은4~5초 공백이 있었다. 동일 시간대 관측기 gap과 일치해 앱 내부 지연만으로 설명할 수 없었다. 원본 요청을 제외하지 않았다. idle-sleep 방지 assertion이 없었던 것을 확인한 뒤, 같은 원본에서 GC를 다시 수행하고 `caffeinate -i`가 실험 프로세스 동안만 유지되도록 GC/optimized를 재측정했다. 이것이 모든 정체의 단일 원인이라는 증거로 일반화하지 않는다. 서비스 한도는 그대로다.

| 재측정 조건 | p99 중앙값 ms | pooled p99 ms | IOPS 중앙값 | block 쓰기 증폭 | idle RSS MB | host heartbeat max gap ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| gc | 151.12 | 151.12 | 42.99 | 2.516 | 20.10 | 2746.85 |
| optimized | 219.72 | 246.90 | 36.03 | 2.516 | 19.71 | 99.85 |

추가 조회 최적화의 p99 이득은 반복 검증되지 않아 원래 두 파일로 복구했다. 채택한 결과는 기존 현재 이미지의 실제 drain/GC 정리 효과이며, 추가 optimized 이미지는 유지하지 않는다. 모든 불리한 행과 원본·재측정 자료는 보존한다.
