# Shared Manifest 구현·성능·복구 검증 — 2026-11-17

Shared Manifest와 GC·복구 기능은 실제 검증했다. **처리량 개선은 입증하지 못했고 C32 p99가 악화됐다.** 기능 코드는 `feat/shared-manifest`에 보존하며 기준 `main`70b822a와 기존11a6 이미지를 유지한다.

## 구현과 고정 조건

공유 헤더를 m/o/s에 인접한 n 영역으로 이동해 COW 경로 비용을 줄이고, 동일 트랜잭션의 검증된 index/locator 조회를 최대16개·1536B stack cache로 재사용했다. 기존4KiB 작업 예산 안이며 새 heap/global cache가 아니다. 충돌·locator·body 검증과4개 내구성 장벽을 유지했다. 단일 잔존 alias는 canonical header의 논리104B가 추가되며, 여러 alias에서 manifest 목록 복제를 제거한다. B-tree·allocator 오버헤드는 별도다.

서버와 별도 클라이언트는 각각4CPU/6GiB, 앱256MiB·프록시128MiB·엔진32MiB·페이지캐시2MiB, storage worker2·active4·connection16·64KiB frame2개다. TLS CA/Host/SNI를 검증했고 자동 재시도·표본 제외·지연 보정은 없다.

API 지연은 **POST202 + final PUT201 한 upload transaction**이다. GET은 타이머 밖 검증이다. 매 요청1MiB SHAKE 본문이 다르며 각 실행6144건은6GiB 고유 본문이다.128MiB corpus 인자는 GET/range preflight용이며 PUT 작업집합 한도가 아니다. 두 순서 C[4,16,32]/[32,16,4], B-A-A-B 각각 새 seed 복제본, 같은 guest VZ를 유지했다.

## 최종 최적화 ABBA

source별·C별4096 원본 표본, 총24576 성공·오류0이다. 초기 G1의 별도24576건과 합산하지 않았다.

|C|MiB/s 기준→후보|p50 ms|p95 ms|p99 ms|
|---:|---:|---:|---:|---:|
|4|56.386 → 52.474|63.052 → 67.841|112.893 → 126.384|161.862 → 154.371|
|16|53.541 → 49.148|286.104 → 337.489|416.684 → 413.276|564.965 → 559.893|
|32|56.599 → 49.174|485.956 → 663.372|791.262 → 876.339|867.809 → 1108.506|

C4·C16 pooled p99의 소폭 감소와 별개로 처리량은 모두 감소했고 C32 tail은 악화됐다. 따라서 전체 성능 개선이나 p99 목표 달성을 주장하지 않는다. CPU·격리 진단 작업량의 감소를 macro 개선 증거로 대신하지 않았다.

## 초기 구현과 별도 controlled 진단

초기 G1도24576건·오류0이었다. C4/16/32 p99는143.443→165.346 /470.330→585.847 /842.407→1244.848ms로 회귀했다. 원자료·소스·이미지 식별자를 별도 보존했다. 이후 소규모 엔진 비교에서 키 배치와 반복 조회의 실제 비용을 확인하고 두 곳만 개선했다. same16-source first clone의 wrapper write bytes는 copy33,536 / b-shared35,328 / n-shared33,024였고 각각1 Root·4 sync였다. Cyclic repeat의 callback transaction operations는 copy33.94 / n-uncached42.69 / n-cached21.56이었다. cache1536B는 기존4096B 작업 예산 이내다. 이 수치는 callback 앞뒤의 공통 Metadata/Namespace 검사를 제외한 작업 횟수이며 host wall/CPU 시간이나 HTTP 성능 예측이 아니다.

같은 feature2 seed의 logical prefix/control512KiB를 같은 inode에 복원한 뒤 C32만 control→share→share→control 각1024건을 별도로 실행했다. 진단 바이너리는 `let share = false;` 한 줄만 다르며 제품 소스는 바꾸지 않았다.

|구간|MiB/s|p99 ms|CPU ms/upload|guest I/O PSI some s|
|---|---:|---:|---:|---:|
|diag-copy1|82.982|428.645|9.894|1.868|
|diag-share1|80.554|448.412|10.642|1.886|
|diag-share2|73.686|865.969|11.434|2.090|
|diag-copy2|29.921|3985.691|12.902|11.096|

같은 control 코드에서도 진폭이 커서 이 진단의 pooled 수치를 공유 알고리즘 개선의 인과 증거로 해석하지 않는다. inode와 logical seed 복원은 확인했지만 guest FIEMAP이 host VZ/APFS 물리 배치까지 고정했다는 뜻은 아니다. heartbeat나 외부 I/O reference만으로 원인을 host로 확정하지 않았다.

## 메모리와 I/O

idle30,000,000B 목표는 메인 프로세스 RSS 범위다. sampled peak와 OS lifetime VmHWM를 구분했다.

|실행|idle sampled RSS MB|load sampled RSS MB|kernel VmHWM MB|별도 client RSS MB|
|---|---:|---:|---:|---:|
|before-opt1|24.347|26.096|26.657|62.939|
|after-opt1|24.691|26.976|26.976|62.939|
|after-opt2|24.719|26.681|26.943|62.910|
|before-opt2|24.408|26.071|26.108|62.939|

|C|virtual vdb IOPS before/after|write amplification before/after|
|---:|---:|---:|
|4|7634.09 / 7017.09|2.0449 / 2.0580|
|16|7306.67 / 6591.91|2.0562 / 2.0650|
|32|7823.85 / 6647.75|2.0656 / 2.0669|

JSON은 app/proxy cgroup current·anon·file·kernel·sock와 client를 분리한다. RSS와 cgroup·VM은 겹치는 범위이며 peak끼리 더하지 않는다. 표본 간 짧은 RSS peak는 놓칠 수 있어 VmHWM도 보존했다. virtual vdb IOPS/write amplification 및 Root·flush·단계별 비용은 JSON decomposition에 있다. 이는 물리 NVMe IOPS가 아니며 중첩된 commit 단계 시간을 합산하지 않는다.

## 형식 이관·GC·강제 종료

v1 원본 seed의 extent SHA를 유지하며 새 feature2 이미지로 명시 변환했다. 최종 변환은41.791초,128GiB logical 전체 읽기이며 타이머 밖 비용이다. v1 reader의 feature2 거부와 새 reader의 feature1 거부를 확인했다. 검증용 별도 복제본에서 S3·Registry·NFS128MiB 전체 SHA가 일치했다.

controlled reset 뒤 원래 optA2 데이터 상태는 남아 있지 않다. 따라서 GC 증거는 별도로 생성한 fresh1MiB 실제 공유 alias와 마지막 controlled-copy2 상태에 한정한다. ACK·GET 후 원본 private part의 정상 cleanup 경로를 거쳐 drain하고 offline GC했다. marked_shared_manifests=1, retired_operations=17605, pruned_manifest_blocks=17690, pruned_locators=10903이었다. 원본 private-stage별 독립 counter는 없으므로 aggregate retirement를 그 원본 하나의 수치로 주장하지 않는다. GC 뒤 같은 공유 Blob·S3·NFS seed와 선택 ACK2MiB의 전체 SHA가 일치했다. GC sampled RSS10.785MB/70samples였다.

그다음 다른 fresh1MiB 본문 ACK를 받고, 전용 Lima HA/VZ PID 동일성·시작 시각·명령·프로젝트·이미지·타 VM 보호를 검증해 SIGKILL1회했다. owner drain 없이 guest 메모리를 잃은 뒤 새 Linux boot ID와 SHA `2dc2e32dd22b9040788a97b9c6d7e08901d9bb721cb2a3c9b9211f73f96327a7` 일치를 확인하고 정상 drain/exit0/down했다. 물리 NVMe 전원 차단 검증은 아니다.

## 실패·보존·정리

새 seed와 다른 STS키를 쓴 setup GET403은 auth만 갱신해 재검증했고 성능 표본에 섞지 않았다. controlled 첫 setup의 device 경로 오류는 요청 전 안전 거부로 보존했다. copy1은 실제1024 성공 후 단일cell verifier가12개를 요구한 후검증 assertion만 실패했다. 이미2개 GET 본문 SHA는 통과했으며 같은 상태를 재open해 동적 cell수×2 verifier로 확인했다. 측정은 다시 실행하거나 성공 자료를 덮지 않았다.

원본 all-attempt·소스 스냅샷·명시 이관·one-line control diff·실패 로그·GC·강제 종료 증거를 비밀정보 검사와 member SHA readback을 거쳐 보존한다. 실제 테스트 자원 정리는 별도 cleanup JSON에 기록한다. main70b822a·기준11a6·기존2a28/918·타 VM/default context/shared Cargo target은 보존 대상이다.
