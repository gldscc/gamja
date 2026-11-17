# Registry upload p99 검증과 후보 거부 — 2026-11-17

Registry upload(POST202 + final PUT201) 한 transaction의 지연이다. 개별 HTTP PUT 응답만의 p99가 아니며 GET은 측정하지 않았다. **후보를 채택하지 않고 전체 제품 소스를 기준11a6로 복원했다.**

## 조건과 모집단

server4CPU/6GiB, 별도client4CPU/6GiB, app256MiB/proxy128MiB/native32MiB/cache2MiB, worker2/active4/conn16/frame64KiB×2를 유지했다. 같은 guest VZ에서 앱만 바꾸고 동일 seed의 새 복제본으로 B-A-A-B를 수행했다. source별 C4/16/32 각4096, 총24576개의 원본 all-attempt를 유지했다. 두 회차 p99를 평균하지 않았다.

body는 SHAKE256(seed, generation-size-concurrency-sequence label)로 매 요청 달라지는1MiB다. 각run6144회는6GiB 고유 upload다.128MiB corpus 설정은 GET/range용 preflight이며 PUT 작업집합 상한이 아니다. 사전 연결·입력 생성과 실제 성공 표본의 전체 SHA readback은 API timer 밖이다. TLS CA/SNI·mandatory server SHA reread·quota/repository locks·4durability barriers·retry없음을 유지했다.

## 고정 ABBA 결과

|C|성공 MiB/s 기준→거부후보|p50 ms|p95 ms|p99 ms|오류|
|---:|---|---|---|---|---|
|4|60.832 → 50.518|61.073 → 70.791|102.518 → 123.372|144.843 → 155.262|0 → 0|
|16|65.072 → 50.420|229.554 → 293.385|376.098 → 433.157|475.493 → 591.146|0 → 0|
|32|65.716 → 46.096|451.148 → 711.098|727.996 → 1051.757|915.367 → 1218.130|0 → 0|

후보는 guard 아래 upload state load3→1(별도 prebody검사 유지)로 줄였고36개 테스트/strict Clippy를 통과했다. 하지만 실제 처리량·tail 개선을 입증하지 못했다. 작은 read 수 제거는 성능 채택의 근거가 아니며5prod+1test+1doc 변경을 전부 복원했다.

## 메모리와 장치 비용

|run|메인 peak RSS MB|별도client peak MB|app+proxy current peak MB|virtual vdb IOPS|device write bytes|Root/flush 호출|
|---|---:|---:|---:|---:|---:|---|
|before-1|26.210|62.833|317.596|8900.20|13249818624|91810 / 367240|
|after-1|26.354|62.935|319.504|6638.61|13249458176|91810 / 367240|
|after-2|26.071|62.935|318.280|6483.25|13231243264|91811 / 367244|
|before-2|25.952|62.800|323.391|8413.78|13249806336|91811 / 367244|

JSON에는 run/cell별 idle RSS와 app/proxy anon/file/kernel/sock를 따로 보존했다. RSS와 cgroup·VM 범위는 중복되므로 합산하지 않는다. 장치 IOPS는 Linux virtual vdb이며 물리 NVMe IOPS가 아니다. commit 단계는 중첩되므로 더하지 않는다. 후보와 기준의 Root/flush 수·쓰기 바이트는 유사했지만 후보 payload flush와 I/O PSI가 증가했다. 작은 외부 reference·heartbeat만으로 그 원인을 host로 확정하지 않았다.

## 동일 inode 추가 진단

B2 완료 파일을 truncate/reflink/punch 없이 원래 seed의 논리 prefix로 복원했다. control512KiB·두Root·allocator와 전체prefix hash, inode/size를 확인했다. `native info`가 drain으로 generation을 증가시킨 setup 오류를 분리하고 원본seed.img로 다시 복원했다. 기준 실행 중397312B, 후보 중57344B가 추가 할당되어 **물리 배치 불변 보장은 성립하지 않았다.** guest FIEMAP도 host VZ/APFS 실제 물리 동일성을 증명하지 않는다.

별도 C32 N1024 기준→후보 p99434.824→532.239ms,82.198→78.228MiB/s였다. 두 조건의 Root15309/flush61236은 같았고 payload flush4.560→4.696s·I/O PSI1.904→1.984s였다. 이 진단은 원래 ABBA와 합산하거나 원래 회귀를 보정하지 않았다.

## 실패·복구·최종 상태

초기 missing helper/empty preflight/네트워크 경로/쓰기 CLI 검증 도구 오류는 setup 실패로 별도 보존했다. 요청 전 실패와 실제 upload 성공 후 routing guard가 실패한 시도를 구분했다. routing guard 실패 시도는 정상 drain했으며 최종 fresh v3 ACK 증명 및 원래 ABBA 성능 표본에 섞지 않았다. 각 정상run의 실제 성공12MiB 표본을 전체 SHA256 readback했다. 마지막에는 기준11a6 이미지에서 새로운1MiB upload ACK를 받고 정확한 전용HA/VZ PID guard SIGKILL로 guest를 중단했다. 새boot 뒤 ACK blob의 전체 SHA를 확인하고 normal drain/exit0/down을 완료했다. 물리 NVMe 전원 차단 qualification은 아니다.

최종제품image는 기존 `gamja:tail-after`11a6이며 Registry 전체41파일과 baseline 전체681파일이 그대로다. 새 PUT/GET 알고리즘·format·worker·memory·capacity 변경은 채택하지 않았다. 세부 소스/원자료/비밀정보검사/전체member SHA는 raw archive와manifest에, 실제자원정리는 cleanup JSON에 기록한다. 이 결과는 PUT p99 개선의 성공이 아니라 **개선 실패와 기준 복원**이다.
