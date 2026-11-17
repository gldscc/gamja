# 서버 전체 메모리 실제 부하 검증 — 2026-11-16

**약22MB는 Gamja 주 프로세스 RSS다. 커널 캐시·TCP·TLS 프록시·Docker·OS를 포함한 서버 전체가30MB라는 의미가 아니다.** 이 실행은 Linux 서버 VM 전체와 별도 Linux 클라이언트 VM을 독립 계측했다. 제품 코드 및 서버 한도는 변경하지 않았다.

측정 중 NFS는6,144회 모두 성공했지만 S3 동시32와 Registry 동시16·32는 오류가 발생했다. 전량 성공하는 부하성능으로 해석할 수 없다.

메모리 표시는 MiB(1,048,576bytes). 기존30MB 목표는 엄격히30,000,000bytes로 판정했다. 각 부하 행은목표1024회×2회, 두 회차의 순서는4→16→32 /32→16→4다.

## 부하 중 최대 관측값

아래는 각 동시성에서 NFS·S3 PUT/GET·Registry PUT/GET의 최대 관측값이다. 동시성은 닫힌 루프 클라이언트 worker 수이며 서버 활성처리 수와 다르다. 열끼리 다른 시점일 수 있으므로 더하지 않는다. 서비스 합계만 각 샘플에서 app+proxy current를 먼저 더한 뒤 최대를 구했다. 서버 VM은 test OIDC와 계측기·Docker·OS까지 포함한다.

|동시 요청|주 프로세스 RSS|앱+TLS 서비스 charge|서버 VM 전체(cache 포함)|가용량 기반 압박 추정|클라이언트 부하 프로세스 RSS|클라이언트 VM 전체|
|---:|---:|---:|---:|---:|---:|---:|
|4|27.45|319.20|1854.97|509.54|30.39|1142.94|
|16|27.05|328.10|1853.96|515.26|66.67|1114.67|
|32|26.79|331.53|1852.14|510.01|112.92|1137.12|

**부하 안정성:** S3 동시32에서 타임아웃, Registry 동시16·32에서429·502·TLS연결 오류가 발생했다. 낮은 메모리 사용량을 전량 성공 또는 안정적인 p99의 증거로 해석할 수 없다. S3 연결16/활성요청4 및 기존 Registry admission을 유지했다. 세부 성공률은 아래 표와 CSV에 포함했다.

## Idle60초 창

|구간|주 프로세스 RSS 중앙값/최대|TLS proxy RSS 중앙값/최대|app+proxy charge 중앙값|서버 VM 전체 중앙값/최대|가용량 기반 압박 추정 중앙값|Cached 중앙값|
|---|---:|---:|---:|---:|---:|---:|
|idle-before|17.91/17.93|44.45/44.45|216.13|1042.00/1044.92|406.60|737.42|
|idle-after-nfs|20.34/20.34|43.62/44.45|304.07|1282.98/1295.75|407.47|817.59|
|idle-after-tls|25.70/25.70|53.07/53.07|273.77|1796.05/1802.25|447.82|1178.96|

주 프로세스 idle30MB 목표: **통과**. 서버 VM 전체30MB 목표: **미달성**. Idle은 서비스를 시작·인증·데이터 검증한 뒤의 무요청60초이며 빈 프로세스 기준이 아니다.

## 프로토콜별 p99와 메모리

|프로토콜|작업|동시|시도/성공/오류|p99(ms)|회차별p99(ms)|주 RSS peak|proxy RSS peak|app+proxy charge peak|서버 VM peak|소켓 charge app/proxy peak|
|---|---|---:|---:|---:|---|---:|---:|---:|---:|---:|
|nfs|write_durable|4|2048/2048/0|71.62|52.83,80.22|20.71|44.45|306.49|1278.21|2.63/0.00|
|nfs|write_durable|16|2048/2048/0|188.31|185.65,189.66|20.68|44.45|306.53|1260.97|2.63/0.00|
|nfs|write_durable|32|2048/2048/0|435.67|436.93,421.86|20.62|44.45|306.65|1239.93|2.63/0.00|
|s3|put|4|2048/2048/0|89.70|73.91,98.50|27.45|66.21|319.09|1843.36|3.37/30.55|
|s3|put|16|2048/2048/0|346.05|362.23,283.37|27.05|68.25|326.68|1851.95|15.45/37.25|
|s3|put|32|2048/2016/32|30066.93|30089.69,30058.70|26.78|65.34|317.71|1850.81|15.46/29.50|
|s3|get|4|2048/2048/0|23.13|21.81,23.65|25.90|66.06|319.20|1838.05|0.54/31.22|
|s3|get|16|2048/2048/0|80.04|72.41,83.83|25.62|67.63|328.10|1843.27|0.96/41.50|
|s3|get|32|2048/2016/32|30007.39|30005.45,30017.88|25.50|65.52|326.38|1844.93|0.60/39.54|
|registry|put|4|2048/2048/0|185.05|160.54,199.38|27.22|65.37|318.94|1854.97|0.96/30.94|
|registry|put|16|2048/187/1861|539.79|552.07,529.30|26.84|66.56|326.22|1853.96|0.52/37.20|
|registry|put|32|2048/163/1885|550.07|547.15,553.11|26.79|68.00|331.49|1852.14|0.74/41.09|
|registry|get|4|2048/2048/0|20.60|20.13,21.48|25.87|54.07|277.09|1782.21|0.41/2.65|
|registry|get|16|2048/1605/443|147.68|110.97,162.81|25.53|66.59|325.24|1842.27|1.18/38.69|
|registry|get|32|2048/1280/768|148.66|152.37,131.32|25.54|68.00|331.53|1846.66|1.32/45.77|

## 계측 방법과 범위

- 서버: Colima VZ Linux4CPU/6GiB/200GiB, 고정 이미지`sha256:b831601e8dd468d1de395762fa210610029053ecce53a3ade1a80ed20c23191f`. 앱256MiB/PIDs64, proxy128MiB/PIDs128, 테스트OIDC48MiB/PIDs16; native32MiB/cache2MiB 및 요청·대기열·배치 한도 유지.
- 클라이언트: 임시 VZ Linux VM4CPU/6GiB/20GiB. 불필요한 Docker/containerd는 중지했다. 서버192.168.5.3와 클라이언트192.168.5.4 사이에서 직접 통신했다. 클라이언트 사용자 공간·NFS page cache·RPC/TCP kernel은 서버 guest kernel에 섞이지 않는다.
- NFS1MiB pwrite+fsync,128MiB corpus, seed20261115, O_DIRECT client, nconnect1, rsize/wsize65536, NFSv4.0 hard TCP, lookupcache none/actimeo0, strided work. O_DIRECT는 클라이언트이며 서버 volume backend는 buffered positional I/O다.
- S3/Registry는 검증된 CA와 localhost SNI/Host를 유지하면서 DNS 해석만 고정 사설서버로 라우팅했다. 1MiB PUT/GET,128MiB corpus,64객체 hotset, unique write input, 같은 seed. 각 프로토콜을 개별 실행해 proxy가 실제 업로드·다운로드를 처리하도록 했다. NFS에 TLS를 추가한 측정은 아니다.
- 메모리 peak는 해당 harness 실행 전체(인증·HEAD preflight·hotset 준비·검증 포함)에서 관측했다. JSON에는 순수 timed API 창의 메모리도 별도 보존했다. p99는 모든 시도의 API 시간에 대한 pooled nearest-rank이며 payload 생성·검증은 타이머 밖, wall throughput에는 포함한다. Registry PUT1회는OCI POST+finalPUT의 전체 업로드다.
- 10Hz Linux /proc+cgroup v2. PID/start ticks/comm, cgroup identity/membership, bootID, 각 read bracket을 검증했다. memory.current를 직접 측정했으며 RSS·filecache·kernel·sock 하위 통계를 합산하지 않았다. memory.peak/VmHWM은 lifetime이고 개별 peak를 더하지 않았다. 관측 peak는 순간 상한 보장이 아니다.
- 서버 VM 전체=`MemTotal-MemFree`; reclaimable cache 포함. `MemTotal-MemAvailable`는 커널 available 추정치에 따른 압박 근사다. 정확한 nonreclaimable 크기나 최소 요구RAM으로 해석하지 않는다. Cached/dirty/writeback/slab/page tables/kernel stack 및 /proc/net/sockstat의 TCP mem/pages, 각 service network namespace 보기와 memory.stat.sock을 raw에 남겼다. sock은 TCP 전용 총량으로 단정하지 않으며 같은 namespace와 global 보기를 더하지 않았다.
- OIDC fixture는 시험용이며 production IdP 전체가 아니다. Docker/containerd PID RSS는 독립 진단으로 보존하고 VM전체에 다시 더하지 않는다. setup helper가 생성한 filecache가 서비스를 읽는 cgroup으로 자동 이동하지 않을 수 있어 cgroup 합과 VM전체를 함께 보인다. seed·복제용 비활성 시험 pool의 준비 캐시와 계측기 로그 캐시도 VM 전체에 포함되어 있으며 이를 사후 추정으로 빼지 않았다. 이 수치는 최소 운영 요구 RAM이 아니다.

Linux 정의: [proc/MemAvailable](https://docs.kernel.org/filesystems/proc.html), [cgroup v2 memory/ownership](https://docs.kernel.org/admin-guide/cgroup-v2.html#memory).

## 계측 품질과 호스트 범위

- server: 7350표본, 734.80초, 10.000Hz, observer CPU한코어 3.39%, gzip로그 21.33MiB, identity오류0, 누락0.
- client: 7357표본, 735.51초, 10.000Hz, observer CPU한코어 1.00%, gzip로그 4.34MiB, identity오류0, 누락0.
- Mac server VZ host-agent만의 RSS(guest-memory XPC 제외): 26.27–93.80MiB. 이는 VM전체 physical footprint가 아니다. 별도 XPC VM프로세스는 부하 후 snapshot만 lsof의 VM disk 경로로 귀속했다. guest사용량과 어떤 값도 더하지 않는다.
- Mac client VZ host-agent만의 RSS(guest-memory XPC 제외): 28.41–71.20MiB. 이는 VM전체 physical footprint가 아니다. 별도 XPC VM프로세스는 부하 후 snapshot만 lsof의 VM disk 경로로 귀속했다. guest사용량과 어떤 값도 더하지 않는다.
- 두 VM은 같은 Mac에 있어 물리CPU·디스크·RAM을 공유한다. host vm_stat/swapusage/thermal 시작·종료와 VZ RSS를 별도 보존했다. Mac kernel filecache·압축 메모리의 서비스별 완전한 귀속은 이 실험으로 구하지 않았다. 호스트 swap은 이미5,728.75MiB였고 종료 시5,720.75MiB였으며 guest swap0과 별개다. 서버 전체 수치는 Linux guest 경계다.
- 이전 loopback 배치와 네트워크 경로·클라이언트 배치가 달라 이전 p99와 직접 속도 개선 비교를 하지 않는다. 같은 실행 내 C4/16/32의 조건을 맞췄다. 이 부하·짧은 두 회차는 대규모 고유데이터/장기간/open-loop/물리Linux 배포의 상한을 증명하지 않는다.
- 준비 단계2회는 부하 I/O 전에 wrapper import/loopback 보호 조건에서 중단됐다. 해당 원본과 제외 사유를 archive에 보존하고, 별도 VM의 정확한 주소 allowlist와 script parent import 경로를 적용한 뒤 동일 seed 복제본으로 본 실행을 다시 시작했다. TLS preload의 부모 보고서 디렉터리 준비 오류도 부하 전에 수정했으며, 이 준비가 섞인 idle-before-TLS 창은 idle 통계에서 제외했다.

## 기능과 내구성·정리

- 본 부하30개 cell의 시도·성공·오류를 분리했다. 429/502/TLS 실패도 p99 모집단에서 제외하지 않았다. 오류 없는 처리 성능이나 전량 성공을 주장하지 않는다. 최초 TLS 과부하 발견 회차도 원본 measurement에 보존하고, 공통 seed에서 복제한 별도 TLS pool로 전체 C4/16/32 두 회차를 끝까지 실행했다. NFS 각 cell은 기록된 최신 generation의 데이터를 readback하고, 부하 후128MiB 전체를 검증했다.
- 정상 drain(exit0) 후 동일 pool 재오픈: NFS128MiB 전체 SHA256일치, S3 제출된 payload와64슬롯64MiB 전체내용을 대조하고, quiescence 후 snapshot이 추가 drain/reopen에서도 유지되는지 확인했다. 충돌 없는 새1MiB 키의200응답·읽기·재시작보존도 확인했다. 7개 슬롯에서 마지막 성공 PUT의 기대값 대신 과거 timeout PUT payload가 관측된 증거를 남겼다. 서버 commit 시각·VersionID를 수집하지 않아 지연 완료와 기타 쓰기 순서 문제의 인과를 완전히 분리하지 못했다. 같은 키에 충돌한 원래 PUT들의 최신 성공값 보존은 검증 완료로 판정하지 않았다. 이를 충돌 없는 새 키와 quiescent snapshot의 재시작 보존 검증과 구분한다. Registry 각generation·C4/16/32의 성공 응답에서 선택한 최초/최종 blob 내용을 다시 검증했다. 신규 전원차단 시험은 수행하지 않았다.
- 자원 정리 증거는 별도`2026-11-16-servermem-cleanup.json`에 보존한다. 시험용 컨테이너·네트워크·볼륨·mount·임시 clientVM·인증키를 제거하고 서버VM은중지하며 기존 이미지와 다른 profile은 보존한다.

상세 JSON·CSV, secret scan+SHA256 readback을 통과한 raw archive·manifest를 같은 디렉터리에 보존한다.

부하 전체 시도 30720회, 오류 5021회. 서버 guest swap in/out delta {'pswpin': 0, 'pswpout': 0}; cgroup OOM-kill peak {'gamja': 0, 'proxy': 0, 'oidc-fixture': 0}.
S3 요청 30초 타임아웃은 abort/미저장을 보증하지 않았다. 7슬롯은 과거 timeout PUT payload와 일치했다. quiescence 이후64슬롯 snapshot과 충돌 없는 새1MiB 키가 추가 drain/reopen에서 유지됨을 확인했다. 고부하에서의 요청 완료·취소·TCP/admission 경로는 별도 개선 대상이며 이번 측정에서는 제품 코드를 수정하지 않았다.

정리 완료: 시험 컨테이너·볼륨·네트워크·NFS mount·부하/계측 프로세스 잔여0. 임시 client VM과 인증자료 삭제, 기존 server VM 중지. `channel-events` Running/`owlet` Stopped 및 기존 이미지와 기본 Docker context를 보존했다.
