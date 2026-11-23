# Gamja Linux Block 경로

`apps/block-csi/src/kernel_map.rs`는 컨트롤러가 게시한 `PublishGrant`를
커널용 맵으로 인코딩한다. 볼륨 레이아웃, writer generation, shard epoch의
권위는 컨트롤러와 owner에 있다. `map.c`에서 맵을 검증하고 stripe shift와
lane shift를 계산한다. 요청을 나눌 때는 맵 한 개를 고정하고 논리 오프셋을
shift와 mask로 먼저 lane에 매핑한 뒤 해당 lane의 owner와 로컬 바이트 오프셋을
얻는다. lane 배열의 순서는 배치 결과에 포함되며 shard ID 순서와 독립적이다.

| 영역 | 길이 | 순서 |
| --- | ---: | --- |
| 헤더 | 88 B | 매직 8 B, 버전 2 B, 예약 2 B, lane 수 2 B, 예약 2 B, 맵 epoch 8 B, attachment generation 8 B, 볼륨 바이트 8 B, stripe 바이트 8 B, 볼륨 ID 16 B, writer ID 16 B, 최대 전송 4 B, 예약 4 B |
| lane | 56 B | shard ID 4 B, 포트 2 B, IP family 1 B, 예약 1 B, owner epoch 8 B, IP 16 B, Pool ID 16 B, IPv6 scope 4 B, IPv6 flowinfo 4 B |

정수는 little-endian이며 IP는 네트워크 순서의 옥텟이다. IPv4는 앞의 4 B를
사용한다. 버전 1은 2–64개의 2의 거듭제곱 lane 수를 지원한다. 예약 필드는
0이며 맵 epoch는 현재 발행 규칙과 같은 lane epoch 합이다. `map_slot.c`는
RCU로 맵을 게시하고 진행 중인 요청이 잡은 맵 참조를 보존한다. 후속 맵에서도
레이아웃과 writer가 같아야 한다. 개별 lane의 epoch 역행과 epoch가 같은
endpoint 변경은 거부한다. 큐를 멈춘 뒤 재연결하려면 더 높은 attachment
generation이 필요하다.

후속 맵을 게시하려면 호출자가 해당 범위의 큐를 정지해 진행 중인 I/O를
정리하고, 이전 owner의 영속 writer 차단을 별도로 확인해야 한다.
전체 맵 재연결은 볼륨 큐를 정지하고, 단일 샤드 이전은 이동 lane을 정지한다.
볼륨 전체 정지는 Linux 큐를 동결한 뒤 드라이버가 넘겨받은 BIO의 완료를
별도로 기다린다.

`device.c`는 BIO 제출 단계에서 owner lane을 계산한다. 워커 전체에서 대기와
실행을 합해 최대 32개 BIO를 승인하며 마지막 크레딧은 즉시 실행할 수 있는
요청에만 준다. 단일 lane 요청은 비어 있는 owner 채널을 얻은 뒤에만 실행 슬롯을
차지한다. 각 디스크는 최대 128 KiB의 기존 I/O 버퍼를 공유하고, Linux 큐
한도를 넘는 BIO는 블록 계층의 분할 도우미를 사용한다. 서로 다른 lane의 64 KiB 이하 요청 두 개는
버퍼를 반씩 사용해 병렬로 진행한다. 더 큰 요청은 전체 버퍼를 사용한다.
같은 lane을 사용하는 요청은 제출 순서를 유지한다. 전체 FLUSH는 앞선
요청을 정리한 뒤 모든 활성 lane에서 완료되어야 한다. WRITE 본문 송신을
시도한 뒤 결과를 확인하지 못하거나 owner가 `OutcomeUnknown`을 반환하면,
현재 볼륨 grant의 해당 lane을 차단한다. 차단된 lane은 후속 I/O와 FLUSH를
실패시키며 다른 lane의 독립 요청은 진행한다. 같은 커널 장치를 재연결할
때는 더 높은 attachment generation의 grant가 owner FLUSH 검증을 통과한
뒤 상태를 초기화한다.
같은 네트워크 네임스페이스와 인증 범위에서 같은 owner를 사용하는 PVC는
`peer.c`가 보존하는 kTLS 채널을 공유한다. 관리 헬퍼는 실제 로드한 인증서·신뢰
저장소·토큰 범위를 기준으로 peer를 찾아 lease FD를 얻는다. 같은 키에서 한 헬퍼만
새 소켓을 설치할 수 있다. TLS 인증과 핸드셰이크는 소켓 인계 전에 완료하며, 새
PVC는 자신의 grant로 owner FLUSH를 통과해야 한다. 기존 장치 복구는 같은 peer를
확인해 끊긴 소켓을 갱신한다. 장치의 맵과 WRITE 불확실성에는 손대지 않는다.

peer는 볼륨 하나에 채널 하나를 사용하고 둘 이상의 볼륨이 연결됐을 때만
채널을 최대 두 개까지 연다. 추가 연결을 거절당하면 살아 있는 채널을 유지한다.
볼륨 하나가 남으면 진행 중인 요청을 마친 채널에서 여분의 연결을 닫는다.
채널마다 한 HTTP 교환을 진행하며, 비어 있는 채널을 사용한다. 채널 대기도
I/O 마감 시간에 포함된다. 이미 활동이 있거나 교환 중인 채널의 유휴 `LIMIT`
요청은 건너뛴다. 일반 요청은 캐시한 peer 참조로 owner에 바로 보낸다. 연결 도구는 `TCP_NODELAY`를
설정해 WRITE의 남은 TLS 조각이 앞선 조각의 지연 ACK를 기다리지 않게 한다.
[Linux TLS handshake](https://docs.kernel.org/networking/tls-handshake.html) · [Linux blk-mq](https://docs.kernel.org/block/blk-mq.html)

워커의 writer 권한을 교체할 때는 볼륨 큐를 멈추고, 이전 writer를 영속
차단한 뒤 새 attachment generation과 owner 소켓을 함께 넘긴다.

같은 writer로 샤드를 이전할 때는 `hold-lane`으로 해당 lane을 정지한다.
정지 전에 접수한 해당 lane의 요청을 완료하고 이전 owner의 FLUSH를 확인한다.
정지 이후 접수한 요청은 큐에서 대기하다 실행 시점에 현재 맵을 사용한다.
정지 전에 접수된 전체 FLUSH는 기존 순서대로 실행하며, 새 전체 FLUSH나
이동 lane에 걸친 요청의 순서 제약도 보존한다.

이전 owner를 차단하고 새 owner에서 같은 writer를 활성화한 뒤
`rebind-lane`으로 정확히 한 lane의 epoch와 인증된 소켓을 넘긴다.
`resume-lane`이 해당 lane을 재개한다. 성공한 재연결은 다른 lane의
소켓과 attachment generation을 유지한다. 실패 시 해당 lane은 정지 상태로 남는다.

CSI Node는 `hold-lane-relocation`으로 이동 lane을 볼륨 기록에 기록하고,
이후 `resume-relocation`에 같은 writer generation의 후속 grant를 사용할
수 있다. 커널 맵이 먼저 교체되고 노드 기록이 이전 맵을 가리키는 경우,
노드가 정확한 후속 맵을 확인한 뒤 기록과 큐를 재개한다.

Kubernetes에서 소켓의 네트워크 경로는 CSI Pod보다 오래 유지되어야 한다.
시험에서는 CSI Node를 워커 네트워크에 두었다. Pod 네트워크에 연결한 소켓은
커널이 참조를 보존해도 Pod 삭제 때 owner에 도달할 수 없었다.

CSI는 기본적으로 커널 경로를 먼저 사용한다. 커널 제어 장치가 없거나
인증된 소켓에서 kTLS를 사용할 수 없으면 새 attachment에 ublk를 사용한다.
`node.kernelBackend=false`는 처음부터 ublk를 선택한다. 배포 이미지의
`gamja-kernel-attach`가 커널 연결을 설정한다. CSI Node 재시작 시 커널의 볼륨·writer·
generation·route와 저장된 장치 번호를 함께 확인해 같은 장치를 인수한다. 해제도
현재 커널 맵이 저장된 grant와 일치할 때만 수행한다.

실제 Kubernetes PVC에서 CSI Node 종료 후 같은 장치의 WRITE·FLUSH와 다른
워커로의 재연결을 검증했다. 볼륨 전체 큐를 정지하는 shard 이전에서는
열린 장치와 승인 데이터를 보존하고 이전 writer를 차단했다.
[커널 I/O 검증](../../dev/verification/2026-11-22-kernel-block-direct-io.json) ·
[PVC 이전 검증](../../dev/verification/2026-11-22-mounted-csi-relocation-and-lane-stall.json) ·
[lane 병렬 실행과 ublk fallback 검증](../../dev/verification/2026-11-22-kernel-block-shard-dispatch.json) ·
[이동 lane 정지와 CSI Node 재개 검증](../../dev/verification/2026-11-22-kernel-lane-relocation.json)

`tests::kernel_decoder_matches_published_placement_and_relocated_lane`은
Rust에서 발행한 맵으로 C 주소 계산기를 검사한다. 격리된 Linux 워커에서는
`dev/benchmarks/block-csi/kernel-map/check-linux.sh`로 커널 모듈의
map 교체와 기존 pin 보존을 검사할 수 있다. Linux arm64 6.8.0-117에서
테스트 모듈을 로드해 이를 검증하고 언로드했다. 같은 환경에서 모듈을
로드한 뒤 `sudo python3 dev/benchmarks/block-csi/write_outcome.py <attach-helper>`로
TLS 테스트 owner의 응답에 따른 WRITE·FLUSH 차단과 grant 교체를 검사할 수 있다.

## 요청 지연 진단

`gamja_block:gamja_block_request`는 요청 하나의 큐 대기, 워크큐 스케줄링,
실행, 완료 준비 시간을 기록한다. `gamja_block:gamja_block_owner_rpc`는
같은 요청 번호로 각 shard RPC의 순번, Pool ID, epoch, 채널 대기, 소요 시간과 owner가
보낸 `x-gamja-io-trace` 값을 기록한다. 여러 stripe를 지나는 요청과
여러 lane에 보내는 FLUSH에는 RPC 기록이 여러 개 붙을 수 있다.

두 이벤트는 기본 비활성이다. 활성화한 요청에서만 추적 번호를 발급하고,
owner RPC 이벤트가 활성일 때만 응답 ID를 파싱한다. ID가 없거나 중복 또는
오류가 있으면 응답 자체의 성공·실패는 기존과 같고 진단 ID는 0이다.

격리된 tracefs 인스턴스에서 두 이벤트를 켜고 요청 이벤트의
`snapshot:1 if elapsed_ns > 50000000` 트리거를 사용하면 50 ms를 넘긴 첫
요청의 직전 링을 보존할 수 있다. 캡처별로 Pool owner 로그를 분리하고
`dev/benchmarks/block-csi/request_timing.py`에 snapshot, `--owner <pool>=<log>`,
`--wall-offset-ns <min> <max>`를 넘겨 연결한다. 같은 캡처에서 커널 단조
시각과 owner 벽시계 사이의 오프셋 범위를 측정해야 한다. 수집기는 RPC
생존 구간 밖의 로그를 제외하고, 구간 안에서 중복되는 ID를 모호한 연결로
보고한다. owner가 재시작하기 전과 후의 로그는 프로세스별로 분리한다.
