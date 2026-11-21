# Files 저널의 주소와 영속 바인딩

Volume에 Files용 segmented shard 슬롯 5를 추가했다. 가상 장치 주소는 기존 24바이트 Address 형식을 사용한다. 상위 장치 번호를 저널 주소로 예약하고, 물리 멤버 헤더와 루트 및 새 멤버 할당에서 충돌을 거부한다. 지원하지 않는 segmented shard 번호는 파일을 만들기 전에 거부한다. 기존 S3·Block 슬롯 0~4의 주소는 그대로다.

`gamja native provision-file-journal <config.toml> <existing-dataset>`는 중지된 Pool을 배타적으로 열고 기존 Files 데이터셋을 확인한다. Pool의 typed 등록과 export ID는 읽기 전용으로 확인해, 저널 바인딩을 검증하면서 Files 복구를 실행하지 않는다. Volume은 sidecar와 상위 디렉터리를 동기화한 뒤 초기 커서, Files 역할 및 Pool 포맷을 하나의 트랜잭션에 게시한다. 기존 shard 5나 Files 바인딩이 있으면 새 디렉터리를 생성하기 전에 충돌을 반환한다.

제어 이미지에서 도출한 `.files-journal` sidecar와 영속 export ID가 재개방 때 일치해야 한다. 포맷 마커와 바인딩이 서로 누락된 경우 및 과거 승인이 있는 경우에 열기를 거부한다. 이전 승인 기록이 모두 체크포인트되어도 후자의 검사는 적용된다. Direct S3와 Files 역할의 두 조합을 모두 보존한다. 이미지 전용 migration은 Files 바인딩을 거부하고, 네이티브 제어 멤버 교체는 sidecar 이전이 구현될 때까지 작업 의도와 복사 전에 거부한다.

## 검증 범위

- Volume은 슬롯 5 발행·재개방·locator 검증, callback 실패 시 바인딩과 커서 롤백, 물리 주소 충돌을 테스트했다.
- Pool은 기존 generic shard 5를 발견하면 루트와 파일을 건드리지 않고 거부했다. 새 역할이 Direct S3와 함께 다시 열리고, sidecar가 빠지거나 이미지 전용 migration을 시도하거나 승인 이력이 생기면 거부하는 것도 확인했다.
- 새 CLI로 실제 바인딩을 만든 뒤 네이티브 데몬을 띄워 기존 NFS 파일 읽기, S3 공유 데이터셋 경로, drain과 재시작을 검증했다. 미프로비저닝 데몬의 기존 회귀도 별도로 실행했다.
- 테스트 command는 `cargo test --locked -p volume --features journal-pipeline-experiment --lib`, `cargo test --locked -p filesystem --lib`, `cargo test --locked -p pool --lib owner::files_journal`, `cargo test --locked -p pool --features journal-pipeline-experiment --test journaled_objects`, `cargo test --locked -p gamja --test native_daemon_config native_daemon_opens_a_provisioned_files_journal_binding -- --exact`다. 임시 이미지와 sidecar는 테스트 디렉터리에서 정리됐다.

이번 형식은 **바인딩 전용**이다. 실제 Files 쓰기는 현재 COW 경로를 사용한다. 다음 쓰기 경계에는 승인 델타에 데이터와 inode 버전을 함께 담고, 읽기·rename·GC가 같은 Files 뷰와 복구 순서를 사용하도록 연결해야 한다. 이 단계는 쓰기 ACK 지연이나 처리량 변경을 측정하는 비교를 포함하지 않는다. [파일 저널 설계 경계](2026-11-20-s3-checkpoint-policy-gap.md#nfs-내구-저널의-구현-경계)
