# 저장 엔진 설계

## 효율성의 기준

목표는 처리량·내구성·기능을 유지하면서 불필요한 복사·할당·중복 읽기/쓰기·동기화·실패할 요청의 선행 작업을 제거하는 것이다. 버퍼·캐시·동시성을 줄여 성능과 교환하는 설정은 별도 운영 선택으로 취급한다. 그 설정의 낮은 RSS만으로 구조적 효율이 개선되었다고 판단하지 않는다.

요청 admission 이전에는 본문 해싱·압축·spool 작업을 시작하지 않는다. 헤더/현재 상태로 확정할 수 있는 실패는 본문 전에 거절하고, 수신 후 변경 가능한 조건은 게시 직전에 다시 검증한다. 요청이 쌓여도 실행할 수 없는 작업을 먼저 계산해 보관하지 않는다. 처리한 바이트당 I/O·동기화·할당과 버려진 작업량을 RSS·처리량·tail latency와 함께 검증한다.

추가10배 처리량에 대한 [연구 설계](design/throughput-10x.md)는 직전 처리량 검증의 after 측정값을 기준으로 삼는다. v2 준비·게시 경계와 verified-frame은 아래와 같이 구현했다. NFS overlap pipeline과 v3 journal/delta/checkpoint는 제안 단계이며, 복구·예산·장기성능 gate 이전에는 현재 저장 형식을 대체하지 않는다.

반복 작업 제거의 다음 방향은 [불변 Manifest 공유](design/shared-manifest.md)다. G1은 operation과 body 수명을 분리하고 기존 정확한 GC·검증을 유지한 공유 및 명시적 v1 이미지 복사·변환을 구현했다. 로컬 통합·원본 제거·GC·강제 종료 복구는 통과했지만, [실제 비교](../dev/verification/2026-11-17-shared-manifest.md)에서 전체 처리량 개선과 C32 p99 회귀 해결은 입증하지 못해 성능 채택을 보류한다. 실제 읽기의 유효한 proof로 중복 순회를 제거하는 G2, locator 산술 주소와 증분 GC는 아직 미구현이다. [직전 Registry 실험](../dev/verification/2026-11-17-registry-put.md)의 조회 축소 후보는 전부 복원했으며, 그 수치를 새 공유 구현의 결과로 해석하지 않는다.

## 배치와 소유권

현재 `embedded` 기본 배치는 메인 프로세스 하나와 그 안의 로컬 Pool 하나다. 이 모드에는 외장 Storage Agent·등록 서버·agent ID·원격 디바이스 라우팅을 두지 않는다. 모듈 경계는 테스트와 책임 분리를 위해 유지한다.

멀티노드 `distributed` 배치는 [별도 아키텍처](design/multinode-architecture.md)와 [코드베이스 설계](design/multinode-codebase.md)로 구체화했다. OSD 역할의 node가 로컬 Pool을 소유하고, gateway는 coarse authority 요청으로 직접 primary에 접근한다. 첫 단계는 dataset/export/registry realm의 정합성 상태와 데이터를 함께 배치한다. quorum·read fence·replication log·membership/GC를 구현하기 전에는 에이전트 설치만으로 멀티노드가 된다고 표시하지 않는다. 이 설계로 현재 실행/저장 형식을 자동 변경하지 않는다.

[M1 owner executor](design/m1-local-owner.md)는 로컬 직접 호출로 구현했다. 최신 metadata와 본문의 소유권을 한 ReadReply로 연결하고 native 읽기는 같은 Snapshot을 소비한다. 파일 읽기는 기존 버전 검사를 유지한다. read permit·Snapshot·frame lease의 수명을 분리해 취소·오류·drain에서 추가 view나 조기 재사용이 생기지 않게 한다. 새 RPC·worker·cache·저장 형식은 추가하지 않았다. [실제 부하 검증](../dev/verification/2026-11-17-m1.md)은 기능·복구 통과와 일부 p99 회귀를 함께 기록한다. cluster 권한/복제를 구현한 것으로 간주하지 않는다.

[내부 아키텍처 재검토](design/internal-architecture-review.md)는 현재 owner가 로컬 호환 facade인 점과 업무·자원 소유권의 남은 경계를 다룬다. 정상 라우팅의 목록 복제, StateStore 반환값의 예산 수명, capability 전체의 owner 검증, protocol service의 실행 위치를 먼저 정리한다. 원격화와 블록 기능은 이 계약을 바탕으로 진행하며, 정적 설계만으로 기존 p99 회귀를 해결했다고 간주하지 않는다.

```mermaid
flowchart TD
  S3[S3 SigV4] --> Objects[ObjectService]
  Registry[OCI Distribution] --> Objects
  Registry --> State
  NFS[NFSv4.0] --> Files[FileSystem]
  Objects --> Files
  Objects --> Core[Storage coordinator]
  Core --> Meta[Namespace / operation decisions]
  Core --> Blob[Chunking / dedup / compression / manifests]
  Files --> Blob
  Files --> KV[Typed tables]
  Meta --> KV
  Auth[OIDC / STS / admin] --> State[Protocol records]
  State --> Pool[Embedded native Pool]
  KV --> Pool
  Blob --> Pool
  Pool --> Root[One COW root / bounded Store]
  Root --> Devices[Local raw devices]
```

S3 bucket과 NFS export를 같은 dataset으로 설정하면 daemon router가 같은 FileSystem을 사용한다. 다른 dataset은 객체 Namespace로 처리한다. ACL은 프로토콜별로 검사한다. OIDC의 사용자·role과 NFS AUTH_SYS UID/GID가 자동으로 같은 권한을 얻지 않는다.

OCI registry는 ObjectService·StateStore·Authorizer 계약만 사용한다. Native 조립은 private protocol namespace를 제공하며 별도 DB나 디바이스 경로를 전달하지 않는다. 업로드 part/offset/intent/quota와 manifest/tag/referrers를 Pool에 보존하고 SHA-256 wire digest는 내부 BLAKE3 chunk 식별자와 구분한다. Repository 권한은 S3 정책과 독립적이다. HTTP staging은 gateway 소유의 별도 임시 디렉터리이고 ACK된 업로드의 영속 본문을 대신하지 않는다.

## 영속 데이터와 쓰기

`volume`은 4 KiB checked 페이지, 물리 주소의 device/segment/generation/offset, 안정된 group/device 식별자를 관리한다. 디바이스 경로·설정 순서는 ID가 아니다. 열기는 기존 형식만 검증하고 포맷하지 않는다. 포맷 버전이 다르거나 root가 손상되면 명시적으로 실패한다.

트리는 디스크에 있고 요청된 경로만 읽는다. 작은 값은 inline, 큰 키·값은 checked overflow 페이지를 쓴다. bounded overlay의 변경을 정렬한 뒤 같은 경로를 묶어 COW한다. 모든 Namespace·inode·청크 인덱스·protocol record는 같은 Store root의 역할별 key namespace에 저장하며, 워크스페이스 전체(데이터 플레인·`apps/block-csi`·`apps/control-plane`)는 `redb`나 별도 file-pack 저장소를 사용하지 않는다.

새 payload → 관련 트리 페이지 → 데이터 flush → 교대 superblock과 witness 영속화 순서다. 승인된 페이지와 payload는 같은 물리 세대에서 덮어쓰지 않는다. flush 실패·응답 유실은 결과 불명확 상태로 처리하고 writer를 fence한다. syscall 오류를 성공으로 바꾸거나 손상된 최신 app root에서 과거 root로 조용히 되돌아가지 않는다. 구현은 buffered positional I/O이며 O_DIRECT·실제 NVMe 원자성을 검증했다는 주장을 하지 않는다.

큰 객체는 전체 버퍼링하지 않는다. FastCDC → BLAKE3 → 인덱스·기존 bytes 검증 → 새 청크만 압축 → append 순서다. dataset 간 중복 제거는 하지 않는다. Manifest는 긴 hash 대신 짧은 내부 handle과 길이를 기록하고 범위 읽기는 필요한 블록을 찾는다. 청크 고유성 판정에 확률 필터의 positive 결과만 사용하지 않는다.

## 스트리밍 버퍼와 메모리 소유권

S3 GET, registry GET과 registry 업로드 조립·mount는 공통 `streaming` 크레이트를 사용한다. 기본 설정은 버퍼 64 KiB, 2개다. **생산자가 쓰는 버퍼·큐에 있는 frame·HTTP 소비자가 보유한 frame의 합**이 이 개수를 넘지 않는다. 두 개의 큐 항목 밖에 생산자·소비자 버퍼를 추가로 할당하는 구조가 아니다. frame의 `Bytes` clone이나 slice가 남아 있으면 그 slot을 재사용하지 않고 생산자가 제한된 pool에서 기다린다. 소비자 종료는 대기 중인 생산자를 깨워 오류로 끝낸다.

응답 길이 `L`과 설정 `B` bytes, `C`개에 대해 `L > 0`이면 실제 버퍼 크기는 `b = min(L, B)`, 개수는 `n = min(C, ceil(L / b))`다. 4 KiB 응답은 4 KiB 버퍼 하나를 사용하며, 빈 응답은 payload 버퍼·payload 예약을 만들지 않는다. 길이가 큰 기본 bridge의 payload 용량은 128 KiB이고, 예약량은 `n × (b + 256) + 4096 = 135680` bytes다. 추가분은 보수적인 bookkeeping 여유이며 allocator의 정확한 사용량을 뜻하지 않는다.

native S3와 registry는 할당 **전**에 같은 Store의 기본 32 MiB 요청 메모리 예산에서 이 용량을 예약한다. 버퍼를 protocol별 별도 예산으로 우회하지 않는다. Blob read/codec·트리·캐시의 기존 예약은 bridge 예약과 별도로 같은 Store 예산에 합산한다. 예약은 pool과 writer·receiver·마지막 frame clone/slice의 소유권이 모두 끝날 때 해제된다. 허용 범위는 4–256 KiB와 1–8개이며, `GAMJA_CONFIG__{S3,REGISTRY}__STREAM_BUFFER_{BYTES,COUNT}`로 조절한다. 이는 운영 정책으로 CDC·codec·페이지 형식을 바꾸지 않는다. [스트리밍 구현](../crates/streaming/README.md), [native 설정](../apps/gamja/src/daemon/native/config/README.md#streaming-payload-memory)을 따른다.

native 범위 읽기는 청크마다 encoded Vec를 새로 만들지 않고 요청 안의 입력 버퍼를 재사용한다. RAW decoding은 기존 Vec를 넘기거나 입력 slice를 빌리며 decoded 사본을 만들지 않는다. Zstd 청크가 처음 나올 때만 context와 출력 버퍼를 만들고 같은 범위 요청에서 재사용한다. 입력·decoded payload 버퍼의 요청 capacity는 각각 기존 256 KiB 청크 상한 안에서 증가하며, RAW-only 범위에는 decoded 버퍼나 Zstd context를 만들지 않는다. 크기·decoded 길이·BLAKE3와 전체 읽기의 최종 해시 검사를 생략하지 않는다.

저장소 출력에서 소유 HTTP payload 버퍼로 옮기는 복사는 남고, 이후 frame은 소유권을 전달한다. 이 제한은 bridge payload와 요청된 예산에 대한 것이다. HTTP/TLS·소켓·Zstd 내부 작업 공간·allocator·스택·OS page cache 전체의 RSS 상한이나 p99 개선 보장은 별도 측정이 필요하다. 기존 [측정 보고서](../dev/verification/2026-11-14-registry.md)의 RSS 수치를 새 경로의 개선율로 해석하지 않는다.

## 준비·게시와 검증된 frame의 구현 상태

native full64KiB batch는 memory-only `PreparedBatch`를 만든 뒤, authoritative WriteTransaction에서 inode generation·private visibility·최신 권한을 append 전에 확인해 한 번 게시한다. 준비는 inode/recovery/writer 잠금 밖이며 native plan은 Snapshot pin을 보유한다. 같은 committed generation일 때만 불필요한 dedup refresh를 생략하고 writer의 최종 검사·stale refresh·OutcomeUnknown 처리는 유지한다. 현재 NFS는 이 훅을 동기 호출한다. 두 작업을 겹치는 dispatcher나 새 commit-log 형식은 아직 구현하지 않았다.

S3·Registry의 optional verified-frame 경로는 native immutable chunk와 shared-file whole base를 HTTP `Bytes` owner로 전달한다. 수정·희소 파일 등은 출력 전 bounded-copy 경로를 선택한다. chunk/whole hash·length·terminal 검증을 유지하고 마지막 data frame은 성공한 finish 전까지 보류한다. 64KiB×2 frame credit, native READ2MiB·Snapshot pin·read permit은 마지막 clone까지 유지한다. TLS/kernel copy와 frame owner·credit metadata 할당은 남는다. read view1 설정은 upfront legacy fallback으로 호환한다.

세부 API·동결 소스·전후/상한 계측과 전원 이벤트의 영향은 [검증 보고서](../dev/verification/2026-11-16-pipeline.md)에 남긴다. 설계의 나머지 항목을 구현된 것으로 간주하지 않는다.

## 논리 공개와 복구

Storage는 PENDING → durable Blob 준비 → Namespace와 COMMITTED 결정의 원자적 공개 → Blob 통지 순서를 조율한다. COMMITTED는 되돌릴 수 없고 timeout은 ABORTED 결정이 아니다. 통지 미완료는 bounded 영속 outbox에 남긴다. Blob 통지와 outbox ACK는 재시도 가능하다. 시작 시 과거 전체 작업 이력을 훑지 않고 user/system outbox만 재조정한다.

S3 multipart 완료에는 별도의 idempotent publication receiver가 있다. 객체 공개 뒤 완료 응답 기록이 실패해도, 원래 결과를 영속 ledger로 조회한다. 나중에 같은 key가 교체·삭제되어도 재시도가 새로운 객체를 덮어쓰지 않는다. ledger는 결과 메타데이터를 보존하고 과거 본문을 영구 pin하지 않는다. 무기한 idempotency에는 작업 수에 비례하는 작은 이력 공간이 필요하다. 현재 이력을 보존하며, 재시도 보장 기간을 정하지 않고 안전하게 전부 지울 수는 없다. 이력 retention/압축과 expired request의 응답 계약은 후속 정책이다.

파일 쓰기는 요청보다 강한 FILE_SYNC를 제공한다. native 범위 변경은 최대 요청 범위의 블록을 인코딩한 뒤 payload·extent·크기·속성을 같은 COW root로 공개한다. S3 전체 교체는 CDC로 처리한 immutable base를 쓰고 NFS의 64 KiB 수정 블록이 이를 덮는다. truncate는 base_visible을 줄여 이후 extend에서 이전 bytes가 노출되지 않게 한다. 원격/reference 경로에는 PREPARING·DECISIONS와 재조정 계약이 남는다.

## drain과 계획적 교체

1. 새 요청 수용과 maintenance 시작을 중단한다.
2. S3·registry 요청·응답 stream과 남은 frame 소유권, NFS compound, 인증·압축·저장 blocking worker의 실제 종료를 기다린다.
3. NFS 계획적 교체라면 client/open-owner/stateid/lock/replay/verifier를 동결해 raw 상태에 저장한다.
4. 새 Store admission을 닫고 writer·대기자·snapshot의 수명이 끝나는지 기다린다.
5. checkpoint를 끝내고 모든 Pool·디바이스 참조를 해제한다.
6. 성공 응답 후 새 메인이 기존 로컬 디바이스를 독점하여 연다. NFS token은 한 번만 소비한다.

일반 drain 후 종료·재시작이 기본이다. 필요할 때만 일시적인 old/new 메인 교체를 사용하며 외장 저장소 서비스는 만들지 않는다. 강제 timeout으로 실제 I/O가 남아 있는데 ownership 해제 성공을 선언하지 않는다. NFS crash restart에는 grace와 reclaim을 적용하고 orphan 회수는 grace 이후로 미룬다.

같은 노드·RWO·lease epoch만으로 물리 writer fencing이 증명되지는 않는다. 현재 이미지 테스트의 독점 핸들 검증과 실제 CSI attach/fencing·마운트 전환 검증은 구분한다. 후속 메인의 열린 시점까지 클라이언트 I/O가 끊기지 않는다는 보장은 아직 없다.

## 로컬 디바이스 변경

추가는 새 디바이스를 같은 group에 가입시키는 작업이고, 확장은 기존 device ID의 관측 가능한 용량을 늘리는 작업이다. 둘 모두 drain한 로컬 owner만 실행한다. 기존 주소와 hash는 유지한다. 장치 목록은 최대 32개로 제한한다. 축소·제거·온라인 hot-attach는 지원하지 않는다.

## GC와 자원 경계

물리 GC는 root에 도달 가능한 트리·overflow 페이지와 payload 주소를 모두 알아야 한다. 논리 roots는 현재 객체, 모든 inode base·수정 블록, orphan·private stage, pending/prepared Manifest와 미완료 통지다. 과거 operation/publication ledger 전체를 본문 root로 취급하지 않는다. 열려 있는 snapshot·직접 device reader가 남아 있으면 회수하지 않는다.

첫 native 회수 경로는 drain한 상태에서 동작한다. 세그먼트 재사용은 이전 root 슬롯의 참조를 먼저 퇴역시키고 inactive free inventory를 영속화한 뒤 selector를 공개한다. 재사용한 주소는 generation을 바꿔 오래된 참조가 새 데이터를 읽지 못하게 한다. Collector의 부분 실패가 공간 누수로 끝날 수는 있어도 live 공간을 free로 바꾸면 안 된다. 현재 오프라인 구현과 시험 상태는 로드맵에서 구분한다. 유지보수 전용 열기는 통지를 재생하지 않은 채 admission을 닫아, 디스크가 가득 차도 보수적 회수·확장으로 진입할 수 있게 한다. 대기 결정은 그대로 보존한다.

RAM에 전체 index·refcount·생존 청크 HashSet·필터를 보관하지 않는다. read view, writer 대기, page cache, 결과·전송·mutation 크기와 NativeBlob 동시 작업을 제한한다. 무한히 기다리는 큐 대신 명시적인 ResourceExhausted/재시도를 사용한다. 논리적 예약 수치와 전체 프로세스 RSS·OS page cache는 다르다. 데이터가 늘면 디스크 인덱스와 조회 I/O, 전체 GC 시간은 증가한다. 고정 RAM만으로 일정 p99를 보장할 수는 없다.

## 인증 경계

외부 OIDC의 issuer/audience/signature/expiry/nonce와 PKCE를 검증하고, 명시적 subject/group/role 매핑으로 허용한다. 기본은 deny다. S3에는 검증된 web identity를 바탕으로 발급한 제한된 수명의 access key/secret/session token을 사용한다. IdP 토큰을 SigV4 secret으로 쓰지 않는다.

로컬 계정은 초기화·복구용 admin 하나이며 Argon2 hash·rate limit·비활성화를 제공한다. 로컬 사용자·그룹 디렉터리를 만들지 않는다. NFS는 허용 peer와 root_squash를 사용하는 AUTH_SYS 경로이며 Kerberos/RPCSEC_GSS는 후속 범위다.
