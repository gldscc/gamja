# 배포

Gamja의 컨테이너 빌드·Docker Compose·Kubernetes Helm 구성을 이 디렉터리에서 관리한다. 현재 `embedded` 배치 단위는 **내장 Pool을 소유하는 메인 하나**이며 외장 Storage Agent나 다중 writer를 배포하지 않는다. [멀티노드 설계](../docs/design/multinode-architecture.md)의 gateway/storage/control role·join·복제·배포는 아직 미구현이다. 새 설계의 role/환경변수를 현재 Compose/Helm이 지원한다고 간주하지 않는다.

저장소는 단일 온디스크 포맷(packed tree page·banked witness·witnessed root·공유 불변 Manifest·`gamja-native-pool`)만 사용하며 구버전 형식 호환이나 오프라인 포맷 변환 명령을 두지 않는다. 형식이 맞지 않는 기존 볼륨은 시작 시 거부하며 init/Helm의 재포맷으로 덮어쓰지 않는다.

| 경로 | 책임 |
| --- | --- |
| [`docker/`](docker/README.md) | Compose 진입점과 Block·NFS·Registry 오버레이 |
| [`docker/server/`](docker/server/README.md) | 내장 Pool 서버 Dockerfile과 기본 설정 |
| `docker/block-csi/` | Block CSI Controller·Node용 Dockerfile |
| [`helm/`](helm/README.md) | Kubernetes 차트와 환경별 values 프로필 |
| [`helm/charts/block-csi/`](helm/charts/block-csi/README.md) | 기존 Block owner에 연결하는 선택형 CSI 차트 |

## 설정 주입

설정 우선순위는 **TOML → `GAMJA_CONFIG__` 환경변수 → 타입·자원·보안 검증**이다. 파일 없이 `gamja native serve`를 실행해도 된다. 전체 native 설정 필드를 환경변수로 주입할 수 있다.

```sh
export GAMJA_CONFIG__DEVICES='["/dev/gamja0"]'
export GAMJA_CONFIG__CONTROL_SOCKET=/run/gamja/control/owner.sock
# [limits]를 생략하면 cgroup v2/v1 memory.max(65%) 또는 호스트 RAM(25%, 최대 2 GiB)에서
# 20 MiB 하한으로 자동 산정된다. 고정 예산이 필요할 때만 GAMJA_CONFIG__LIMITS__*를 지정한다.
export GAMJA_CONFIG__AUTH__BIND=0.0.0.0:9400
export GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN=https://storage.example.com
export GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS='["10.42.0.0/16"]'
export GAMJA_CONFIG__HEALTH__BIND=0.0.0.0:9090

gamja native check-config
gamja native serve
```

예제 CIDR은 실제 TLS 프록시 주소 범위로 바꾸고 NetworkPolicy로 프록시 접근을 제한한다. 문자열은 그대로, 숫자·boolean은 JSON literal, 배열·map은 JSON으로 쓴다. `GAMJA_CONFIG__S3__BUCKETS='{"objects":1}'`처럼 주입한다. `null`은 optional 항목을 끈다. 부모 JSON object와 그 자식 환경변수를 동시에 주입하면 모호하므로 거부한다. 잘못된 이름과 타입도 조용히 무시하지 않는다.

`native check-config [config.toml]`은 같은 병합·검증을 수행하면서 디바이스가 존재할 필요가 없고 Pool·Secret 파일을 열거나 포맷하지 않는다. Secret과 정책 파일 내용은 실제 시작 시 검증한다. 필드·경로·상한의 전체 계약은 [설정 문서](../apps/gamja/src/daemon/native/config/README.md)를 따른다.

Secret은 일반 설정 값에 넣지 않는다. `auth.bootstrap_admin_password_env=GAMJA_ADMIN_BOOTSTRAP_PASSWORD`처럼 이름을 지정하고, 해당 환경변수 **또는** `GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE`로 주입한다. 동시에 지정하면 거부한다. Helm은 기존 Kubernetes Secret 참조를 사용하고 Compose는 파일 Secret을 마운트한다. 초기 admin은 복구용이며 S3 키나 NFS 권한을 만들지 않는다. bootstrap 비밀번호와 초기 mapping 파일은 비어 있는 상태의 초기화 입력이다. 이미 저장된 admin hash·mapping은 재시작으로 덮어쓰지 않으므로, 이후 권한 변경은 인증된 관리 API를 사용한다.

## Docker Compose

[Compose 문서](docker/README.md)의 절차로 `.env.example`을 복사하고, 비밀번호 파일을 준비한 뒤 명시적으로 이미지를 초기화한다.
Block 데이터를 별도 Pool에 배치하려면 [Compose의 Block 오버레이](docker/README.md#independent-block-pool) 또는 [Helm의 Block 설정](helm/README.md#independent-block-pool)을 사용한다. 두 구성 모두 Block에 기존 노드 메모리 예산의 일부를 배정하고 동일 장치의 I/O 제어를 공유한다.

```sh
cd deploy/docker
cp .env.example .env
# README에 따라 비밀번호 파일과 권한을 먼저 준비한다.
docker compose --env-file .env config --quiet
docker compose --env-file .env build
docker compose --env-file .env --profile init run --rm init
docker compose --env-file .env up -d
```

일반 시작은 기존 저장소만 연다. initializer는 새 regular image만 만들며 기존 파일을 거부한다. 콘솔·인증·S3와 선택형 Registry는 Caddy의 `https://localhost:9443`을 공유한다. 로컬 CA 신뢰와 외부 OIDC·권한 매핑은 별도로 설정한다. `compose.nfs.yaml`로 NFS를 공개할 때는 신뢰하는 peer IP와 POSIX 소유자를 명시한다.

## Kubernetes / Helm

[차트 문서](helm/README.md)에 있는 PVC 준비·1회 초기화·설치 순서를 따른다. 먼저 자기 레지스트리에 빌드한 이미지를 준비하고 실제 StorageClass·공개 HTTPS origin·OIDC·Secret·프록시 신뢰 범위를 지정한다.
기존 Block owner에 연결하는 CSI까지 같은 릴리스에서 운영하려면 `blockCsi.enabled=true`와 CSI 설정을 values에 추가한다.

```sh
helm lint deploy/helm
helm template gamja deploy/helm -f /path/to/values.yaml
# PVC 준비와 명시적 초기화를 마친 뒤 실행한다.
helm upgrade --install gamja deploy/helm \
  --namespace storage --create-namespace -f /path/to/values.yaml
```

기본 PVC는 `volumeMode: Block`, access mode는 `ReadWriteOncePod`이며 CSI 지원이 필요하다. Pod에는 파일시스템 mount 대신 `volumeDevices`로 연결한다. RWOP는 한 Pod 사용 제약을 제공하지만 실제 매체의 장애 fencing 검증을 대신하지 않는다. raw CSI 장치 권한 때문에 기본 UID는 0이며, capabilities는 모두 제거하고 root filesystem은 read-only로 둔다. CSI가 nonroot device 권한을 제공한다면 UID/GID를 바꿀 수 있다. Compose의 regular image 경로는 UID 10001을 쓴다.

초기화는 owner를 중지한 상태에서 별도의 Job으로 실행한다. raw Block 모드는 독점 접근으로 장치 전체가 비어 있음을 확인한 뒤 기록하고, Filesystem 프로필은 새 이미지 파일만 생성한다. 일반 release에서는 초기화 Job을 끈다. 기존 PVC를 재연결할 때는 `storage.expectedPoolId`로 소유권을 고정한다.

업데이트는 `OnDelete`다. Helm upgrade 뒤 Pod를 교체하면 preStop hook이 owner를 drain한다. 한 Pool은 한 Pod가 소유한다. 승인된 raw PVC는 장치 후보로 연결하고 Operations에서 명시적으로 추가한다. PVC 용량을 바꾼 경우 Operations에서 확장을 적용한다.

## 생명주기와 자원

`/livez`는 프로세스 응답 경로이고 `/readyz`는 프로토콜 준비·drain·영속 writer fence를 반영한다. probe는 인덱스·디스크 I/O·writer mutex를 기다리지 않는다. startup probe로 준비 시간을 따로 확보하고 readiness 실패를 재시작 조건으로 사용하지 않는다.

SIGTERM과 `native control <socket> drain`은 같은 종료 경로를 사용한다. readiness를 내리고 요청·실제 blocking worker·reader를 정리한 뒤 checkpoint와 디바이스 핸들 해제를 완료한다. Helm preStop도 drain을 호출한다. 종료 grace에는 **preStop 시간과 프로세스 종료 시간을 합쳐** 확보해야 한다. 기본은 drain 60초 / 종료 grace 120초이며 차트는 최소 `drain + 35초`를 요구한다. 강제 종료를 정상 drain 성공으로 취급하지 않는다.

`[limits]`를 생략하면 Store 요청 메모리 예산은 컨테이너 cgroup `memory.max`(유효 한도의 65%, 20 MiB 하한) 또는 비제한 호스트 RAM(25%, 최대 2 GiB)에서 자동 산정되며 약 60%가 탄력 S3-FIFO + B+Tree 브랜치 우선 페이지 캐시에 배정된다. 다만 Store의 요청 메모리 회계와 실제 프로세스 RSS·컨테이너 memory limit는 별개다. S3 spool은 disk-backed 볼륨으로 분리하고 ephemeral storage도 할당한다. NFS AUTH_SYS는 신뢰 네트워크·UID/GID 기반으로 제한하며 OIDC와 자동 결합하지 않는다. Ingress는 Host·path·query를 바꾸지 않아야 SigV4 서명이 유지된다.

Linux 이미지의 glibc 기본값은 `GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=131072:glibc.malloc.trim_threshold=131072`다. 큰 인증·압축 작업 공간을 해제한 뒤 allocator가 계속 보관하는 메모리를 제한한다. 요청 수·Store 예산·캐시 한도나 비밀번호 해싱 비용을 낮추는 설정은 아니다. Compose의 `.env` 또는 Helm `extraEnv`에서 같은 표준 환경변수를 덮어쓸 수 있다. 이미지를 쓰지 않는 GNU libc 환경은 실행 전에 이 변수를 설정해야 하며 다른 allocator에는 적용되지 않는다. 실제 RSS·p99 결과는 [1 MiB 쓰기 검증](../dev/verification/2026-11-15-largewrite.md)에 프로필별로 기록한다.

주요 근거: [Kubernetes raw block·access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/), [StatefulSet OnDelete](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#on-delete), [종료 hook과 grace](https://kubernetes.io/docs/concepts/containers/container-lifecycle-hooks/), [startup/readiness/liveness](https://kubernetes.io/docs/concepts/workloads/pods/probes/), [Compose profiles](https://docs.docker.com/compose/how-tos/profiles/), [Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/).
