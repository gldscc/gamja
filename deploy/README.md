# 배포

Gamja의 컨테이너 빌드·Docker Compose·Kubernetes Helm 구성을 이 디렉터리에서 관리한다. 현재 `embedded` 배치 단위는 **내장 Pool을 소유하는 메인 하나**이며 외장 Storage Agent나 다중 writer를 배포하지 않는다. [멀티노드 설계](../docs/design/multinode-architecture.md)의 gateway/storage/control role·join·복제·배포는 아직 미구현이다. 새 설계의 role/환경변수를 현재 Compose/Helm이 지원한다고 간주하지 않는다.

불변 Manifest 공유 버전은 새 Blob schema를 사용하며 기존 v1 저장소를 자동으로 변경하지 않는다. 단일 이미지의 전환은 drain 후 `gamja native migrate-manifest-image OLD-v1.img NEW-v2.img`로 수행한다. 원본과 이전 바이너리를 보존하고 검증된 복사본으로만 설정을 전환한다. 코드만 이전 버전으로 돌려도 새 형식을 읽을 수 있는 것은 아니다. 다중 멤버·raw Block PVC의 변환은 현재 명령 범위 밖이며 init/Helm의 재포맷으로 우회하지 않는다. [형식·전환 조건](../docs/design/shared-manifest.md)을 따른다.

| 경로 | 책임 |
| --- | --- |
| `container/` | Rust release 빌드와 최소 런타임 이미지 |
| `compose/` | 로컬 이미지 저장소, 명시적 초기화, HTTPS 프록시, 선택적 NFS |
| `helm/gamja/` | 단일 replica StatefulSet, raw Block PVC, Service·Ingress·Secret 참조·probes |
| `helm/tests/` | 대표 설정 렌더링과 잘못된 설정 거부 검사 |

## 설정 주입

설정 우선순위는 **TOML → `GAMJA_CONFIG__` 환경변수 → 타입·자원·보안 검증**이다. 파일 없이 `gamja native serve`를 실행해도 된다. 전체 native 설정 필드를 환경변수로 주입할 수 있다.

```sh
export GAMJA_CONFIG__DEVICES='["/dev/gamja0"]'
export GAMJA_CONFIG__CONTROL_SOCKET=/run/gamja/control/owner.sock
export GAMJA_CONFIG__LIMITS__MEMORY_BYTES=33554432
export GAMJA_CONFIG__LIMITS__CACHE_BYTES=2097152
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

[Compose 문서](compose/README.md)의 절차로 `.env.example`을 복사하고, 비밀번호 파일을 준비한 뒤 명시적으로 이미지를 초기화한다.

```sh
cd deploy/compose
cp .env.example .env
# README에 따라 비밀번호 파일과 권한을 먼저 준비한다.
docker compose --env-file .env config --quiet
docker compose --env-file .env build
docker compose --env-file .env --profile init run --rm init
docker compose --env-file .env up -d
```

일반 시작은 기존 저장소만 연다. initializer는 새 regular image만 만들며 기존 파일을 거부한다. HTTPS console/auth와 S3는 Caddy를 통해 각각 localhost 9443·9444에 노출된다. 로컬 CA 신뢰와 외부 OIDC·권한 매핑은 별도로 설정한다. 기본 구성은 NFS 포트를 공개하지 않는다. `nfs.yaml`을 적용할 때는 신뢰하는 peer IP와 POSIX 소유자를 명시한다.

## Kubernetes / Helm

[차트 문서](helm/gamja/README.md)에 있는 PVC 준비·1회 초기화·설치 순서를 따른다. 먼저 자기 레지스트리에 빌드한 이미지를 준비하고 실제 StorageClass·공개 HTTPS origin·OIDC·Secret·프록시 신뢰 범위를 지정한다.

```sh
helm lint deploy/helm/gamja
helm template gamja deploy/helm/gamja -f /path/to/values.yaml
# PVC 준비와 명시적 초기화를 마친 뒤 실행한다.
helm upgrade --install gamja deploy/helm/gamja \
  --namespace storage --create-namespace -f /path/to/values.yaml
```

기본 PVC는 `volumeMode: Block`, access mode는 `ReadWriteOncePod`이며 CSI 지원이 필요하다. Pod에는 파일시스템 mount 대신 `volumeDevices`로 연결한다. RWOP는 한 Pod 사용 제약을 제공하지만 실제 매체의 장애 fencing 검증을 대신하지 않는다. raw CSI 장치 권한 때문에 기본 UID는 0이며, capabilities는 모두 제거하고 root filesystem은 read-only로 둔다. CSI가 nonroot device 권한을 제공한다면 UID/GID를 바꿀 수 있다. Compose의 regular image 경로는 UID 10001을 쓴다.

자동 포맷 initContainer·Helm hook은 없다. 선택적 format Job은 daemon 비활성화·명시적 파괴 동의·operation ID를 요구하고, 독점 디바이스 open 후 제어 영역 512 KiB가 비어 있는지 확인한다. 기존 Gamja Pool이 있는 경우 쓰기 전에 거부한다. 이는 디바이스 전체가 빈 상태라는 증명이 아니며, 처음 준비한 PVC에만 운영자가 별도 생성한다. 일반 release에서는 format Job을 비활성화한다.

업데이트는 `OnDelete`다. Helm upgrade로 템플릿을 바꾼 뒤 기존 메인을 drain하고 Pod를 교체한다. replica 확장과 HPA는 지원하지 않는다. raw 멤버 추가·용량 확장은 별도의 오프라인 유지보수이며 PVC 용량 값을 바꾸는 것만으로 엔진에 자동 반영되지 않는다.

## 생명주기와 자원

`/livez`는 프로세스 응답 경로이고 `/readyz`는 프로토콜 준비·drain·영속 writer fence를 반영한다. probe는 인덱스·디스크 I/O·writer mutex를 기다리지 않는다. startup probe로 준비 시간을 따로 확보하고 readiness 실패를 재시작 조건으로 사용하지 않는다.

SIGTERM과 `native control <socket> drain`은 같은 종료 경로를 사용한다. readiness를 내리고 요청·실제 blocking worker·reader를 정리한 뒤 checkpoint와 디바이스 핸들 해제를 완료한다. Helm preStop도 drain을 호출한다. 종료 grace에는 **preStop 시간과 프로세스 종료 시간을 합쳐** 확보해야 한다. 기본은 drain 60초 / 종료 grace 120초이며 차트는 최소 `drain + 35초`를 요구한다. 강제 종료를 정상 drain 성공으로 취급하지 않는다.

Store의 요청 메모리 예산과 컨테이너 memory limit는 별개다. S3 spool은 disk-backed 볼륨으로 분리하고 ephemeral storage도 할당한다. NFS AUTH_SYS는 신뢰 네트워크·UID/GID 기반으로 제한하며 OIDC와 자동 결합하지 않는다. Ingress는 Host·path·query를 바꾸지 않아야 SigV4 서명이 유지된다.

Linux 이미지의 glibc 기본값은 `GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=131072:glibc.malloc.trim_threshold=131072`다. 큰 인증·압축 작업 공간을 해제한 뒤 allocator가 계속 보관하는 메모리를 제한한다. 요청 수·Store 예산·캐시 한도나 비밀번호 해싱 비용을 낮추는 설정은 아니다. Compose의 `.env` 또는 Helm `extraEnv`에서 같은 표준 환경변수를 덮어쓸 수 있다. 이미지를 쓰지 않는 GNU libc 환경은 실행 전에 이 변수를 설정해야 하며 다른 allocator에는 적용되지 않는다. 실제 RSS·p99 결과는 [1 MiB 쓰기 검증](verification/2026-11-15-largewrite.md)에 프로필별로 기록한다.

## 검증 범위

다음 명령은 이미지나 클러스터를 시작하지 않고 Helm·Compose를 렌더링한 뒤 실제 Gamja CLI의 설정 검사까지 실행한다. Python 3.11+, Helm, Ruby의 표준 YAML parser, Docker Compose CLI가 필요하며 Docker daemon은 필요하지 않다. standalone Compose를 쓸 때는 `GAMJA_COMPOSE_BIN=/path/to/docker-compose`를 지정한다.

```sh
cargo build --locked -p gamja
python3 deploy/check.py
```

Rust 설정·Secret·probe 테스트와 실제 환경변수 전용 프로세스의 SIGTERM/drain 시험, Helm lint·대표 values 렌더링·거부 조건, Compose 공식 CLI의 base/NFS 병합·환경변수 덮어쓰기를 검증한다. 2026-11-14에는 전용 Docker VM에서 실제 Linux 이미지·HTTPS S3·인증·커널 NFSv4.0·진행 중 업로드 drain·SIGTERM 검증까지 완료했다. [실행 결과](verification/2026-11-14-compose.md)를 따른다. 실제 CSI/PVC·Ingress 배포와 전원 장애는 별도 검증이다.

주요 근거: [Kubernetes raw block·access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/), [StatefulSet OnDelete](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#on-delete), [종료 hook과 grace](https://kubernetes.io/docs/concepts/containers/container-lifecycle-hooks/), [startup/readiness/liveness](https://kubernetes.io/docs/concepts/workloads/pods/probes/), [Compose profiles](https://docs.docker.com/compose/how-tos/profiles/), [Compose secrets](https://docs.docker.com/compose/how-tos/use-secrets/).
