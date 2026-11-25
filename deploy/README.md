# Gamja 배포 (2-Zone / 4-Port MSA)

Gamja의 컴포넌트별 컨테이너 이미지, Docker Compose, Kubernetes Helm 구성을 이 디렉터리에서 관리한다. Gamja는 단일 모놀리스 내장 서버를 제거하고 **9개 독립 바이너리 MSA 아키텍처**(`gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-{s3,nfs,registry,webdav}`, `gamja-csi`, 슬림 CLI `gamja`)로 배포한다.

## 2-Zone / 4-Port 네트워크 토폴로지

- **Zone 1 (`gamja-public`)**: 외부 클라이언트 진입망
  - **`:443` (HTTPS)** → TLS 프록시/Ingress → `gamja-gw-s3:9000`, `gamja-gw-registry:5000` (`/v2/*`), `gamja-gw-webdav:8081` (`/dav/*`), `gamja-console:8080` (`/console/*`, `/auth/*`, `/sts`)
  - **`:2049` (TCP, 선택)** → `gamja-gw-nfs` (명시적 `allowed_peers` IP/CIDR 허용 목록)
- **Zone 2 (`gamja-internal`)**: 내부 전용망 (Compose `internal: true`, Kubernetes `NetworkPolicy` 격리 — 외부 공개 절대 금지)
  - **`:7000` (mTLS)** → `gamja-agent` (단일 멀티플렉스 RPC + SPIFFE 역할별 RBAC)
  - **`:7443` (mTLS)** → `gamja-controller` (1-노드/3-노드 쿼럼 HA, 내장 ECDSA P-256 CA, 디스커버리, BLAKE3 감사 로그)
  - **`:9090` (내부 HTTP)** → 전 컴포넌트 공통 `/livez`, `/readyz`, `/metrics` (Prometheus/OpenMetrics)

## 디렉터리 구성

| 경로 | 책임 |
| --- | --- |
| [`docker/`](docker/README.md) | 9개 컴포넌트별 최소 비루트(`10001:10001`) Dockerfile, 2-Zone `compose.yaml`, `compose.direct.yaml`, `compose.ha.yaml` 및 한국어 운영 매뉴얼 |
| [`controller/`](controller/README.md) | `gamja-controller` (1-노드 / 3-노드 쿼럼 HA) 전용 Kubernetes Helm 차트 |
| [`helm/`](helm/README.md) | `gamja-agent`, `gamja-console`, `gamja-gw-{s3,nfs,registry,webdav}`, 2-Zone `NetworkPolicy`, `Ingress`, `formatJob`/`inspectionJob` Helm 차트 |
| [`helm/charts/csi/`](helm/charts/csi/README.md) | `gamja-csi` Kubernetes Raw Block CSI 드라이버 차트 (독립 설치 또는 `csi.enabled=true`) |

## 로컬 렌더링 및 실 바이너리 설정 검증

저장소 루트에서 아래 명령으로 모든 Compose 프로파일과 3개 Helm 차트를 렌더링하고, 각 MSA 바이너리의 실제 `check-config` 명령으로 검증할 수 있다 (컨테이너 실행·클러스터 변경 없음):

```sh
mise run check deploy
# 또는 개별 실행:
mise run check deploy docker
mise run check deploy helm
```

컴포넌트별 전체 Docker 이미지 빌드는 `mise run build docker`로 실행한다.
