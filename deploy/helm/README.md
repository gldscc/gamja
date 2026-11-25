# Gamja MSA Helm Chart (`deploy/helm`)

이 차트는 Gamja의 **2-Zone / 4-Port MSA 아키텍처**를 Kubernetes에 배포한다. 스토리지 소유권을 가진 `gamja-agent` StatefulSet과 무상태 `gamja-console`·프로토콜 게이트웨이(`gw-s3`, `gw-nfs`, `gw-registry`, `gw-webdav`) Deployment를 분리해 게이트웨이 무중단 롤링 배포와 엄격한 네트워크 격리를 보장한다.

## 1. 아키텍처 및 컴포넌트

| 워크로드 | 리소스 | 포트 | Zone / 네트워크 정책 |
| --- | --- | --- | --- |
| `gamja-agent` | StatefulSet (`OnDelete`, `replicas: 1\|3`) | `:7000` mTLS 멀티플렉스, `:9090` 프로브·메트릭 | **Zone 2 내부 전용** (`gamja-agent-internal`: 외부 Ingress 원천 차단) |
| `gamja-console` | Deployment (무상태, `10001:10001`) | `:8080` HTTP, `:9090` | **Zone 1** (Ingress 프록시만 허용) |
| `gamja-gw-s3` | Deployment (무상태, `10001:10001`) | `:9000` HTTP, `:9090` | **Zone 1** (Ingress 프록시만 허용) |
| `gamja-gw-nfs` | Deployment (선택, `nfs.enabled=true`) | `:2049` TCP, `:9090` | **Zone 1** (`networkPolicy.nfsCIDRs`만 별도 허용) |
| `gamja-gw-registry` | Deployment (선택, `registry.enabled=true`) | `:5000` HTTP, `:9090` | **Zone 1** (Ingress 프록시만 허용) |
| `gamja-gw-webdav` | Deployment (선택, `webdav.enabled=true`) | `:8081` HTTP, `:9090` | **Zone 1** (Ingress 프록시만 허용) |
| `csi` (`charts/csi`) | 선택형 서브차트 (`csi.enabled=true`) | Unix 소켓, `:9090` | `gamja-agent:7000` SPIFFE mTLS + Linux kTLS |

제어면(`gamja-controller`, `:7443` mTLS, 1-노드 또는 3-노드 쿼럼 HA)은 별도 네임스페이스에 [`deploy/controller`](../controller/README.md) 차트로 설치한다. 컨트롤러 없이 소규모 단일 노드를 구성하려면 `connection.mode: direct`와 `connection.directTlsSecret`을 설정한다.

## 2. 스토리지 보존, 승인 PVC 및 탄력 메모리 자동 산정

- **Raw Block 기본값**: `storage.volumeMode: Block`일 때 주 데이터 PVC(`ReadWriteOncePod`, `helm.sh/resource-policy: keep`)와 함께 별도의 Filesystem **승인(approval) PVC**(`<fullname>-approval`)가 생성되어 `/var/lib/gamja/approval`에 마운트된다. 일반 파일시스템 StorageClass는 [`profiles/filesystem.yaml`](profiles/filesystem.yaml)을 사용한다.
- **Pod cgroup 탄력 메모리 자동 산정**: `agent.limits` 기본값이 `{}`이므로 렌더링된 `agent.toml`에서 `[limits]` 섹션이 생략된다. `gamja-agent`는 Pod의 cgroup `memory.max`(유효 한도의 65%, 최소 20 MiB)로부터 Store 예산과 ~60% 탄력 S3-FIFO 페이지 캐시를 자동 산정한다.
- **명시적 1회 초기화/검사 Job**: 자동 포맷 훅이나 `initContainer`를 두지 않는다. `daemon.enabled=false` 상태에서 `formatJob` (`gamja storage format-device` / `create-image`) 또는 `inspectionJob` (`gamja storage inspect-devices /etc/gamja/agent.toml`)을 수동 렌더링·실행한다.

## 3. 설치 및 검증 예시

```sh
# 1) 차트 lint 및 렌더링 검증
helm lint --strict ./deploy/controller
helm lint --strict ./deploy/helm
helm lint --strict ./deploy/helm/charts/csi

# 2) Filesystem PVC 초기화 Job 1회 실행
helm upgrade --install gamja ./deploy/helm -n storage --create-namespace \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml \
  --set daemon.enabled=false --set formatJob.enabled=true \
  --set formatJob.acknowledgeDataDestruction=true --set formatJob.operationId=init01

# 3) 클러스터 워크로드 기동 (formatJob 비활성화)
helm upgrade gamja ./deploy/helm -n storage --reset-values \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml
```
