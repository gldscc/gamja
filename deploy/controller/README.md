# Gamja Controller Helm Chart (`deploy/controller`)

`gamja-controller`는 Gamja 클러스터의 **1-노드 또는 3-노드 쿼럼 HA(`r=3/q=2`) 제어면**, 내장 ECDSA P-256 CA, 일회용 Join Token 등록, 동적 에이전트 디스커버리, 그리고 변조 방지 BLAKE3 감사 로그를 제공한다. 외부 데이터베이스가 필요 없으며 각 Pod의 영속 볼륨(`/var/lib/gamja/controller`)에 64 MiB 스파스 KV 스토어를 유지한다.

- **내부 전용 포트**: `:7443` (mTLS RPC + 컨트롤러 간 쿼럼 복제), `:9090` (`/livez`, `/readyz`, `/metrics`). 외부 Ingress나 LoadBalancer에 절대 노출하지 않는다.
- **`control_outage` 경계**: 데이터면(S3/NFS/Registry/WebDAV/Block)은 컨트롤러 장애 시에도 캐시된 토폴로지와 `:7000` mTLS로 무중단 동작하며, 3-노드 중 1대 손실 시 < 3초 내 자동 장애 전환된다.

## 설치 예시 (3-노드 HA)

```sh
helm upgrade --install gamja-ctrl ./deploy/controller \
  --namespace gamja-control --create-namespace \
  --set replicas=3 \
  --set 'networkPolicy.ingressClients[0].namespace=storage' \
  --set 'networkPolicy.ingressClients[0].podLabels.app\.kubernetes\.io/part-of=gamja'
```

3-노드 모드에서는 최초 기동 전에 앙상블 PKI를 `gamja-controller init`으로 1회 초기화하여 각 PVC의 `/var/lib/gamja/controller/pki`에 배치해야 한다. 단일 노드(`replicas: 1`)는 첫 기동 시 자체 Root CA와 컨트롤러 인증서를 자동 생성한다.
