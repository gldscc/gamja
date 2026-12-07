# Gamja Controller Helm Chart (`deploy/controller`)

`deploy/controller` deploys `gamja-controller`, providing Gamja's **1-node or 3-node Raft quorum HA (`r=3 / q=2`) control plane**, built-in ECDSA P-256 CA, single-use join token enrollment, agent discovery, Transactional Outbox, and tamper-evident BLAKE3 audit log. Each replica persists state in a 64 MiB sparse KV store on `/var/lib/gamja/controller` with zero external database dependencies.

- **Internal ports only**: `:7443` (mTLS RPC and controller quorum replication) and `:9090` (`/livez`, `/readyz`, `/metrics`). Never expose either port through an external Ingress or LoadBalancer.
- **`control_outage` boundary**: Losing 1 of 3 controllers triggers leader failover in under 3 seconds. Even if 2 of 3 controllers are lost (`control_outage`), active data-plane traffic (S3, NFS, Registry, WebDAV, Table, Block) continues over `:7000` mTLS using cached topology while control-plane mutations fail closed with `503`.

## Install from GHCR OCI Registry (3-Node Quorum HA)

Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images (`ghcr.io/gldscc/gamja-controller`) and the Helm chart (`oci://ghcr.io/gldscc/charts/gamja-controller`) are published to GHCR.

```sh
helm upgrade --install gamja-controller oci://ghcr.io/gldscc/charts/gamja-controller \
  --version 0.2.0 --namespace gamja-control --create-namespace \
  --set replicas=3 \
  --set 'networkPolicy.ingressClients[0].namespace=storage' \
  --set 'networkPolicy.ingressClients[0].podLabels.app\.kubernetes\.io/part-of=gamja'
```

- `replicas` must be `1` or `3` (even counts are rejected by `values.schema.json`).
- Single-node mode (`replicas: 1`) auto-generates its Root CA and controller certificate on first startup.
- Three-node mode (`replicas: 3`) requires initializing the ensemble PKI once with `gamja-controller init` and placing the generated `/var/lib/gamja/controller/pki` files into each replica's PVC before starting.

## Zero-Touch Kubernetes SA Auto-Enrollment (`k8sEnroll`)

Enable `k8sEnroll.enabled: true` so `deploy/helm` Pods enroll automatically via `POST /v1/ctrl/enroll-k8s` using read-only projected `serviceAccountToken`s (`audience: gamja-enroll`, `expirationSeconds: 600`) without manual `GAMJA_JOIN_TOKEN` Secrets:

```yaml
k8sEnroll:
  enabled: true
  namespace: storage
  fullnamePrefix: gamja
  audience: gamja-enroll
  issuers:
    - https://kubernetes.default.svc.cluster.local
  jwksConfigMap: k8s-oidc-jwks
```

## Production HA & Prometheus Operator Observability

Both HA disruption/placement controls and Prometheus Operator scraping are **opt-in (`enabled: false` by default)** so single-node clusters and clusters without Prometheus Operator CRDs stay compatible:

- **PodDisruptionBudget (`policy/v1`)**: Set `podDisruptionBudget.enabled: true` (defaults to `maxUnavailable: 1`, protecting Raft quorum `q=2` during voluntary node drains; `minAvailable` and `maxUnavailable` accept integers or `"N%"` strings and are mutually exclusive).
- **Topology Spread & Affinity**: Configure `topologySpreadConstraints` and `affinity` to place the 3 controller replicas across disjoint availability zones or hosts. If a `topologySpreadConstraints` entry omits `labelSelector`, the chart automatically injects the controller pod selector labels.
- **ServiceMonitor (`monitoring.coreos.com/v1`)**: Set `observability.serviceMonitor.enabled: true` to scrape `:9090/metrics` on every replica via the headless Service (`gamja.io/metrics: "true"`), matching `deploy/helm` conventions.

```yaml
replicas: 3
podDisruptionBudget:
  enabled: true
  maxUnavailable: 1
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: topology.kubernetes.io/zone
    whenUnsatisfiable: DoNotSchedule
observability:
  serviceMonitor:
    enabled: true
    additionalLabels:
      release: kube-prometheus-stack
```
