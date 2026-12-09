# Gamja MSA Helm Chart (`deploy/helm`)

This chart deploys Gamja's **2-Zone / 4-Port MSA topology** on Kubernetes. Stateful storage ownership (`gamja-agent` StatefulSet) is isolated from stateless `gamja-console`, optional `gamja-autopilot` (`autopilot.enabled: false` by default), and protocol gateway Deployments (`gw-s3`, `gw-nfs`, `gw-registry`, `gw-webdav`, `gw-table`) for non-disruptive gateway rolling updates and strict network boundaries.

## 1. Workloads and Network Isolation

| Component | Kubernetes Resource | Ports | Zone / NetworkPolicy |
| --- | --- | --- | --- |
| `gamja-agent` | StatefulSet (`OnDelete`, `replicas: 1\|3`) | `:7000` `GJRPC01` mTLS, `:9090` | **Zone 2 internal only** (`gamja-agent-internal`; never exposed to Ingress) |
| `gamja-console` | Deployment (stateless, `10001:10001`) | `:8080` HTTP, `:9090` | **Zone 1** (Ingress proxy only; zero LLM keys or external egress; optionally proxies to `gamja-autopilot` via `GAMJA_AUTOPILOT_URL`) |
| `gamja-autopilot` | Deployment (optional, `autopilot.enabled=true`, default `false`) | `:8082` HTTP, `:9090` | **Zone 2 internal** (`:7443` mTLS to controller; sole pod granted external LLM egress on `443`/`11434`) |
| `gamja-gw-s3` | Deployment (stateless, `10001:10001`) | `:9000` HTTP, `:9090` | **Zone 1** (Ingress proxy only) |
| `gamja-gw-nfs` | Deployment (optional, `nfs.enabled=true`) | `:2049` TCP, `:9090` | **Zone 1** (restricted to `networkPolicy.nfsCIDRs`) |
| `gamja-gw-registry` | Deployment (optional, `registry.enabled=true`) | `:5000` HTTP, `:9090` | **Zone 1** (Ingress proxy only) |
| `gamja-gw-webdav` | Deployment (optional, `webdav.enabled=true`) | `:8081` HTTP, `:9090` | **Zone 1** (Ingress proxy only) |
| `gamja-gw-table` | Deployment (optional, `table.enabled=true`) | `:8000` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` and `gw-function` peers only) |
| `gamja-gw-sqs` | Deployment (optional, `sqs.enabled=true`) | `:8085` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` and `gw-function` peers only) |
| `gamja-gw-function` | Deployment (optional, `function.enabled=true`) | `:8087` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data` and `gw-s3` peers only; egress confined by `gw-function-egress` to agent, controller, DNS, opted-in data gateways, and public HTTPS `443` minus all private ranges) |
| `gamja-id` | Deployment (optional, `idVault.enabled=true`) | `:8084` HTTP/2 + HTTP/1.1 cluster mTLS, `:9090` | **Zone 1** (`edge-data`, `gw-rdb`, `gw-s3` peers; opt-in `idVault.externalEgressCIDRs` on `443`/`587`/`465`) |
| `gamja-edge-data` | Deployment (rendered when the Ingress publishes `tableHost`/`sqsHost`/`functionHost`/`rdbDataHost`/`idVaultHost`; requires `connection.mode: cluster`) | `:8443` plaintext h2c/HTTP/1.1, `:9090` | **Zone 1** (Ingress controller only; enrolls `PeerRole::Edge` via ServiceAccount `<fullname>-edge` and dials the gateways above over HTTP/2 mTLS; egress limited to controller `:7443`, DNS, and those gateway ports) |
| `csi` (`charts/csi`) | Optional subchart (`csi.enabled=true`) | Unix socket, `:9090` | Connects to `gamja-agent:7000` via SPIFFE mTLS + Linux kTLS |

Install the control plane (`gamja-controller`, `:7443` mTLS) in a separate namespace using [`deploy/controller`](../controller/README.md). In `connection.mode: cluster`, all Pods enroll automatically via `POST /v1/ctrl/enroll-k8s` using read-only projected `serviceAccountToken`s (`audience: gamja-enroll`, `expirationSeconds: 600`, mounted at `/var/run/secrets/gamja.io/serviceaccount/token` with `automountServiceAccountToken: false`) and optional `connection.controllerCaPin`. For a small single-node release without a controller, set `connection.mode: direct` and provide `connection.directTlsSecret`. Outbound LLM network egress (`443`/`11434`) and `GAMJA_AI_API_KEY` are isolated exclusively to `gamja-autopilot` when `autopilot.enabled=true`.

### Function egress isolation

`gamja-gw-function` runs tenant code, so the chart rejects `function.enabled=true` unless `networkPolicy.enabled=true`. Use a CNI that enforces egress policies:

- If the controller runs in another namespace, add it to `networkPolicy.internalPeers`; otherwise `gw-function` cannot reach `:7443` to enroll. The agent policy also grants these peers `:7000`.
- `function.externalEgressCIDRs` replaces broad public HTTPS egress with a public-only allowlist. `function.egressBlockedCIDRs` instead subtracts more ranges from it; add any publicly addressed node, Pod, or Service CIDRs.
- `function.internalGatewayAccess.enabled=true` opens only the enabled `gw-s3`, `gw-sqs`, and `gw-table` ports to functions.

The Function container uses `bwrap --unshare-user`. The node and container runtime must permit unprivileged user namespaces, setup of a private network namespace, and a fresh procfs mount. On AppArmor-enabled nodes, load the distribution's Bubblewrap user-namespace profile where required. Verify a real invocation on the target runtime before routing tenant workloads. If namespace setup fails, the gateway fails closed and records a bounded launcher diagnostic in its logs.

Chunked Function create and code update requests reserve their configured `max_body_bytes` from the gateway's shared body budget while being read. For an authorized S3-backed request, the gateway releases the raw JSON and retains a reservation based on the received body size for the parsed request. The S3 code download reserves up to 50 MiB from the same budget. Concurrent requests and downloads can receive HTTP 429 when the budget is exhausted.

## 2. Storage Retention and Elastic Memory Sizing

- **Raw Block default**: When `storage.volumeMode: Block`, the chart provisions a single self-contained raw-block PVC (`ReadWriteOncePod`, `helm.sh/resource-policy: keep`) with embedded approval journal, overlay WAL, and slab shard regions. For regular filesystem PVCs, use [`profiles/filesystem.yaml`](profiles/filesystem.yaml).
- **Cgroup elastic memory sizing**: `agent.limits` defaults to `{}`, omitting `[limits]` from the rendered `agent.toml`. `gamja-agent` reads the Pod's cgroup `memory.max` and automatically sizes the Store budget (65% of effective limit, 20 MiB floor) and ~60% elastic S3-FIFO page cache.
- **Explicit one-off initialization and inspection Jobs**: There are no auto-format hooks or initContainers. Set `daemon.enabled=false` and run `formatJob` (`gamja storage format-device` or `create-image`) or `inspectionJob` (`gamja storage inspect-devices /etc/gamja/agent.toml`) explicitly.

## 3. Install from GHCR OCI Registry

Prebuilt multi-arch (`linux/amd64`, `linux/arm64`) images and Helm charts are published to GHCR (`ghcr.io/gldscc/gamja-*` and `oci://ghcr.io/gldscc/charts/gamja`).

```sh
# 1) Run explicit one-off storage initialization (Filesystem profile example)
helm upgrade --install gamja oci://ghcr.io/gldscc/charts/gamja \
  --version 0.2.0 -n storage --create-namespace \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml \
  --set daemon.enabled=false --set formatJob.enabled=true \
  --set formatJob.acknowledgeDataDestruction=true --set formatJob.operationId=init01

# 2) Start cluster workloads (disable formatJob)
helm upgrade gamja oci://ghcr.io/gldscc/charts/gamja \
  --version 0.2.0 -n storage --reset-values \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml
```

For local chart development and linting from source:

```sh
helm lint --strict ./deploy/controller ./deploy/helm ./deploy/helm/charts/csi
```

## 4. Kubernetes Projected ServiceAccount Token IRSA & Workload OIDC

Gamja supports AWS IRSA-compatible `AssumeRoleWithWebIdentity` for Kubernetes workloads via `gamja-id` (`:8084 /sts`) using `projected.sources[].serviceAccountToken` (up to 16 federated issuers alongside primary interactive SSO), as well as long-lived AWS-standard static access keys (`AKIA...` via `/auth/v1/static-keys`).

Configure trusted cluster OIDC issuers in `auth.workloadOidcIssuers` (rendered into `console.toml` as `[[auth.workload_oidc_issuers]]` to seed canonical `_gamja.idp.oidc` for `gamja-id` STS):

```yaml
auth:
  workloadOidcIssuers:
    - name: k8s-prod
      issuerUrl: https://kubernetes.default.svc.cluster.local
      audiences:
        - gamja-sts
      allowedAlgorithms:
        - RS256
        - ES256
        - EdDSA
      # Optional: override JWKS URI when the issuer URL is not directly reachable from Gamja Pods.
      jwksUriOverride: ""
      enabled: true
```

Standard Kubernetes workload Pod/Deployment configuration (see [`examples/k8s-irsa-workload.yaml`](examples/k8s-irsa-workload.yaml)):

- Set `automountServiceAccountToken: false` on the Pod/ServiceAccount and mount a dedicated `projected.sources[].serviceAccountToken` volume with `audience: gamja-sts`, `expirationSeconds: 3600`, and `path: token`.
- Set `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE=/var/run/secrets/gamja.io/serviceaccount/token` on the workload container.
- Bind `k8s_namespace`, `k8s_service_account`, and `k8s_pod` claims in Role trust/identity policies using `${aws:PrincipalTag/*}` and External-IdP `AssumeRoleWithWebIdentity` (declaratively applied via `gamja authz apply -f authz.yaml` and verified with `gamja authz explain` -> `ASIA...` temporary credentials from `gamja-id` `:8084 /sts`, optional `Policy` narrowing and single-hop `AssumeRole`).

## 5. Production High Availability (PDB, HPA, Topology Spread, and Affinity)

Production HA extensions are **opt-in (`enabled: false` by default)** so single-node or lightweight clusters stay minimal and non-breaking:

- **PodDisruptionBudget (`policy/v1`)**: Enable `<component>.podDisruptionBudget.enabled: true` on `agent`, `console`, `autopilot`, `s3`, `table`, `nfs`, `registry`, or `webdav`. Defaults to `maxUnavailable: 1` when neither `minAvailable` nor `maxUnavailable` is set (both accept an integer or `"N%"` string, and are mutually exclusive).
- **HorizontalPodAutoscaler (`autoscaling/v2`)**: Enable `<component>.autoscaling.enabled: true` on stateless gateways (`s3`, `table`, `nfs`, `registry`, `webdav`) or `console`. When enabled, `spec.replicas` is omitted from the target Deployment so Helm upgrades do not overwrite HPA-managed replica counts. Supports `minReplicas`, `maxReplicas`, `targetCPUUtilizationPercentage`, `targetMemoryUtilizationPercentage`, and `behavior`.
- **Topology Spread & Affinity**: Configure global `topologySpreadConstraints` / `affinity` at the chart root or override per component (`<component>.topologySpreadConstraints`, `<component>.affinity`). If a `topologySpreadConstraints` entry omits `labelSelector`, the chart automatically injects the component's `matchLabels` so pods spread independently per component across zones or hosts.

```yaml
agent:
  replicaCount: 3
  podDisruptionBudget:
    enabled: true
    maxUnavailable: 1
  topologySpreadConstraints:
    - maxSkew: 1
      topologyKey: topology.kubernetes.io/zone
      whenUnsatisfiable: DoNotSchedule

storage:
  claimMode: template
  storageClass: fast-block

s3:
  podDisruptionBudget:
    enabled: true
    minAvailable: 1
  autoscaling:
    enabled: true
    minReplicas: 2
    maxReplicas: 8
    targetCPUUtilizationPercentage: 75

topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: ScheduleAnyway
```

## 6. Optional Prometheus Operator & Grafana Auto-Provisioning

All components expose `:9090/metrics` internally. Opt in to `ServiceMonitor`, `PrometheusRule`, and Grafana sidecar dashboard `ConfigMap`s (all `enabled: false` by default so clusters without Prometheus Operator CRDs stay compatible):

```sh
helm upgrade --install gamja ./deploy/helm -n storage \
  --set observability.serviceMonitor.enabled=true \
  --set observability.prometheusRule.enabled=true \
  --set observability.grafanaDashboards.enabled=true
```

See [`deploy/observability/README.md`](../observability/README.md) for the full dashboard inventory, alert catalog, and verified `:9090/metrics` reference.
