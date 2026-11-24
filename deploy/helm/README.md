# Gamja Helm chart

One StatefulSet Pod owns one Pool. The default uses a raw Block PVC and
`ReadWriteOncePod`. Use [the Filesystem profile](profiles/filesystem.yaml) for
an ordinary filesystem StorageClass. Both modes retain the standalone claim
on Helm uninstall. Keep `replicaCount: 1` for each Pool.

The chart keeps initialization, inspection, and serving as separate modes.
Supply an existing CSI provisioner, optional Ingress controller, and your own
authentication configuration.
The default `gamja:local` image is a local tag, not a published registry. Build
[the container image](../docker/server/Dockerfile), push it to your registry, and
configure its repository/tag and optional imagePullSecrets.

## Deploy storage control and S3 owners independently

Install [the control-plane chart](../control-plane) in its own namespace. See
[the independent storage control guide](CONTROL.md) for topology state,
private owner endpoints, and live activation of a reserved S3 key range.

## Enable Block CSI in the same release

Set `blockCsi.enabled: true` in the root values and put the CSI configuration
under `blockCsi`. Supply the independent Block owner routes, controller mTLS
Secret and ledger storage described in the [CSI setup guide](charts/block-csi/README.md).
Build and publish [the CSI image](../docker/block-csi/Dockerfile) and set
`blockCsi.image.repository` and `blockCsi.image.tag` as well as the server image.

```sh
helm upgrade --install gamja ./deploy/helm -n storage --create-namespace \
  -f site.yaml -f block-csi.yaml --set blockCsi.enabled=true
```

In this command `block-csi.yaml` is your site values file with the CSI settings
under `blockCsi`. The bundled CSI chart can also be
[installed independently](charts/block-csi/README.md#install). Keep an existing
standalone CSI release as the owner of its cluster-scoped resources.

## Install with a Filesystem PVC

Choose the volume mode before creating the claim. The Filesystem profile uses
`ReadWriteOnce` and a Pool image on the mounted claim. Its provisioned claim
is larger than the image so the filesystem has headroom. Set `image.tag` to
your own image tag in the site values. The example assumes
`fullnameOverride: gamja` and namespace `storage`.

```sh
helm upgrade --install gamja ./deploy/helm -n storage --create-namespace \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml \
  --set daemon.enabled=false --set formatJob.enabled=true \
  --set formatJob.operationId=init --set formatJob.acknowledgeDataDestruction=true
kubectl -n storage wait --for=condition=complete job/gamja-fmt-init --timeout=120s
```

Filesystem initialization uses `create-image`, which creates a new file
exclusively. All Pools use the single canonical on-disk format (packed tree
pages, banked witnesses, witnessed roots, and shared manifests), and serve
rejects incompatible formats rather than migrating them.
Raw initialization opens the device exclusively and scans its full contents for zeroes before writing. Use the separate [raw PVC workflow](#fresh-raw-pvc-preparation)
when using raw Block storage.

Before starting the owner, inspect the retained claim and record its Pool UUID:

```sh
helm upgrade gamja ./deploy/helm -n storage --reset-values \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml \
  --set daemon.enabled=false --set inspectionJob.enabled=true --set inspectionJob.operationId=check
kubectl -n storage wait --for=condition=complete job/gamja-ins-check --timeout=120s
kubectl -n storage logs job/gamja-ins-check
```

Check that `selection_error` is null and the listed members match. Save
`pool_id` as `storage.expectedPoolId` in `site.yaml`. Then upgrade with the
same profile and site values, with the one-off Jobs disabled.

```sh
helm upgrade gamja ./deploy/helm -n storage --reset-values \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml
kubectl -n storage wait --for=condition=Ready pod/gamja-0 --timeout=120s
```

Keep the release name and namespace on reinstall, or point
`storage.existingClaim` at the retained PVC. Use the pinned UUID and omit
initialization. Kubernetes runs the drain hook during Pod replacement. For
an `OnDelete` upgrade, replace the Pod and wait for the replacement to become
Ready.

### Prepare an approved spare PVC

Mount an existing raw Block PVC under `storage.candidateDevices` without
adding it to the startup member list. After the updated Pod starts, Volumes
shows its classification, and Operations offers the eligible add and replace
actions. Use the same claim and device path under `storage.additionalDevices`
for a confirmed active member. After a successful removal, remove the retired
claim's attachment from the values before replacing the Pod.

```yaml
storage:
  candidateDevices:
    - claimName: gamja-spare
      devicePath: /dev/gamja-spare
```

Operations also includes reconnect settings and the placement preview. Upload
an inventory JSON file to review proposed S3, NFS and Block assignments. The
preview accepts up to 64 KiB and can export the plan. Apply approved moves
through the [placement workflow](../../docs/design/multinode-architecture.md).

### Local administrator access

Use [the local console profile](profiles/local-console.yaml) for setup or
administration through Pod port forwarding. Create the referenced Secret and
include this profile when enabling the daemon. The password file should contain
the password bytes without a trailing newline.

```sh
kubectl -n storage create secret generic gamja-console-admin --from-file=password=/secure/admin-password
helm upgrade gamja ./deploy/helm -n storage --reset-values \
  -f deploy/helm/profiles/filesystem.yaml -f site.yaml \
  -f deploy/helm/profiles/local-console.yaml
kubectl -n storage port-forward pod/gamja-0 9400:9400
```

Open `http://127.0.0.1:9400/console/` and sign in as `admin`. The chart binds
the console to Pod loopback and omits its port from the Service. Use a
matching `auth.publicOrigin` if you change the local port. For shared access,
use the HTTPS and OIDC configuration below.

## Configuration and exposure

Use nonsecret values and references to existing Secrets. Example `production.yaml`:

```yaml
fullnameOverride: gamja
image:
  repository: registry.example.com/storage/gamja
  tag: release-tag
storage:
  storageClass: raw-block-csi
  capacity: 100Gi
native:
  drainTimeoutSeconds: 60
terminationGracePeriodSeconds: 120
auth:
  publicOrigin: https://gamja.example.com
  trustedProxyIPs: []
  # Actual ingress proxy Pod subnet, paired with selectors below; replace for your cluster.
  trustedProxyCIDRs: [10.240.10.0/24]
  oidc:
    issuer: https://idp.example.com
    clientId: gamja
    clientSecretEnv: GAMJA_OIDC_CLIENT_SECRET
  mappingConfigMap: gamja-external-identity-mappings
  mappingFiles: [storage-role.json]
secrets:
  environment:
    - name: GAMJA_OIDC_CLIENT_SECRET
      secretName: gamja-oidc
      key: client-secret
  # envFrom: [gamja-nonsecret-config-overrides]
ingress:
  enabled: true
  className: nginx
  authHost: gamja.example.com
  s3Host: s3.gamja.example.com
  tlsSecretName: gamja-tls
  annotations:
    nginx.ingress.kubernetes.io/force-ssl-redirect: "true"
networkPolicy:
  enabled: true
  httpNamespaceSelector:
    matchLabels: {kubernetes.io/metadata.name: ingress-system}
  httpPodSelector:
    matchLabels: {app.kubernetes.io/name: ingress-controller}
```

The placeholder domains in default values do not configure a working IdP.
External OIDC claims/resource mappings grant access with default deny; provision
valid mapping JSON in the referenced ConfigMap. These files seed missing mappings;
persisted mappings are preserved rather than overwritten by a chart upgrade. A singleton local console admin
is optional via `auth.bootstrapAdminPasswordEnv` and an existing Secret reference;
it creates no S3 credentials or NFS root identity. No local user/group/role CRUD
is deployed. Secrets are never written into a chart ConfigMap or Secret manifest.

`extraEnv` accepts nonsecret `GAMJA_CONFIG__...` leaf overrides. For example:

```yaml
extraEnv:
  - name: GAMJA_CONFIG__S3__BUCKETS
    value: '{"objects":1,"shared":2}'
  - name: GAMJA_CONFIG__LIMITS__CACHE_BYTES
    value: "1048576"
```

The runtime accepts plain/JSON-quoted strings and JSON numbers, booleans, arrays,
maps and null. Parent and child overrides cannot overlap. Secret contents belong
in `secrets.environment` (secretKeyRef) or `secrets.envFrom` (existing Secret names),
not `extraEnv.value`. The devices, control socket, binds, spool path and drain
budget are explicitly set in container env and cannot be changed by extraEnv.
This also gives them precedence over envFrom; configure those fields using the
chart's storage/native settings. A Secret containing overlapping parent objects
will fail runtime validation rather than bypass these fields. Auth secret readers
also support a named `_FILE` variable for externally mounted secret files, but
this chart's built-in secret references use environment values.

The optional standard v1 Ingress routes `/` directly on separate auth/console and
S3 hosts. It requires an existing TLS Secret, an explicit class and a matching
HTTPS `auth.publicOrigin`. It never rewrites Host or paths; common rewrite
annotations are rejected because they invalidate S3 SigV4. Configure your
controller's HTTPS redirect and forwarded-HTTPS headers correctly. Configure S3
clients for path-style bucket addressing against the single S3 hostname; this
chart does not provision wildcard bucket DNS/TLS. Preserve Host, the encoded
request path, headers and object bytes end to end: disable S3 request/response
compression transformations, request decompression and body rewrites at the
proxy. Match its body-size/time limits to the application and avoid an extra
unbounded proxy upload spool. The chart
does not install TLS in the application container. Never trust all client/Pod
CIDRs merely to make forwarded headers work: scope actual proxy addresses and
pair them with ingress namespace/Pod NetworkPolicy selectors. Loopback defaults
do not authorize remote ingress requests.

NetworkPolicy is optional and ingress-only. With no allowed CIDRs/selectors it
denies all incoming traffic to the owner. HTTP, NFS and health exceptions are
separate; NFS is never exposed through HTTP Ingress. OIDC discovery/token/JWKS and
DNS egress remain subject to your namespace/cluster policy. Check your CNI's node
probe behavior and supply healthCIDRs if necessary. Service type defaults to
ClusterIP; LoadBalancer and annotations are configurable.

## Fresh raw PVC preparation

Default storage is a standalone retained Block PVC named `<fullname>-data`, even
while the daemon is disabled. This supports preparation before any owner starts.
Alternatively use storage.existingClaim, or storage.claimMode=template for a
StatefulSet claim template. An existing claim must already be volumeMode=Block.
Access mode defaults to ReadWriteOncePod; an explicit ReadWriteOnce fallback
requires the operator to enforce single-Pod ownership separately.

Commands below are instructions for the operator, not Helm hooks. Review them
and substitute your release, namespace and values. The chart tests never execute
them against a cluster.

```sh
# Provision the primary PVC only; no daemon and no formatter starts.
helm install gamja ./deploy/helm -n storage -f production.yaml \
  --set daemon.enabled=false --set ingress.enabled=false

# Render the ONE-OFF Job separately. Keep formatJob.enabled=false in production.yaml.
helm template gamja ./deploy/helm -n storage -f production.yaml \
  --set daemon.enabled=false --set ingress.enabled=false \
  --set formatJob.enabled=true --set formatJob.acknowledgeDataDestruction=true \
  --set-string formatJob.operationId=init01 \
  --show-only templates/format-job.yaml > format-job.yaml

# Explicit operator action only, after confirming the PVC and absent daemon:
kubectl -n storage create -f format-job.yaml
kubectl -n storage wait --for=condition=complete job/gamja-fmt-init01 --timeout=600s
kubectl -n storage logs job/gamja-fmt-init01
kubectl -n storage delete job/gamja-fmt-init01 --wait=true

# The Job Pod must be gone so RWOP/CSI ownership is released.
helm upgrade gamja ./deploy/helm -n storage -f production.yaml \
  --set daemon.enabled=true --set formatJob.enabled=false
```

The Job has parallelism/completions 1, backoffLimit 0, a deadline and a TTL. It
mounts exactly the same primary PVC as the daemon and passes both
`--destroy-existing-data` and `--require-blank-device`. The latter locks the
raw device and checks all bytes before writing. Explicit initialization
acknowledgement is still required. The daemon-disabled guard must reflect the actual cluster:
wait for old owner Pods to terminate, including their drain hooks, before running
a formatter. RWOP and the runtime exclusive owner lock add independent fencing.
Use inspection to classify an interrupted initialization before retrying.

There is no initContainer, automatic init hook or periodic format hook. Do not
leave formatJob enabled in the normal release: TTL deletes only the Job/Pod,
never the PVC. The standalone PVC has Helm resource-policy keep; claim-template
PVCs use StatefulSet's default retention. Neither upgrade nor uninstall is a data
erasure workflow. Reusing a retained PVC after uninstall is explicit via
storage.existingClaim. Claim templates cannot be formatted while their
StatefulSet is disabled unless the resulting claim is supplied as existingClaim;
standalone mode is the simpler initial workflow.

## Independent Block Pool

Enable `block.enabled` and set `block.existingClaim` to a separate Filesystem
PVC. Set `block.writer` to the nonzero 32-digit hex writer ID and reference the
existing token Secret with `block.tokenSecretName` and `block.tokenSecretKey`.
The chart mounts the PVC at `/var/lib/gamja/block` for `pool.img`.
`block.memoryBytes` is carved from the node Store memory budget (auto-sized from
Pod cgroup `memory.max` when `native.limits.memory_bytes` is omitted, or the
explicit `native.limits.memory_bytes` override). When `native.limits.memory_bytes`
is explicitly configured, Helm template validation rejects
`block.memoryBytes >= native.limits.memory_bytes`.
The Block endpoint listens on `127.0.0.1:19080` inside the owner Pod.

Before enabling the owner, prepare the new image on the Block PVC with
`gamja native create-image`. Mount the chart's `block-owner.toml` and the PVC
at the same path in the offline maintenance Pod. Use `gamja native block
create-volume` and `attach` with that configuration before starting the owner.
Wait for the owner Pod to drain and terminate before any future offline access.
Device-level isolation depends on the PVC's actual backing device placement.

## Drain, replacement and additional members

The StatefulSet is hardcoded replicas=1 and updateStrategy=OnDelete. Helm upgrades
change the desired template but do not automatically replace the Pod. HPA and
replica counts other than one are rejected. For an intentional replacement:

```sh
helm upgrade gamja ./deploy/helm -n storage -f production.yaml
kubectl -n storage exec gamja-0 -- /usr/local/bin/gamja native control \
  /run/gamja/control/owner.sock drain
kubectl -n storage delete pod gamja-0 --wait=true
```

The preStop hook also requests drain before termination. Kubernetes starts the
grace countdown before that hook; the chart enforces termination grace at least
`drainTimeoutSeconds + 35`. If drain cannot finish, do not treat a timeout as a
successful handoff. A lost node/forced deletion still requires the storage
system's fencing and recovery; RWOP/OnDelete are not availability or power-loss
proofs. Startup/readiness use /readyz and liveness uses /livez on private port
9090. Health is not exposed by the application Service.

For a Pool whose extra raw PVCs were already joined through explicit offline
maintenance, configure existing members:

```yaml
storage:
  existingClaim: gamja-primary
  additionalDevices:
    - {claimName: gamja-member-1, devicePath: /dev/gamja1}
```

Up to 31 extras are mounted as volumeDevices and included in DEVICES in order.
Claims and paths must be distinct. The chart does not join, format, grow or
hot-attach a member; stop/drain, perform offline maintenance, then replace the
Pod with the complete existing Group membership. A fresh format Job rejects
additionalDevices entirely and formats only its explicitly selected primary.

## Runtime permissions and limits

The image's normal UID is 10001; this raw-block chart explicitly defaults to UID
0 because many CSI drivers expose block devices as root-owned. It does not use
privileged mode, CAP_SYS_ADMIN, hostPath, host networking or privilege escalation.
All capabilities are dropped, root filesystem is read-only, seccomp is
RuntimeDefault, and no service-account token or RBAC is requested. If your CSI
supports nonroot device ownership, set runAsUser/runAsGroup/fsGroup accordingly
and verify raw device access; fsGroup alone does not universally change block
permissions. A namespace enforcing nonroot-only policy needs that CSI setup.

The control parent and transient S3 spool are disk-backed emptyDirs. The app
creates /run/gamja/control privately as mode0700; the chart never precreates the
control directory with broad permissions. Native acknowledged data, multipart
parts, auth records and replay state remain on the raw Pool. Spool size and
resources include explicit ephemeral storage settings. `native.limits` defaults to
`{}` so `[limits]` is omitted from `native.toml` and the daemon auto-sizes its
requested-memory Store budget from the Pod's cgroup memory limit (cgroup v2
`memory.max` / v1 `memory.limit_in_bytes`, falling back to host RAM): 65% of the
effective container limit with a 20 MiB auto floor (clamping down safely to the
2,195,584-byte store minimum only when the cgroup limit itself is below 20 MiB),
and ~60% of that budget assigned to the sharded S3-FIFO + B+Tree branch-priority
elastic page cache (which automatically yields unpinned cache pages under general
allocation pressure). With the chart's default 256 MiB container memory limit
(`resources.limits.memory: 256Mi`), auto-sizing derives ~166 MiB of Store budget
(~100 MiB elastic cache) with no manual tuning; setting explicit keys under
`native.limits` (or `GAMJA_CONFIG__LIMITS__*` in `extraEnv`) overrides the
auto-sized values. Native requested-memory accounting remains separate from
process RSS and the container memory limit; the chart claims neither a 30 MB idle
ceiling nor a p99.

NFS is opt-in TCP/2049 with explicit client IPs, root squash, POSIX ownership and
separate NetworkPolicy CIDRs. AUTH_SYS clients must be on a trusted network.
Affinity, node selectors and tolerations apply to owner and format Job so a local
CSI volume can use its topology constraints.

## Kubernetes references

```sh
helm lint --strict deploy/helm
```

Official references: [raw Block PVCs and access modes](https://kubernetes.io/docs/concepts/storage/persistent-volumes/#raw-block-volume-support),
[ReadWriteOncePod CSI/version requirements](https://kubernetes.io/docs/tasks/administer-cluster/change-pv-access-mode-readwriteoncepod/),
[OnDelete StatefulSet updates](https://kubernetes.io/docs/concepts/workloads/controllers/statefulset/#update-strategies),
[preStop and the termination budget](https://kubernetes.io/docs/concepts/containers/container-lifecycle-hooks/#hook-handler-execution).

`extraEnv` also accepts optional nonsecret `GLIBC_TUNABLES`, applied by libc before process startup. For the measured candidate profile, set `glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072`; it is not enabled by chart defaults and is not a protocol standard. Native small-object/worker defaults are 1 MiB and 2/2 and can be overridden with `GAMJA_CONFIG__STORAGE__SMALL_OBJECT_THRESHOLD_BYTES`, `GAMJA_CONFIG__S3__STORAGE_WORKERS`, and `GAMJA_CONFIG__S3__READ_WORKERS`. See [numeric policy](../../dev/benchmarks/numeric-policy.md).

## Optional OCI registry

`registry.enabled` defaults to `false`. Enable it with the existing external OIDC
configuration, an HTTPS `registry.publicOrigin`, and actual TLS proxy
`trustedProxyIPs`/`trustedProxyCIDRs`. Empty `roles` denies every request. The
native role records use snake_case fields, for example:

```yaml
registry:
  enabled: true
  publicOrigin: https://registry.example.com
  trustedProxyCIDRs: [10.240.10.0/24] # Replace with the actual ingress proxy network.
  roles:
    - name: engineering
      enabled: true
      groups_any: [engineering]
      repositories:
        - repository: engineering/*
          pull: true
          push: true
```

Docker Basic login uses `engineering` as username and a short-lived external OIDC
JWT as password (`docker login --password-stdin`). Aliases must be colon-free
ASCII. S3 STS keys and the local console admin password do not grant registry
access. JWT signature/issuer/audience/expiry use the existing bounded verifier;
renew the JWT and log in again after expiry. Its audience must match the configured
OIDC client; opaque OAuth access tokens are not accepted. This is Basic over TLS, not a Docker
Bearer token service or a local account directory. The writer example grants
pull explicitly because Docker push normally HEADs blobs. `delete` and `catalog`
are separate opt-in rights. `*` repository patterns include `/`; selectors match
exact subjects, groups or roles, and `allow_any_authenticated` defaults false.

The Service adds port `registry` (default 5000) when enabled. With
`ingress.enabled`, `ingress.registryHost` must equal the registry origin host and
differ from the auth/S3 hosts. The existing TLS Secret must cover all enabled
hosts. The controller must preserve Host/path/query and opaque layer bytes,
forward HTTPS correctly, and disable compression transformations. Do not add URL
rewrites. The application verifies the actual proxy peer and advertised Host;
direct untrusted HTTP is rejected without a Basic challenge. Keep the Service
private and use NetworkPolicy to allow only the configured ingress proxy.

Registry transient input uses `/var/spool/gamja/registry` in the existing disk
`emptyDir`. Size that volume and ephemeral-storage limits for the combined
configured S3/registry spool quotas. Acknowledged upload state and content live in
the raw Pool. Registry limits, worker counts and role records support typed
`GAMJA_CONFIG__REGISTRY__...` overrides (`ROLES` is a JSON array). Existing Secret
references and `_FILE` inputs continue to supply OIDC secrets; roles contain no
passwords. Registry shutdown and blocking workers participate in readiness/drain
before ownership is released.

Registry and S3 work directories must be distinct and non-overlapping; the chart
uses sibling directories. Native validation compares resolved lexical paths
(including `.`/`..`) without requiring them to exist. Do not use symlink/bind-mount
aliases for these private protocol directories. Each protocol cleans up its own
unacknowledged `temporary` files.

Registry's default 4 MiB manifest cap satisfies OCI's recommendation to support
pushes of at least 4 megabytes (a SHOULD, not a mandatory 4 MiB constant). Gamja's
configurable implementation range is 4–16 MiB. The default
16 connections, 4 active requests, 2 storage workers and 15-second request timeout
are operator-selected resource policies, not OCI constants. All are configurable
through chart values or typed environment leaves. `manifestMemoryBytes` must be
at least four times `maxManifestBytes`, and the request timeout plus two seconds
must fit the native drain timeout.

See the [OCI manifest-size recommendation](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pushing-manifests). OCI requires support for concurrent uploads but does not prescribe a fixed concurrency, worker count or timeout value.

S3 and registry each expose `streamBufferBytes` (65,536 default;4KiB..256KiB) and
`streamBufferCount` (2 default;1..8), mapped to typed native configuration and the
matching `GAMJA_CONFIG__{S3,REGISTRY}__STREAM_BUFFER_{BYTES,COUNT}` overrides. The
reusable bridge counts queued and in-flight frames within the same slot cap,
charges the existing shared native memory budget before allocating, and releases
that charge only after the final frame owner drops. Known short transfers use
fewer/smaller buffers. No memory limit is increased. These values are operational
policies rather than S3/OCI constants, and do not alter CDC or page formats.

WebDAV shares the auth HTTP listener and its public origin at `/dav/SHARE/`; the
chart's auth ingress path `/` already covers it. NFS must be enabled, and clients
need OIDC RBAC grants for the corresponding shares/files. An external single-origin
proxy can route `/dav` and `/dav/*` alongside console/auth paths to the auth service.
Preserve DAV methods, Destination/If/lock headers and bodies; standard HTTP ingress
does not replace the separate native NFS TCP service.
