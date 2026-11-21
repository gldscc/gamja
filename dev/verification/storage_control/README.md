# Storage control outage and S3 owner activation

Verified on 2026-11-21 with an isolated Linux arm64 Colima VM, four vCPUs, and
separate Docker network namespaces for the gateway, control authority and both
object owners. Each Pool used a separate Docker volume backed by one virtual
disk. The authority used a separate state volume. Control and owner RPCs used
real mTLS. The S3 client ran on the host and used verified SigV4 credentials.

The test stopped the authority with SIGKILL. Registration, placement and route
publication failed while existing S3 PUT and GET succeeded. After authority
restart, the gateway assigned an empty reserved interval without restarting.
The first owner stayed online. A second authority outage, gateway restart and
new owner restart preserved all three sentinel objects.

## Load results

Each cell ran 120 PUTs and 120 GETs of 1 MiB with four client workers and fixed
server limits. Requests used fresh incompressible data and reused each worker's
HTTP connection. All requests in the table succeeded. The one-owner cases used
keys from the existing interval. Two-owner cases split otherwise equivalent
traffic evenly across the existing and newly activated intervals. The ABBA cells
ran after publishing the second interval to hold topology and process state
constant.

| Cell | PUT MiB/s | PUT p99 ms | GET MiB/s | GET p99 ms |
|---|---:|---:|---:|---:|
| Before activation | 204.59 | 34.367 | 356.39 | 14.376 |
| A1, one owner | 201.19 | 33.386 | 355.24 | 16.612 |
| B1, two owners | 164.69 | 46.445 | 352.44 | 15.552 |
| B2, two owners | 211.90 | 33.866 | 378.06 | 13.510 |
| A2, one owner | 199.35 | 34.720 | 331.95 | 29.631 |

An earlier run on the same VM measured 213.85–219.46 MiB/s for two-owner PUT and
201.98–204.13 MiB/s for one-owner PUT in its ABBA cells. The direction varied
between runs. These tests establish routing and recovery across independent
processes and do not establish the sustained throughput of separate physical
nodes or SSDs. Kubernetes manifests were rendered and checked separately.

## Reproduce

Use a dedicated Docker context with the workspace visible to its daemon.
Python 3.11+, Docker, and OpenSSL are needed on the client. The program creates
unique temporary resources, uses a private bridge subnet, and confirms their
removal at exit. The image builds and the Docker host are managed by the caller. Pass `--smoke`
for the image separation, authority outage, live activation and recovery checks.

```sh
docker --context storage-test build -f deploy/docker/server/Dockerfile -t gamja:control-verification .
docker --context storage-test build -f deploy/docker/control-plane/Dockerfile -t gamja-control-plane:control-verification .
PYTHONDONTWRITEBYTECODE=1 python3 dev/verification/storage_control/run.py --context storage-test
mise run test control-plane
cargo test --locked -p gamja-block-csi durable_attach_retry
```

## Separate deployment verification

The dedicated authority and data images were built and checked on Linux. Each
image contained only its role's executable. The Docker smoke test repeated the
authority outage, mTLS owner activation and acknowledged-data recovery with the
two images.

On an isolated K3s 1.35.0 VM, the authority and gateway Helm releases ran in
different namespaces with separate Secrets and Filesystem PVCs. An allowed
management Pod authenticated successfully, and a sibling with identical
credentials was blocked by the ingress policy. An outbound TCP connection from
the authority was denied, succeeded with a temporary exact allow rule, and was
denied again after the test rule was removed. The managed gateway regained
readiness after a Pod restart with the authority scaled to zero.
