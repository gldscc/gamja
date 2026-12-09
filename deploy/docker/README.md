# Gamja Docker Compose MSA Runbook

This directory provides Gamja's **2-Zone / 4-Port MSA network topology**, 11 minimal non-root (`10001:10001`) component Dockerfiles, a profile-based single-node stack (`compose.yaml`), an optional AI Autopilot overlay (`compose.autopilot.yaml`), a controller-free single-node direct bypass overlay (`compose.direct.yaml`), and a 3-node HA local lab (`compose.ha.yaml`). Run all Compose commands from `deploy/docker` using Docker Compose v2.

## 1. 2-Zone / 4-Port Network Topology

| Network Zone | Isolation | Published Host Ports | Internal Services & Ports |
| --- | --- | --- | --- |
| **Zone 1 (`gamja-public`)** | Edge-facing bridge | **`:443` (HTTPS)** -> `gamja-proxy` (Caddy)<br>**`:2049` (TCP, optional)** -> `gamja-gw-nfs` (`--profile nfs`) | `gamja-gw-s3:9000`, `gamja-console:8080`, `gamja-gw-registry:5000`, `gamja-gw-webdav:8081`, `gamja-gw-table:8000` (not published to host) |
| **Zone 2 (`gamja-internal`)** | **`internal: true`** (no internet/host routing) | **None (never publish externally)** | **`:7000` (`GJRPC01` mTLS)** -> `gamja-agent`<br>**`:7443` (mTLS)** -> `gamja-controller`<br>**`:8082` (HTTP, optional)** -> `gamja-autopilot` (`compose.autopilot.yaml`)<br>`:9090` (internal `/livez`, `/readyz`, `/metrics`) |

- `gamja-proxy` attaches only to `gamja-public` and has no network route to `gamja-agent:7000` or `gamja-controller:7443`.
- `gamja-controller` and `gamja-agent` attach only to `gamja-internal` and publish zero host ports.
- All containers run on Debian Bookworm Slim with `user: "10001:10001"`, `read_only: true`, `cap_drop: [ALL]`, `no-new-privileges:true`, `pids_limit`, memory caps, and `GLIBC_TUNABLES`.

## 2. Build Images and Initialize Storage Explicitly

Gamja never auto-formats storage on startup. Prepare `.env` and the bootstrap admin password file, then run the `--profile init` containers once.

```sh
# 1) Configure environment and bootstrap admin password
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password

# 2) Validate Compose rendering
docker compose --env-file .env config --quiet

# 3) Build per-component MSA images (or run `mise run build docker` from repo root)
docker compose --env-file .env build
docker compose --env-file .env --profile init --profile nfs --profile registry --profile webdav --profile table build

# 4) Initialize the pool image and controller Root CA/PKI once (network_mode: none)
docker compose --env-file .env --profile init run --rm init-storage
docker compose --env-file .env --profile init run --rm init-controller
```

Keep `secrets/` at mode `0700`. Give `secrets/admin-password` mode `0444` (or `chown 10001:10001 && chmod 0400` on Linux) so UID `10001` can read `/run/secrets/bootstrap_admin`. Never store plaintext passwords in `.env` or YAML, and do not set both `GAMJA_ADMIN_BOOTSTRAP_PASSWORD` and `GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE`.

`init-controller` atomically writes `ca.crt`, `tls.crt`, `tls.key`, and `ca-seed.json` (`0600`) into `/var/lib/gamja/controller/pki` inside `controller-state` and prints the `ca_sha256_pin`.

## 3. Start Controller and Issue Join Tokens

The default profile starts `gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-s3`, and `gamja-proxy`. Start `gamja-controller` first, issue one-time join tokens per role, save them to `.env`, and start the remaining services:

```sh
# 1) Start the controller and wait until healthy
docker compose --env-file .env up -d gamja-controller
docker compose --env-file .env ps gamja-controller

# 2) Issue one-time join tokens (format: gjt1.<id>.<secret>.<ca_pin>)
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki agent gamja-agent-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki console gamja-console-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki gateway-s3 gamja-gw-s3-1 900 1

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki edge gamja-edge-data-1 900 1
```

List or revoke unused tokens at any time:

```sh
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token list https://gamja-controller:7443 /var/lib/gamja/controller/pki

docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token revoke https://gamja-controller:7443 /var/lib/gamja/controller/pki <TOKEN_ID_32HEX>
```

Set `GAMJA_AGENT_JOIN_TOKEN`, `GAMJA_CONSOLE_JOIN_TOKEN`, `GAMJA_GW_S3_JOIN_TOKEN`, and `GAMJA_EDGE_DATA_JOIN_TOKEN` in `.env`, then start the stack:

```sh
docker compose --env-file .env up -d
```

- On first boot, each service generates a local ECDSA P-256 keypair and submits its public key with a proof-of-possession signature to obtain a 30-day certificate with a SPIFFE URI SAN (`spiffe://gamja.local/role/<role>/id/<node_id>`), persisted in `*-pki` (`/run/gamja/pki`, mode `0600`).
- Join tokens are single-use (`401`/`409` on replay). Once enrolled, you can clear `GAMJA_*_JOIN_TOKEN` in `.env`; restarts reuse the persisted `*-pki` volume and auto-renew after 20 days.

## 4. Optional Protocol Profiles (NFS / Registry / WebDAV / Table)

Enable extra gateways selectively. Before first start, issue a join token for that role (`gateway-nfs`, `gateway-registry`, `gateway-webdav`, `gateway-table`) and add it to `.env`.

### 4.1 NFSv4 (`--profile nfs`, TCP `:2049`)

```sh
# Set trusted NFS client IP/CIDRs in .env (default: 172.30.94.1/32)
# GAMJA_NFS_ALLOWED_PEERS=172.30.94.1/32,10.20.30.0/24
docker compose --env-file .env --profile nfs up -d gamja-gw-nfs
```

`:2049` binds to `127.0.0.1:2049` on the host. On Linux, mount with `mount -t nfs4 -o vers=4.0,proto=tcp,port=2049 127.0.0.1:/ /mnt/gamja`. Because NFS `AUTH_SYS` is separate from OIDC, only allow trusted client CIDRs in `GAMJA_NFS_ALLOWED_PEERS`.

### 4.2 OCI Container Registry (`--profile registry`, `/v2/*`)

```sh
# Repository access is governed by Pure Role-Only IAM (`registry:Pull` / `registry:Push` on `arn:gamja:registry:::repository/*`; seed roles with GAMJA_AUTHZ_BOOTSTRAP_FILE)
docker compose --env-file .env --profile registry up -d gamja-gw-registry
```

`gamja-proxy` routes `https://localhost/v2/*` to `gamja-gw-registry:5000` without opening an extra host port.

### 4.3 WebDAV (`--profile webdav`, `/dav/*`)

```sh
docker compose --env-file .env --profile webdav up -d gamja-gw-webdav
```

`gamja-proxy` forwards `https://localhost/dav/*` to `gamja-gw-webdav:8081` while preserving `Authorization`, `Destination`, `If`, and Lock headers.

### 4.4 DynamoDB-Compatible Table & Vector Search (`--profile table`)

```sh
docker compose --env-file .env --profile table up -d gamja-gw-table
```

`gamja-proxy` forwards requests carrying `X-Amz-Target: DynamoDB_*` or `GamjaVector_*` to `gamja-gw-table:8000` over HTTPS on `:443`.

### 4.5 IdP + Vault KMS/Secrets/STS (`--profile id-vault`)

```sh
docker compose --env-file .env --profile id-vault up -d gamja-id
```

`gamja-proxy` forwards `X-Amz-Target: TrentService.*` (KMS), `X-Amz-Target: secretsmanager.*` (Secrets Manager), SigV4 `kms`/`secretsmanager`/`sts`, `POST /sts`, `/.well-known/*`, `/oauth/*`, and `/v1/{secret,auth,pki,ssh}/*` to `gamja-edge-data` before `@table_target`.

### Data-plane edge (`gamja-edge-data`)

`gw-table :8000`, `gw-sqs :8085`, `gw-function :8087`, the `gw-rdb` Data API `:8086`, and `gamja-id :8084` accept cluster mTLS peers only (HTTP/2 + HTTP/1.1, fail-closed `PeerRole` allowlists). `gamja-proxy` terminates public TLS and forwards those routes as plaintext h2c to `gamja-edge-data:8443` (`gamja-edge serve --role data`), which enrolls a `PeerRole::Edge` client certificate with `gamja-controller` through `GAMJA_EDGE_DATA_JOIN_TOKEN` and dials the gateways over HTTP/2 mTLS. Each of those gateways requests its Compose service name as a DNS SAN (`GAMJA_CERT_DNS`) so peers can verify it; deployments enrolled before this change pick the SAN up on the next renewal, or immediately after re-enrolling with a fresh join token. Those gateways trust `X-Forwarded-*` only from the verified `PeerRole::Edge` mTLS peer (no `GAMJA_TRUSTED_PROXY_*` IP/CIDR trust; setting it fails startup); `gamja-edge-data` trusts only the `gamja-proxy` hop and forwards a single sanitized client IP. Streaming routes (S3, registry, WebDAV, console) still go directly from `gamja-proxy` to their gateways.

### 4.6 Lambda-Compatible Functions (`--profile function`)

```sh
docker compose --env-file .env --profile function up -d gamja-gw-function
```

`gamja-proxy` forwards requests signed for the `lambda` SigV4 service to `gamja-gw-function:8087`. Bubblewrap isolates each worker from direct network access and gateway secrets. The gateway mediates HTTPS egress. The Linux container runtime and host policy must allow unprivileged nested namespaces and a fresh procfs mount. Docker's default seccomp and masked procfs settings can block those operations. Use a Function-specific runtime policy that permits them. Invocation fails closed when the sandbox cannot start.

### 4.7 Start All Profiles Together

```sh
docker compose --env-file .env --profile nfs --profile registry --profile webdav --profile table --profile sqs --profile function --profile id-vault up -d
```

## 5. Console Login and S3 Client Access

`gamja-proxy` (Caddy) serves Console, S3, Registry (`/v2/*`), WebDAV (`/dav/*`), and Table/Vector on `https://localhost` (`:443`).

```sh
# Export Caddy's local root CA certificate
docker compose --env-file .env cp gamja-proxy:/data/caddy/pki/authorities/local/root.crt ./local-ca.crt

# Verify Console reachability
curl --cacert ./local-ca.crt https://localhost/console/
```

- Trust `./local-ca.crt` in your browser and open `https://localhost/console/`. The recovery username is `admin` and the password is in `secrets/admin-password`.
- Configure S3 clients with `AWS_CA_BUNDLE=./local-ca.crt` and path-style endpoint `https://localhost`. Signed S3 requests (`Authorization: ...s3/aws4_request` or presigned queries) match before `/console/*`, `/v2/*`, `/dav/*`, and `gamja-id` / `gamja-gw-table` routes and route to `gamja-gw-s3:9000`.
- Cluster admin actions in Console (join tokens, node cordon/drain, online GC, replication step-down/promote) are gated by Pure Role-Only IAM (`Authorizer`), `Origin`/CSRF checks, 60-second HMAC 2-step Preview/Confirm, and the controller's BLAKE3 hash-chained audit log.
- Declarative IAM namespaces, managed policies, and External-IdP variable-templated roles are managed via `gamja authz apply -f authz.yaml` and traced with `gamja authz explain`.

## 6. Stateless Gateway Rolling Restarts

`gamja-gw-s3`, `gamja-gw-registry`, `gamja-gw-webdav`, `gamja-gw-table`, and `gamja-console` hold no durable state (`gamja-console` also holds zero LLM keys or external egress, optionally proxying `/console/api/autopilot/*` to `gamja-autopilot:8082` via `GAMJA_AUTOPILOT_URL`). Storage ownership stays isolated in `gamja-agent`.

```sh
# Example: rebuild and restart only S3 gateway and Console without touching gamja-agent
docker compose --env-file .env build gamja-gw-s3 gamja-console
docker compose --env-file .env up -d --no-deps --force-recreate gamja-gw-s3 gamja-console
```

On `SIGTERM`, gateways flip `/readyz` to `503` and drain in-flight requests for `GAMJA_DRAIN_TIMEOUT_SECS` (default 30s) while `gamja-agent` keeps its PID, store generation, NFS leases, and block I/O uninterrupted.

## 7. Health Probes and `:9090/metrics`

All 10 running MSA daemons (`gamja-controller`, `gamja-agent`, `gamja-console`, `gamja-gw-{s3,nfs,registry,webdav,table}`, `gamja-csi`, and optional `gamja-autopilot`) expose lock-free `/livez`, `/readyz`, and Prometheus/OpenMetrics `/metrics` on `:9090` inside `gamja-internal`:

```sh
docker compose --env-file .env exec gamja-agent /usr/local/bin/gamja-agent probe http://127.0.0.1:9090/readyz
docker compose --env-file .env exec gamja-controller /usr/local/bin/gamja-controller probe http://127.0.0.1:9090/readyz
```

See [../observability/README.md](../observability/README.md) for Prometheus scrape targets, alert rules, and the Grafana cluster overview dashboard.

## 8. Drain, Offline Maintenance, and Backups

### 8.1 Online Cordon / Drain and GC

```sh
# Drain an agent before maintenance
docker compose --env-file .env run --rm --no-deps \
  -v controller-state:/var/lib/gamja/controller:ro \
  -e GAMJA_CONTROLLER=https://gamja-controller:7443 \
  -e GAMJA_PKI_DIR=/var/lib/gamja/controller/pki \
  init-storage node drain gamja-agent-1 "planned maintenance"

# Trigger online GC (dry-run)
docker compose --env-file .env run --rm --no-deps \
  -v controller-state:/var/lib/gamja/controller:ro \
  -e GAMJA_CONTROLLER=https://gamja-controller:7443 \
  -e GAMJA_PKI_DIR=/var/lib/gamja/controller/pki \
  init-storage gc gamja-agent-1 --dry-run
```

### 8.2 Offline Inspection and Cold Volume Backup

Stop `gamja-agent` cleanly before offline pool maintenance or backing up `agent-data` so the exclusive store lock is released after checkpointing:

```sh
# 1) Stop the agent cleanly
docker compose --env-file .env stop gamja-agent

# 2) Inspect offline pool (network_mode: none)
docker compose --env-file .env --profile init run --rm \
  --entrypoint /usr/local/bin/gamja init-storage \
  storage info /etc/gamja/offline.toml

# 3) Cold-backup the agent-data named volume
docker run --rm -v gamja-msa_agent-data:/src:ro -v "$PWD/backups:/dst" \
  debian:bookworm-slim tar -czf /dst/agent-data-$(date +%Y%m%d%H%M%S).tar.gz -C /src .

# 4) Restart the agent
docker compose --env-file .env start gamja-agent
```

`docker compose down` preserves named volumes (`agent-data`, `controller-state`, `*-pki`, `caddy-data`).

## 9. Single-Node Direct Mode (`compose.direct.yaml`)

To run a single-node stack without `gamja-controller`, combine `compose.yaml` with `compose.direct.yaml`. Gateways and Console connect directly to `gamja-agent:7000` using static mTLS credentials in `GAMJA_DIRECT_TLS_DIR` (`./secrets/direct-tls/{ca.crt,tls.crt,tls.key}` with SANs for `gamja-agent` and `172.30.95.10`):

```sh
docker compose --env-file .env -f compose.yaml -f compose.direct.yaml --profile init run --rm init-storage
docker compose --env-file .env -f compose.yaml -f compose.direct.yaml up -d
```

In direct mode the table, SQS, Lambda, RDS Data API and id-vault routes are served only by `gamja-edge-data`, which publishes its own rustls TLS listener on `${GAMJA_PUBLIC_BIND}:${GAMJA_EDGE_DATA_HTTPS_PORT}` (default `127.0.0.1:8444`, auto-generated self-signed leaf persisted under `/run/gamja/pki/edge-tls`) instead of going through `gamja-proxy`. No gateway publishes a plaintext port. `gamja-edge-data` and the five gateways each need their own static leaf under `${GAMJA_DIRECT_TLS_DIR}/<service>/{ca.crt,tls.crt,tls.key}`, signed by the same CA as `gamja-agent`, carrying that service's `PeerRole` (`edge` for `gamja-edge-data`) and its Compose service name as a DNS SAN.

`GAMJA_CONTROLLER` and `GAMJA_AGENT` are mutually exclusive; setting both causes binaries to exit fail-closed at startup.

## 10. 3-Node HA Local Lab (`compose.ha.yaml`)

Use `compose.ha.yaml` to test a **3-node quorum controller ensemble (`r=3 / q=2`)** and **3 storage agents**:

```sh
compose_ha() { docker compose --env-file .env -f compose.yaml -f compose.ha.yaml "$@"; }

# 1) Initialize 3-node controller PKI and 3 agent pool images
compose_ha --profile init run --rm init-ha-controllers
compose_ha --profile init run --rm init-ha-storage-1
compose_ha --profile init run --rm init-ha-storage-2
compose_ha --profile init run --rm init-ha-storage-3

# 2) Start the 3-node controller quorum
compose_ha up -d gamja-controller-1 gamja-controller-2 gamja-controller-3

# 3) Issue join tokens for agents 1-3 and gateways, record them in .env, then start all services
compose_ha up -d
```

- **1-of-3 controller loss**: `compose_ha kill gamja-controller-1` triggers a new Raft leader election in under 3 seconds with zero control-plane or data-plane interruption.
- **2-of-3 controller loss (`control_outage`)**: `compose_ha kill gamja-controller-2` causes new enrollments, token operations, and topology mutations to fail closed (`503`), while existing S3, NFS, Registry, WebDAV, and Table traffic continues uninterrupted over `:7000` mTLS using cached topology.

## 11. Optional Standalone AI Autopilot Overlay (`compose.autopilot.yaml`)

`gamja-autopilot` runs as an optional 11th service via `compose.autopilot.yaml` (`:8082` HTTP API + `:9090` probes/metrics). It is the sole component holding `GAMJA_AI_API_KEY` and outbound LLM egress:

```sh
# 1) Issue a join token for autopilot (optional if using static mTLS files)
docker compose --env-file .env exec gamja-controller \
  /usr/local/bin/gamja-controller join-token issue https://gamja-controller:7443 /var/lib/gamja/controller/pki autopilot gamja-autopilot-1 900 1

# 2) Start the stack with the Autopilot overlay
docker compose --env-file .env -f compose.yaml -f compose.autopilot.yaml up -d
docker compose --env-file .env -f compose.yaml -f compose.autopilot.yaml exec gamja-autopilot \
  /usr/local/bin/gamja-autopilot probe http://127.0.0.1:9090/readyz
```

- **Headless mode**: `gamja-autopilot` polls controller outbox events (`/v1/ctrl/events/outbox`) and answers `gamja ask --autopilot-url http://127.0.0.1:8082 "<question>"` without requiring `gamja-console`.
- **Console proxy mode**: Set `GAMJA_AUTOPILOT_URL=https://gamja-autopilot:8082` on `gamja-console` so `/console/api/autopilot/*` requests forward to `gamja-autopilot` over cluster mTLS while `gamja-console` keeps zero LLM keys and zero external egress.
