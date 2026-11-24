# Docker deployment

This starts one embedded owner on a regular image in a named volume. Auth and S3
are available through a local HTTPS proxy; NFS is opt-in. There are no external
storage agents. Use a recent Docker Compose v2 and run commands from this folder.

## Initialize explicitly

```sh
cp .env.example .env
install -d -m 0700 secrets
openssl rand -base64 32 > secrets/admin-password
chmod 0444 secrets/admin-password
docker compose --env-file .env config --quiet
docker compose --env-file .env build
docker compose --env-file .env --profile init run --rm init
docker compose --env-file .env up -d
```

The private `secrets` directory must remain mode 0700. File-backed local Compose
secrets can retain host ownership/modes, so this example makes **the file** readable
by UID 10001 while its host parent prevents other users from traversing it. On a
Linux host, provisioning the file with owner UID 10001 and mode 0400 is an
alternative. Do not rely on Compose secret `uid`/`gid` remapping for bind-backed
files. The secret mounts read-only at `/run/secrets/bootstrap_admin` and the app
loads `GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE`; no password is embedded in YAML,
`.env.example`, the image, command arguments or configuration output. Do not set
both the base password environment variable and its `_FILE` counterpart.

The initializer calls `native create-image` once and refuses an existing file.
It has no network and never runs automatically on server startup. Serve opens
existing Pools using the single canonical on-disk format and rejects missing,
truncated, or incompatible images without formatting them. `GAMJA_IMAGE_CAPACITY_BYTES`
sets the initial image capacity, which defaults to one GiB. To resize an existing
image, drain the owner and grow the Pool explicitly. `docker compose down`
preserves named volumes.

The image runs as UID 10001 with dropped capabilities and a read-only root
filesystem. Data and spool are disk-backed named volumes. Runtime/control paths
use a small UID-owned tmpfs; the app creates the private control parent. Startup
readiness is tested by the application's two-second HTTP probe. SIGTERM gets a
120-second stop grace period for the 60-second drain plus runtime shutdown.
Keep `GAMJA_STOP_GRACE_PERIOD` at least drain timeout + 35 seconds when tuning it.
The main/init containers default to a configurable 256 MiB cgroup memory ceiling
and 64 processes; the proxy defaults to 128 MiB and 128 processes. These limits
are deployment bounds, separate from the requested-memory Store budget.

## Independent Block Pool

Use `compose.block.yaml` to place Block data in its own named
volume. The embedded Block endpoint listens on `127.0.0.1:19080` inside the
owner container. The overlay enables shared device admission and takes its
Block memory share from the existing node budget. Two Docker named volumes
on the same backing device still share a device queue.

Add `GAMJA_BLOCK_WRITER` with a nonzero 32-digit hex writer ID to `.env`.
Provision `secrets/block-token` with the same permissions as the bootstrap
password file. `GAMJA_BLOCK_TOKEN_FILE` can select a different host file.
Initialize the primary image with the base procedure on a fresh deployment.
With the daemon drained and stopped, initialize the Block image and attach a
volume. In the shell that runs the commands below, set `VOLUME_ID` to a new
32-digit hex volume ID and `WRITER_ID` to the value of `GAMJA_BLOCK_WRITER` in
`.env`.

```sh
compose_block() { docker compose --env-file .env -f compose.yaml -f compose.block.yaml "$@"; }
compose_block --profile init run --rm block-init
compose_block --profile init run --rm block-admin native block create-volume /etc/gamja/block-owner.toml "$VOLUME_ID" 1 16777216
compose_block --profile init run --rm block-admin native block attach /etc/gamja/block-owner.toml "$VOLUME_ID" 1 1 "$WRITER_ID"
compose_block up -d
```

`GAMJA_BLOCK_IMAGE_CAPACITY_BYTES` sets the initial image capacity and
`GAMJA_BLOCK_POOL_MEMORY_BYTES` sets the Block share. Use `compose_block stop gamja`
to trigger SIGTERM drain and suppress automatic restart before using `block-admin`
again. `compose_block down` retains both data
volumes. The overlay assumes a new Block image and adds a separate Pool.

## HTTPS and login

```sh
docker compose --env-file .env cp proxy:/data/caddy/pki/authorities/local/root.crt ./local-ca.crt
curl --cacert ./local-ca.crt https://localhost:9443/console/
```

Use **localhost** as the hostname. Caddy creates a local CA and stores it in its
own named volume. For browser login, explicitly trust `local-ca.crt` using your
OS/browser certificate settings. The example does not modify host trust stores.
The console and S3 share `https://localhost:9443`. Login as
`admin` using the generated secret file. Bootstrap only creates a missing admin;
replacing this file does not reset an existing password. That recovery account
does not create S3 keys or NFS identities. Configure an external OIDC provider and resource
mappings to issue normal temporary S3 credentials; see the
[native owner configuration](../../apps/gamja/src/daemon/native/README.md).

Auth/S3/health backend ports are not published. Only Caddy's dedicated static IP
is trusted by the authority, which requires its `X-Forwarded-Proto: https`. The
S3 proxy preserves the original Host, path/query, Authorization and X-Amz-* values;
there is no prefix stripping or body transformation. Its HTTP transport disables
implicit gzip negotiation/decompression (`compression off`); original Host including
port uses `{http.request.hostport}`, as described in the
[Caddy reverse proxy documentation](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy).
For AWS-compatible clients,
set `AWS_CA_BUNDLE` to the exported CA and use path-style requests if required by
the client. Never disable certificate verification as a substitute for trusting
the local CA.

The subnet `172.30.94.0/24` is a configurable local example. If it conflicts with
existing networks, change subnet, gateway, owner IP and proxy IP together in
`.env`; the proxy allowlist uses that exact IP. Backend plaintext stays within
this private Docker bridge. The bridge allows outbound connections for an
operator-configured OIDC provider; it is not a public TLS/security boundary.
Production DNS/certificates, trusted proxy isolation and OIDC configuration need
operator configuration.

## Environment configuration

The service loads `.env.example` followed by the optional `.env`; copy the example
and edit `.env` to override worker counts, engine budgets, auth/session limits,
buckets, S3 limits and console settings directly with `GAMJA_CONFIG__` leaves.
Settings omitted from the example use the native defaults.
`--env-file .env` also supplies Compose's image/network/port/secret-path interpolation.
Compose uses `GAMJA_CONFIG__S3__MAX_CONNECTIONS` from that environment for both
Gamja's S3 listener and Caddy's connection pool to Gamja. This lets Caddy reuse
available connections before sending requests that would wait on the server's accept queue.
The YAML also fixes bind addresses, mounted paths, trusted proxy/TLS origin and
secret variable names so they agree with the declared mounts/network. Change those
with a deliberate Compose override, and keep ports, origin and proxy IP consistent. JSON arrays/objects are required for device
paths, trusted peers and bucket maps. Strings may be JSON-quoted or plain, and
numbers/booleans retain their types. Configuration rejects unknown fields and
overlapping overrides. Add `GAMJA_CONFIG__AUTH__OIDC__ISSUER` and `GAMJA_CONFIG__AUTH__OIDC__CLIENT_ID` leaves to `.env` to configure OIDC. Additional client-secret or mapping-file mounts belong in an explicit Compose override; the runtime paths and secret source names can still be supplied through environment variables. A replacement read-only native TOML file is optional. An OIDC client
secret can likewise use `GAMJA_OIDC_CLIENT_SECRET_FILE` after setting its configured
base secret name to `GAMJA_OIDC_CLIENT_SECRET`.

When `[limits]` is omitted (the Compose default), the daemon auto-sizes its
Store budget from the container's cgroup memory ceiling (65% of effective limit,
20 MiB floor — ~166 MiB Store budget and ~100 MiB sharded S3-FIFO + B+Tree
branch-priority elastic page cache at the default 256 MiB container limit), or
accepts explicit `GAMJA_CONFIG__LIMITS__*` overrides. This Store budget bounds
requested engine memory, not container RSS or kernel page cache. Disk-backed
spool space and GC scratch must be planned separately.
No loaded p99 or hard RSS guarantee follows from this Compose file.

## Optional trusted NFS

```sh
docker compose --env-file .env -f compose.yaml -f compose.nfs.yaml config --quiet
docker compose --env-file .env -f compose.yaml -f compose.nfs.yaml up -d
```

This additionally enables dataset 1 and publishes TCP 2049 on **host loopback
only**. It keeps root squash enabled and explicitly sets the dataset root owner
UID/GID to 1000 (override `GAMJA_NFS_ROOT_UID`/`GAMJA_NFS_ROOT_GID` for your trusted
client). NFS AUTH_SYS trusts client UID/GID assertions; it is separate from OIDC
and must remain on an explicitly trusted network. The default peer is the Linux
bridge gateway `172.30.94.1`. Docker Desktop or different NAT setups can present
another peer IP: set `GAMJA_NFS_ALLOWED_PEERS` to a JSON array of the exact expected
addresses. Do not broaden it to unknown peers to bypass a denied connection.
Linux NFSv4 clients can use `vers=4.0,proto=tcp,port=2049` with `127.0.0.1:/`.
The NFS port is not exposed by the default Compose file.

## Offline maintenance

```sh
docker compose --env-file .env stop proxy gamja
docker compose --env-file .env run --rm --no-deps gamja native gc-physical /etc/gamja/native.toml
docker compose --env-file .env run --rm --no-deps gamja native gc /etc/gamja/native.toml
docker compose --env-file .env up -d
```

The physical sweep needs no new data-space allocation and keeps all indexed
payloads. Typed GC traces live objects/files and pending preparations, prunes
history, rewrites metadata with checked headroom, and relocates at most one sparse
mixed payload segment per pass. It can refuse safely when scratch or rewrite
space is insufficient. These are offline operations; the volume lock rejects a
second owner. Device growth/membership changes likewise require drain and an
explicit command, followed by updating the configured device list and reopening.

The optional [`compose.registry.yaml`](compose.registry.yaml) overlay adds the TLS container
registry endpoint. See [registry configuration and OIDC Docker login](REGISTRY.md)
for independent repository grants, client certificate trust, and transient spool
limits. It is disabled in the base Compose configuration.

S3 streaming payload controls default to
`GAMJA_CONFIG__S3__STREAM_BUFFER_BYTES=65536` and
`GAMJA_CONFIG__S3__STREAM_BUFFER_COUNT=2`. The registry overlay uses the same
`GAMJA_CONFIG__REGISTRY__...` leaves.
Validated ranges are 4 KiB..256 KiB and 1..8 slots. Slots include queued and
in-flight frames; known short reads allocate less. Both protocols reserve
against the same native owner Store budget (auto-sized from cgroup/host memory
unless overridden) before buffer allocation, without increasing that budget. These are operational controls, not protocol or storage-format
constants. See [native streaming accounting](../../apps/gamja/src/daemon/native/config/README.md#streaming-payload-memory).

### Early rejection and Expect:100-continue

The TLS proxy waits for backend acceptance of `Expect:100-continue` before requesting a large body. `GAMJA_EXPECT_CONTINUE_TIMEOUT` (default `1s`) configures this Caddy transport policy; it is not an S3/OCI wire constant. Native header/condition/upload-offset checks still run before spool/hash, and mutable conditions are checked again at publication. Clients without Expect or clients that already sent bytes can still have data in proxy/kernel buffers.

## Shared public endpoint

The default public address is https://localhost:9443 for the console, path-style
S3 and (with compose.registry.yaml) OCI /v2. Signed S3 requests take precedence over
reserved web paths; Host, path, query and request bytes are preserved. Endpoint overrides belong in
[endpoints] or GAMJA_CONFIG__ENDPOINTS__*; explicitly configure trusted proxy
networks and expose native NFS through its TCP port, not an HTTPS path.

Bucket/share maps bootstrap the persistent catalog once. Provisioning through the
web does not alter TOML or .env files. See the native configuration guide for web
upload quotas and a dedicated temporary spool mount; avoid a small RAM-backed
spool for large parts.

WebDAV uses `/dav/SHARE/` on the same public origin and forwards to the auth listener.
It requires configured NFS bindings; it does not open another public port. Keep
`Authorization`, `Destination`, `If`, lock and range headers intact. Native clients
use OIDC ID tokens (Bearer or Basic-token) and current share/file RBAC; refer to the
[WebDAV guide](../../crates/webdav/README.md) for client authentication and limits.
