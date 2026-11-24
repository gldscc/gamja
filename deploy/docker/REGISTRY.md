# Optional container registry

Add `-f compose.registry.yaml` to the existing Compose commands. The endpoint is
`https://localhost:9443`; only Caddy publishes a host port. Initialization remains
explicit, and acknowledged layers, manifests, upload offsets and repository
membership live in the raw Pool. The named registry spool contains only bounded,
unacknowledged request input. Stop/drain includes registry workers before Pool
ownership is released.

Configure the existing external OIDC issuer/client first. Registry permissions are
separate from S3 and console permissions. Set this nonsecret value in `.env`:

```dotenv
GAMJA_REGISTRY_ROLES='[{"name":"engineering","enabled":true,"groups_any":["engineering"],"repositories":[{"repository":"engineering/*","pull":true,"push":true}]}]'
```

The default role list is empty and denies all access. Role aliases are colon-free
ASCII letters, digits, `_`, `.`, or `-`. Selectors match an exact subject, group, or
role claim; `allow_any_authenticated` must be explicitly enabled to skip selectors.
Repository patterns support `*` and `?`; `*` includes `/`. `catalog` and repository
`delete` are separate opt-in privileges. Push does not imply pull: Docker push
normally HEADs blobs, so a writer normally needs both explicit grants.

Docker Basic authentication uses the role alias as username and a short-lived
external OIDC JWT as password. It validates the configured issuer, audience,
signature and expiry on each authenticated request. The JWT audience must match
the configured OIDC client; opaque OAuth access tokens are not accepted. S3 STS keys, local console
passwords, and anonymous access do not grant registry permission. This integration
uses Basic over TLS; it does not provide a Docker Bearer token service. Renew the
OIDC JWT and log in again after expiry. JWT validation does not perform per-request
issuer token introspection.

Trust Caddy's development CA through the normal Docker certificate mechanism
(`/etc/docker/certs.d/localhost:9443/ca.crt` on the Docker daemon host). Then use a
private credential directory and a protected JWT file; never pass it as a command
line password:

```sh
export DOCKER_CONFIG="$(mktemp -d)"
chmod 700 "$DOCKER_CONFIG"
docker login localhost:9443 --username engineering --password-stdin < /private/oidc-jwt
# Use a real local image/tag:
docker tag example:local localhost:9443/engineering/example:latest
docker push localhost:9443/engineering/example:latest
docker pull localhost:9443/engineering/example:latest
docker logout localhost:9443
rm -rf "$DOCKER_CONFIG"
```

The proxy must preserve Host, path, query and layer bytes, and overwrite
`X-Forwarded-Proto` with `https`. The application accepts this header only from
explicit proxy IPs/CIDRs and checks Host against `public_origin`. Direct untrusted
HTTP is rejected without soliciting credentials. Production deployments need a
real hostname/certificate and the corresponding public origin. Do not use an
insecure registry setting to bypass TLS.

All native registry fields support `GAMJA_CONFIG__REGISTRY__...` typed environment
overrides, including connection/request/storage-worker limits, blob/manifest/PATCH
caps, upload count/TTL and spool quota. `GAMJA_CONFIG__REGISTRY__ROLES` is a JSON
array. Numeric values are JSON numbers; lists are JSON arrays. The OIDC client
secret continues using the existing named secret environment variable or `_FILE`
source; no JWT or client secret belongs in role configuration.

References: [Docker login and password-stdin](https://docs.docker.com/reference/cli/docker/login/#password-stdin),
[OCI authentication scope](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#determining-support),
and [exact manifest representation](https://github.com/opencontainers/distribution-spec/blob/main/spec.md#pushing-manifests).

Keep registry and S3 work directories separate. Configuration checks reject equal
or nested paths after resolving relative paths and `.`/`..`, without creating or
requiring those directories. Do not alias them through symlinks or bind mounts;
this lexical configuration check does not prove physical filesystem identity.
Each protocol owns cleanup inside its own `temporary` directory.

OCI recommends supporting pushes of at least 4 megabytes (SHOULD), without
defining 4 MiB as a mandatory constant. Gamja's default manifest limit is 4 MiB,
and its configurable implementation range is 4–16 MiB. Connection count (16), active requests (4), storage workers (2),
request timeout (15 seconds), blob/PATCH caps and upload TTL are operational
policies, not OCI concurrency or timeout constants. They can be set through the
corresponding `GAMJA_CONFIG__REGISTRY__...` variables. The manifest parsing budget
must cover four maximum-sized manifests; request timeout plus two seconds must
fit the owner drain timeout.

`GAMJA_CONFIG__REGISTRY__STREAM_BUFFER_BYTES` defaults to65,536 and
`GAMJA_CONFIG__REGISTRY__STREAM_BUFFER_COUNT` to2, with4KiB..256KiB and1..8 limits.
The reusable bridge counts queued and in-flight frames together and reserves
payload plus bounded bookkeeping from the existing shared native owner Store
budget (auto-sized from cgroup/host memory unless overridden) before allocation. Short known-length transfers use fewer/smaller slots;
the charge remains until the last frame owner drops. S3 uses its own corresponding
knobs but the same memory budget. These are resource policies, not OCI constants;
HTTP/runtime/allocator overhead is measured separately from this admission limit.
