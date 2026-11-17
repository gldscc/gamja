# Container image

From the repository root:

```sh
docker build -f deploy/container/Dockerfile -t gamja:local .
```

The first stage builds the checked-in Rust source with `cargo build --locked
--release --package gamja`. It never copies a host executable. The default Rust
1.99.1 Bookworm builder matches the local toolchain; the builder and Debian
Bookworm runtime use verified multi-platform registry digests. Change the complete
`RUST_IMAGE` or `RUNTIME_IMAGE` build argument to update a base image. Dependency
resolution is locked, while Debian CA package updates are obtained at build time;
this does not promise bit-for-bit identical image layers.

The runtime contains the stripped binary, CA certificates and a safe native
configuration at `/etc/gamja/native.toml`. It runs as UID/GID 10001 and directly
executes `/usr/local/bin/gamja`, so SIGTERM reaches the daemon. Its default command
is `native serve /etc/gamja/native.toml`; `native serve` without a file is also
supported when all required settings are supplied through environment variables.
Container ports are auth 9400, S3 9000, NFS 2049 and health 9090. Publishing a port
and enabling its gateway are separate operations.

Use a read-only root filesystem with writable mounts at:

| Path | Purpose |
| --- | --- |
| `/var/lib/gamja/data` | Explicitly initialized regular image for local testing |
| `/var/lib/gamja/data/spool` | Unacknowledged S3 request spool; separate disk-backed volume |
| `/run/gamja` | Runtime tmpfs; app creates its private `control` parent with mode 0700 |

The image creates and owns data/spool/runtime directories as UID 10001. An empty
Docker named volume copies those directory permissions from the image. A bind
mount keeps its host ownership instead; provision access explicitly. No anonymous
volume or automatic image/raw-device initialization is declared.

`gamja native probe http://127.0.0.1:9090/readyz` performs the bounded readiness
check without adding curl to the runtime. `/livez` is process liveness; `/readyz`
becomes unavailable during drain. Stop timeouts must exceed the configured drain
timeout (the local Compose example allows 120 seconds for a 60 second drain and runtime shutdown).

The [Compose example](../compose/README.md) provides explicit initialization,
HTTPS termination, file-backed secrets, named-volume permissions and offline GC.
The image alone does not terminate TLS. Linux raw block permissions and device
attachment belong to the deployment; this local example never formats `/dev`.

The source-built Linux/arm64 image was actually built and run in the dedicated
`colima-gamja` Docker context on 2026-11-14. HTTPS S3, authentication, kernel NFSv4.0,
in-flight drain and SIGTERM tests passed; see the [runtime report](../verification/2026-11-14-compose.md).
Real raw devices, CSI and other architectures remain separate checks.
