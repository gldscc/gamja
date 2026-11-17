# WebDAV mount verification

These tests use a private native raw-image pool and a signed OIDC fixture. They
do not mount a host directory as the filesystem backend. Run them from the
repository root after building `target/debug/gamja`. Credentials stay in private
files or process memory and never enter command arguments or reports.

## HTTPS with an isolated Linux client

Provide a Caddy binary, a test CA, and a server certificate/key signed by that CA
with a `DNS:localhost` subject alternative name. Do not install the CA in the host
trust store. Use an unused port; the example uses `25463`.

```sh
DAV_CADDY=/absolute/path/caddy \
DAV_TLS_CERT=/absolute/path/localhost.crt \
DAV_TLS_KEY=/absolute/path/localhost.key \
DAV_TLS_PORT=25463 \
NODE_EXTRA_CA_CERTS=/absolute/path/test-ca.crt \
node deploy/compose/tests/webdav/fixture.mjs
```

The fixture starts Caddy on loopback, trusts only the loopback proxy in the
owner, and configures the HTTPS public origin used for destination validation.
It writes `/tmp/gamja-dav-mount-fixture.json`. Only one fixture may use that
metadata file at a time. Do not replace an existing fixture owned by another run.

Create a disposable client VM with no host directory mounts:

```sh
limactl start --name=gamja-dav-https-test --vm-type=vz --containerd=none \
  --memory=0.75 --cpus=2 --disk=2 --mount-none --tty=false template:alpine
limactl shell --workdir=/ gamja-dav-https-test sudo apk add davfs2 curl
ssh -F "$HOME/.lima/gamja-dav-https-test/ssh.config" \
  -o ExitOnForwardFailure=yes -N \
  -R 25463:127.0.0.1:25463 lima-gamja-dav-https-test
```

The reverse tunnel carries the original TLS stream. In another terminal:

```sh
DAV_SSH_CONFIG="$HOME/.lima/gamja-dav-https-test/ssh.config" \
DAV_SSH_HOST=lima-gamja-dav-https-test \
DAV_CA_FILE=/absolute/path/test-ca.crt \
NODE_EXTRA_CA_CERTS=/absolute/path/test-ca.crt \
node deploy/compose/tests/webdav/https-linux.mjs
```

The client must be disposable: this script writes `/etc/davfs2/secrets` inside
the VM. It refuses an existing `/run/gamja-dav-https` test directory. It uses a
client-specific CA file without disabling certificate verification. Assertions
cover untrusted CA rejection, hostname rejection, an actual FUSE mount,
write/read/rename/delete with SHA-256 checked through HTTPS, custom properties,
nonempty collection replacement, and remount after owner restart. Failed tests
attempt to unmount in `finally`. The dated JSON report is written only on success;
`DAV_REPORT` can select another output path. The payload is about 192 KiB; this is
a compatibility and persistence check, not a large-file or performance benchmark.

Afterwards, confirm the mount is absent in the guest, drain the reported fixture
socket, stop/delete only this VM, and remove only the fixture's reported directory,
its metadata, and caller-owned certificate/tool directory. Keep the sanitized
report. The fixture stops its own Caddy when the owner exits. Never globally prune
VMs or alter an unrelated trust store.

## macOS

Without the TLS variables, `fixture.mjs` retains the explicit HTTP loopback test
mode. Run `verify.mjs` to mount using `/sbin/mount_webdav` and `expect`; passwords
are passed through the terminal prompt. For HTTPS the helper adds `-s`, but the
server certificate must already be normally trusted by macOS. The harness never
installs trust or bypasses certificate checks. Native macOS HTTPS mounting is
not established by a successful Linux HTTPS run.

## Windows WebClient

Use a Windows machine with its native WebClient service already running and a
normally trusted HTTPS certificate matching the URL. Obtain a temporary WebDAV
credential from the account page. Do not use the browser's OIDC authorization
redirect as a WebClient login flow. Run the test in the same non-elevated user
session that owns the mapped drive:

```powershell
.\deploy\compose\tests\webdav\windows.ps1 `
  -Url https://storage.example.test/dav/share-name/ `
  -ReportPath .\webdav-windows.json
```

The script prompts securely for `oidc` and the temporary password, maps an unused
drive letter using the native filesystem provider and WebClient UNC form, and
checks actual write/read/rename/delete against a separate HTTPS GET and SHA-256.
It removes its own test directory and mapping in `finally`. It changes no service,
registry, certificate, or persistent credential configuration. A report is emitted
only after all assertions pass. PowerShell syntax validation on macOS does not
establish Windows runtime compatibility.

Microsoft documents the WebClient requirement and HTTPS requirement for Basic
authentication in [Using the WebDAV Redirector](https://learn.microsoft.com/en-us/iis/publish/using-webdav/using-the-webdav-redirector).
The native client also has client-side file and directory enumeration limits;
the test records the configured `FileSizeLimitInBytes` without changing it.
See [WebDAV folder access troubleshooting](https://learn.microsoft.com/en-us/troubleshoot/windows-client/networking/cannot-access-webdav-web-folder).
These client limits must be evaluated separately before claiming large-file or
large-directory support with Windows WebClient.
