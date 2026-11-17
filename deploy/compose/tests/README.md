# Explicit Compose runtime validation

The Python harness uses only the standard library plus the host OpenSSL executable. It never starts/builds/restarts Compose automatically. The caller owns Docker context, project, image, new volumes, CA copying, startup/restart/stop and cleanup. Its only supplied subprocess commands are explicit private JSON argv files for drain, acceptance, readiness and exit inspection; there is no shell interpolation.

Prepare a new fixture child inside a private, gitignored runtime directory accessible to the Docker VM:

```sh
python3 deploy/compose/tests/e2e.py prepare \
  --fixtures-dir /absolute/private-runtime/e2e \
  --auth-url https://localhost:19443 --s3-url https://localhost:19444
```

Add the generated `compose.e2e.json` to the base Compose invocation. It is a **test-only overlay**. A Python discovery/JWKS fixture listens at `127.0.0.1:19090` in `network_mode: service:gamja`; the port is not published. Only public discovery, JWKS, mapping and fixture code are mounted. The host-generated Ed25519 private key, JWT and later STS credentials stay in the host `0700` directory with `0600` files. The overlay explicitly permits loopback HTTP for this issuer, retains the actual HTTPS public origin/proxy trust, disables automatic owner restart for observable drain, and sets bounded request/drain deadlines. It creates no storage-agent service. The fixture is not a full authorization-code IdP: it supplies a real signed JWT for web-identity STS exchange while admin login is independently checked through real HTTPS.

Whenever the owner container's network namespace is recreated, recreate the fixture service too. Initialize a **new** volume explicitly and start all services with the overlay. Copy Caddy's public CA certificate to a private runtime path; the harness uses normal certificate/hostname verification and never disables TLS verification or changes the host trust store.

```sh
python3 deploy/compose/tests/e2e.py basic --fixtures-dir /absolute/private-runtime/e2e \
  --ca-file /absolute/private-runtime/local-ca.crt \
  --password-file /absolute/private-runtime/secrets/admin-password
```

Basic validation checks HTTPS admin login with Secure/HttpOnly/Strict cookie attributes, real JWT signature→STS, SigV4 PUT/HEAD/GET/range/list/delete, and unchanged gzip-encoded object bytes both without any Accept-Encoding header and with explicit gzip. The client disables Python's automatic `Accept-Encoding: identity` insertion so implicit upstream negotiation is actually exercised. It emits sanitized JSON booleans only; credentials and tokens are never printed. Test state remains private on disk. After a failed attempt, explicitly pass `basic --retry-basic` to perform fresh login/STS and atomically replace only the private credential/object test state. Keep the existing JWT key/JWKS/mapping fixtures; normal basic refuses existing credential state. Responses that fail assertions report only numeric HTTP status and an allowlisted S3 error code, never XML Message/body/headers.

Restart the owner through Compose, wait for readiness, and run `verify` with the same fixture/CA arguments (no password argument). This checks persistent objects, gzip bytes and persisted temporary credentials.

For an actual in-flight drain, write private JSON argv arrays. Example argv content, adapting the caller's Compose helper:

```json
["python3", "/tmp/compose-helper.py", "exec", "-T", "gamja", "/usr/local/bin/gamja", "native", "control", "/run/gamja/control/native.sock", "drain"]
```

Acceptance argv must perform read-only stat inspection of the native backend's `spool/temporary` directory and return zero only after a regular temporary file has at least 65,536 bytes. It must not read contents or print file names/secrets. The scenario requires an otherwise quiescent test project so stale/concurrent spools cannot qualify the barrier. The harness polls for at most five seconds before starting any drain command.

Readiness argv uses `exec -T gamja /usr/local/bin/gamja native probe http://127.0.0.1:9090/readyz`. Exit argv uses `ps -a --format json gamja` and must select exactly the owner container.

```sh
python3 deploy/compose/tests/e2e.py drain --fixtures-dir /absolute/private-runtime/e2e \
  --ca-file /absolute/private-runtime/local-ca.crt \
  --drain-command-json /absolute/private-runtime/drain-command.json \
  --ready-command-json /absolute/private-runtime/ready-command.json \
  --accepted-command-json /absolute/private-runtime/accepted-command.json \
  --exit-command-json /absolute/private-runtime/exit-command.json
```

The harness sends only the beginning of a signed one-MiB PUT and requires observed backend acceptance of the 65,536-byte partial spool. While that PUT is paused, a second signed HEAD prewarms a separate idle Caddy upstream connection before explicit drain starts. The harness observes readiness turn unhealthy while drain remains pending, and only then transmits the remaining bytes. The harness requires PUT 200, a typed successful durable drain acknowledgement within eight seconds **after** upload success, and owner exit code zero. The JSON reports `backend_acceptance_barrier`, `acceptance_wait_seconds` and `after_upload_drain_seconds`; this conservative test-VM regression bound detects waiting for the 45-second idle-connection deadline and is not a production p99/SLO qualification. Restart and run `verify` to prove that this particular upload survived drain. This does not substitute an idle stop for an in-flight test.

Finally, use Compose `stop` to send SIGTERM, then run `stopped --exit-command-json ...` to assert owner exit zero. Bring the owner back and run `verify` again for post-SIGTERM persistence. Docker lifecycle and any named-volume deletion remain explicit caller operations.

Offline fixture checks (no Docker): `python3 -m unittest discover -s deploy/compose/tests -p 'test_*.py'`. These verify real OpenSSL signing/public-key separation and sanitized failures. They do not claim runtime Compose success until the phases have actually run.

After final restart/persistence and idle observations, archive sanitized evidence and clean the selected test project by default. Normally unmount any test NFS mount, drain/stop, use project-specific Compose down, then preview/apply the [guarded cleanup helper](../../benchmarks/README.md#default-end-of-test-cleanup). Remove private JWT/key/password/credential fixtures and temporary data while retaining metrics outside the runtime directory. Do not globally prune Docker or unrelated VM profiles.

Native macOS WebDAV mount verification lives in `webdav/fixture.mjs`, `mount.exp`
and `verify.mjs`. Start the fixture from the repository root, then run verify.mjs
in another terminal. It creates its own sparse raw image, OIDC signer and private
credential files, mounts with `/sbin/mount_webdav`, verifies bytes against HTTP,
checks properties/collection replacement, restarts the owner and remounts. It
unmounts even on verification failure. Stop the fixture and remove only its own
reported temporary directory afterwards. Credential values never enter argv/logs.
The loopback transport exception is explicit; this is not production TLS validation.
The [WebDAV mount guide](webdav/README.md) also covers certificate-verified HTTPS
mounts with an isolated Linux client and native Windows WebClient verification.
