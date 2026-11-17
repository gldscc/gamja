# Official OCI Distribution v1.1.1 conformance suite

The official signed v1.1.1 tag peels to commit
`a139cc423184af6078077b9b7ee336eddbd03f8f` (annotated tag object:
`b5c693e819628420cc04ba7d9263628276d8ca0f`). The recipe below pins the commit;
it does not rely on an unverified container image tag. The complete operator-owned
run is recorded in the [2026-11-14 verification report](../../verification/2026-11-14-registry.md):75 passed specs,0 failed,4 conditional skips, with separate strict TLS/Docker checks.

Use fresh, dedicated repositories `test/a` and `test/b`, with a registry role that
explicitly grants Pull/Push/Delete on them. Setup and teardown upload/delete test
content even for some nominally Pull-only runs. Never point this suite at a user's
existing image repository. The password for this server is a short-lived external
OIDC JWT, and the username is its configured registry role alias. Ensure that the
JWT remains valid throughout the run; the official suite does not acquire/refresh
an OIDC JWT for the operator.

## Obtain and build exact official source

```sh
# Use new private directories chosen by the operator.
umask 077
git clone --depth 1 --branch v1.1.1 \
  https://github.com/opencontainers/distribution-spec.git /tmp/NEW-oci-distribution-spec
cd /tmp/NEW-oci-distribution-spec
test "$(git rev-parse HEAD)" = a139cc423184af6078077b9b7ee336eddbd03f8f
cd conformance
go test -c -o /private/path/NEW-report/conformance.test
# Optional: build the exact same suite for an operator-managed Linux ARM64 VM.
# GOOS=linux GOARCH=arm64 go test -c -o /private/path/NEW-report/conformance-linux-arm64.test
```

The pinned `conformance/go.mod` requires Go 1.20, despite the README's older
"1.17+" text. Building this separate test tool adds no dependency to the server.
[Source module](https://github.com/opencontainers/distribution-spec/blob/a139cc423184af6078077b9b7ee336eddbd03f8f/conformance/go.mod).

## Select workflows and run

```sh
export OCI_ROOT_URL='https://registry-test.example:8445'
export OCI_NAMESPACE='test/a'
export OCI_CROSSMOUNT_NAMESPACE='test/b'
export OCI_USERNAME='engineering' # must match the configured role alias
# Read the short-lived JWT privately; do not put it in command arguments or enable shell tracing.
export OCI_PASSWORD="$(cat /private/path/short-lived-oidc.jwt)"
export OCI_TEST_PULL=1
export OCI_TEST_PUSH=1
export OCI_TEST_CONTENT_DISCOVERY=1
export OCI_TEST_CONTENT_MANAGEMENT=1
export OCI_DELETE_MANIFEST_BEFORE_BLOBS=1
export OCI_HIDE_SKIPPED_WORKFLOWS=0
export OCI_DEBUG=0
export OCI_REPORT_DIR='/private/path/NEW-report'
unset OCI_AUTOMATIC_CROSSMOUNT
/private/path/NEW-report/conformance.test
unset OCI_PASSWORD
```

Set each workflow flag explicitly to `1` or `0`. Management depends on Push and
Discovery. The suite delegates username/password handling to its `reggie` client;
compatibility with this server's Basic challenge must be confirmed by the actual
run, rather than treating an OIDC JWT as an assumed Bearer-token exchange.
[Official README](https://github.com/opencontainers/distribution-spec/blob/a139cc423184af6078077b9b7ee336eddbd03f8f/conformance/README.md),
[client/environment setup](https://github.com/opencontainers/distribution-spec/blob/a139cc423184af6078077b9b7ee336eddbd03f8f/conformance/setup.go).

Reports are `junit.xml` and `report.html` in OCI_REPORT_DIR. `none` disables report
files. For focused debugging the Ginkgo v1 test binary supports `-ginkgo.focus`,
but filtered passes must not be reported as all-workflow conformance. Preserve the
exact invocation, all skipped/failed cases, commit SHA, server image/config and
exit status with the report.

Optional upstream controls include OCI_MANIFEST_DIGEST + OCI_TAG_NAME +
OCI_BLOB_DIGEST together to skip Pull setup, and OCI_TAG_LIST to skip discovery
setup. Leave OCI_AUTOMATIC_CROSSMOUNT unset unless deliberately testing automatic
cross-mount without `from`; explicit source mounting may validly fall back to202.
OCI_AUTH_SCOPE is a delegated authentication-scope override, not an OIDC issuer
setting. Do not set OCI_SKIP_EMPTY_LAYER_PUSH_TEST just to hide an implementation
failure. The explicit manifest-before-blob teardown flag above avoids contradictory
README wording; the pinned Go implementation defaults to manifest first.

## Crucial TLS limitation of this pinned suite

The unmodified v1.1.1 setup hard-codes
`reggie.WithInsecureSkipTLSVerify(true)`. It exposes no OCI_CACERT or verification-
enable setting. Setting Go's SSL_CERT_FILE cannot reverse that client option.
Therefore this official suite can establish protocol behavior over HTTPS, **not
certificate/hostname verification**. Report this limitation rather than silently
claiming CA-verified conformance. A patched client would be a separately identified
run, not the exact upstream suite. Use the CA-verified Python/Docker checks above
as independent TLS evidence.
[Exact setup source](https://github.com/opencontainers/distribution-spec/blob/a139cc423184af6078077b9b7ee336eddbd03f8f/conformance/setup.go),
[suite/report registration](https://github.com/opencontainers/distribution-spec/blob/a139cc423184af6078077b9b7ee336eddbd03f8f/conformance/00_conformance_suite_test.go).
