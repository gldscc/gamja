# Registry validation clients

These helpers do not start, stop, format or configure a registry, Docker daemon or
VM. The operator supplies an already running HTTPS endpoint, its CA, a registry
role alias and a file containing a short-lived **external OIDC JWT**. Local recovery
admin passwords and S3 STS keys are not registry passwords. The role needs Pull
and Push on every test repository; deletion requires an explicit Delete grant.

## Deterministic fixture

```sh
python3 deploy/registry/tests/make_fixture.py /tmp/NEW-gamja-oci-fixture --architecture arm64
python3 -m unittest discover -s deploy/registry/tests -p 'test_*.py'
```

The new directory contains a valid OCI layout, one tiny deterministic marker tar.gz
layer, config/manifest blobs and a Docker-load archive. `expected.json` records raw
and compressed digests and the rootfs diffID. No base image is downloaded. The image
is deliberately not runnable: registry push/pull/inspection needs no executable.
The generator refuses an existing directory. Python tests check byte determinism,
all content digests, diffIDs and the Docker archive without invoking Docker.

## Verified HTTPS and optional real Docker client

```sh
python3 deploy/registry/tests/client.py \
  --endpoint https://registry-test.example:8445 \
  --ca-file /private/path/registry-ca.crt \
  --username engineering \
  --password-file /private/path/short-lived-oidc.jwt \
  --repository engineering/marker \
  --new-output /tmp/NEW-gamja-registry-check \
  --docker \
  --docker-host unix:///var/run/docker.sock \
  --docker-repository engineering/docker
```

Omit the three Docker options for protocol-only checks. The Python client verifies
TLS with the explicit CA, uploads/retrieves exact blobs, checks manifest bytes and
HEAD, and pushes/discovers an OCI subject artifact. It preserves opaque upload
Location queries and uses inclusive Content-Range. Its test-only location policy
refuses off-origin redirects/locations; it is not a general OCI client.

With `--docker`, the script additionally logs in through password-stdin, pulls and
inspects the fresh marker image, imports the tiny Docker archive, then retags and
pushes it to the explicitly supplied second repository. It leaves those images
for deliberate operator cleanup. Each run gives the marker new content, avoiding
an accidental preexisting layer-cache hit during the first Docker pull.

The Docker **daemon** must already trust the endpoint CA under its scoped registry
certificate configuration. A CA flag on the Python client does not configure daemon
trust. Provision that separately; this script never installs a CA or restarts a
daemon. For strict Docker TLS evidence, use an operator-resolved nonloopback test
hostname/address outside the daemon's insecure-registry ranges, and independently
confirm that removing its scoped CA makes login fail with an x509 trust error.
Docker's loopback/insecure-registry handling can otherwise bypass verification;
success against localhost alone is not a certificate-verification proof. The
Python client verifies certificates even for localhost. The example hostname must
be explicitly resolved/provisioned before use; the helper does not edit DNS or hosts
files. A private mode-0700 Docker configuration is created under the new output
directory; login data is never copied from the user's configuration. Inherited
DOCKER_CONTEXT/DOCKER_HOST are stripped. Prefer `--docker-host`; an explicit
`--docker-context` is mutually exclusive and resolves only Unix-socket endpoint
metadata before using that socket with the private configuration. TCP/mTLS contexts
are intentionally outside this helper's scope.

`report.json` contains only statuses/digests and image references. No JWT, password,
Authorization header or Docker auth configuration is printed. The output directory
and its private Docker configuration still contain sensitive login state; retain
or remove them according to the operator's test-data policy.

These tests are interoperability/regression evidence, not official OCI certification.
The independent Rust TCP suite is documented in
[crates/registry/tests](../../../crates/registry/tests/README.md). For the unmodified
upstream conformance suite, see [official-conformance.md](official-conformance.md).

## Implemented scope and resource guards

The current adapter handles SHA-256 digests only. It supports OCI image manifests
and image indexes, Docker schema2 manifests and manifest lists, plus OCI artifacts
represented by image manifests with artifactType/subject. It does not claim Docker
schema1, arbitrary digest algorithms or every historical registry extension.

| Guard/policy | Current implementation | Classification |
| --- | --- | --- |
| Manifest input body | 4 MiB default; runtime configurable within checked bounds | Operating policy; OCI recommends support for at least 4 MB (SHOULD), not a 4 MiB MUST |
| Upload parts | At most 4096 per session | Fixed implementation/allocation guard |
| Manifest descriptors | At most 4096 layers + child manifests | Fixed typed-parser guard |
| Top-level annotations | At most 64 entries, 16 KiB decoded key/value bytes; keys≤256 bytes | Fixed typed-parser guard |
| Digest algorithms | Canonical lowercase sha256 only | Fixed supported algorithm set |
| Requests/connections/workers, blob/patch/upload/spool limits, timeout/TTL, manifest byte/memory limits | Checked runtime configuration | Operator policy; see native settings/environment documentation |

These guards are not all prescribed by OCI. The parser skips unknown extension
fields rather than retaining an arbitrary JSON Value tree; raw manifest bytes are
still stored and returned unchanged. Its reservation is requested-memory accounting,
not a proof of a whole-process RSS ceiling. No page/hash/codec format parameter is
made into an environment setting. Production repository scopes, public origin,
trusted proxy and environment configuration are described by the native/deployment
integration, separately from these test-only principals.
