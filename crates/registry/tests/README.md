# Registry protocol regression coverage

`cargo test -p registry --test integration conformance` runs a targeted HTTP/1.1 suite against
real TCP listeners, native image-backed ObjectService/StateStore and independent
test authorization. It is not the upstream official certification suite and does
not verify the production OIDC/TLS adapter.

Coverage includes inclusive PATCH ranges/416, opaque Location reuse, owner-bound
status, durable reopen after spool deletion, final PUT bytes and whole digest,
GET/HEAD/ranges, bad digest invisibility, unauthenticated401 challenge versus403
without challenge, repository membership and source-authorized mount, deletion
without harming another repository, active-upload/byte limits, exact manifest
bytes, descriptor size/digest validation, absent subject acceptance, native
referrers and filters, tag n=0/exclusive mixed-case pagination, digest deletion
across40 tags, ignored shallow JSON extensions and bounded descriptor counts.
All input corpora are bounded test fixtures; no production dataset index is
collected in memory by these helpers.

Normative basis: [OCI Distribution v1.1.1](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md).
Pull is the required conformance category; Push, Discovery and Management are
separate claims. Some assertions deliberately test implemented SHOULD/optional
client-compatibility features (for example legacy digest headers and ranges), not
universal MUSTs. The implementation's4096-descriptor cap is an operating bound,
not an OCI numeric requirement.

The separate [real-client helpers](../../../dev/registry/tests/README.md) produce
a deterministic tiny OCI/Docker image and exercise verified HTTPS plus optional
Docker pull/load/push. [Pinned official-suite instructions](../../../dev/registry/tests/official-conformance.md)
identify the exact upstream source and its TLS-verification limitation.
