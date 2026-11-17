# S3 gateway

Native multipart records and acknowledged parts use the raw storage authority
through `Config.persistent_state`; see [native state](src/multipart/native/README.md).
The filesystem multipart workspace remains an explicit reference mode.

The gateway uses `s3s 0.17` for HTTP routing, XML/headers, SigV4 verification,
presigned requests, and signed AWS-chunked decoding. It calls only
`contracts::ObjectService`; it does not open Metadata/Blob files.

## Public entry points

```rust,ignore
let mut config = s3::Config::new(workspace);
config.buckets.insert("bucket-name".into(), model::DatasetId(1));
config.credentials.push(s3::Credential {
    access_key,
    secret_key,
    buckets: vec!["bucket-name".into()],
    read: true,
    write: true,
});
let gateway = s3::Gateway::new(storage, config)?;
gateway.serve(listener, shutdown).await?;
```

The application owns listener binding and should select loopback by default.
`listen(address, shutdown)` is a convenience for binding explicitly. No TLS is
terminated inside this crate.

After listener shutdown, `Gateway::quiesce(timeout)` permanently rejects new
storage work and waits for both blocking worker pools, including workers whose
HTTP request futures were canceled. A timeout leaves admission closed and must
not be acknowledged as an owner shutdown. The runtime must separately drain
provider/backend work that does not run through these gateway pools.

## Implemented operations

- PutObject, GetObject with a single byte range, HeadObject, DeleteObject,
  CopyObject; ETag conditions on writes/reads and copy sources
- Content-Type and bounded user metadata; application attributes are committed
  atomically through ObjectService with the exact content revision
- ListObjectsV2: prefix, delimiter/common-prefixes, start-after, opaque
  continuation tokens, URL encoding, up to 128 entries per page
- ListBuckets, HeadBucket, GetBucketLocation for explicitly configured buckets
- Multipart create/upload-part/list-parts/list-uploads/complete/abort, 1..10000
  part numbers, minimum 5 MiB for non-final parts, checksum verification and
  standard multipart ETags
- Persisted multipart sessions and parts survive gateway restart; repeated
  completion of the same part/checksum list returns the recorded result
- MD5, SHA256, CRC32, CRC32C, CRC64NVME upload integrity, including declared
  streaming trailers. Supported whole-object multipart checksums are computed
  in a bounded-buffer verification pass before publishing the object
- Explicit cleanup API and periodic expiration of abandoned/completed sessions

The configured bucket map is static. Bucket creation/deletion, versioning,
object locking, object tags, encryption, non-private ACLs, non-standard storage
classes, ListObjectsV1, DeleteObjects batches, UploadPartCopy, date conditional
headers, and composite multipart checksum modes are not implemented. Standard
HTTP metadata other than Content-Type/user metadata is explicitly rejected on
write. Unsupported operations return protocol errors rather than fake success.
ListMultipartUploads currently supports prefix/markers, not delimiter or
encoding-type. This is a documented S3 subset, not full AWS S3 equivalence.

## Authentication and policy

Authentication is always enabled. Unsigned requests and invalid signatures are
denied. Native composition supplies `Config.credential_provider` with an external
IAM/STS bridge. `CredentialProvider::lookup` resolves an issued access key to a
`SigningCredential` (secret, optional session token, expiry, stable principal);
`authorize` checks the current action/resource policy and revocation. Both are
async. Provider implementations must offload blocking durable lookups and bound
their caches/concurrency; this gateway adds no credential cache. Provider mode
accepts an empty static credential list and never falls back to static keys.
An issuer JWT is not a SigV4 secret and unknown AWS access keys are rejected.

Temporary credentials require the exact session token and a future expiry.
Header and percent-decoded presigned-query tokens are supported; duplicate token
headers/query parameters and conflicting header/query values are rejected.
Every supported operation checks its S3 action/resource before dispatch. Copy
also authorizes GetObject on its source. ListBuckets requires ListAllMyBuckets
and filters each bucket with ListBucket. Multipart ownership uses the provider's
stable principal, so renewed short-lived access keys can resume the same upload.
No credential/token structs implement Debug or get logged by this crate.

`Config.credentials` is the explicit reference-mode static-key alternative.
Each static credential requires an explicit bucket grant and read/write bit;
an empty grant grants nothing. Static credentials reject session tokens.

`Config.policies` optionally maps access keys to `Policy::from_json(...)`.
A configured policy further restricts the static grant or provider decision with default deny and
explicit-deny precedence. Supported fields are Version (`2012-10-17`),
Statement (one/list), Effect, Action (one/list), Resource (one/list), and Sid.
Actions support `*`/`?` and case-insensitive matching; S3 bucket/object ARNs
support `*`/`?`. Condition, Principal, negated forms and unknown fields are
rejected. Root list actions use `*`; object actions use the actual decoded key.
This is an IAM-style identity-policy subset, not complete AWS IAM evaluation.

## Resource and durability boundaries

Connections and active requests are capped. Parsed HTTP/1 requests wait in the
Tokio semaphore's bounded FIFO admission queue rather than immediately rejecting
normal concurrency with503. There is at most one pending service future per
connection, and the connection task set is capped; waiting bodies are not polled
or spooled until a permit is acquired. The permit remains attached to the response
body until it ends/drops. Defaults remain four active requests, two blocking
storage workers and two GET workers; no configured budget is raised by queueing.
`Config.storage_workers` and `read_workers` expose both pools independently
(standalone bounds1–64; native configuration additionally caps each at its
blocking-runtime budget). Quiescence acquires their configured counts rather than
assuming two. Worker counts are operating policy, not protocol standards.

The configured request deadline starts when headers are parsed and includes FIFO
wait, request body/service work and streaming response/backpressure through the
transport flush. Each request receives a fresh budget: keepalive connection age
never expires a valid later request. Hyper separately bounds initial/partial header
reads with the same duration. An independent watchdog can disconnect a stalled
GET reader even when Hyper is not polling the body, releasing its bounded stream
channel/worker. It retains the earliest unflushed response deadline across HTTP/1
prefetch; at most two such tokens are retained, and excess pipelining closes the
connection instead of overwriting an older watchdog. Parser body/chunk limits
also bound XML/streaming-signature buffers. Accepted sockets enable TCP_NODELAY
and preserve vectored writes; before/after latency observations are needed to
confirm any delayed-ACK/Nagle improvement rather than inferring it from the flag.

Reusable HTTP/1 connections have a derived sub-budget of
`max_connections - min(max_active_requests, max_connections)`. Further accepted
connections serve their first request with an explicit `Connection: close` response.
For the native16-connection/4-request profile this keeps up to12 reusable transports
and four admission opportunities; total connections remain16 and active requests
remain4. With1/1 the first response closes normally. Low-load reuse is preserved,
and existing idle sockets are never evicted behind a proxy's back. Body EOF alone
does not release an active-request permit; transport flush or connection teardown does.

Admission timeout/disconnect may close a connection rather than deliver an error
body, and an already-started mutation can still complete. Query/retry semantics
and durability are unchanged; a timeout never means the data was aborted. A GET uses the shared reusable stream pool (64 KiB × 2 by default, counting
producer, queued and consumer-held frames together) and propagates client cancellation to its blocking writer;
it does not spool the whole response to disk or RAM.

Uploads are streamed into temporary on-disk files before calling storage so
checksum failures do not publish an object. Copy uses a bounded-quota disk
spool. Multipart data and transient spools share a configurable
disk quota accounted before writing; existing workspace usage is scanned
without collecting the directory in memory. This uses additional temporary
disk space and is not a demonstrated optimal I/O path.

Transient input/download files are flushed so subsequent readers see completed
writes, but they are not fsynced before ObjectService copies the bytes into its
authoritative storage. Native PUT/part/COPY acknowledgements retain the raw
owner's existing durable publication barriers. Only reference multipart turns a
spool into its durable data file: it syncs the file once before rename and then
syncs the destination directory, including the materialized empty-file case.
Metadata JSON sync/rename barriers remain unchanged. This removes redundant
transient-file barriers; it does not promise that the OS never writes dirty
temporary pages back to disk.

The reference-mode multipart workspace is single-owner locked. Session JSON records
are bounded and written by sync + atomic rename + directory sync. Object HTTP
metadata is a bounded, tagged application-attributes payload passed to the same
storage publication as object data. There are no separately committed object
sidecars. ObjectService implementations must provide this atomicity and bind
attributes to the exact revision. CAS uses the complete opaque ObjectVersion,
including inode identity for shared files, rather than a small change counter.
If NFS modifies content, saved attributes/checksums are invalidated. The fallback
ETag is explicitly an opaque `v1-<version>` token, never a fabricated MD5/SHA
checksum, and HEAD does not hash the file.

Multipart complete verifies selected part files while streaming them to storage;
optional whole-object checksums may require an extra read pass. Expiration never
deletes committed storage objects. Crash leftovers consume conservative quota
until session cleanup/restart reconciliation. TTL cleanup errors are reported
and retained for retry rather than stopping unrelated object service.

## Validation

`cargo test -p s3` exercises real loopback HTTP with independently signed SigV4
requests: valid/invalid/anonymous credentials, temporary session-token expiry,
revocation, signed-query tokens, duplicate/conflicting token rejection, current
action-policy denial, access-key renewal during native multipart, IAM prefix deny
and copy-source deny, objects/ranges/conditions/copy/delete, listing with delimiter pagination,
multipart restart/complete retry/abort, CRC64NVME checksums and bad-digest
rejection. It includes both an in-memory contract fixture and actual
Metadata/Blob/filesystem stores through FileObjects for bidirectional shared
namespace writes and checksum invalidation. Kernel NFS trait/server wiring is
validated separately by the application. These tests do not establish Linux kernel client compatibility,
power-loss safety, 30 MB idle RSS, p99, or production throughput.

### Admission audit: where bytes may wait

| Boundary | Current behavior |
| --- | --- |
| Connections | The live/completed connection task set is bounded by `max_connections`; accept pauses at that cap. OS/proxy backlog and rejection policies are separate. |
| S3 request admission | One service future per HTTP/1 connection waits for `max_active_requests` within its request deadline. Incoming application bodies are not polled or spooled before that permit. |
| Storage workers | Storage and GET worker semaphores bound blocking jobs. Their waiters are already inside bounded request admission; canceled futures do not release a running blocking job's permit early. |
| Known invalid upload | `s3s` checks the configured object limit before dispatch for PutObject/UploadPart, using decoded aws-chunked length when applicable. Failed conditional PUT checks precede body spool creation. Signed `Expect: 100-continue` regression tests verify final errors without body polling or transient files. |
| Payload memory | Stream pools reserve their effective buffers before allocation. Native S3 and registry share the same existing Store budget; producer, queued and retained consumer payloads share the configured slot count. |
| Lifetime/deadline | S3's fresh per-request deadline covers admission, body/service work and response/backpressure through transport flush. Shutdown separately waits for actual workers before raw ownership release. |

This is an application audit, not an assertion that proxy/kernel queues are
empty. A proxy may accept or buffer the client's body, and TCP receive/send queues
and Hyper's bounded transport buffer may hold bytes before application-body
polling. Registry also waits FIFO within its bounded accepted connection set,
and its single-request deadline includes that wait and response transport. Neither policy
requires reducing the default 64 KiB × 2 transfer buffers.

Known-empty S3 request streams keep logical empty spools and still validate EOF,
trailers and empty checksums. They skip transient file create/reopen/sync; native
publication reads an empty reader. Reference multipart materializes and syncs an
empty data file only when its persistent file representation requires one.
Object/part byte limits and the nonempty/unknown-length streaming shape are unchanged. The
in-memory empty representation is not a blanket bypass for backend reads or
integrity checks.
