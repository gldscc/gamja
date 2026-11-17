# Native multipart state

`Config.persistent_state = Some(PersistentState { records, parts })` selects
authority-owned state. The scoped StateStore and tenant-private ObjectService
must belong to the same raw Pool. Parts retain the original bucket DatasetId,
so deduplication stays tenant-scoped and final publication can reuse chunks.
Private part metadata is not listed by the public user object service.

Reference mode remains `None`. Native mode creates only transient `temporary/`
and its process lock. Acknowledged part data, records, replay and TTL metadata
are raw-owner state; no durable uploads/ or object-sidecar directories exist.
Nonempty reference upload state requires explicit migration. Incoming bodies
currently use transient spools to verify checksums before raw publication.
A direct checksum-at-EOF pipeline also needs reliable owner-stage abort and is
not claimed by this implementation.

## Bounded state

- control: durable slot and logical-byte counters; startup reads only this record.
- u/upload: owner, tenant, phase, monotonic sequence, attributes and replay result.
- p/upload/part: immutable private object key, size, ETag and verified checksums.
- q/upload/reservation: prepared/published intent and exact refund authority.
- i/bucket/owner-hash/ordered-key/upload: lexical upload index with NUL escaping.
- t/time/upload: expiration index; g/upload: bounded cleanup queue.

Limits include configured upload slots, 10000 parts per upload, 128 rows per
page and 48 KiB native JSON records. Completion retains only one private part
descriptor at a time, sharing the bounded XML-selected list between passes.
It does not load all part bodies or all ObjectInfo values.

Logical quota charges payload bytes plus 4 KiB per part and 64 KiB per session.
These include metadata allowances and retained replay; they are not physical
COW-space measurements. Transient spools and persistent charges share the local
quota. The runtime must assign this scope one gateway authority; raw CAS also
prevents racing persistent reservations from exceeding the configured quota.

## Publication and recovery

1. A CAS batch reserves quota, records intent and marks the session inflight.
2. The validated body is durably written under a unique private object key.
3. A CAS batch publishes the part reference, clears inflight, advances sequence
   and time, and marks the intent published.
4. Old data is deleted before its quota refund and intent removal commit together.

Monotonic sequences prevent revision-hash ABA within one timestamp second.
Prepared intents are compensated before retrying another large body. Published
intents refund their old payload exactly once. Failure leaves a conservative
charge and durable retry record, preserving the current part. Abort first
publishes a tombstone, then reclaims bounded pages. Completed replay remains
until expiration. Background cursors/action budgets avoid all-state startup
scans and all-state scans on every HTTP request.

Complete validates selected parts and optional whole-object checksums, then
records a frozen-target Completing intent and SHA256 digest of immutable part
identities. `ObjectPublication` reserves the request identity before streaming
and atomically saves the original result with namespace publication. A completed
retry queries that receiver result before constructing a part reader. It returns
the original ETag and checksums after external overwrite or delete/recreate,
even if original part bodies are already gone, without republishing the target.
The gateway then records Done and bounded cleanup work.

The receiver fingerprint binds dataset, key, request ID, immutable input identity,
frozen condition and canonical application metadata. Reusing an ID with changed
fields conflicts. Metadata's ledger points to its original operation decision;
shared-filesystem publication saves the result in the same inode/dirent root
transaction. Records retain metadata results, not body GC roots. Result records
currently live as long as the owner's durable operation history; session TTL
cleanup does not discard the receiver result.

Older marker-only Completing records remain conservatively supported while
their original marker is visible. An overwritten legacy target remains an
explicit ServiceUnavailable outcome; new records always use the receiver ledger.
Backends without this capability reject native complete with NotImplemented.

## Validation

Raw Pool image tests cover 5 MiB parts surviving transient-directory deletion
and owner reopen, complete/replay, hidden private parts, failed reference
publication/quota repair, CRC64, abort/expiration and receiver replay after external overwrite/delete/recreate. Only
temporary images are written, never /dev. They do not establish power-loss,
optimal physical space, 30 MB idle RSS or production p99.
