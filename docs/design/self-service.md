# Self-service containers, durable uploads and public endpoints

## Decisions

- Buckets and NFS shares are persistent control-plane records in the native pool, not edits to TOML. Existing configured bindings are seeded once; deletion tombstones prevent their resurrection on restart.
- Each new NFS share owns an independent filesystem/dataset, with UID/GID/mode and read-only settings. The configured legacy filesystem remains the NFS root for existing handles. New exports are mounted by name through a virtual namespace on the same TCP listener.
- Virtual NFS inode IDs encode a never-reused24-bit export slot and40-bit inode. Slot0 preserves legacy handles. Underlying filesystems enforce the inode limit before allocation. Returned fsid identifies the actual backing filesystem. Cross-export rename/link fails with XDEV. Only bounded active filesystem instances are retained.
- Container deletion is empty-only. It requires the displayed resource revision, rejects active uploads/open references, and closes admission before checking emptiness. No recursive data deletion is implied. Creates/deletes use durable transition records and startup reconciliation; partially initialized resources are not advertised.
- Object and file upload sessions are owner-bound durable records with an immutable target-container incarnation, frozen missing/version condition, total length, part size and expiry. Acknowledgement follows durable part publication, not receipt of bytes. Completion uses the existing native multipart publication receiver and its idempotent outbox.
- Browser pause/reload retains acknowledged parts. Resume requires the same signed-in owner, current authorization and reselected source. File hints are not a cryptographic identity: previously acknowledged ranges are hashed and compared, and final full-file SHA-256 is checked before atomic publication. The result must equal the reselected file.
- There are bounded transfer workers, bounded frame buffers and bounded metadata pages. Neither container catalogs nor file bodies are loaded wholesale. Parts are stored through the existing compressed/deduplicated raw multipart backend; temporary disk use is limited to active parts, not a second full-file spool.
- One public HTTPS origin is authoritative for console/OIDC callbacks, S3 and OCI. Optional service overrides and explicit trusted-proxy settings remain available. NFS inherits the host and uses a separate TCP port. HTTP proxy rules preserve S3's signed Host/path/query and OCI bytes; same-origin routing distinguishes signed S3 requests before reserved UI routes.
- All resource and upload actions are authorized server-side on every request. Stable owner identity, not session ID, enables resume after login refresh. Upload IDs are not credentials. Persisted browser metadata contains no cookie, CSRF token or upstream JWT.

## Safety gates

1. Crash/reopen create and delete transitions; no name resurrection or dataset/slot reuse.
2. Delete versus data I/O, active multipart sessions and NFS open-state preservation.
3. Bucket visibility and CRUD agree between web and SigV4 paths.
4. NFS handles/fsids stay stable across restart; cross-share operations never alias data.
5. Disconnect, reload, duplicate part, changed source, wrong owner and revoked RBAC cannot publish mixed or partial data.
6. Completion/abort retries and crash windows preserve quota/part roots and exactly-once target publication.
7. Public-origin resolution, forwarded-header trust and actual proxy SigV4/OCI workflows are tested.
8. Tooltip hover/focus behavior remains accessible, avoids clipping and obeys the same-origin CSP.

## Code ownership

Native `catalog/` owns records, IDs, recovery and admission. Native `nfs_exports/` owns virtual NFS routing. Shared container/upload contracts carry values rather than transactions. The S3 multipart backend owns durable parts/publication; web upload adapters own session access and HTTP translation. Dashboard controls own tooltips and resumable browser interaction. Deployment templates own front-proxy routing.

## Implemented limits and recovery

The native catalog keeps only its bounded active bindings in memory (128 buckets,
126 shares including the default). Dataset/export slots are monotonic and never
reused. Two startup passes load active bindings before retrying pending creates;
capacity-blocked creates remain unpublished and can be retried with the same
settings. Empty share retirement has a persistent incremental orphan-reclamation
cursor. Empty filesystem identity metadata is retained; physical pack reclamation
continues to follow the pool's GC rules.

Every actual data worker holds admission, including after HTTP cancellation.
Create/delete and namespace operations reserve virtual mountpoint names under
that admission. Share deletion rejects bucket aliases, open references, stages
and unfinished native/web multipart sessions. Small direct uploads retain their
existing conditional publication semantics. Larger browser uploads stream hashes
in1MiB slices and parts one at a time; their server session list replaces the need
for IndexedDB/file persistence.

Completion acceptance persists the SHA-256 and a queue record atomically. One
separate completion lane checks all selected parts and the full checksum, then
uses the existing publication receiver. It retains memory reservations and actual
worker ownership through cancellation/shutdown. Restart resumes the durable
queue. Completed sessions take precedence over leftover queue metadata when
reporting status; status does not race part reclamation. Transfer expiry excludes
accepted finalization requests. The HTTP202 response means accepted, not yet
published.

Implemented verification includes raw-image catalog/handle reopen, stale handles,
open-file and nonempty deletion guards, checksum/source mismatch, acknowledged
part reopen, background completion/status, actual daemon HTTP lifecycle without
configuration changes, and Caddy routing/byte preservation. Production hardware,
real Kubernetes raw PVC/CSI, multi-TiB runs and RSS/p99 targets require separate
measurements.

Container deletion queries the protocol-owned `UploadActivity` port. Dataset indexes
are updated in the same transactions as upload admission/terminal state, with a
bounded idempotent migration for older sessions; disabled listeners retain valid
activity checks. Drain suspends reclamation across every active filesystem before
NFS open-state handoff, including unlinked open inodes.

## WebDAV

The native HTTP authority now delegates `/dav/SHARE/` to `crates/webdav`. It reuses
catalog binding admission and the existing file-share port, including pinned
versioned readers and conditional file overwrite/rename. OIDC Bearer/Basic-token
requests bind the current RBAC policy; browser cookies retain CSRF protection.
DAV locks use bounded persistent records scoped by filesystem incarnation and
issuer+subject owner. Actual mutation workers retain namespace/path/lock guards
through HTTP cancellation. NFS locking and POSIX access remain separate; a
concurrent NFS write makes stale whole-file DAV publication fail its version CAS.
See the WebDAV README for method coverage, unsupported properties and limits.

Custom DAV properties now belong to native inode metadata, with atomic bounded
PROPPATCH and inode reclamation. PUT preserves properties; COPY clones them; NFS
rename/hard links preserve their identity. Collection overwrite stages a private
replacement and validates the filesystem live-mutation epoch before atomic
publication. Failed private trees and replaced directories use persistent bounded
retirement; opened old file data stays protected by the existing open/grace rules.
Native macOS password truncation is handled with expiring OIDC-derived DAV
credentials, without creating a second account directory. The actual mount
verification record is `deploy/verification/2026-11-15-webdav-mount.json`.
