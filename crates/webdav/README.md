# WebDAV

The native owner exposes `/dav/SHARE/` on its existing authenticated HTTP listener.
Caddy publishes it on the same HTTPS origin as the console, S3 and OCI. Each URL
resolves the catalog's current independent NFS filesystem; the protocol adapter
never mounts NFS or creates an independent directory/data copy. It also works
when `console.enabled=false`, provided NFS/filesystem bindings are configured.

Example: `https://storage.example.com/dav/team-data/`. A subdirectory can be used
as the mount URL when RBAC only grants that subtree. The File shares page includes
a connection URL for its current directory.

## Authentication and authorization

Each request accepts:

- `Authorization: Bearer OIDC_ID_TOKEN`.
- Basic authentication with username `oidc` and a short-lived DAV credential
  obtained from `POST /auth/dav/credentials`. The File shares connection panel can
  issue it from the current session. Direct OIDC ID tokens remain accepted, but
  macOS mount_webdav truncates password input to255 characters; use the short
  credential for native clients.
- A valid console session cookie. Methods other than GET/HEAD/OPTIONS additionally
  require the exact public Origin and `X-CSRF-Token`.

OIDC tokens are verified against the configured issuer, audience, approved
algorithms and signature keys. Short credentials retain the verified principal,
expire no later than the issuing assertion/session and configured credential TTL,
and store only a keyed token hash. Every credential request binds the current
issuer/admin state and RBAC policy again. Direct token access requires configured OIDC
RBAC. Selected claims and deny rules use the existing `shares` and `files`
resources. No separate DAV account directory or local password is created. Native
clients must renew expired credentials through their identity provider/session; this server
cannot perform a desktop client's interactive OIDC flow or refresh its token.

```csv
g, groups:storage-users, role:files
p, role:files, shares, get, team-data, allow
p, role:files, files, list, team-data/*, allow
p, role:files, files, get, team-data/*, allow
p, role:files, files, put, team-data/*, allow
p, role:files, files, mkdir, team-data/*, allow
p, role:files, files, delete, team-data/*, allow
```

PROPFIND filters children by get/list access. COPY checks source get and destination
put; MOVE additionally requires source delete. Recursive collection operations
require provable coverage of every affected subtree, including destination mkdir.
Overlapping denies conservatively reject recursive operations. NFS continues to
use its configured peer restrictions, root squash, POSIX UID/GID and NFS locks.

```sh
DAV_URL='https://storage.example.com/dav/team-data/'
# OIDC_ID_TOKEN is obtained from the configured provider. Avoid putting it in argv.
printf 'Authorization: Bearer %s\n' "$OIDC_ID_TOKEN" |
  curl --header @- --request PROPFIND --header 'Depth: 1' "$DAV_URL"
```

Configure `[endpoints].public_origin` and explicit trusted proxy IPs/CIDRs as in the
native configuration guide. HTTPS is mandatory outside explicitly enabled loopback
fixtures. The proxy must preserve method, path, query, Authorization, Destination,
If/ETag headers and body bytes. Signed S3 requests retain routing precedence over
reserved DAV paths.

## Operations and consistency

OPTIONS, GET, HEAD, Range GET, PROPFIND (Depth0/1), PUT, MKCOL, DELETE, COPY, MOVE,
LOCK and UNLOCK use the native share port. PROPPATCH stores namespaced custom
properties on the inode in the same native transaction as its version change.
Protected DAV properties fail with403; dependent changes receive424 and the batch
is not applied. Properties survive NFS rename/hard links, ordinary PUT and restart,
are copied with files/collections, and are removed with inode reclamation.
Unsupported methods/partial PUT extensions are rejected. Auto-index HTML,
symlink traversal, cross-share COPY/MOVE and infinite-depth PROPFIND are disabled.
Collection COPY builds a private tree, checks its filesystem mutation epoch and
publishes it with one namespace swap. MOVE also replaces a nonempty destination
atomically. Overwrite:F leaves the target intact. Destination subtree delete grants
and DAV lock conditions are checked before publication. Interrupted/failed COPY
retains the original target; its private tree and replaced old trees have bounded
persistent retirement queues. Unrelated writes in the same filesystem can also
invalidate the conservative epoch check, requiring retry. COPY Depth:0 to an
existing collection changes properties while preserving its children. Recursive
DELETE retains WebDAV207 partial-result semantics.

GET pins an opened inode and reads bounded versioned ranges. Replacing/unlinking a
name does not invalidate its opened reader. NFS in-place changes that invalidate
a read version interrupt the response rather than mixing versions silently.
ETags include the binding incarnation and native inode version.

PUT streams into an unpublished native stage. Only a clean body EOF and successful
flush commit it; short/failed bodies abort, including zero-byte edge cases. New
names require Missing and replacements require the captured Version condition.
Thus a concurrent NFS write/replacement cannot be silently overwritten. COPY/MOVE
file overwrite uses the same conditional native operations; the existing target
is never removed first. HTTP If-Match/If-None-Match and DAV If lock conditions are
handled by the protocol implementation. Data and inode-close workers retain
admission/memory/namespace ownership after HTTP cancellation until actual work ends.

DAV locks are persistent pool records scoped to immutable filesystem bindings and
stable issuer+subject owners. Shared/exclusive and depth locks, refresh, discovery
and owner-checked unlock are supported. Tokens survive native owner restart.
Locks govern DAV operations, not writes through NFS or the console API; version
conditions detect conflicting whole-file publications across those protocols.

## Bounds

- Four concurrent DAV requests, two transfer workers and two metadata workers.
-64KiB frames, two queued upload frames; no whole-file buffering or host-file spool.
- Transfer bridge memory reserves256KiB plus bookkeeping from the native budget.
- File PUT limit follows `console.max_upload_bytes` (default1TiB); the authority's
  ten-minute connection deadline still applies. PUT is a single atomic request;
  it does not provide the web/S3 multipart resume protocol.
- Inode properties: ≤64 per inode, ≤16KiB per value and ≤32KiB encoded total.
- Control XML bodies ≤64KiB, XML declarations/entities rejected, nesting bounded by
  the protocol parser; paths ≤4KiB, components ≤255 bytes, ≤64 relative components.
- Directory metadata streams in64-entry pages. Mutations use64 fixed path shards
  and a collection-operation fence, rather than a growing in-memory path map.
- At most256 persistent locks,32 covering locks in discovery,2KiB owner XML and
  a maximum600-second lease. Expired records are reclaimed in bounded batches on
  lock admission; no in-memory lock catalog grows with file count.

## Code

`auth::webdav` is the service/permission port; auth validates credentials and claims.
`request/` owns HTTP/path/body admission and response lifetimes. `filesystem/` maps
DAV operations to the shared file port. `locking/` owns its pool-backed records and
actual-worker serialization. `apps/gamja` composes the same catalog/filesystem used
by NFS; storage dependencies do not enter this protocol crate.

The protocol parser is pinned `dav-server0.12.0` (Apache-2.0), with host filesystem,
memory filesystem, CalDAV/CardDAV and framework adapters disabled. See
https://github.com/messense/dav-server-rs.

Validation includes real native HTTP + OIDC/JWKS, NFS byte sharing and concurrent
NFS-write CAS, range reads, conditional writes, copy/move, denied paths, truncated
uploads, lock persistence/ownership and policy reload. macOS mount_webdav27 was mounted read/write against an isolated loopback raw-image
fixture, including file hashes, rename/delete, properties, nonempty collection
replacement and remount after owner restart. Reproduce with the scripts under
`deploy/compose/tests/webdav`; the sanitized report records that this mount used
loopback HTTP. Production HTTPS trust, Windows mounts, real block devices, multi-TiB
duration, RSS and p99 require separate measurements.
