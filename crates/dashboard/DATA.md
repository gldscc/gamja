# User data interfaces

`/console/` serves Buckets, File shares and Registry under the same signed session. All operations validate the current permission policy on the server. Local recovery admin can use console operations; external CLI authentication remains OIDC-based.

## File shares

The native daemon attaches the actual NFS inode tree even when S3 is disabled. The browser lists directories, including empty directories and symlink metadata, displays mode/UID/GID, and supports streaming download, new-file upload, conditional content replacement, new directories, regular-file copy, atomic move/rename and versioned deletion. Only empty directories can be deleted. Symlinks are not traversed by the web API; NFS clients retain their native link operations.

```toml
[nfs]
bind = "0.0.0.0:2049"
dataset = 2
create = true
root_uid = 1000
root_gid = 1000
root_mode = 0o775
# Set the address actually reachable by clients behind a proxy/Service.
public_host = "files.example.com"
public_port = 2049
```

`create` initializes a missing filesystem and ordinary starts retain existing state. The share ID is `dataset-2`. `public_host` defaults to the console origin's host; `public_port` defaults to the actual NFS listener port, including dynamically assigned test ports. Neither field changes listener binding or opens network access. Environment overlays are `GAMJA_CONFIG__NFS__PUBLIC_HOST` and `__PUBLIC_PORT`.

The Connect section provides an actual endpoint and Linux NFSv4.0 mount command. Native mounts require an allowed peer and use AUTH_SYS UID/GID, root squash and POSIX mode checks. **Web OIDC RBAC does not constrain a direct NFS mount.** Web operations use the service's filesystem access with explicit RBAC; they do not fabricate a POSIX identity from an OIDC group. Uploads inherit directory ownership. Replacements preserve existing ownership and ordinary mode bits while clearing special mode bits.

## S3 objects

Buckets resolve through the persistent native pool catalog, including initially configured bindings and web-created buckets. The web interface adds upload, conditional replacement, download, folder-marker creation, object copy, move and deletion. Copy/move can target another accessible bucket. MIME types are retained in S3 metadata; console upload ETags are opaque version identifiers rather than MD5 claims. Content integrity remains protected by the underlying storage engine.

A new upload or copy never silently replaces an existing destination. Replace contents requires the displayed version and publishes atomically only if that version still exists. NFS whole-file publication preserves old open inode references through the existing lifecycle machinery. S3 move is copy then version-checked delete; if the source changes, the destination is retained and the source is left intact, with the partial result reported explicitly. Folder-marker deletion removes the marker, not the objects below the prefix. On a POSIX-backed shared bucket, empty-directory creation uses File shares; the bucket view hides unsupported marker creation.

## Container registry

Registry pages use the actual OCI registry state. They list repositories, tags and manifests with independent bounded cursors; the manifest view includes entries without live tags. Users can create repository markers, inspect manifest/config metadata, and delete a tag or a manifest using its displayed revision. Tag deletion removes the alias only. Manifest deletion causes tags referencing that manifest to stop resolving. Blobs are not advertised as immediately reclaimed disk space.

The detail view shows digest, media type, manifest bytes, referenced image bytes when known, image-created metadata, platforms, layers, artifact metadata and annotations. Lists of layers/platforms are paginated. Preview input is limited to64KiB and descriptor output to128; unknown sizes remain unavailable. No layer payload is read to draw a page.

Push/pull instructions use the configured registry origin and an authorized native registry role alias. Docker authentication takes an external OIDC ID token through password stdin; the web session, CSRF token and local admin password are not Docker credentials. Registry-only OIDC users can sign in without a synthetic S3 IAM mapping and receive no S3 or admin grant.

A weak registry handle shares the existing engine's worker/memory admission and repository locks. It does not retain Gateway/Authority in an ownership cycle. Tag/manifest deletion compares a revision under the same repository lock used by Distribution writes.

## Permissions

```toml
[auth.rbac]
scopes = ["groups"]
policy_csv = '''
g, groups:storage-users, role:user
p, role:user, buckets, get, documents, allow
p, role:user, objects, get, documents/team/*, allow
p, role:user, objects, put, documents/team/*, allow
p, role:user, objects, delete, documents/team/*, allow
p, role:user, shares, get, dataset-2, allow
p, role:user, files, list, dataset-2/, allow
p, role:user, files, *, dataset-2/team/*, allow
p, role:user, registry, catalog, *, allow
p, role:user, registry, pull, team/*, allow
p, role:user, registry, push, team/*, allow
'''
```

File actions are `list`, `get`, `put`, `mkdir`, `delete`; copy requires source get and destination put, and filesystem move requires source delete and destination put. Directory listing resources end in `/`; file resources do not. Symlink metadata never grants permission to its target. Destination permissions are checked independently, including cross-bucket copies.

Registry permissions are additionally intersected with the configured `registry.roles` selectors and repository grants. Catalog permission alone never exposes a repository lacking pull permission. Existing denies override RBAC allows. Local admin bypasses the console policy but does not become a Docker principal. Changing the configured OIDC issuer invalidates existing external console sessions.

## HTTP and limits

All mutation and metadata POST endpoints require exact Origin and session CSRF. Downloads are authenticated GET/HEAD attachments with no-store/nosniff and version checking. File/object transfers use two admitted workers, created on demand outside Tokio's blocking pool, so slow client bodies do not monopolize authentication workers. Downloads recycle two64KiB payload buffers. Upload input is bounded by a two-slot channel and64KiB frames with a bounded memory reservation held by the actual worker. Metadata has separate two-worker admission. Disconnects and incomplete lengths abort staged publication; cancellation after a commit may require a refresh to determine the outcome. Quiesce awaits the actual workers and their backend references.

Small web uploads use the direct streaming path (up to8MiB by default). Larger files use native multipart sessions, with a configurable default1TiB file limit,2TiB aggregate pending quota and ten-minute deadline per part request. Acknowledged parts survive browser reload and owner restart. Reselecting a source verifies saved ranges, and completion validates its full SHA-256 before conditional publication. Finalization returns202 after durable queue acceptance; status remains available while a separate completion lane works. Header reads and ordinary API requests have ten-second deadlines; shutdown gives active HTTP connections ten seconds before canceling their network futures. Copy/move reader cancellation is checked between bounded reads. Server-side session lists are owner-bound to issuer+subject, filtered by current authorization, and paginated with sealed cursors. No browser credential or file-body persistence is required. S3 and OCI protocol clients retain their own configured limits.

| Method | Endpoint suffix under `/console/api/user/` | Function |
| --- | --- | --- |
| GET | `files/shares` | Permitted NFS share descriptors |
| POST | `files/list` | Filtered, version-bound directory page |
| POST | `files/mkdir`, `objects/mkdir` | Directory or S3 folder marker |
| POST | `files/upload`, `objects/upload` | Length-checked streamed body; optional If-Match for replacement |
| GET / HEAD | `files/download`, `objects/download` | Streamed version-checked attachment |
| POST | `files/command`, `objects/command` | Conditional copy/move/delete |
| POST | `registry/query` | Filtered repository/image page or manifest details |
| POST | `registry/command` | Create repository, delete tag/manifest |

The interface creates/deletes buckets and independent NFS filesystems through the durable catalog. Deletion requires the displayed revision and an empty resource without active requests, open files or unfinished uploads. It does not create listening sockets or block volumes. Active catalogs are deliberately capped at128 buckets and126 NFS shares, including the default share. Retired empty filesystem records are reclaimed incrementally; minimal filesystem identity/namespace metadata remains. AWS-wide feature parity is not claimed: object version history/lifecycle, NFS GSS, repository deletion, OCI archive upload in the browser and vulnerability scanning are not implemented by these pages. Existing protocol capabilities and hardware/performance validation remain documented in their owning modules.

Registry endpoint/role configuration is documented in [the OCI module](../registry/README.md). Web registry metadata and mutations require both the native repository grants and the console policy.

File shares also expose their same filesystem through `/dav/SHARE/` on the common
public HTTPS origin. The current directory's connection panel supplies its URL
and OIDC token authentication instructions. WebDAV uses the same claim-based
share/file RBAC, keeps its own persistent DAV locks and publishes file writes with
native version conditions. NFS still uses POSIX access and its own protocol locks.
See [WebDAV](../webdav/README.md) for token renewal, methods and limits.
