# OIDC RBAC

Native mode reads `[auth.rbac]` from the existing TOML configuration. The shape follows Argo-style `g` role bindings and `p` permissions; it is not a full Casbin or Argo CD implementation. Policies are operator configuration. There is no local user/role directory or policy editor in the console.

```toml
[auth.rbac]
scopes = ["groups", "realm_access.roles"]
policy_csv = '''
g, groups:storage-readers, role:viewer
g, realm_access.roles:storage-admins, role:administrator
p, role:viewer, buckets, get, documents, allow
p, role:viewer, objects, get, documents/team-a/*, allow
p, role:viewer, objects, get, documents/team-a/private/*, deny
p, role:administrator, *, *, *, allow
'''
```

`scopes` selects signed ID-token claims, distinct from `[auth.oidc].scopes`, which requests OAuth scopes from the IdP. Groups and roles accept arrays of strings; custom claims accept scalars or scalar arrays. Dotted paths select nested claims; an exact claim name takes precedence, including namespaced URLs. `email` is accepted only with `email_verified: true`. `sub` is always available. Use qualified selectors such as `groups:storage-readers` or `sub:stable-id` to avoid collisions across claims. Bare selectors match any selected claim value. Claim values beginning `role:` never automatically acquire that role.

```
g, <claim-selector or role>, <role:name>
p, <claim-selector or role>, <resource>, <action>, <object>, <allow|deny>
```

Permissions default to deny, and matching deny always wins across inherited roles. Role inheritance is transitive and bounded; cycles cannot grow indefinitely. `default_role = "role:viewer"` optionally grants that role to every verified user, so leave it unset for explicit membership. Only `*` wildcard matching is supported; it includes `/`. Other regex/glob syntax is rejected. CSV supports quoted single-line fields and doubled quotes, including group DNs containing commas. Comments occupy whole lines beginning `#`.

| Resource | Action | Object |
| --- | --- | --- |
| `admin` | `access` | `*` — show and allow Admin console entry |
| `system` | `get` | `status` — overview/telemetry; `operations` — job history |
| `system` | `analyze` | exact volume group ID |
| `system` | `restart`, `drain`, `handoff` | `owner` |
| `devices` | `get`, `grow`, `replace`, `delete` | `<volume-group-id>/<numeric-device-id>` |
| `devices` | `create` | `<volume-group-id>/new` |
| `buckets` | `get` | bucket name |
| `objects` | `get`, `put`, `delete` | `<bucket>/<key-or-prefix*>` |
| `rbac` | `get` | `policy` — read configured policy via `/auth/rbac` |
| `rbac` | `update` | exact legacy role ARN, or `local-admin` |
| `credentials` | `delete` | access key ID |
| `shares` | `get` | `dataset-<id>` — configured file share |
| `files` | `list`, `get`, `put`, `mkdir`, `delete` | `<share>/<relative-path>`; directories use trailing `/` for list |
| `registry` | `pull`, `push`, `delete` | repository name; console create uses push permission |
| `registry` | `catalog` | `*` |

Admin console entry does not imply mutation permissions. An operator viewer, for example, needs `admin/access/*`, `system/get/status`, and selected `devices/get/<group>/<id>` grants; add `system/get/operations` only when job details may be visible. Device rows, operation capabilities, candidate paths and jobs are filtered on the server. Mutations independently check the actual configured group, device and action. Local recovery `admin` bypasses RBAC and remains a single console-only account.

All accounts land at Buckets on `/console/`; only `admin/access/*` exposes the Admin console link. The bucket list shows configured permitted buckets first; selecting a bucket opens its Objects list, prefix search and breadcrumb. Each bounded backend page is filtered by `objects/get`; a page can be empty and still have a next cursor. Cursors use per-session ChaCha20-Poly1305, fixed padding, and bucket/prefix/policy-revision binding. They reveal no denied key name, cannot be reused by a different session, and reset when the policy changes. The next-page indicator can reveal that more backend rows exist; this is not a cardinality-oblivious catalog. The portal provides data actions through separate version-checked endpoints; see [user data interfaces](../dashboard/DATA.md).

S3 STS still requires an explicit existing issuer/role mapping and its S3 policy. When RBAC is configured, S3 authorization is the intersection of that mapping and RBAC. The S3 listing authorization interface cannot filter individual rows: direct `ListBucket` requires an exact whole-bucket `objects/get/<bucket>/*` (or `*`) grant and conservatively rejects viewers with applicable object-get denies. Prefix viewers use the filtered console catalog or known-key GET. `ListAllMyBuckets` requires a wildcard bucket-get grant without matching bucket-get denies. Registry grants similarly intersect its existing repository role configuration. NFS AUTH_SYS UID/GID, root squash and filesystem permissions remain separate; OIDC groups are not silently translated into POSIX identities.

Enabling `[auth.rbac]` replaces legacy `Mapping.console_admin` for console authorization. Existing S3 mappings remain relevant. The policy is loaded at owner startup; use a planned restart after changing it. Persisted sessions evaluate the current policy on every request. New claim scopes or IdP group membership are captured at the next login, not synchronized in the background; revoke sessions when an immediate identity-membership change is required. Policy changes invalidate existing catalog cursors. Environment overrides include `GAMJA_CONFIG__AUTH__RBAC__SCOPES` (JSON array), `__DEFAULT_ROLE` and `__POLICY_CSV`.

Bounds: policy64KiB,512 combined rules/bindings,64 roles,8 selected claims and64 values per claim. No data-sized in-memory role or user catalog is created. Invalid configuration fails startup.

Registry web access intersects configured native repository roles with this RBAC policy. Web file-share permissions do not replace direct NFS AUTH_SYS/POSIX access checks.

Web container provisioning uses `buckets`/`shares` actions `create` and `delete`,
scoped to the requested name. For example, the following allows a team to manage
its own resource names without a cluster-wide create grant:

```csv
p, role:team, buckets, get, team-*, allow
p, role:team, buckets, create, team-*, allow
p, role:team, buckets, delete, team-*, allow
p, role:team, objects, *, team-*/*, allow
p, role:team, shares, get, team-*, allow
p, role:team, shares, create, team-*, allow
p, role:team, shares, delete, team-*, allow
p, role:team, files, *, team-*/*, allow
```

The create button is an availability hint; the server checks the actual submitted
name. Delete also requires the displayed catalog revision, an empty namespace and
no open files/unfinished uploads. Web upload owners are stable issuer+subject
identities, independent of the current mapped role or browser session. Every
resume/status/part/complete/discard request still checks current session/RBAC and
the immutable container incarnation. Accepted background publication is a durable
operation; closing its browser does not revoke it.

WebDAV at `/dav/SHARE/` uses these same `shares/get` and `files` actions. Each OIDC
Bearer or Basic-token request verifies its token and binds the current policy;
console cookies require Origin + CSRF on DAV control/write methods. Recursive
COPY/MOVE/DELETE and deep directory locks require whole-subtree coverage and reject
an overlapping deny. DAV lock tokens are additionally bound to the authenticated
issuer+subject. Native OS clients handle token renewal; no separate local DAV user
or permanent password is introduced. See [WebDAV](../webdav/README.md).

`POST /auth/dav/credentials` exchanges a valid OIDC Bearer token or a CSRF-protected
console session for a short-lived48-character native-client password. Username is
`oidc`. Only a keyed password hash is stored; expiry is capped by the issuing
assertion/session and credential TTL. Lookup re-evaluates the stored verified
principal against current issuer/admin state and RBAC, so policy changes apply to
already issued passwords. Native clients need this form when their password input
truncates a long JWT. Expired rows use the bounded `davcredential` maintenance table.
