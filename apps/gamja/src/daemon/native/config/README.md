# Native configuration sources

`gamja native serve [config.toml]` uses a bounded TOML file followed by typed environment overrides, or environment-only configuration when no file is supplied. `gamja native check-config [config.toml]` validates the same merged settings without opening/formatting devices or requiring their existence. Secrets and mapping-file contents are loaded only during actual startup.

Environment variables use `GAMJA_CONFIG__` followed by field names separated by double underscores. Field paths are case-insensitive and normalized to snake_case. JSON object keys remain case-sensitive. Examples:

```sh
export GAMJA_CONFIG__DEVICES='["/dev/gamja0"]'
export GAMJA_CONFIG__CONTROL_SOCKET=/run/gamja/control/owner.sock
export GAMJA_CONFIG__AUTH__BIND=0.0.0.0:9400
export GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN=https://storage.example.com
export GAMJA_CONFIG__AUTH__TRUSTED_PROXY_CIDRS='["10.42.0.0/16"]'
export GAMJA_CONFIG__HEALTH__BIND=0.0.0.0:9090
export GAMJA_CONFIG__S3='{"bind":"0.0.0.0:9000","buckets":{"shared":1},"work_directory":"/var/spool/gamja/s3"}'
export GAMJA_CONFIG__NFS='{"bind":"0.0.0.0:2049","dataset":1,"allowed_peers":["10.0.0.10"],"root_squash":true}'
gamja native check-config
```

This example expects preformatted local storage for serving and a separately configured HTTPS proxy/network policy. A trusted proxy CIDR is an explicit trust grant, not discovery or proof of HTTPS. OIDC and explicit resource mappings are needed for S3 grants; local recovery admin creates no S3 key or NFS uid.

Every current `Settings` field is supported, including all nested fields in `limits`, `auth`, `auth.oidc`, `s3`, `nfs`, `health` and `console`. The tests roundtrip the complete serialized settings structure through environment fields to catch coverage drift. Devices, mapping paths, proxy addresses/CIDRs, allowed peers, scopes and algorithms use JSON arrays. Bucket maps use a JSON object; array indices and arbitrary map-key path segments are not override fields. Numeric and boolean fields use strict JSON literals. String fields accept plain strings, including numeric-looking client IDs, or JSON-quoted strings. JSON `null` clears optional fields; required fields reject it.

A parent object override replaces that entire field, with serde defaults applied to omitted optional/defaulted members; it does not merge individual members from the file. Thus a `GAMJA_CONFIG__S3` object must include required bind/work_directory fields. Leaf overrides preserve other file fields. Supplying both a parent and any child override is rejected regardless of environment iteration order. Duplicate normalized paths, unknown fields (including unknown members within JSON objects), wrong types, malformed JSON, non-UTF8 matching names/values and invalid paths fail with sanitized errors. Do not put a plaintext password into configuration fields: those contain only the name of the separate secret source.

The TOML source plus matching override names/values have a combined 256 KiB limit. The merged JSON representation is also capped at 256 KiB, with at most 256 overrides and three field-path levels. Unrelated environment variables are ignored. `GAMJA_ADMIN_BOOTSTRAP_PASSWORD` and `GAMJA_OIDC_CLIENT_SECRET` are separate secret values, not configuration overrides.

Relative paths in either TOML or its environment overrides resolve against the configuration file's canonical directory. Environment-only relative paths resolve against the current working directory. Runtime readers canonicalize device paths and require devices to exist; check readers only resolve paths. Neither path opens a pool, formats a device, initializes identity state or reads a secret file during checks.

## Secrets

Set `auth.bootstrap_admin_password_env` or `auth.oidc.client_secret_env` to a base environment variable name. For each configured name, supply **either** its literal value or its `_FILE` counterpart:

```sh
export GAMJA_CONFIG__AUTH__BOOTSTRAP_ADMIN_PASSWORD_ENV=GAMJA_ADMIN_BOOTSTRAP_PASSWORD
export GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE=/run/secrets/admin-bootstrap-password
```

The base name and `_FILE` are mutually exclusive even if one is empty. Files must contain nonempty UTF-8 secret data, at most 1,024 bytes after removing exactly one final LF or CRLF. Additional line endings and all other whitespace are preserved; direct environment values are unchanged. File reads are bounded before allocation, OS permissions control access, and errors include neither contents nor secret paths/values. File buffers and returned values are zeroized on drop. A restart with a bootstrap secret does not overwrite an existing admin hash or reenable a disabled account.

## Optional controls and caps

`health` defaults to absent; deployment templates configure `health.bind=0.0.0.0:9090`. The main owner implements `/livez` and `/readyz`.

`console` defaults to enabled, `interval_seconds=5`, `history_samples=120`. Interval bounds are 1–60 seconds, history 1–120 samples; `enabled=false` disables sampling/UI attachment without introducing a zero-duration loop.

Auth session/credential/flow counts are configurable through `auth.max_sessions`, `max_credentials`, `max_flows` (defaults 4,096/4,096/1,024; maxima 65,536/65,536/8,192). Runtime permission mappings retain the authority's fixed 64-entry cap. Other transport/crypto hard limits stay explicit in their owning module; environment overlays do not bypass validation or turn the requested native memory budget into an RSS ceiling.

`storage.small_object_threshold_bytes` defaults to65,536 bytes, can be0 to disable, and is capped at native1MiB atomic encoding. It applies to daemon/offline native PUT without changing format or durability. `s3.storage_workers` and `s3.read_workers` default to2 and must each fit1..max_blocking_workers. Semaphore creation and quiescence use those exact counts. These are measured resource policies, not RFC-mandated numbers. See [numeric policy](../../../../../../deploy/benchmarks/numeric-policy.md) for protocol/format distinctions and environment examples.

## Streaming payload memory

Both `s3.stream_buffer_bytes` and `registry.stream_buffer_bytes` default to65,536;
`stream_buffer_count` defaults to2. Bytes may be4,096..262,144 and count1..8. The
typed environment leaves are `GAMJA_CONFIG__S3__STREAM_BUFFER_BYTES`,
`GAMJA_CONFIG__S3__STREAM_BUFFER_COUNT`, and their `REGISTRY` equivalents.
These are resource policies, not S3/OCI constants or changes to CDC/page formats.

The bridge pool counts queued and in-flight HTTP frames together; keeping a
`Bytes` clone retains its slot until the final owner drops. Known short transfers
allocate only the effective bytes/slots needed. Full default streams charge
135,680 bytes (128KiB payload plus4KiB+256 bytes per slot of bookkeeping allowance)
to the existing raw-owner budget **before** allocating buffers. Empty transfers
need no payload reservation. Both protocol callbacks use the same `Store` budget;
failed admission returns backpressure, and the charge is released when the pool
and all retained frames are dropped. The native default budget remains32MiB.
This is admission accounting, not an RSS cap: HTTP/runtime/allocator memory is
still measured separately.

## Public addresses and web provisioning

A platform bootstrap can set one advertised HTTPS origin independently of private
listener addresses. `endpoints.console_origin`, `s3_origin` and `registry_origin`
are optional overrides. Without `endpoints.public_origin`, legacy service origins
continue to apply. A global origin takes precedence over legacy origin fields.

```toml
[endpoints]
public_origin = "https://storage.example.com"
trusted_proxy_cidrs = ["10.42.0.0/16"]
```

The global explicit proxy allowlist is added to auth/registry allowlists. It does
not trust arbitrary forwarded headers or make private listeners publicly safe.
NFS inherits this host unless `nfs.public_host` is set; it still uses a distinct
TCP port, optionally advertised with `nfs.public_port`. Standard Caddy HTTP
routing cannot carry native NFS over an HTTPS path. Use a TCP Service/LB or an
explicit L4 proxy for that listener.

Bucket bindings in `s3.buckets` and the configured default NFS filesystem seed the
pool catalog once. Subsequent web creates/deletes persist in the pool and do not
rewrite configuration. An empty/omitted bucket map is valid in native mode.
Reapplying a seed does not resurrect a deleted name or change its dataset. The
NFS root dataset becomes part of the persistent handle identity and cannot be
changed by editing configuration. New shares use independent datasets/filesystems;
mount paths are `/NAME`, while the legacy default remains `/`.

```toml
[console]
# Optional. Default: S3 work-directory name with "-web" appended; for NFS-only
# owners, a child of the private control directory. Use a suitable disk mount.
upload_work_directory = "/var/spool/gamja/web"
max_upload_bytes = 1099511627776          # 1 TiB logical file limit
max_pending_upload_bytes = 2199023255552  # 2 TiB shared logical spool/part quota
max_upload_sessions = 1024
upload_ttl_seconds = 86400
```

Temporary space must cover active parts; it need not contain the entire object.
Pending quota includes all durable parts plus transient input and bookkeeping.
Validation requires space beyond one maximum-size file for part replacement and
metadata. Part size is max(8 MiB, ceil(file size / 10,000)), rounded to MiB and
bounded at 5 GiB. Accepted finalization is persistent and continues independently
of the browser; its queue does not expire as an unfinished transfer. One separate
completion lane leaves metadata/status workers available. This limits memory,
not completion duration, and does not guarantee a measured RSS or p99.
