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

For data-preserving reinstallations, set the top-level `expected_pool_id` or `GAMJA_CONFIG__EXPECTED_POOL_ID` to the existing Pool UUID as 32 hexadecimal digits. Keep prior device paths and list new approved paths in `console.join_candidates`. Use `gamja native inspect-devices <config.toml>` to see the read-only classification and the resolved member paths or the reason they could not be resolved.

Every current `Settings` field is supported, including all nested fields in `limits`, `auth`, `auth.oidc`, `s3`, `nfs`, `health` and `console`. The tests roundtrip the complete serialized settings structure through environment fields to catch coverage drift. Devices, mapping paths, proxy addresses/CIDRs, allowed peers, scopes and algorithms use JSON arrays. Bucket maps use a JSON object; array indices and arbitrary map-key path segments are not override fields. Numeric and boolean fields use strict JSON literals. String fields accept plain strings, including numeric-looking client IDs, or JSON-quoted strings. JSON `null` clears optional fields; required fields reject it.

`GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true` opts into grouping already
queued, aligned 64 KiB NFS writes across inodes on one owner and one TCP
connection. The existing write-group capacity, memory reservations, and
FILE_SYNC4 semantics apply. The default is `false`.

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

An embedded Block owner can expose the main Pool to CSI over mTLS. Set the
controller certificate fingerprint in `block.admin_identity`, then configure
the server certificate and worker CA under `[block.security]`.

```toml
[block]
bind = "10.0.10.12:19080"
shard = 2
token_file = "/run/gamja/block-token"
admin_identity = "0123456789abcdef0123456789abcdef"

[block.security]
mode = "mtls"
certificate_file = "/run/gamja/block-owner.crt"
key_file = "/run/gamja/block-owner.key"
client_ca_file = "/run/gamja/block-client-ca.crt"
```

Without `[block.pool]`, Block uses the same Store instance as Files and S3.
The endpoint uses the existing node credits and Store reservations when
coordinated I/O is enabled. Existing loopback endpoints use `block.writer`
instead of `block.security`.

On a stationary CSI lane, `block.journal_directory` may name an absolute
sector journal directory. Sector writes are acknowledged by the journal and
materialized in the same Store by checkpointing. CSI can provision, fence
and delete these volumes.

Online lane relocation supports COW and Sector journal sources with a COW
destination. Set `[block.relocation_target]` for an embedded Block source or
`[rpc.relocation_target]` for standalone `native block serve`. The target entry
takes `address`, `pool`, `token_file`, `ca_file`, `certificate_file`, and
`key_file`. Its client certificate must match the destination's
`admin_identity`. The source uses its inbound `admin_identity` to authenticate
the CSI controller and requires at least two configured Block RPC workers. The
source checkpoints approved sectors before each copy pass and persists its
writer fence before taking the final view. Data transfer runs outside the
source request gate. After an interrupted copy, retrying CatchUp reconciles a
fresh source checkpoint with the existing staged destination. Drain closes
relocation admission and releases prepared snapshots before draining the Pool.

An embedded Block owner can use an existing Pool independent of the file and
object Pool. Enable `storage.coordinated_io` and set:

```toml
[block.pool]
devices = ["/var/lib/gamja/block.img"]
memory_bytes = 8388608
```

The Block owner receives this share of the node's Store memory. The main
Pool receives the remainder. Cache, read views, write waiters and retained
result budgets are apportioned in the same ratio. The listeners share the
existing node request credits. The Pools share the original two append slots
so the main Pool can use both while Block is idle. The main Pool also retains
the two intake slots. Pools on the same backing
device share the original device queue. Configure Block volume creation
and attachment against the dedicated Pool's devices. The daemon drains both
Pools after stopping their request paths. A split placement requires distinct
Pool identities and an independent Block checkpoint policy.
Environment overlays use `GAMJA_CONFIG__BLOCK__POOL__DEVICES` as a JSON
array and `GAMJA_CONFIG__BLOCK__POOL__MEMORY_BYTES` as an integer.

Set `[nfs.pool]` with `devices` and `memory_bytes` under an existing `[nfs]`
configuration to give the root Files dataset its own Pool. NFS and any S3
bucket with the same dataset ID read and write that Files dataset. The Files
Pool holds NFS state and the optional Files journal for that root. The main
Pool still holds the catalog, authentication, and separately managed shares.
The memory share comes out of the existing node budget and admission and
device queue limits are shared. Both Pools are drained during shutdown.

Enrollment requires distinct, empty homes for the selected dataset, with
`nfs.create=true` for initial creation. After enrollment, use the same Pool
pair for restart and offline Files journal commands. An existing filesystem
requires an explicit migration before a different placement can serve it.
The Files journal's existing provisioning, replay and memory requirements
apply to the effective Files Pool, including when memory is split.
Environment overlays use `GAMJA_CONFIG__NFS__POOL__DEVICES` as a JSON array
and `GAMJA_CONFIG__NFS__POOL__MEMORY_BYTES` as an integer.

The experimental `block.pipeline_journal` setting requires a build with
`journal-pipeline-experiment` and a dedicated `block.journal_directory`.
Set `GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL=true` for the embedded owner,
and set `pipeline_journal = true` in the corresponding offline block
configuration used for create and attach. The physical file is capped at
256 MiB. At the end of the file, the writer checkpoints approved records,
moves live extent references into COW in bounded batches and persists a reuse
marker before overwriting any slot. This synchronous rollover can increase
write latency. A grouped slot holds up to two 4 KiB writes under one approval.
With a grouped checkpoint budget and 4 KiB filesystem blocks, new journals
use `GJPIPE03`. Its two checksummed 512-byte approval copies straddle a
4 KiB boundary and are written together after the body is durable. When Linux
reports compatible direct-I/O alignment, approvals on reused slots bypass
page cache writeback. The first traversal uses buffered I/O to allocate new
proof blocks. Backends without compatible direct I/O also use buffered writes.
Buffered writes can write full filesystem blocks. This format can reopen on
a filesystem with 4 KiB blocks.
Other filesystem block sizes create `GJPIPE02`. Budgets too small for grouped
checkpoints create `GJPIPE01`. Existing journals reopen in their original
format. For binary rollback, use a binary that supports the journal's format.

`block.share_ready_execution` defaults to false and requires
`block.pipeline_journal` and `storage.coordinated_io`. Set
`GAMJA_CONFIG__BLOCK__SHARE_READY_EXECUTION=true` to reserve bytes before
reading a Block write body and acquire one node execution slot for a ready
batch. The two writes each retain their own memory and worker reservation.
The execution slot stays held across an early first ACK until the follower
finishes. Block intake stays bounded by the existing class launch capacity
and the configured worker count.

For the Files journal binding, run
`gamja native provision-file-journal <config.toml> <existing-dataset>` with
the owner stopped. This requires a regular control image and writes the
`<control-image>.files-journal` sidecar. The dataset must already exist.
The binding can coexist with direct S3 journaling. This format reserves and
validates the Files role while ordinary Files writes keep using COW.
Back up the sidecar with the Pool images at the same stopped cut.
The native image-only migration and control-member replacement commands
cannot relocate this binding.

New segmented S3 and Files journals on filesystems with 4 KiB blocks use
`GJPACK02`. A mutation up to 396 bytes uses two 512-byte proof copies in
separate filesystem blocks. Larger mutations use the original two full proof
pages so inline reuse descriptors and batched records keep their full budget.
Both sizes share one sequence and checkpoint cursor. The compact ring adds
65 sparse pages to the publication file. Existing `GJPACK01` files reopen
with the original full-proof layout.

With the owner stopped, the offline replay pilot can approve one existing
block with `gamja native approve-file-overwrite <config.toml> <inode> <offset> <64KiB-file>`.
It uses the bound dataset and requires a linked regular file, a 64 KiB
aligned offset wholly within the current size, and the standard native
replay budget. First approval activates the replay format. Startup
publishes pending overwrites and their journal cursor before exporting
Files. Projected locators can continue to refer to the sidecar, so retain it
with the Pool even after a clean drain. Ordinary NFS writes use COW.

`block.coalesce_writes` defaults to false and is available through
`GAMJA_CONFIG__BLOCK__COALESCE_WRITES`. For direct COW, same-volume 4 KiB
`WRITE_AND_FLUSH` requests can share one commit. The second request waits for
its reply asynchronously, and the first owner worker takes it after acquiring
the Store writer. Both requests retain their normal admission reservations.

With `block.journal_directory` configured, the owner can approve two ready
nonzero 4 KiB writes for the same attachment in one durable journal record.
The leader can wait up to 50 µs for a compatible second write within the
worker, request and memory limits. If a pair would roll over the payload
segment, both writes use the ordinary sector path.

`block.background_checkpoint` defaults to false and requires
`block.journal_directory`. Set `GAMJA_CONFIG__BLOCK__BACKGROUND_CHECKPOINT=true`
to use a spare existing Block RPC worker for checkpoints. A full approval
window can still checkpoint inline. The server joins any active job
before closing its owner runtime. An owner configured with one RPC worker
uses inline checkpoints.

The linear journal uses one projected prefix and waits up to 5 ms per
attempt in the existing Store writer queue. GJPIPE02 begins preparing a
bounded prefix four approvals before its checkpoint batch limit, usually at
60 of 64 approvals. It tries Store writer admission after releasing the
Block request and index locks and leaves progress to existing foreground
admission if the writer or memory budget is busy. The
[matched Linux comparison](../../../../../../docs/design/throughput-10x.md#67-높은-발행률과-포화에서의-백그라운드-체크포인트)
found a p99 improvement at lower offered rates and a regression at the
higher matched rates.

`health` defaults to absent; deployment templates configure `health.bind=0.0.0.0:9090`. The main owner implements `/livez` and `/readyz`.

`console` defaults to enabled, `interval_seconds=5`, `history_samples=120`. Interval bounds are 1–60 seconds, history 1–120 samples; `enabled=false` disables sampling/UI attachment without introducing a zero-duration loop.

Auth session/credential/flow counts are configurable through `auth.max_sessions`, `max_credentials`, `max_flows` (defaults 4,096/4,096/1,024; maxima 65,536/65,536/8,192). Runtime permission mappings retain the authority's fixed 64-entry cap. Other transport/crypto hard limits stay explicit in their owning module; environment overlays do not bypass validation or turn the requested native memory budget into an RSS ceiling.

`storage.small_object_threshold_bytes` defaults to 1 MiB and accepts 0 to disable atomic encoding. Up to two concurrent unconditional user PUTs for distinct keys can share a durable publication. It applies to daemon/offline native PUT without changing format or durability. `s3.storage_workers` and `s3.read_workers` default to2 and must each fit1..max_blocking_workers. Semaphore creation and quiescence use those exact counts. These are measured resource policies, not RFC-mandated numbers. See [numeric policy](../../../../../../dev/benchmarks/numeric-policy.md) for protocol/format distinctions and environment examples.

`s3.staged_credits` defaults to enabled when coordinated I/O runs S3 with
Block or NFS. Non-empty, fixed-length single PUTs within the buffered size
limit reserve node bytes during ingress and acquire a request slot for storage
work. Active body processing uses the existing S3 class's simultaneous-start
limit. A body waiting for its next frame yields that turn and retains its
byte reservation. Set `GAMJA_CONFIG__S3__STAGED_CREDITS=false` to opt out, or explicitly
enable it on a coordinated S3-only owner.

`s3.remote_whole_reads` defaults to false. Set
`GAMJA_CONFIG__S3__REMOTE_WHOLE_READS=true` to use a single owner RPC for
unconditional whole-object GETs on remote owner routes. The owner selects
the object once and returns its metadata and body from that view. Range
and conditional GETs use the existing path. A three-guest 1 MiB mTLS
comparison measured lower p99 and lower throughput with this option.

`storage.journaled_puts` defaults to false. Set `GAMJA_CONFIG__STORAGE__JOURNALED_PUTS=true` to
enable the format on a Pool with a regular control image. Preserve the journal at the recorded
absolute path on the persistent data volume, including when replacing the control member. This directory contains canonical payload segments and must be included in Pool backups. Startup
fails if an enabled Pool cannot open both bound shards. For a running S3 endpoint the existing
blocking-worker budget must leave capacity for its checkpoint task. Once enabled, the Pool
opens the journals on all subsequent starts.

`commit-metrics` reports `s3_journal_lanes` for the primary Pool when its
journal is open. Each lane reports the latest durable proof sequence, the
checkpointed sequence and the count of live objects still awaiting a
checkpoint. Lanes are sampled independently. A `null` lane means a busy or
unavailable sample, and the field is omitted for Pools without a journal.

Optional `storage.inline_s3_reuse_descriptors` places a bounded publication
descriptor inside the approval proof when every chunk has a verified reusable
source. Set `GAMJA_CONFIG__STORAGE__INLINE_S3_REUSE_DESCRIPTORS=true` on a
direct-journal owner. A compatible pair can share one proof. PUTs with new
payload bytes or larger descriptors use the existing publication path.
`commit-metrics` reports `s3_inline_reuse_objects` and
`s3_inline_reuse_proofs`. Drain pending publications before opening a Pool
with a binary that predates the inline descriptor format.

`storage.journaled_file_writes` defaults to false. Set
`GAMJA_CONFIG__STORAGE__JOURNALED_FILE_WRITES=true` to enable the online Files pilot.
Use an existing Files binding in the replay format established by `approve-file-overwrite`.
Startup requires at least 24 MiB of Store memory for the Files Pool, the standard
replay write budget, and a blocking slot for checkpoints. With the default
32 MiB node Store budget, an 8 MiB `[block.pool]` leaves 24 MiB for Files and S3.
The pilot accepts aligned 64 KiB NFS overwrites within a linked regular file,
and a single aligned 64 KiB write at the file's current end. Ready write groups
use the existing overwrite path.
Online NFS preflight checks projection space and the Files mutation gate
before taking an execution credit, within the existing journal admission
deadline. Actual approval reacquires the gate and validates the current state.
Optional `storage.reuse_files_overwrite_payload` enables the proof-only path
for overwrites that exactly match existing durable blocks.
Set `GAMJA_CONFIG__STORAGE__REUSE_FILES_OVERWRITE_PAYLOAD=true` to test it.
The check compares the bytes after a fingerprint match. The inode change and
timestamps still advance. Pending proofs for the same block can share its
durable receipt when all retain that exact receipt. In a group, the journal
records bodies only for edits that need new data. A group that reuses all its
blocks advances the approval without writing or synchronizing a payload file.
A pending body write still requires the ordinary path for that block.
`commit-metrics` reports reused edits and fully reused groups separately.
Older binaries reject pending reuse records from the extended format during replay.
One approval record can contain an ordinary write or a ready batch of two to four disjoint blocks.
Set `GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true` to include eligible writes to multiple
inodes on the same owner. Every inode in the group is checked before approval.
`gamja native control <socket> nfs-batching` reports cumulative decisions at
the first look-ahead and each follower preview. Compare before-and-after
snapshots to distinguish missing markers, short bodies, buffer or credit
refusals, and incompatible request or state. One leader can preview more
than one follower, so those counters have different denominators.
It returns `FILE_SYNC` after journal approval and read visibility. The existing journal worker
publishes the COW checkpoint independently of the response. Up to four blocks across pending approvals
can share a checkpoint. The worker starts when the prefix fills, the next group cannot fit,
or the window of up to 20 ms expires. When an S3 batch has already reached
its own checkpoint deadline, it can share the Files root if its entire
ready batch fits the existing write budget. A budget refusal keeps the
overdue S3 batch eligible for the next checkpoint. The pilot returns
`NFS4ERR_DELAY` under contention. When the next RPC record marker indicates a WRITE-sized payload, NFS can use
the already reserved first-frame buffer and request credit to wait for projection capacity
before it takes the protocol state or replay locks. The wait uses at most 20 ms of the
configured NFS connection timeout. A Store with local journal admission uses the
remaining time to wait for a free append slot. A configured node queue applies
its own admission policy. The capacity checks are advisory and the write still
acquires its permits through ordinary admission. Groups that decline journal admission before publication
can use the existing COW path when admitted. Keep the `.files-journal` sidecar with the control image for recovery.


## Static S3 owner ranges

For two independent local owners, bind one of the routed shards to an
already formatted Pool. The gateway calls that owner directly in-process.
Coordinated I/O is required. Each owner publishes to its own Pool, whose
memory share comes from the configured node total. Request credits, blocking
workers and journal submission capacity remain node-wide.

An owner without a journal uses ordinary COW writes. Set `journaled_puts`
to enable journals on the configured Pools. An owner with an existing journal
opens it and uses its own checkpoint task even after the setting is turned off.
The node's existing blocking-worker budget must leave a spare slot when any
of its S3 owners uses a journal.

```toml
devices = ["primary.img"]

[storage]
coordinated_io = true

[s3]
bind = "127.0.0.1:9000"

[s3.buckets]
objects = 7

[object_routing]
epoch = 1

[[object_routing.pools]]
shard = 1
devices = ["objects.img"]
memory_bytes = 16777216

[[object_routing.datasets]]
dataset = 7

[[object_routing.datasets.ranges]]
start = ""
shard = 0

[[object_routing.datasets.ranges]]
start = "m"
shard = 1
```

With the default 32 MiB node Store budget this places 16 MiB in each Pool.
The configuration is checked against both namespaces before the listener
starts. Shared NFS datasets stay on the Files owner. The route table is
static during serving. The first successful binding is recorded in the Pool.
Restart requires the same local assignments and epoch, including when an
embedded Pool is opened as the primary Pool. Changing a populated range
requires a separate ownership transfer that preserves acknowledged objects
and fences the old owner.

For a dedicated `[object_routing.owner]` without local gateway, NFS, Block
or Registry endpoints, `gamja native freeze-object-owner <config.toml>
<expected-epoch>` acquires the stopped owner's Pool exclusively. It requires
the existing exact durable binding, checkpoints acknowledged work and records
the freeze before printing a receipt. Repeating the same command returns the
same receipt. A frozen Pool rejects serve startup. Offline object reads remain
available for validating the source. Offline object mutations are disabled on
bound Pools.

`gamja native prepare-object-owner-copy <config.toml> <expected-epoch>
<NEW-directory>` prepares a frozen dedicated owner that uses one regular
image and the direct S3 journal. It copies the image and sidecar, binds the
copied image to the new sidecar, and verifies the payloads before publishing
`pool.img` in the destination directory. The source retains its freeze and
the prepared copy also rejects serve startup. This operation does not
advance the routing epoch.

`gamja native transfer-object-owner <frozen-source.toml>
<prepared-destination.toml>` locks both stopped images. Keep the same dataset
and bounds and set the destination epoch to the source epoch plus one. The
source durably selects the prepared copy before the destination activates.
After interruption, use the same prepared destination. Once the command
succeeds, start that owner and update the gateways to its address and epoch.
When advancing the gateway map epoch, set `owner_epoch` on unchanged ranges
to their previous effective epoch. Each range defaults to the map epoch.
The source remains frozen. Keep both original files accessible until transfer
has returned its activation receipt.

For separate hosts, retain the JSON output of `prepare-object-owner-copy` as
`prepared.json` and move the prepared directory to the destination. If its
absolute path changed, point the destination config at the moved `pool.img`
and run `gamja native rebase-object-owner-copy destination.toml` before
activation. The original sidecar path must be absent on the destination host.
Provision an Ed25519 PKCS#8 PEM private
key on the source with mode `0600`. Set `transfer_public_key_file` in the
destination `[object_routing.owner]` to the matching public PEM, provisioned
independently of the authorization file. The equivalent environment override
is `GAMJA_CONFIG__OBJECT_ROUTING__OWNER__TRANSFER_PUBLIC_KEY_FILE`. From the source and destination,
respectively, run:

```sh
gamja native authorize-object-owner-transfer source.toml prepared.json 8 signing-key.pem > authorization.json
gamja native activate-object-owner-transfer destination.toml authorization.json
```

Use the destination's next epoch in place of `8`. Move `authorization.json`
to the destination between commands. A source may authorize only one prepared
copy per freeze. Preserve the selected copy until the destination has activated.

Before applying the gateway map, verify the moved range against the running
destination using the candidate configuration and independently provisioned
source public key:

```sh
gamja native verify-object-owner-transfer candidate-gateway.toml 7 1 authorization.json source-public.pem
```

The numeric arguments select the dataset and shard. This check reads no
gateway devices. It verifies the signed scope and owner epoch, then uses the
candidate range's ordinary peer credentials and TLS configuration for one
activation-only RPC. The command returns the activation receipt on success.

To switch a running gateway, publish the same candidate over its private
control socket. The gateway accepts an existing remote range with identical
dataset, shard and key bounds. It probes the new owner, commits its endpoint
and epoch on the gateway Pool, then replaces that dataset's route view.

```sh
gamja native publish-object-owner-transfer run/gateway.sock candidate-gateway.toml 7 1 authorization.json source-public.pem
```

Retry an interrupted client with the same candidate and authorization. An
uncertain gateway commit fences the dataset until a gateway restart can read
the durable endpoint. An older gateway config with the same layout recovers
the committed route. Keep the chosen peer credential files available so it
can rebuild the connection after restart.

The gateway allows one activation probe at a time. Status and drain can
proceed while that probe waits on the network. If the control connection
closes or drain starts before a commit, the waiting probe cannot publish a
route. Once a commit starts, the gateway finishes publication or fences the
affected dataset before draining.

Optional `object_routing` attaches an immutable owner map to explicitly configured
S3 datasets. Omit it for the ordinary local and shared NFS paths. Each dataset's
list of `start` keys must begin at the empty key and increase strictly in UTF-8
byte order. A range ends at the next start key. Ranges without an `address`
call this process's Pool directly. A dataset may have at most one local range.
Configured data must already reside on its assigned owner. Startup rejects local
objects outside the configured scope using ordered namespace boundary probes.

```toml
[object_routing]
epoch = 1

[[object_routing.datasets]]
dataset = 7

[[object_routing.datasets.ranges]]
start = ""
shard = 0

[[object_routing.datasets.ranges]]
start = "m"
shard = 1
address = "192.0.2.14:9441"
token_file = "/run/secrets/object-peer-token"
tls = { ca_file = "/run/secrets/server-ca.pem", certificate_file = "/run/secrets/client.pem", key_file = "/run/secrets/client.key" }
```

Dataset 7 must be a configured S3 bucket on the gateway. On its peer, the
corresponding native owner exposes an explicit dataset and key interval.

```toml
[object_routing]
epoch = 1

[object_routing.owner]
bind = "192.0.2.14:9441"
dataset = 7
start = "m"
token_file = "/run/secrets/object-peer-token"
tls = { ca_file = "/run/secrets/client-ca.pem", certificate_file = "/run/secrets/server.pem", key_file = "/run/secrets/server.key" }
```

Addresses off loopback require mTLS. The server certificate must match the
configured IP SAN. The owner and gateway also share the peer bearer token through
the token file. For an upper fence set `end` to the next start key. The owner
rejects requests outside its bound dataset and key interval. Stop the old owner
before exposing a replacement on the same logical range. The active map is
configured at startup. Transfer, online ownership changes and cross-owner
transaction coordination have separate lifecycle requirements.

Supply the placement as a JSON object with `GAMJA_CONFIG__OBJECT_ROUTING`
or override `GAMJA_CONFIG__OBJECT_ROUTING__DATASETS` with a JSON array. The
owner object uses `GAMJA_CONFIG__OBJECT_ROUTING__OWNER`. TLS and token files
are read during startup under fixed size bounds. Paths in a TOML file are
resolved relative to that file.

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
