# Embedded native owner

This server opens one already formatted raw `pool::Pool` and uses its one COW root for namespace/inodes, blob data, S3 protocol state, NFS state and identity records. It does not create a redb database or format missing/unknown devices. `devices` is a bounded local list; expansion or owner replacement goes through drain. There is no external storage-agent runtime/API.

The [example](examples/native.toml) is an operator template: set real device paths, issuer and secrets explicitly. Relative paths resolve against the TOML file. `Settings::read(path)`, `devices()` and `limits()` are also used by native volume commands. When `[limits].memory_bytes` is omitted, `limits()` auto-sizes the requested-memory Store budget from Linux cgroup v2 (`memory.max`) / v1 (`memory.limit_in_bytes`) and host RAM (Linux `/proc/meminfo` `MemAvailable`/`MemTotal`, non-Linux Unix physical RAM): 65% of the effective container limit, or 25% of host RAM soft-capped at 2 GiB on uncapped hosts, with a 20 MiB auto floor (clamping down safely to `Limits::min_memory_bytes()` = 2,195,584 bytes only when the effective limit itself is below 20 MiB). Setting `limits.memory_bytes` scales all omitted fields proportionally via `volume::Limits::for_memory_budget()`; explicit per-field overrides take precedence. Roughly 60% of the budget backs the sharded S3-FIFO + B+Tree branch-priority elastic page cache, which automatically reclaims unpinned cache entries in priority order (`Small` → `Main` cold/warm regular → B+Tree branch) under `Class::General` allocation pressure. Limits account requested native allocations; they do not prove a 30MB idle RSS or include the kernel page cache. Raw buffered/direct I/O behavior is reported by the actual volume backend.

S3 has no default static key grant. The embedded authority exchanges a verified external identity JWT for a temporary signing secret and required session token, with current claim/resource policy checks. The optional local username `admin` is console/API recovery only. Bootstrap passwords/client secrets are read from explicitly named environment variables and are never printed. No local user/group/role CRUD or automatic NFS uid/root mapping exists. Configure the HTTPS proxy/mTLS boundary as documented by `crates/auth`; this daemon does not terminate TLS.

`pool.protocol_records("identity")`, `pool.protocol_records("s3-state")`, `pool.tenant_protocol_objects("s3-parts")` and `pool.protocol_records("nfs-<dataset>")` all use the same raw authority. S3 still uses the explicit `work_directory` for transient unacknowledged HTTP spools and an exclusive workspace lock. A successful multipart part is persisted in raw storage. The spool directory is not a second durable metadata store.

If a bucket's dataset equals the configured NFS dataset, S3 routes through `objects::FileObjects` on the **same Arc<FileSystem>** exported to NFS. Other configured datasets use the raw object namespace. Object keys in the shared dataset are filesystem paths and obey its shared namespace constraints. NFS stable handles refer to persisted inode identity. NFS AUTH_SYS is restricted to explicit trusted peers with root squash enabled by default. Set root ownership/mode explicitly if those clients need write access; local console admin never implies NFS root.

Identity/orphan maintenance processes only 32 records/inodes per pass. Filesystem intent/decision reconciliation uses a separate structurally capped 4096-record backlog and retries when an active upload holds the recovery lock. Expired identity flow/session/credential cleanup retains cursors, S3 TTL cleanup belongs to the gateway, and filesystem orphan reclamation stays suspended for the complete NFS lease/grace plus one second on both new and opened filesystems. Runtime open references protect live unlinked inodes. Maintenance shutdown waits its actual blocking work and suspends reclamation again.

## Control and planned replacement

A purpose-specific Unix socket in a private `0700` directory has mode `0600`. It accepts one bounded newline-delimited JSON command at a time: `{"operation":"status"}`, `{"operation":"drain"}` or `{"operation":"handoff"}`. Requests are at most 4 KiB and replies 8 KiB; this is a main-owner administrative interface, not an object/storage-agent service. The synchronous `control(path, &ControlRequest)` helper is for CLI use.

`native control <socket> nfs-pairing` (`{"operation":"nfs_pairing"}`) adds process-local received, eligible, committed, unsupported and failed WRITE-pair counters to the status reply. Ordinary `status` keeps its existing wire shape. Counters reset on restart and snapshots during traffic are not an atomic transaction ledger.

On one TCP connection, two already complete, disjoint full-block WRITEs for the same file and principal can share one native durable transaction. The receiver never waits to collect a pair. Each RPC retains its existing record limit; the two input buffers share a total capacity bound and are dropped after processing. Unsupported shapes/backends use the individual path. Successful paired replies use one vectored socket write. Both FILE_SYNC replies follow the existing durable publication barriers, and an attempted pair failure is never retried as individual writes. Replay, state, permission and drain admission checks remain in force.

SIGINT/SIGTERM or an explicit drain stops listeners/admission, suspends orphan reclamation, waits maintenance and actual S3/registry/auth blocking workers, stops NFS, then calls the pool's permanent drain/flush barrier. `handoff` additionally freezes and persists the full NFS state before shutdown. A successful reply contains the raw group/generation and, for planned NFS transfer, a 128-hex-character token encoding 64 bytes. It contains no S3/admin secrets. The old owner drops gateway, authority, export/filesystem and pool references **before** sending a successful reply. The successor opens the same devices normally and uses that token with `Server::bind_handoff`; it never bypasses exclusive raw ownership. The token preserves NFS client/state/lock/replay identities, while TCP clients still reconnect. A normal restart deliberately takes the crash recovery/grace path and changes the NFS boot verifier.

An unsuccessful drain returns an error and never advertises a usable handoff token. OS/media failures may keep an old blocking I/O alive; a successor must still honor the actual exclusive device open rather than force ownership. No Kubernetes zero-downtime, live CSI resizing, physical writer fencing or live shared raw hardware validation is claimed.

`native control <socket> nfs-batching` (`{"operation":"nfs_batching"}`) reports native group commits, committed WRITE requests, the process maximum group size, failures, buffer refusals and fallbacks. This optional reply field is emitted only for that command. `status` and `nfs-pairing` keep their previous wire shapes and the latter continues to count the two-record fallback path.

Successful native groups share a request-local post-commit attribute snapshot when encoding their GETATTR suffixes. FSID and signed file handles are computed only when requested, and failed reads are not negative-cached. Each incoming WRITE still performs its own state/permission checks and publication still reloads the authoritative inode. Ordinary GETATTR, VERIFY/NVERIFY and READDIR use the same requested-field encoder without sharing snapshots across operations. No worker, queue or persistent cache is added.

Native exports may publish up to four already complete, disjoint 64 KiB WRITEs for the same file and principal in one transaction. The internal service quantum grows from two records to four (256 KiB payload); configured memory, worker, connection, per-RPC I/O, KV operation and write-byte limits stay unchanged. Every candidate is validated before consumption. An incompatible/cached request stays in the socket, and no timer waits to fill a group. Each buffer and bookkeeping charge uses the existing Store budget. The first record is allocated by the original bounded reader and charged when entering native grouping; further reservations precede allocation. Admission requires at least half the Store budget to remain free at the observed check, leaving working headroom without guaranteeing immunity to concurrent allocation races. Raw allocations drop before their leases and before socket replies. Both hashes and every receipt are checked independently, each WRITE advances file metadata, and all FILE_SYNC replies follow the group's existing four durable barriers. An attempted backend failure never splits or retries the group. Smaller/custom/legacy backends retain the original path.

## Shared transfer memory

S3 downloads, registry downloads and registry upload composition/mount use the
shared [`streaming`](../../../../../crates/streaming/README.md) bridge. The default
64 KiB × 2 slots count the producer buffer, queued frames and consumer-held frames
together. Retained `Bytes` clones/slices keep their slot; a slow consumer does not
create an extra producer/consumer payload allocation beyond that cap. Closing the
receiver wakes blocked producers. Blocking producers/readers stay off async worker
threads.

Known short lengths reduce buffer size and count: a 4 KiB response uses one 4 KiB
slot; zero bytes need no payload buffers or reservation. Both native gateways
reserve effective payload capacity plus conservative bookkeeping from the same
Store budget (auto-sized from cgroup/host memory by default, or explicit
`[limits].memory_bytes`) before allocation. A full default bridge charges
135,680 bytes, including 4 KiB + 256 bytes per slot of bookkeeping allowance.
Blob read/codec, tree and cache reservations remain separate charges to that
same Store budget. The bridge reservation lasts through all pool/writer/receiver
references and the final frame clone/slice. Bounds remain 4–256 KiB and 1–8 slots,
configurable through
`GAMJA_CONFIG__{S3,REGISTRY}__STREAM_BUFFER_{BYTES,COUNT}`; see the
[configuration contract](config/README.md#streaming-payload-memory).

Native range reads reuse encoded input and decoded output buffers plus a lazily
initialized Zstd context within one request. RAW decode borrows input or transfers
an existing owned Vec, avoiding a second decoded payload copy. RAW-only ranges
need no decoded output buffer/context. Chunk-size, decoded-length and digest
validation remain, and each payload buffer retains the existing 256 KiB bound.
There is still a copy into owned HTTP payload buffers; this is not end-to-end
zero-copy. Contexts and buffers drop with their request rather than becoming an
unbounded persistent cache.

These invariants bound requested transfer allocations. They do not count every
HTTP/TLS/allocator/kernel allocation or establish a new RSS measurement. Existing
measurement figures below retain their original binary/configuration scope.

## Initial idle memory measurement

Optimized native-main measurements with S3, NFS and initialized local-admin auth enabled were below 30 MB in the measured empty-image macOS scenario. A second run measured point RSS of 25.578–25.781 MiB and Darwin physical footprint of 22,626,664 bytes (~21.58 MiB) after bootstrap and quiescent maintenance. An initial run had lower late RSS that was not reproduced. macOS RSS omits compressed pages; neither number establishes Linux/cgroup accounting, a process ceiling or behavior at large capacity/load. A debug sample was 33.55 MiB and exceeded the target. The [measurement notes, raw observations and exact reproducer](measurements/README.md) retain the complete context.

## Deployment configuration and probes

See [deploy](../../../../../deploy/README.md) for the source-built image, Compose and Helm deployment. `native serve [config.toml]` accepts all native fields through typed `GAMJA_CONFIG__` overrides; omitting the path uses environment-only configuration. `native check-config [config.toml]` validates the merge without requiring/opening/formatting devices. The [configuration contract](config/README.md) describes bounds, paths, JSON values, optional fields and separate `_FILE` secrets.

Optional `health.bind` enables a bounded, unauthenticated HTTP listener: `/livez` checks process response, while `/readyz` is 503 before serving/during drain/after a permanent storage fence and 200 when serving. It exposes no object/auth state and never waits on the storage writer or performs index reads. It retains at most 8 connections with 4 KiB headers and a two-second deadline. The two-second loopback CLI `native probe http://127.0.0.1:9090/readyz` avoids a curl runtime dependency. Network policy should scope the health port to its intended probe users. Health owns only a Weak Store reference and is stopped before a successful drain reply.

`console.enabled=false` disables UI attachment and sampling. Sampling interval/history and identity state caps are configurable while preserving hard validation ceilings. SIGTERM follows the same drain path as explicit control. Probe/termination settings must leave room for real worker completion; Kubernetes graceful termination is not a physical device-fencing proof.

`native control <socket> commit-metrics [phase]` returns process-local commit
costs without changing the storage format or persistence barriers. The optional
phase is `writer_admission`, `group_mutex_wait`, `overlay_apply`, `pending_write`,
`payload_flush`, `root_publish`, `witness_a`, `witness_b`, `device_commit`, or
`transaction_commit` (default). Each reply contains all stage count/error/total/max
summaries and only the selected phase's 64-bin ceil-log2-nanosecond histogram,
keeping the existing 8192-byte reply bound even at maximum counter values.

Collect snapshots before and after a workload and subtract cumulative counts,
totals and histogram bins. Lifetime maxima cannot be subtracted. Admission and
mutex wait are separate from commit; transaction commit includes overlay and
device commit, and device commit includes its physical phases. These overlapping
values must not be added. I/O counters describe positional write-wrapper calls
and requested/completed bytes, not necessarily individual partial/EINTR syscalls.
Flush APIs do not report physical flushed bytes. Snapshots are approximate,
non-atomic diagnostics; counters reset when the owner restarts.

NFS batching diagnostics additionally expose `state_unlocked_groups`, cumulative
and maximum `backend_ns_*`, and cumulative and maximum `state_reacquire_ns_*`.
Backend wall time includes encoding and commit; it is not pure disk time. The
replay lock and single-TCP receive loop still serialize mutations. New fields
have decoding defaults for replies from older owners; lifetime maxima cannot be
subtracted between cells.

`native control <socket> frame-reads` exposes process-local native verified-frame
ranges/chunks/logical-byte counters and current/maximum owned chunk loans. Only
this command emits `frame_reads`; ordinary status retains its shape. Counters are
shared by clones of the same native Blob owner. Subtract cumulative counters
between workload snapshots; current loans and lifetime maxima are gauges, not
subtractable latency samples. Zero counters on a GET workload mean the optional
frame capability was not used and must not be reported as a measured copy removal.
