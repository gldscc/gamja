# Commit diagnostics

`Store::telemetry().commit` returns `CommitCounters`; it never locks the Group. All fields are process-lifetime cumulative diagnostics reset by a new Store. Counters use relaxed atomics, so a concurrent snapshot is not an atomic cross-field view. Take before/after snapshots outside a workload and reject reset/wrap. Histogram deltas count stage invocations, not NFS API or RPC requests. `max_ns` is a lifetime high watermark and must not be subtracted. Integer counters wrap at u64; each measured duration clamps to u64 nanoseconds.

Each named `TimingCounters` has `count`, `errors`, `total_ns`, `max_ns`, and `histogram: [u64;64]`. Bucket0 includes0..=1ns; buckets1..62 include durations up to2^bucket ns, and bucket63 includes every duration above2^62ns. This last bucket is an overflow bucket. Stages not reached on failure have no observation; injected I/O failure still increments the reached stage's error counter. Panics are handled by existing transaction fencing and do not produce an artificial successful duration.

| Stage | Scope |
|---|---|
| writer_admission | begin_write or begin_write_wait admission including admission mutex/condvar wait, waiter reservation and failures; excludes Group mutex and transaction callback |
| group_mutex_wait | writer's Group mutex acquisition after working-memory reservation; excludes reads, maintenance and the callback |
| overlay_apply | apply_overlay including scratch reservation, tree COW and page writes; also counts an empty overlay |
| pending_write | commit-time pending payload page and two-page metadata buffer drain; these buffers can also have been drained during overlay/callback |
| payload_flush | every member's pre-witness sync (covering staged root, payload, and metadata), serially |
| root_publish | alternate root write |
| witness_a / witness_b | banked witness copy A write and witness copy B write + shared sync (or one durable two-page write on Linux image app commits) |
| device_commit | complete physical Group commit, including root verification/encoding, the above device stages and cache invalidation |
| transaction_commit | complete Transaction::commit, including overlay, device commit/rollback, guard cleanup; excludes admission and caller's transaction callback |

Nested durations must not be added: transaction_commit includes overlay_apply and device_commit, and device_commit includes the device stages. Their sum need not exactly match the enclosing timer because validation/encoding and intervening work remain. A no-op transaction increments transaction_commit/overlay_apply but performs no device_commit or flush. Maintenance may contribute physical Group stages without an ordinary transaction stage. Direct standalone Groups are not observed; metrics attach when Store is constructed, after format/open recovery.

`commit.io` reports regular Group write-wrapper calls, requested bytes, fully completed bytes, write errors, real sync API calls/errors, and sync_data/sync_all counts. Writes include callback payload, overlay metadata, root and witness writes, plus attached Group maintenance. A wrapper may issue multiple syscalls on short writes/EINTR; these counters are **not syscall counts**. Failed partial-write progress is unknown at this layer, so completed bytes are a lower bound in the presence of I/O errors. Faults injected before actual I/O do not fabricate API calls/errors; reached timing stages still report their errors. Device replacement's separate direct copy/file-sync path is outside these wrapper counters. No flush-byte estimate is invented: sync APIs do not return bytes flushed.

The added shared allocation contains exactly5504 bytes of counters plus the Arc header (typically16 bytes); Group and Store hold one shared pointer each. There are no per-operation samples, buffers, formatting, allocation or logging. An observed successful stage uses two clock reads and four relaxed atomic RMWs (five on error); I/O wrappers add two or three relaxed RMWs. Counts of actual clock/atomic operations are predictable, but CPU/RSS impact needs measurement on the target runtime. Baseline and candidate must both use the same instrumentation when comparing performance. This fixed process overhead is outside caller buffer leases and is not a process RSS ceiling.
