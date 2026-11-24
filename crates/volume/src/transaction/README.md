# Raw Owner transactions

`Store` owns exactly one embedded local `Group`. Metadata keys and values live in
its copy-on-write tree; there is no external metadata database, filesystem metadata
file, or network registration in this layer. Device descriptors are bounded by the
Group membership limit. Public operations do not expose a device pathname as a
physical address.

Ordinary snapshots pin the last durable reader through a short publication lock. COW
writes and witness synchronization hold the writer lock independently. The writer publishes
the complete new reader before returning success, including after a checkpoint or online
geometry change. Failed or uncertain commits fence new admission. Fully drained maintenance
releases the retained reader before collecting or replacing physical extents.

## Read and write boundaries

- `snapshot()` owns one immutable tree root and committed device bounds. It does
  not retain the writer mutex while callers consume data. Drop releases its
  read-view permit; there is no forced lease expiry that invalidates a live view.
- `get` uses a single-page borrowed lookup; scans and sorted `export` use bounded tree cursors and
  reserve result memory before allocating. Values/pages/rows retain a budget
  lease until dropped. Explicit caller copies are caller-managed memory.

- `begin_write()` is nonblocking, with one active writer. `begin_write_wait`
  uses a bounded waiter count and deadline. Waiting threads are supplied by the
  caller/runtime, not created by Store.
- `transaction` is closure convenience over the same guard. The closure is
  trusted bounded metadata logic; do not read a client stream, compress, await
  the network, or retain the guard across arbitrary application work.
- `Transaction` reads its own changes. Payload append and all metadata changes
  become durable with one Group root commit. Drop/explicit abort discards only
  unacknowledged append tails. Failed operations poison the transaction even if
  the callback catches their error. Ambiguous commit fences new operations until
  reopen; existing immutable snapshots remain readable.
- Tree root checksum/type validation runs on Store initialization. A corrupt
  chosen root is rejected rather than silently selecting an older acknowledged
  application state. This is not a full data scrub.

Point gets reserve 32 KiB of tree scratch plus the existing backend allowance,
instead of reserving the 2 MiB mutation/cursor allowance. The validated selected
value length is reserved before allocating its body, rather than reserving the
maximum 64 KiB for every small value or miss. Large-key/large-value gets remain
possible with 256 KiB available budget, while small gets/misses need only80KiB
headroom. Oversized results fail before allocation and release their leases.
Cache and global limits are unchanged. A cache hit still validates the snapshot
address; a miss relies on the backend read's identical validation rather than
validating the same address twice.

`Limits` bounds requested memory, cache, read views, writer waiters, logical
operation count/bytes, appended metadata/payload bytes and transfer/result size.
Codec/batch owners use `reserve_memory` and keep the returned MemoryLease alive
until their actual buffers/context are freed. `retain_bytes` provides a bounded
leased copy for typed table keys/cursors.

The fixed-slot cache contains only committed immutable pages. Each hit checks
snapshot address bounds before returning cached bytes. Unacknowledged writer
pages are never inserted, because rollback can reuse their offsets. Evicted but
temporarily pinned page Arcs retain their charge. Under general memory pressure,
evictable cache is cleared before returning ResourceExhausted. The counters are
conservative requested-memory accounting, not an allocator or whole-process RSS
guarantee; runtime stacks, device-layer allocations and explicit external copies
must also be measured. No all-key or per-page allocator map is maintained here.
Group currently uses buffered positional I/O: OS page cache and dirty/writeback
memory are outside these leases. Cgroup memory/dirty-page pressure must be
measured separately; a small owner cache is not proof of a small total node
footprint or an idle RSS target after allocator high-water retention.

## Drain and device changes

`checkpoint()` publishes and flushes the current root online; it neither frees
pages nor authorizes device changes. `drain(timeout)` closes new admission,
notifies queued writers, waits active writers/read views/waiters, then publishes
and flushes the current root. Timeout leaves admission closed so the caller can
finish existing work and retry. It never forcibly discards a live snapshot.

`drained_maintenance` and `join_image/join_device/grow_image/grow_device` require
fully drained state. Geometry changes keep the Group ID and application root
unchanged, invalidate the cache and leave admission closed. The owner lifecycle
must release/reopen the drained Store before serving through the new membership.
Formatting a real device is a separate explicit operation. Tests only use
temporary sparse image files and never write `/dev`.

## Space and rebuild limits

The allocator now supports drain-only segment collection/reuse. `Store::collect_segments`
requires admission closed with no existing views/writers/waiters, and also checks
Group-level reader pins. It marks tree and overflow pages automatically and needs
an exact typed payload-reference callback. Both recovery graph slots and witnesses
are checkpointed before a new immutable free-inventory bank can be selected.
Generation-tagged segment identities reject stale addresses after reuse.

`Store::maintenance` is a trusted fully drained capability for graph rewrites.
It exposes a supplied-root Snapshot, globally leased scratch memory and Group
page/packed-byte operations. Source snapshots remain valid while fresh output is
written; all source/scratch readers must drop before physical collection. A failed
rewrite discards unacknowledged output, while ambiguous I/O/publication fences the
Store. Admission stays closed after either maintenance API.

Bounded transaction overlays and `Tree::apply_batch` now rewrite touched shared
ancestors once per batch. Codec/client input remains outside the writer guard;
all final metadata and packed payloads publish through one root. The controlled
128-update shared-leaf test writes three tree pages versus 257 point-update pages;
this is a page-count result, not a throughput/p99 benchmark.

Sorted exports retain their source snapshot and return one leased row at a time.
Raw values may themselves contain physical Addresses, so copying exported KV
bytes to another Group is not a safe self-contained backup/rebuild. Typed-owner
maintenance must copy reachable payloads and rewrite embedded addresses before
publishing a new root. The tree's bounded `bulk_load`/`rewrite` primitives do not
by themselves prove physical reuse safety or provide a complete live-volume GC.

Tests cover COW snapshots, one-root metadata/payload publication, abort and offset
reuse, result/view/writer limits, forward/reverse export, drain, injected ambiguous
publication and chosen-root corruption. Fault injection and process reopen are
not hardware power-loss or production p99/RSS proofs.
