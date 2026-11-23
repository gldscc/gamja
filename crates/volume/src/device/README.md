# Local raw device group

`Group` is the single-owner local byte-offset foundation. A regular image and a Linux block device use the same on-device representation. Images are test/reference devices; logical records are never separate OS files. Device identity is a persisted group UUID plus stable device ID/UUID, independent of the supplied paths.

## Layout and API

All format fields have explicit byte encoding, version and BLAKE3 checksum. Pages are 4096 bytes; logical segments are 64 MiB.

| Physical offset | Record |
| --- | --- |
| 0 | Immutable prepared device header: group/device UUID, device ID, geometry |
| 4096 | Repairable activation marker; authoritative membership is in the control root |
| 8192, 12288 | Alternating control superblocks: generation, application root, <=32 capacities/tails |
| 16384, 20480 | Replicated commit witnesses pinning a root generation and checksum |
| 65536..471039 | Three 33-page allocation banks: A/B free inventories and GC live scratch |
| 524288 onward | Segments: one identity/generation header page followed by immutable payload pages |

`Group::create_image(path, capacity)` creates a previously absent image. `format_raw(path)` is an explicitly destructive Linux block-device formatting operation. `open(paths)` only opens an already formatted, complete membership and never formats unknown media. The same device cannot be opened by a second owner. Unix file locks are combined with Linux raw-device `O_EXCL`; these do not substitute for storage access control against privileged/uncooperative physical writers.

`append_bytes` packs bytes into a pending page and returns an Address24 (`device, segment, generation, offset`). A record must fit in one segment payload. `append_page` pads/flushes a preceding partial payload page and writes an aligned immutable metadata page. A commit pads the final page, so a future append never changes a page containing acknowledged payload. Neither method alone promises durability.

`commit(app_root)` performs:

1. Write the final pending page, if any.
2. Flush every local member, covering payload, metadata and segment headers.
3. Write the alternate superblock and flush the control device.
4. Write witness A and flush; write witness B and flush.
5. Return the acknowledged generation and invalidate the current snapshot-reader cache.

This sequence applies to direct Group commits and maintenance. Application transactions stage the alternate root, then synchronize the control member and each member written since its last successful synchronization. This covers the candidate root, payload and metadata before writing new witnesses. The member write flag survives transaction rollback because the device may still be writing submitted pages.

With unbanked witnesses, a single-device application commit with no partial page has six fault-injectable events and three sync calls. Application commits write version 4 roots, which recovery accepts only with a matching witness. Earlier binaries reject acknowledged version 4 roots. Recovery also verifies the highest valid witness before selecting a legacy or maintenance root. A candidate root that reached storage before the first barrier cannot be selected without a new witness.

`rollback_uncommitted` restores the last committed tails and drops the pending page. It refuses after an I/O/publication failure. Every write/flush failure fences mutation/new snapshots until drain and reopen; an uncertain root publication returns `OutcomeUnknown`. Cached `root()`/`generation()` are last acknowledged values, not a resolution of an uncertain publication.

## Read snapshots

`snapshot_reader()` captures committed membership, tails, root and generation. Clones share at most 32 `Arc<File>` handles and bounded segment-header caches. A reader can continue reading its immutable committed addresses while the owner appends. Handles preserve single-owner exclusion until all readers are drained. `Group::read_at` can also access its current transaction's unacknowledged bytes; those pages must not enter a committed shared cache.

`SnapshotReader::validate_read` checks the captured root epoch, per-class append cursor, allocation inventory and segment header. It may perform bounded control/header I/O even on a tree-cache hit. New or reused segments receive the next root epoch as generation. Snapshot readers carry a direct Group pin, including callers outside Store; physical collection refuses while any remain. Reads verify segment identity; application tree/payload checksums are the upper layer's responsibility. In particular, the upper layer must eagerly validate the selected application-root page and fail on corruption rather than requesting an older root.

## Recovery and failure model

Mount reads reserved records and streams 33 inventory pages per member to verify their root-bound digest. It does not scan all segments or build an in-memory allocation bitmap. Version 2 reserves a fixed 512 KiB control area and supports at most 2^20 64 MiB segments per device (64 TiB plus control). Version 1 is explicitly rejected; there is no silent conversion. The highest valid witness must have a matching valid superblock generation and digest; otherwise mount fails instead of silently rolling back. A complete higher, unacknowledged legacy or maintenance superblock may be recovered after the witnessed root is verified. Version 4 application roots require an exact witness. Witness redundancy and activation markers are repaired from authoritative roots.

The witness scheme detects loss/corruption of the acknowledged superblock under an explicitly **single-4KiB-page fault model**, assuming truthful flush ordering and checksum integrity. It does not establish recovery from arbitrary multi-copy corruption or devices that falsely report persistence. Process/error injection tests are not power-cut qualification.

Unacknowledged allocations can be discarded after recovery. The allocator consumes an immutable on-disk free inventory with a monotonic cursor recorded in each root, or allocates beyond its high-water mark. Normal appends never alter a selected inventory bank; old snapshots can therefore retain it across arbitrarily many ordinary commits. Reused segment headers carry a newer generation, so old addresses fail validation.

`collect_segments` requires zero direct reader pins. It automatically marks current tree/key/value-overflow pages; its trusted typed callback must enumerate **every physical payload reference**. Missing references would violate this API contract. It streams a third reserved scratch bank, retires both superblock slots to the current graph, writes and flushes an inactive free bank, then publishes its selector. No address can be reused before both graph slots and all readers are retired. A crash before selecting the new bank leaks space until another sweep; it does not expose prematurely freed space. Existing witnessed-root rules still forbid acknowledged rollback. This first collector is fully quiescent, not an online latency guarantee.

On groups with at least four complete segments, payload and metadata use separate append cursors. Normal allocation leaves two empty extents so a validated writer revoke can publish from one while preserving the collector's last reserve. This reserves up to one additional 64 MiB extent from ordinary metadata growth. A revoke uses the existing durable root commit and can replace at most two existing, same-sized metadata rows. If one empty extent remains, ordinary metadata cannot use the active cursor, including after reopen. Revoke can still use space in that cursor. When opening a new cursor it also preserves the last full extent if one is available. An old group with one empty extent and a full metadata cursor must collect or grow before it can acknowledge a revoke.

Tiny image groups share one cursor and have no segment reserve. Trusted drained maintenance uses its own headroom preflight. Full metadata rebuild and sparse payload movement require additional free space and may return ResourceExhausted or StorageFull. The fixed control-bank mark-only sweep needs no data-space allocation.

## Membership and capacity

Changes are local and managed through the upper layer's drain/checkpoint protocol. There are no external storage agents or hot-attach availability guarantees.

`join_image`/`join_device` prepares and flushes a UUID-bearing device header, publishes authoritative membership in the control root, then activates the member. UUID retry is idempotent, acknowledged IDs are never reused, missing members are errors, and extra paths are not implicitly joined. Interrupted preparation can be retried explicitly; committed membership with a torn activation marker is repaired on open.

`grow_image` explicitly extends a test image. `grow_device` re-queries real capacity and adopts additional capacity through a new root. Merely observing a larger device on open does not adopt it. Shrink and removal are refused. Device change and same-device growth are separate operations.

Replacement verifies the allocation bank against the committed member digest
using the control bytes it will write to the target. Progress counts allocated
segments from that bitmap and subtracts any partial tail and append cursor
slack. The copy skips free extents and verifies every target range. Source
retirement starts only after the verified target has been synced.

## I/O and memory limits

`Store::enable_device_queue` shares positional I/O and durability admission across
Volume and segmented S3 journal handles on the same Linux backing block device.
Partitions of the same device share a queue. Unresolved backing uses one
process-wide queue. The queue does not infer topology behind a VM or shared
storage controller. Its outstanding operations use the existing read-view count
and transfer budget. A 4 KiB minimum physical transfer preserves the existing
metadata-page granularity. One sync or durable vectored write runs per backing
at a time, and background work reserves one slot for other traffic at depth two
or higher. A queued Files checkpoint payload flush can yield to one
foreground barrier before receiving its own turn. Existing callers own
request buffers. No payload enters the queue.

Device stats count positional syscalls, bytes, failures, concurrency, admission
wait and syscall wall time. These counters do not measure background kernel
writeback or hardware queue depth. At depth one, all operations share the same
slot. Admission releases before the caller proceeds and preserves data, witness
and ACK order.

Pool members use buffered positional I/O. Linux compact Block journal proofs
may use a separate `O_DIRECT` handle on the same device queue when the
filesystem supports 512-byte alignment. The journal body uses buffered I/O.
Files singleton and Block page appends can combine the body write and its
payload barrier in one data-synchronous write when the body fits a device
transfer. Other payload sizes retain buffered writes followed by a payload
barrier. The approval proof is written after the payload barrier in both paths.
Linux native-device geometry uses safe rustix `BLKSSZGET` and `BLKPBSZGET`
wrappers and safe end-seek capacity checks. Supported logical and physical
sectors fit the 4 KiB page geometry.

The group's heap/state is bounded by 32 descriptors, fixed root/witness/inventory pages and a 4KiB pending buffer, independent of stored segment count. GC inventory pages are streamed, never loaded as an all-segment map. Mutable unacknowledged `ScratchPages` uses at most 128 contiguous-run descriptors (runs may span many consecutive segments); excessive fragmentation is a checked error. Its capability expires on rollback/root publication for writes, and its pins must drop before physical collection. Concurrent snapshot count/cache budget is controlled by the transaction owner. This is not a whole-process or cgroup memory bound: buffered kernel page cache, thread stacks, upper-layer metadata and allocator retention must be measured separately. No 30 MB RSS claim follows from these image tests.

During typed GC, `seal_metadata_segments` isolates scratch/old metadata before the
new root is built. It preserves all live payload cursors. `retire_data_segment`
closes only a chosen relocation candidate; small all-live payload tails remain
appendable across repeated GC/write cycles. Maintenance always separates metadata
from payload, including tiny image groups. `seal_active_segments` is the stronger
trusted operation and is unsuitable for ordinary typed-GC passes.

Allocation-bound checks share one 4 KiB bank-page cache per Group, keyed by device,
bank selector, root-bound bank digest and page ordinal. Normal roots share immutable
bank pages; a collector's new bank digest cannot reuse stale cached allocation bits.
The cache is fixed-size across all snapshots and is recreated on open. One bank
page describes about 2 TiB of address space, so common lookups avoid an additional
control-page read without retaining an allocation map in RAM.
