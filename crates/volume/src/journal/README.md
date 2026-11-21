# Shard payload and publication

A shard owns two files. Payload extents are appended to `payload`. After syncing
that file, publication writes two checksummed pages to `publication` and syncs
it. The pages carry the shard incarnation, sequence, immutable extent and
bounded mutation. COW materialization is a separate operation. Two admitted
appends may run at once, and neither acquires the Pool COW writer. The Store
accounts working memory and returned mutation bytes against its existing
budget. Drain closes admission and waits for admitted append handles.

The Pool binds the shard incarnation in its COW root before use. Recovery reads
that durable cursor, scans all 64 journal slots, and verifies contiguous
sequence and payload ranges. At least one valid copy can recover a publication.
A missing witnessed payload or a live sequence gap fails closed. An orphaned
payload tail is truncated only after the durable prefix has been verified.

A checkpoint applies a bounded prefix and records its new cursor in the same
COW transaction. Only then can older journal slots be reused. A failed commit
fences the shard until reopen. Immutable extent references remain valid after
their journal pages are reused. The data file has a capacity bound and retains
its extents. Physical data reclamation needs a separate ownership and
retirement protocol.

`Index` merges exact keys and tombstones from that fixed journal window with a
leased COW snapshot. Lookup scans at most the live window; pagination merges a
bounded page of base entries with that window. The checkpoint gate protects the
interval of journal slots during those reads. A checkpoint may delay a new
index view while an independent publisher keeps running.

The volume API is an independently exercised component. Native Pool/S3 still
uses its existing Blob and Metadata path. A product cutover needs full logical
namespace and condition handling, durable extent participation in dedup and GC,
and equivalent restart verification through the S3 API.

### Paired index approvals

`Index::put_pair` takes two ready writes with distinct keys. It borrows both
payloads and publishes one checksummed decision after stabilizing their
combined data range. The decision authenticates each value's range and digest.
A checkpoint writes both locators and the cut in the same COW transaction;
callers using tight batch limits can choose a smaller prefix. The operation
checks that a single paired decision fits those limits before publication.
Recovery validates the common payload and exposes both ranges from that
decision. The existing publication sequence, checkpoint and slot reuse rules
apply to the pair.

To repeat the local comparison, build
`cargo build --locked --release -p volume --example paired_index` and run
`paired_index <directory-on-the-test-device> single` and
`paired_index <directory-on-the-test-device> pair` in crossed order.
Each run creates and clears its own temporary files and verifies the
checkpointed values after reopening the shard.

### Latest-key lookup

`Index::with_live_projection` reconstructs the latest value or tombstone for
each pending key up to 64 bytes, then maintains a sorted table with a fixed
Store lease. With two keys per approval it holds at most 128 entries, so a
point lookup takes a binary search and, on a miss, one base-tree lookup.
The table stores extents, and reads continue to verify the payload digest.

The writer installs both extents of a paired record in one projection update
before acknowledging. The checkpointer may run beside that writer, but its cut
cannot pass the projection's visible sequence. A point miss pins the base root
before releasing its projection guard, so a concurrent prune cannot hide a
value. Recovery rebuilds this table from the inspected journal window. Ordered
scans continue to merge the log with the checkpoint at a consistent cut.

Build `cargo build --locked --release -p volume --example live_index` and run
`live_index <directory-on-the-test-device> walk` and
`live_index <directory-on-the-test-device> live` in crossed order.
`paired_index` offers `pair` and `pair-live` for the publication comparison.

The paired entry point is exercised at the Volume layer. Native Block still
needs bounded ready-request matching, fence validation on the authoritative
write path and retirement of obsolete payload ranges to use it for sustained
overwrites.

## Canonical payload segments

The segmented shard uses a dedicated logical payload address space. Each record fits inside
one 64 MiB segment with a checksummed header bound to the pool, shard incarnation and segment
ordinal. New files are synced and renamed before the directory sync. Publication still
flushes payload before its certificate, and the cursor may skip only the end of a segment
that cannot fit the next record. Recovery verifies the pending prefix and trims the
unapproved suffix. Logical GC gets the drained Store maintenance capability and unlinks only
segments excluded by the durable replacement root. Segment addresses are never recycled.

A segmented shard can give a bounded intake its own physical tail. One open intake per
shard can stage frames before the owner assigns an approval sequence. Parked intakes pin
their range through drain. File operations use the regular append admission. Sealing an
intake attaches the final descriptor and syncs the range. The approval writer consumes the
sealed extent and writes the regular two approval copies.
The high bit of the physical offset selects the intake tail. A checkpoint stores both tails
in the same root, and recovery validates the approval prefix before trimming each tail.
An ordinary checkpoint without intake data continues to use the single-tail encoding.

The exact-key index can stabilize a complete sector with a synchronous range
write before publishing its approval. On Linux the data phase uses
`pwritev2(RWF_DSYNC)` where available. The existing buffered-write and
`fdatasync` fallback establishes the same boundary. The approval format and
replay procedure are identical for both paths.

The short-key index can checkpoint a complete live window from its existing
latest-key projection. It copies a budgeted snapshot under the append gate,
then releases that gate before committing the COW root and exact journal cut.
The checkpoint gate prevents another checkpoint or reclamation from changing
the cut during commit. A complete cut can collapse
overwritten keys and retain the newest tombstones. When the complete cut
exceeds the Store transaction budget, the index reads the ordered journal
prefix for a bounded checkpoint.

A caller can retain one budgeted projected prefix across writer retries.
The prefix binds the original owner and starting cut. Commit rechecks that
cut and publishes the saved edits with their end cursor. Later approvals
remain in the live projection and journal. A stale plan cannot advance a
different owner or replace a checkpoint that moved ahead.

