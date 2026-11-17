# Deferred native write batches

The public Store/Transaction API remains synchronous. One writer owns the Group mutex; Condvar writer admission, bounded waiter memory, deadline, drain cancellation, and committed Snapshot behavior are unchanged.

`put` and `delete` update a bounded sorted overlay, not the physical tree. Repeated keys retain only the final value/tombstone. Existing operation and cumulative logical-byte limits still apply to every API call, including repeated keys. Overlay storage is charged before copying: a conservative map-node base/per-entry allowance, key/value capacities, and temporary replacement allocations. Its lease stays attached until transaction drop. Returned Values and Scans use separate existing result leases, so retaining results cannot release their charge prematurely.

Point get checks the overlay first. Forward/reverse scans merge live overlay entries with a cursor on the original tree, using exclusive bounds and the existing 128-entry page limit. Base values shadowed by overlay puts/deletes are skipped before decoding their value payload. This preserves own-write visibility without materializing a temporary tree or collecting all original keys.

`append_bytes` still writes packed raw payload immediately into the unacknowledged tail. Because metadata is deferred, even header puts before or between payload appends cannot force per-chunk 4 KiB padding. At commit, the sorted borrowed delta is applied once through Tree.apply_batch, then Group.commit publishes one root after the existing data/metadata flush barriers. Additional merge scratch is globally reserved before allocation; physical appended-page limits apply to the final COW output.

`root()` exposes the original committed/base root until commit. A new physical metadata root does not exist during ordinary overlay updates. Logical `get`/scan are the supported read-your-writes API. `appended_bytes()` before commit reflects packed bytes already appended; final metadata pages are appended only during commit.

Abort, failed operation, dropped transaction, or closure panic never publishes the overlay. Unacknowledged packed/COW tails are rolled back. Allocation/batch-limit errors during final COW also roll back; I/O/corruption/uncertain-publication failures fence new operations when recovery is required. The existing raw fault hook counts subsequent Group I/O, so deferred COW adds events before the root-publication phase. Tests target both COW and publication windows and require either the complete old or complete new root after reopen.

```text
admission.rs      bounded writer queue and Store transaction wrapper
overlay/          owned delta, memory accounting, ordered result merge
read.rs           point/range read-your-writes operations
mutation.rs       put/delete validation and deferred update
payload.rs        packed byte append/read operations
commit.rs         one tree batch, one root commit, rollback/fence
writer.rs         appended-page budget adapter
```

Batching removes per-key intermediate ancestor pages. Old committed roots, retained reader snapshots, deletion fringe pages and obsolete values still require the separate safe physical GC/reuse protocol. This code does not claim completed reclamation or production RSS/p99 targets.
