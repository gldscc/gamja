# Write-Approval Domains and Conflict Scheduling

Every `volume::Store` coordinates concurrent mutations across Block, Filesystem (NFS/WebDAV), S3, and Table/Vector workloads through a shared approval boundary in [`crates/volume/src/journal/approval/`](../../crates/volume/src/journal/approval/mod.rs) and [`crates/pool/src/approval/`](../../crates/pool/src/approval/owner.rs). The goal is deterministic conflict ordering, zero lock holds across disk I/O, and atomic checkpoint advancement into the Store's COW B+Tree.

## Logical Conflict Footprints

Mutations declare their complete logical footprint before acquiring execution lanes:

| Domain | Conflict Predicate | Jointly Protected State |
| --- | --- | --- |
| **Block** | `(volume_id, logical_sector_range)` intersection | Writer grants, ownership transitions, volume size, `FLUSH` barriers |
| **Files (NFS / WebDAV)** | `(inode, generation, byte_range)` intersection | `truncate`, EOF extension, unlink/rename, monotonic `changeid` and size |
| **Objects (S3 / Registry)** | `(dataset, key)` equality | Conditional PUT/CAS, versioning, deletion, multipart completion |
| **Table / Vector** | `(table_id, partition_key_range)` | Item CAS, GSI updates, 2PC prepare/commit locks, SPFresh posting updates |

Two operations serialize only when their footprints intersect and at least one is a write (or `FLUSH` / barrier). Non-conflicting operations execute concurrently across independent lanes.

## Bounded Conflict Scheduler (`Schedule`)

1. **Admission outside locks**: Large payloads are hashed, compressed, and staged under the Store's `MemoryLease` budget before entering the scheduler. The scheduler slot holds only the sorted half-open footprint intervals and a reference to the prepared payload or durable location.
2. **Deterministic dependency DAG**: On admission, a new slot compares its sorted intervals against currently active slots (`A` active slots, at most `F` intervals per request: `O(1 + A*F)` comparison cost, `O(1 + A)` for single-range requests). Directed edges flow strictly from earlier to later slots, making cycles impossible.
3. **Zero-starvation dispatch**: Slots with zero remaining predecessors appear in a machine-word ready bitmask. Idle lane workers select ready slots in `O(1)` time with rotating cursor start indices, grouping up to `MAX_BATCH = 8` mutually non-conflicting mutations (`BatchItems<T>`) per lane commit. Barriers (`FLUSH`) execute via a separate bitmask without consuming a data lane.
4. **Cancellation and ambiguity**: Canceling a slot before dispatch clears its dependency edges and unblocks successors. Once a physical append begins, an `OutcomeUnknown` result fences the affected authority until reopen/recovery resolves whether the slot committed.

## Dual-Lane `ApprovalJournal` and Checkpoints

[`ApprovalJournal`](../../crates/volume/src/journal/approval/mod.rs) writes durable approval records across two independent lanes per Store:

- **Lane assignment at dispatch**: Slots receive physical sequence numbers only after dependencies clear and payload preparation finishes, preventing head-of-line stalls behind slow payload uploads.
- **Monotonic replay sequences**: Conflicting mutations across the two lanes never run concurrently; the second waits until the first finishes both journal durability and read-view publication. Each committed record gets an atomic monotonic `replay_seq`, allowing crash recovery to merge-sort the two lanes streaming one record per lane at a time.
- **Double-checked checkpoint cut**: Checkpoint advancement samples the per-lane visible `replay_seq` twice and advances the COW B+Tree root only up to the contiguous confirmed cut. Both the logical B+Tree updates and the persisted `Checkpoint` watermark commit in one COW transaction before old journal slots are recycled.

## Further Reading

- [`crates/volume/src/journal/approval/README.md`](../../crates/volume/src/journal/approval/README.md) — detailed scheduler bitmask and replay invariants.
- [`crates/volume/src/transaction/overlay_wal.rs`](../../crates/volume/src/transaction/overlay_wal.rs) — RPO=0 write-ahead log (`*.overlay.wal`) protecting buffered delta overlays before COW B+Tree merge.
