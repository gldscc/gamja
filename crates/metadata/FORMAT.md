# Metadata format 2

This crate owns a dedicated redb file. Schema 1 bootstrap files are rejected;
there is no migration and existing paths are never overwritten by `create`.
The `system` table maps UTF-8 `schema_version` to the u64 value 2.

`operations` maps binary `(dataset u64, operation u128)` to a versioned record.
Integers in keys and records are big-endian. Fixed-width operation keys sort in
the same order as `(DatasetId, OperationId)` cursors.

Each record contains:

- record version u8 = 1, status u8 = 0 Pending / 1 Committed / 2 Aborted
- dataset u64, operation u128, expected generation u64
- key byte length u16 followed by 1..=4096 UTF-8 bytes
- for Committed only: generation u64, full digest 32 bytes, logical length u64

The original request is retained even after commitment or abortion. Retry
identity is therefore checked against the original request, independently of
the current namespace generation. Committed generation equals expected + 1.
Unknown versions/statuses, trailing bytes, truncation and oversized records
are rejected before application-level string allocation.

`objects` maps `(dataset u64, raw UTF-8 key bytes)` to a Committed record in the
same encoding. No pending object is published. Updating this entry and the
operation decision occurs in one `Durability::Immediate` transaction.

Commit errors are `OutcomeUnknown`: callers must query or retry the same
operation rather than infer abortion. Committed decisions cannot become
Aborted. Scan batches are exclusive-cursor, at most 128 records; the entire
table is never collected into RAM.

Creation also synchronizes the containing directory on Unix. The application
must synchronize newly created parent directories as part of its layout
initialization. Crash and power-loss testing of the completed storage protocol
remain integration work; reopen unit tests are not power-loss proofs.

redb cache size is explicit but is not a total RSS limit. In particular, engine
allocator state can grow with database size.
