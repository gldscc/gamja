# Segmented shard journal

Each journal shard owns a `publication` proof ring plus canonical 64 MiB payload
segments inside its directory. Every record fits inside one segment with a
checksummed header bound to the Pool ID, shard incarnation, and segment ordinal.
New segment files are synced and renamed before syncing the directory.

After stabilizing payload bytes (either via buffered writes + `fdatasync` or a
single-transfer data-synchronous write when the payload fits one device transfer),
publication writes two independently checksummed proof copies into `publication`
and syncs it. Filesystems with 4 KiB blocks use a compact straddling proof ring
alongside the full 4 KiB proof ring for small mutations. The proofs carry the
shard incarnation, sequence, immutable payload extent, and bounded mutation bytes.
COW materialization is a separate operation. The Store accounts working memory
and returned mutation bytes against its existing budget.

The Pool binds each shard incarnation and its fixed 32-byte `(sequence, tail)`
checkpoint cursor in the Store COW root before use. Recovery reads that durable
cursor, scans all 64 journal slots, verifies contiguous sequences and payload
ranges/digests, and trims any unapproved suffix beyond the verified tail. At
least one valid proof copy can recover a publication; a missing witnessed payload
or live sequence gap fails closed.

Logical GC obtains the drained Store maintenance capability and unlinks only
segments excluded by the durable replacement root. Segment addresses are never
recycled. For dual-lane shared approval, scheduling, checkpointing, and replay,
see [approval/README.md](approval/README.md).
