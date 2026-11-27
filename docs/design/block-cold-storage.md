# Block Hot/Cold Frame Compression

Direct COW block shards in [`crates/pool/src/block/cold/`](../../crates/pool/src/block/cold/mod.rs) support optional background Zstd compression for cold 4 KiB sectors. Uncompressed 4 KiB sector storage is the default. When enabled on `gamja-agent`, the cold sweep runs asynchronously against idle sector ranges without altering the foreground `WRITE`, `DISCARD`, or `FLUSH` durability contracts.

## On-Disk Representation and Read Path

A sector's key in the COW B+Tree is the single source of truth for its value:

- **Hot sector**: raw 4 KiB payload.
- **Cold frame reference**: pointer to an immutable `BCF1` frame (`8`-byte header: `b"BCF1"` magic + big-endian `u32` uncompressed frame byte size, followed by the Zstd payload, marked with `FRAME_FLAG = 1 << 63`). Supported frame sizes are `4096`, `16384`, and `65536` bytes.
- **Unwritten / discarded**: absent key, read as zeros.

Hot writes and discards overwrite or delete only the target sector key. They never read, decompress, or re-compress adjacent sectors sharing a cold frame.

Reading a cold sector allocates at most one Zstd `Decoder` and a single decoded frame buffer (`ReadFrames`) per read or migration stream. Sequential reads within the same cold frame reuse the cached decompressed buffer without re-reading disk or allocating another decoder. Cold reads never promote sectors back to hot storage or generate write I/O.

## Background Sweep and Commit Invariants

1. **Snapshot verification**: The sweep opens a bounded read `Snapshot`, locates contiguous hot sectors whose idle threshold has expired, and compresses them using the shared `blob::compression` Zstd codec.
2. **Epoch and fingerprint CAS**: Before committing, the writer transaction re-checks the volume's owner epoch, sector hashes, and key presence so concurrent foreground writes invalidate stale cold candidates without conflict errors or lost updates.
3. **Atomic publication**: The compressed `BCF1` frame and updated sector references publish in one COW root transaction. Active read snapshots continue seeing the prior uncompressed sectors until they drop.
4. **FLUSH independence**: `FLUSH` barriers do not wait on in-flight background cold sweeps; `FLUSH` only waits on foreground writes admitted ahead of the barrier.

## Access Tracking and Adaptive Frame Sizing

Per-64 MiB logical segment access recency and read patterns are tracked in bounded in-memory hash tables (`heat.rs`, 256 slots per table, 2 KiB each) using atomic integer updates with zero disk writes. Counters reset on process restart and require the configured `min_idle_seconds` to elapse again before cooling.

Under adaptive sizing, the sweep selects:

- **`4 KiB` frames** when non-contiguous small reads outnumber sequential reads by at least 2x (minimum 4 samples).
- **`64 KiB` frames** when sequential reads (`>= 32 KiB` or adjacent offsets) outnumber random reads by at least 2x.
- **`16 KiB` frames** when samples are mixed or below threshold.

Once published, an existing `BCF1` frame keeps its frame size; policy changes apply only to newly cooled ranges.

## Resource Bounds and Reclamation

The background sweep is gated to run at most once every `500 ms` (`SCAN_INTERVAL`), yields immediately if the Store writer is busy or worker permits are saturated, and reserves its compression and decoder scratch space inside the Store's bounded memory budget (`crates/volume/src/budget/`). Once every sector pointing into a `BCF1` frame is overwritten or discarded, the orphaned frame becomes unreachable and is reclaimed by the normal Online Epoch GC (`crates/pool/src/gc/online/`).
