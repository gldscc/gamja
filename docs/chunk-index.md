# Chunk Index, Manifests, and Space Reclamation

Gamja deduplicates and compresses object and file payloads inside [`crates/pool/src/blob/`](../crates/pool/src/blob/mod.rs) on top of the single transactional COW B+Tree in [`crates/volume/`](../crates/volume/src/lib.rs). The Chunk Index is disk-resident and exact: Gamja never holds a full-dataset hash table or unbounded Bloom filter in RAM.

## 1. Key Model and Per-Chunk Footprint

A chunk is identified within a dataset by its content digest:

```text
Chunk Index key   = (DatasetId, BLAKE3(uncompressed_chunk))
Chunk Index value = ChunkHandle (u64) + state
Locator key       = (DatasetId, ChunkHandle)
Locator value     = Address (device, segment, generation, offset) + encoded_len + codec + generation
```

- **Tenant-scoped deduplication**: Full 32-byte BLAKE3 digests prevent hash collisions and isolate deduplication per `DatasetId`. Cross-tenant deduplication is intentionally avoided so tenant deletion reclaims space cleanly and prevents cross-tenant side channels.
- **Short-handle manifests (`NBS1` / `NBS2`)**: Instead of repeating 32-byte digests across object manifests, `pool::blob` maps each unique chunk to a dataset-local 64-bit `ChunkHandle` and packs up to `16` `(ChunkHandle, logical_len)` pairs per manifest block (`MAX_BLOCK_CHUNKS = 16`). Large cloned/shared objects promote to `NBS2` stages pointing to an immutable `ManifestId` (`SharedManifest`), avoiding manifest block rewrites on clone.
- **Direct 1-hop extents (`b"\x82ext/"`)**: For table/vector engines (`crates/table`), large posting lists (`GJSPFR01`), raw rerank vectors (`b"\x82ext/vraw/"`), sparse posting buckets (`b"\x82ext/svec/"`), and multi-vector matrices (`b"\x82ext/mv/"`) bypass chunking and B+Tree overflow chains altogether by storing a 36-byte inline `ExtentRef` (`GJEX`) pointing directly to the physical/journal address.

### Sizing Math (64 KiB Average Chunk Size)

With `64 KiB` FastCDC chunks (`16 KiB` min / `64 KiB` avg / `256 KiB` max in [`crates/blob`](../crates/blob/src/lib.rs)), raw logical key/value sizes before B+Tree page overhead scale with **unique** chunks `N`:

| Unique Logical Data | Unique Chunks (`N`, 64 KiB avg) | Raw 56 B/chunk Baseline |
| --- | ---: | ---: |
| `1 TiB` | `16,777,216` | `896 MiB` |
| `10 TiB` | `167,772,160` | `8.75 GiB` |
| `100 TiB` | `1,677,721,600` | `87.5 GiB` |

In the actual `volume::Store` COW B+Tree layout, each Hash Index leaf entry (~71 B) and Locator leaf entry (~105 B) totals roughly **176 B per unique chunk** before branch pages, page headers, and free-space fill factor (see [Memory and Disk Bounds](research-memory-disk.md#7-on-disk-byte-accounting) for exact layout breakdown).

## 2. Write and Lookup Path

```text
Streaming FastCDC (16/64/256 KiB) -> BLAKE3(chunk)
  -> Bounded Store S3-FIFO page cache lookup
  -> On miss: disk B+Tree page read (path-only)
  -> Hit: verify generation + sealed/committed state -> reuse ChunkHandle
  -> Miss: Zstd/RAW encode (crates/blob) -> append payload -> stage/commit via ApprovalJournal / COW root
```

- **Concurrent duplicate safety**: `NativeBlob` uses `64` fixed operation stripes (`Mutex<()>`) to serialize retries of the same operation without holding global locks across streaming reads. If two distinct concurrent uploads produce an identical new chunk hash, the final authoritative write transaction resolves uniqueness deterministically; any unreferenced duplicate payload becomes an orphan reclaimed by GC.
- **Bounded read path**: Range reads (`ManifestCursor`) locate only the manifest blocks covering the requested byte offset, reuse per-request encoded/decoded buffers (`READ_BYTES = 2 MiB` ceiling), borrow RAW chunks without extra copies, and verify BLAKE3 digests end-to-end.

## 3. Why Exact B+Tree + S3-FIFO Without External Filters

Global in-RAM Bloom filters or static hash indexes are intentionally omitted on `main`:

- At `100M` unique chunks, a `1%` false-positive Bloom filter requires ~`114.3 MiB` of bit array alone (`m = -n * ln(p) / ln(2)^2`, `k ≈ 7`). Shrinking it to a fixed `4 MiB` cap yields `p ≈ 94.9%`, filtering barely `5%` of misses while burning lookup CPU.
- Partitioned on-disk filters still incur an extra disk I/O on filter cache misses (`1 + p` expected I/Os when a miss reads a filter block and then hits a false positive) and require crash-consistent delta tracking and rebuild machinery across epochs.
- Instead, `volume::Store` relies on its elastic S3-FIFO page cache (~60% of the Store `Limits` budget) keeping hot B+Tree branch and active leaf pages resident, paired with `OverlayWal` (`*.overlay.wal`) write-back batching to amortize COW B+Tree writes.

## 4. 3-Phase Online Epoch GC (`crates/pool/src/gc/online`)

Physical space reclamation runs concurrently with foreground I/O with **zero read/write pauses**:

1. **Non-blocking mark (`io::Class::Background`)**: Acquires a normal read `Snapshot(G_mark)` and streams all live logical roots (objects, shared manifests, filesystem inodes/extents, protocol state, pending/prepared stages, outbox notifications, and 1-hop `b"\x82ext/"` references via `visit_extent_refs_checked`) into a disk-backed exact mark table (`OnlineMarks`, 25-byte keys + BLAKE3 per page, `O(1)` RAM).
2. **CAS micro-batch compaction**: Selects closed mixed segments whose live byte ratio falls below the adaptive disk-pressure threshold (`< 50%` live normally, `< 70%` at `75–85%` disk usage, `< 85%` at `>= 85%` disk usage) and copies surviving chunks in bounded micro-batches (`16` chunks / `512 KiB` default) throttled by a token bucket (`64 MiB/s` max base rate). Locators update via normal `Store` transactions with CAS, cleanly skipping keys concurrently modified or deleted.
3. **Epoch-deferred reclamation**: Segments allocated at or after `G_mark` and active write tails stay protected. Unreachable closed segments enqueue into `Store::retire_closed_segments(..., G_retire)` and release into the free inventory only after `min_active_reader_gen > G_retire`. Reclaimed segment addresses increment their `generation` so stale references fail closed rather than reading newly written data.

An explicit offline `gc` / `gc-physical` maintenance path (`gamja storage gc`) remains available when a store hits disk-full before outbox replay can proceed.
