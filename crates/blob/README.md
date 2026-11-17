# Blob service

The Blob service owns its directory, exact deduplication index, compressed payload Packs, manifests, and durable prepared/committed/aborted state. Its public interface remains `BlobStore::create(new_directory)`, `open(directory)`, and `BlobPort`; a directory has one OS-locked owner.

## Responsibilities

```text
src/
  chunking/      streaming FastCDC with a reusable input buffer
  compression/   independent bounded Zstd frames, raw fallback
  index/         format, lookup, insertion WAL, and COW resize modules
  pack/          shared append Packs and compressed chunk verification
  manifest/      fixed-size records and binary-search range selection
  recovery/      format checking and durable active generation selection
  gc/            mark, compact, publish, and inspection statistics modules
  service.rs     admission, operation serialization, preparation and decisions
```

## Streaming and space

FastCDC uses minimum/target/maximum sizes of 16/64/256 KiB. Input fragmentation does not affect boundaries. Each operation keeps one 256 KiB chunking buffer; it never accumulates the complete object or its chunk list. Compression uses one reusable bounded output buffer and a Zstd context created only when a new chunk requires compression. A frame is stored raw when compression would increase its size. Contexts and buffers are dropped when the operation finishes.

The Zstd dependency selects `rust-backend` with default features disabled. The resolved backend is currently `libzstd-rs-sys 0.0.1-prerelease.2`; round-trip tests pass, but the prerelease backend still needs production codec validation, fuzzing, and performance measurements. This choice does not establish an RSS bound.

The authoritative index key is `(DatasetId, full BLAKE3 digest)`. The index has at most 256 global on-disk shards, irrespective of dataset count; DatasetId is stored in each slot. An index slot is 88 bytes including location and checksum, with load factor at most 80% before growth. Shards grow by approximately 1.5x through disk-to-disk rehash with fixed-size working buffers. No hash catalog, free-page bitmap, whole filter, dataset directory, or partition directory proportional to chunk count is loaded into RAM.

New chunks append into at most 256 shared Pack files per active data generation, serialized by the corresponding index-shard lock. There is no file per chunk or per operation payload. A Pack record contains a 96-byte versioned header, dataset identity, full digest, lengths, codec, checksum, and encoded bytes. Pack bytes and its directory entry are synced before a location is inserted into the index. Existing chunks are decoded and compared with the input before deduplication reuse; digest collisions cannot silently substitute different bytes.

Each operation still has an immutable Manifest and decision markers. A Manifest has a 108-byte checksummed receipt header and 52-byte records containing logical offset, length, full digest, and checksum. This retains full hashes rather than implementing the research proposal for small internal handles. Its disk metadata and operation-marker count therefore grow with stored references and operation history.

## Publication and recovery

Preparation writes an unpublished `.partial` Manifest while durably adding chunks, then syncs and atomically publishes `.manifest` and syncs its directory. Prepared data is readable before a final commit notification. A retry compares the entire stream chunk by chunk, including bytes, and rejects changed content. Interrupted preparation may leave orphan chunks or an unpublished partial Manifest; explicit retry starts the Manifest again and safely reuses durable chunks.

Each index shard uses two checksummed header copies and a bounded one-entry insertion WAL. WAL replay repairs an interrupted slot/header publication before the shard is read. Copy-on-write rehash syncs a replacement before atomic publication. Missing or invalid complete WAL/record checksums fail closed. Incomplete unpublished WAL is discarded before index mutation. Unindexed garbage left by interrupted Pack append is never interpreted as an indexed chunk and is removed by tracing collection.

Committed and aborted decisions are checksummed and durable before response. Abort persists its tombstone before deleting the Manifest; it does not delete shared chunk payload. Prepared stages are never expired by a local TTL. A committed ID cannot be aborted, changed, or resurrected after its content has been collected. Replaying the same durable commit notification remains successful even after historical payload collection; actual reads and preparation retries still check content availability. Decision markers and committed Manifest metadata are conservatively retained; history retention is still required to bound their disk growth.

Format version 2 rejects bootstrap version 1 with an explicit migration-required error. No automatic reinterpretation of old Packs occurs.

## Reads

Range selection binary-searches the fixed-record Manifest, then resolves only overlapping chunks in the exact disk index and reads/decompresses those chunks. It verifies record bounds, Pack checksums, decompressed length and chunk digest. Full-object reads additionally verify the receipt's whole-stream hash. It does not scan or decode the entire object for a small range.

Hash-shard lookup uses bounded-memory open addressing with full-key comparison. Average probe counts depend on hash distribution and load factor; worst-case probing and shard resize are not constant-latency guarantees. Reads rely on the OS page cache; no unbounded application cache is hidden in the service.

## Concurrency and resource control

At most four Blob operations are admitted concurrently. Excess work receives `ResourceExhausted`; there is no unbounded internal waiter queue. Sixty-four operation stripes reject conflicting/busy operations, and sixty-four index stripes serialize short chunk insertions and shared Pack appends. A slow request does not own a global exclusive input lock. Compression and disk work remain blocking and must run on bounded blocking workers in an async gateway.

This bounds application buffers by concurrent work rather than dataset size. Runtime stacks, codec allocations, allocator retention, transport buffers, OS page cache, and whole-server idle RSS still need measurement. Idle RSS <=30 MB and high-load p99 have not been established by these module tests.

## Collection and inspection

`stats()` returns `BlobStats` with indexed chunk counts, logical/encoded chunk bytes, apparent Pack/index/Manifest file lengths, and operation-state counts. Inspection scans disk records with bounded buffers. File lengths are not filesystem allocated-block usage and omit filesystem metadata costs.

`collect_garbage(&mut dyn Iterator<Item = Result<PreparedReceipt>>)` requires a complete authoritative live-root snapshot held stable by the caller's metadata mutation/read-view barrier. It also preserves every prepared Manifest automatically. A Metadata outage or root-enumeration error aborts the build without publishing a partial live set.

Collection is nonblocking at admission: it returns `ResourceExhausted` if any reader or writer is active, and admitted maintenance temporarily rejects new Blob operations. It marks live chunks in a temporary on-disk index, retains a fixed 256-entry per-Pack byte summary, and builds a new data generation. Packs with at least 90% live bytes are hard-linked into that generation; sparse Packs are compacted by rewriting only their live chunks. All retained chunks are integrity-checked. Files and directories are synced before atomic active-root publication and retirement of the previous generation. This requires same-filesystem hard-link support, and avoids duplicating dense live payload during collection. Unpublished builds and retired generations are removed on reopen. A failed/uncertain active-root publication stops further work until reopen, preventing writes into a potentially retired generation.

This is a safe stop-the-world marking/compacting collector, not yet an online incremental GC with foreground I/O reservations. It requires temporary index headroom and space for compacted sparse Packs; hard-linked dense Packs may retain up to roughly 10% dead record bytes until a later collection. Inspection exposes reused Pack bytes and rewritten chunk bytes. A pathological workload can still make most Packs sparse and require rewriting much of the live payload. Group commit, pack rotation, incremental reclamation, configurable byte-level worker budgets, filter experiments, retention expiry, I/O budgeting and verified p99 targets remain follow-up work. Actual power-cut and device flush guarantees require hardware tests beyond the process/file fault cases here.
