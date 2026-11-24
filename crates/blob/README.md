# Blob chunking and compression codec

`blob` is a pure data-plane codec crate providing streaming FastCDC chunking (`chunking`) and bounded Zstd/RAW chunk compression (`compression`). Durable chunk indexing, deduplication, manifests, and GC live in `crates/pool` over `crates/volume`.

## Layout

```text
src/
  chunking/      streaming and incremental FastCDC (16/64/256 KiB)
  compression/   independent bounded Zstd frames with RAW fallback
```

## Streaming and bounds

FastCDC uses minimum/target/maximum sizes of 16/64/256 KiB (`RECORD_BYTES = chunking::MAX_BYTES = 256 KiB`). Input fragmentation does not affect boundaries. Streaming chunking uses a single reusable 256 KiB input buffer and never accumulates complete objects.

Compression uses a reusable bounded output buffer and a Zstd context created only when a chunk needs compression. Frames are stored `RAW` whenever compression would not shrink the chunk. `Decoder` avoids allocating a Zstd context or output buffer for `RAW`-only reads and bounds every decoded output to the chunk's declared logical length (`<= 256 KiB`).

The Zstd dependency selects `rust-backend` with default features disabled.
