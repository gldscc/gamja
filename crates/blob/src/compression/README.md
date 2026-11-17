# Bounded chunk decoding

The persisted RAW/Zstd codec IDs and chunk boundaries are unchanged. All decoding
still validates logical/stored lengths against256KiB and verifies exact decoded
length. Callers retain their Pack checksum and BLAKE3 payload checks before
returning/writing any decoded chunk.

`decode_owned` transfers an already owned RAW Vec without another allocation or
copy. `decode_borrowed` returns a borrowed RAW slice (Cow), useful when a caller
must retain the encoded payload, including relocation and dedup comparison.
Compressed input remains independently decoded. The original owned-returning
`decode` interface is preserved for compatibility.

The range-local `Decoder` initializes a Zstd context only when a compressed chunk
appears, and reuses it plus one decoded output buffer for the range. The native
reader also retains one encoded input buffer across chunks. Bounded rounded growth
uses reserve_exact and never requests capacity beyond256KiB per payload buffer;
resizing the destination slice still constrains every decompression to its declared
logical length. RAW-only ranges allocate no decoded buffer/context. All buffers
and the context drop with the request; no thread-local/persistent codec pool is
introduced. Native reads retain the existing global requested-memory reservation.

Pointer tests prove RAW ownership transfer/borrowing. Repeated payload tests show
one buffer growth across100 RAW reads and101 same-sized compressed decodes, with
200KiB→220KiB→256KiB transitions remaining bounded. These measure payload-buffer
churn, not every library allocation or whole-process RSS. Corruption, wrong sizes,
range reads, recovery and GC suites remain required.

A single-window ring CDC candidate preserved legacy cuts and read-error progress,
but a local release CPU comparison found a20.6% random-data regression. It was
rejected; the legacy CDC algorithm and its exact error/callback behavior remain.
Lower shifted/rotated span counts alone were not treated as a performance win.

Compression reserves its output lazily from `compress_bound(actual_chunk_length)`,
using capacity without zero-filling a destination length. The maximum input remains
256KiB; oversized input is rejected before buffer growth. Repeated equal or smaller
chunks reuse capacity, and allocation failure returns ResourceExhausted. For64KiB
input the output reservation is65,824bytes, instead of263,168bytes for every new
compressor. RAW still borrows the input; persisted codec IDs and frame decoding
are unchanged. Native codec reservations remain unchanged, and this adds no
persistent/thread-local context cache. These are requested buffer sizes, not
measurements of all Zstd workspace allocations, mmap calls, RSS or latency.

The native filesystem's bounded block-encoding call shares one local compressor
across its inputs. Each block still acquires its own active guard and fresh
snapshot; publication still rechecks deduplication under the authoritative writer.
Encoded payloads own their bytes, and the codec/workspace lease drops before the
encoding call returns, including errors. The public single-block encoder keeps
its own local context. This does not introduce a persistent codec cache or change
receipts, reservations, chunk boundaries or durability barriers.
