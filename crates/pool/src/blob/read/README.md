# Native owned reads

A range retains the existing READ_BYTES=2MiB requested-memory reservation. At most two chunk loans exist per range, including decode in progress and all queued/network-owned `Bytes` slices. Each loan is at most256KiB. The reusable encoded scratch is at most256KiB, so managed payload capacity is at most768KiB; the existing range-local Zstd context remains inside the same conservative reservation. This is not a proof of allocator RSS or arbitrary Zstd internal workspace.

RAW data is read directly into a loan. Compressed data is read into reusable encoded scratch, decoded using the existing bounded decoder, and transfers its output allocation into the loan. The transport only slices the verified loan; it does not copy data into64KiB HTTP payload buffers. Two sink credits still bound queued, producing and in-flight HTTP frames. The credit is acquired before reading a new chunk.

The loan scope owns an immutable Snapshot and the2MiB lease. Both remain alive until the last native `Bytes` clone drops. The extra Snapshot consumes an existing bounded read-view slot and its normal store memory admission; no view/cache limits increase. Profiles with fewer than two read views advertise no owned-frame capability, so their existing Write reads continue unchanged; composite routes select bounded copy before output. Producer exit clears unused loan allocations; no idle payload cache is retained.

Every chunk hash/length is checked before exposure. Whole-object reads also validate the whole hash and manifest terminal before exposing the final chunk. The HTTP bridge independently holds its final frame until producer success, including fallback reads. There is no retry/fallback after output.

`NativeBlob::frame_read_stats()` is a cheap per-instance counter snapshot: started nonempty ranges, verified chunks/logical bytes, and current/peak native chunk loans. Peak is across concurrent ranges, not a configured per-range bound; each range enforces its own two loans. The statistics do not measure TLS copies or fallback bytes.

FileObjects uses this path only for a current immutable full base, with no overlay rows, matching export/version/size and an open inode. Holes, truncate/re-extension and patched files select the existing bounded copy path before output. A later inode mutation can make immutable-base capture fail before output; it cannot change emitted base bytes. Generic/reference/RPC implementations retain the existing Write API.

Native `ObjectService::open_read` consumes one selected Store Snapshot through
Metadata's current namespace row (including application attributes) and into an
owned one-shot body. It performs no operation-history lookup and does not acquire
a second view during this transfer. Private role adapters remove only their key
prefix in place; metadata is moved, not cloned. Owner-instance identity is checked
by Arc ownership, including when two copied images have the same Group UUID.

The body reserves the existing 2MiB read/4KiB manifest allowances and a bounded
head/Box allocation charge before returning. Copy can finish after drain starts
using the already admitted view. Frames clone only the existing Snapshot once,
so the original cursor plus loan scope use at most two views and the final Bytes
continues to pin the source root/read reservation. A one-view profile advertises
copy up front. Range/receipt/stage/shared-header/chunk/whole-object terminal checks
are unchanged; bodies cannot silently select a newer namespace version.

Tests separate the two-view physical sweep from full typed GC: the latter already
needs nested visitor views independently of this read path. No configured view,
worker, memory or cache limit is increased for either test or implementation.
