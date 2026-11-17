# Embedded ordinary small-object publication

`Pool::user_objects()` uses this local adapter for ordinary PUTs of at most
64 KiB. `Pool::user_objects_with_threshold(bytes)` accepts 0..=1 MiB; 0 selects the
unchanged generic streaming service without peeking, and a value above 1 MiB is
rejected. The 64 KiB default is an engineering operating policy supported by the
measured small-object workload, not a requirement of HTTP or S3. The 1 MiB ceiling
comes from NativeBlob's checked small-encoding contract, not a persisted format
change. Raising it increases bounded per-request memory and transaction work and
must be considered with the global Store budget and concurrency limits. Public `Pool::objects()` remains the existing generic Storage API. Request-ID
publication/multipart completion, protocol/system backing objects, reference engines
and remote service ports retain their existing prepare/commit/outbox paths.

The adapter leases a threshold + 1 byte input buffer and fills it outside the writer,
including short reads and Interrupted retry. Larger inputs chain that entire prefix
back onto the untouched remainder and use the generic streaming path. Small input
is chunked, verified for exact dataset-scoped deduplication and compressed before
acquiring the raw writer.

Metadata's trusted native hook validates the owner ID, current namespace and opaque
version CAS in one typed transaction. NativeBlob stages its allocated operation,
packed payload, exact index, short-handle manifest and COMMITTED identity in that
same uncommitted root. Metadata adds the standard COMMITTED operation record,
namespace mapping and application attributes, then publishes exactly one root.
The original four single-device flush barriers remain. No response precedes that
commit; prepublication failures roll back, ambiguous publication fences/reopen
resolves only a complete old/new graph. A separate pending marker and delivery
outbox entry are unnecessary because both terminal participants share one root.

A manually supplied future high-bit Metadata operation may have no Blob stage.
Such an existing operation is never overwritten: the attempt rolls back, reserves
an ID through the shared durable allocator and retries with a bounded eight-attempt
limit. Concurrent deduplication changes cause encoding/byte verification again
outside the writer. Namespace CAS failure returns directly and is rechecked after
input, including delete/recreate ABA. Historical decisions and GC roots use the
same record formats and terminal receipt semantics as the generic path.

The regression suite verifies one publication for 0/4/64 KiB, exact 64 KiB + 1 and
short-read fallback, dataset/owner isolation, future manual operation IDs,
concurrent writers, raced ABA, rollback after staged payload, and every injected
append/COW/flush/root/witness failure boundary followed by reopen. Page/root counts
are structural evidence; throughput, p99 and post-load RSS require the separate
same-workload VM measurements.

The tree's 2 MiB batch working allowance is a fixed implementation bound, checked
against maximum page/depth/descriptor sizes at compile time. It is distinct from
the configurable Store `limits.memory_bytes` and `limits.cache_bytes`. Runtime
budget overrides may limit admission or cache occupancy; they do not alter page
encoding, chunk/hash/codec parameters, or the checked tree working-set formula.
