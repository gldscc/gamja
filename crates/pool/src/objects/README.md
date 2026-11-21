# Embedded ordinary small-object publication

`Pool::user_objects()` uses this local adapter for ordinary PUTs of at most
1 MiB. `Pool::user_objects_with_threshold(bytes)` accepts 0..=1 MiB. A value of
0 selects generic streaming immediately. The 1 MiB ceiling comes from
NativeBlob's checked small-encoding contract. Protocol-backed objects use their
64 KiB policy. Request-ID publication and multipart completion use their
service-port contracts.

The adapter grows its leased prefix buffer up to the threshold plus one byte
outside the writer, including short reads and Interrupted retry. Larger inputs
chain that prefix onto the untouched remainder for streaming. Small input is
chunked, verified for exact dataset-scoped deduplication and compressed before
acquiring the raw writer.

A gateway that already holds verified bytes under its request budget passes
the byte slice through the same owner and namespace checks. Native encoding
borrows the slice directly and skips the input prefix allocation.

Metadata's trusted native hook validates the owner ID, current namespace and opaque
version CAS in one typed transaction. NativeBlob stages its allocated operation,
packed payload, exact index, short-handle manifest and COMMITTED identity in that
same uncommitted root. Metadata adds the standard COMMITTED operation record,
namespace mapping and application attributes, then publishes exactly one root.
An application transaction flushes payload and the alternate root together,
then flushes each witness separately. No response precedes that commit.
Prepublication failures roll back, ambiguous publication fences/reopen
resolves only a complete old/new graph. A separate pending marker and delivery
outbox entry are unnecessary because both terminal participants share one root.

Two concurrent unconditional user PUTs to independent keys can share one root.
One caller can wait up to one millisecond for an already active peer without
holding the Store writer. The peer appends both prepared bodies before publishing
their namespace entries in one transaction. Both callers receive a result after
the same durable commit. The waiting slot and both encoded bodies are charged
to the existing Store memory budget. Inputs for the same key, conditional PUTs,
an unmatched waiter, and a pair that rolls back before publication use the
single-object path. A failed or lost commit decision is reported to both callers
as unknown and is never replayed by the pairing code.

A manually supplied future high-bit Metadata operation may have no Blob stage.
Such an existing operation is never overwritten: the attempt rolls back, reserves
an ID through the shared durable allocator and retries with a bounded eight-attempt
limit. Concurrent deduplication changes cause encoding/byte verification again
outside the writer. Namespace CAS failure returns directly and is rechecked after
input, including delete/recreate ABA. Historical decisions and GC roots use the
same record formats and terminal receipt semantics as the generic path.

The regression suite verifies one publication for 0/4/64 KiB and 1 MiB, exact 1 MiB + 1 and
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
