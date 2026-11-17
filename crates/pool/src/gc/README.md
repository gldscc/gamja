# Offline typed collection

Public APIs are `collect(&Pool, Options) -> Result<Stats>` and
`sweep_indexed(&Pool) -> Result<CollectionStats>`. Both require a fully drained
owner and leave admission closed. Network workers/readers must finish first.
Only temporary raw images are used by tests; these APIs never discover devices.

The conservative indexed sweep traces the current COW tree plus every allocated
Locator payload. It requires no new metadata tree or logical mark table and can
recover obsolete COW/unindexed extents when a rewrite lacks scratch headroom.
Full collection performs this sweep first, then:

1. Streams all source rows to validate native record shapes, count stages and
   locators, and obtain a constant-memory upper bound for the sorted tree rewrite.
2. Allocates a fixed-page disk mark table. Full 25-byte keys are compared exactly;
   no probabilistic filter authorizes deletion. At most S + 3L keys are required
   for S stages and L locators: operations, chunks, live segment bytes, allocated
   segment bytes. 32-byte slots at at most half load require
   `ceil(2 * (S + 3L) / 126)` 4096-byte pages. Each page has a BLAKE3 checksum.
3. Traces current user/system namespace, direct large protocol-state pointers,
   all filesystem bases/dirty blocks/orphans/private stages, and every native
   Pending/Prepared manifest. Receipt/stage identity, manifest continuity/count,
   chunk length, hash-index identity and each unique chunk digest are checked.
   This is not a full logical-object hash scrub: shared physical chunks are
   verified once, instead of rereading every deduplicated logical reference.
4. Chooses one mixed sparse data segment after a persisted relocation cursor.
   Default threshold is 50% live encoded bytes among allocated Locator bytes.
   Copies are bounded by one 64 MiB source segment per pass. All-live partial
   tails are not candidates. Only a selected active data cursor is retired;
   other payload tails remain available for subsequent appends.
5. Builds a new sorted COW tree, prunes dead manifest/hash records, rewrites copied
   Locators, and saves the cursor. Fully dead segment Locators are removed without
   copying. Dead Locator rows in mixed noncandidate segments remain as on-disk
   garbage inventory until that segment is selected; they have no live hash entry
   and cannot resurrect an object. `NativeBlobStats.unique_chunks` counts allocated
   Locator rows, including that deferred garbage, rather than reachable chunks.
6. Drops every scratch/source reader, publishes the complete root, then runs the
   lower witnessed segment collector. Scratch pages never enter the final root.

Committed stage headers retain original identity for delayed decision delivery.
An unreferenced committed body receives a small retired-body marker, allowing
idempotent COMMITTED notifications and publication-result replay while read or
prepare attempts for the retired body fail explicitly. DecisionReplay pointers
can refer to retired/terminal bodies; Live pointers cannot.

Options bound scratch pages and exact-hash probes. Exhausting either fails closed.
Preflight requires whole empty extents for the tree/scratch estimate and a
conservative relocation packing bound. Insufficient headroom requires a
conservative sweep, growth, or a later pass. Scratch fragmentation beyond 128 run
descriptors is rejected. No all-object, all-chunk or all-segment RAM map is built.
The caller must also bound its own lifecycle/configuration buffers.

The metadata rewrite and tracing still take O(source metadata + manifest
references) work. This is an offline baseline, not online GC or a p99/optimal
space claim. Dense mixed garbage is intentionally deferred, and legacy tiny
mixed data/metadata segments may need further compaction policies. Result and
operation metadata history is retained; GC removes unreachable bodies, not the
idempotency contract.

Tests cover reopen, namespace/publication/outbox replay, dedup, shared filesystem
bases/dirty orphans, private detached stages, partial upload resume, direct state
roots, one-segment passes, repeated tiny live appends without tail exhaustion,
malformed live roots, probe/CRC/space rejection, and typed root publication I/O
failures with current/Pending/Prepared/state roots. Lower volume tests cover the
write/flush/witness/free-bank failure matrix separately. None establishes hardware
power-loss behavior, idle RSS, production p99 or throughput.
