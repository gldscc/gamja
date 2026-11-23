# Offline typed collection

Public APIs are `collect(&Pool, Options) -> Result<Stats>` and
`sweep_indexed(&Pool) -> Result<CollectionStats>`. Both require a fully drained
owner and leave admission closed. Network workers/readers must finish first.
Only temporary raw images are used by tests; these APIs never discover devices.

The conservative indexed sweep traces the current COW tree plus every allocated
Locator payload. The Blob reference visitor seeks directly to the Locator and
shared-manifest header ranges and validates every matching record. The same
visitor supplies references after logical GC and verifies member evacuation.
Volume still walks and protects every reachable metadata page and overflow
chain. The additional Blob pass performs two index seeks and reads only those
two ranges. No new metadata tree or logical mark table is required, so the sweep
can recover obsolete COW/unindexed extents when a rewrite lacks scratch headroom.

`repack_indexed` first sweeps, then sizes both a full index rewrite and a rewrite
that relocates the current root extent. If only the latter fits, it rebuilds the
tree nodes and copies overflow chains that intersect that extent. Unaffected
overflow pages stay shared with the old root. The replacement root is witnessed
before another sweep makes any unreferenced extent reusable. This path still
requires scratch space for the rebuilt tree and selected chains.

Full collection performs this sweep first, then:

1. Streams all source rows to validate native record shapes, count stages,
   independent shared-manifest headers and locators, and obtain a constant-memory upper bound for the sorted tree rewrite.
2. Allocates a fixed-page disk mark table. Full 25-byte keys are compared exactly;
   no probabilistic filter authorizes deletion. At most S + M + 3L keys are required
   for S stages, M independent manifest headers and L locators: operations, shared
   manifest identities, chunks, live segment bytes and allocated segment bytes.
   32-byte slots at at most half load require
   `ceil(2 * (S + M + 3L) / 126)` 4096-byte pages. Each page has a BLAKE3 checksum.
3. Traces current user/system namespace, direct large protocol-state pointers,
   all filesystem bases/dirty blocks/orphans/private stages, and every native
   Pending/Prepared manifest. Receipt/stage identity, manifest continuity/count,
   chunk length, hash-index identity and each unique chunk digest are checked.
   Independent shared manifests use a separate exact dataset/ManifestId mark:
   every referencing stage must match the header's dimensions/hash, but canonical
   blocks are traced once even when many cloned operations reference the body.
   Header-less direct stages retain the original operation-mark path.
   This is not a full logical-object hash scrub: shared physical chunks are
   verified once, instead of rereading every deduplicated logical reference.
4. Chooses one mixed sparse data segment after a persisted relocation cursor.
   Default threshold is 50% live encoded bytes among allocated Locator bytes.
   The candidate walk accumulates the copy-space bound for the best eligible
   segment after the cursor and for the wraparound fallback. Eligibility is
   fixed by the marks before the walk. Once a lower segment wins within either
   range, none of its live Locators could have appeared earlier in that range.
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

The independent header owns canonical blocks even after the original operation
is retired or absent. Its lifetime comes only from live operations and native
Prepared stages; retired-stage history and replay-only decisions do not pin it.
When its final reference disappears, the header and canonical blocks are pruned
together. Historical NBS2 stages can then retain a dangling body ID without
keeping payload alive. Missing/mismatched headers on live stages fail closed.
`marked_shared_manifests` counts distinct traced bodies and
`pruned_shared_manifests` counts removed independent headers. No in-memory
refcount map or online collection is introduced.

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
shared clone-of-clone lifetime after original-stage removal, final-reference
reclamation, shared Prepared/Aborted stages, cross-dataset/header/body corruption,
malformed live roots, probe/CRC/space rejection, and typed root publication I/O
failures with current/Pending/Prepared/state roots. Lower volume tests cover the
write/flush/witness/free-bank failure matrix separately. None establishes hardware
power-loss behavior, idle RSS, production p99 or throughput.
