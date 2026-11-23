# Native immutable Manifest bodies

Blob schema v2 keeps the existing key prefix and direct `NBS1` Stage encoding (61bytes). A shared `NBS2` Stage is77bytes and appends a16byte canonical ManifestId. Direct bodies use their creation OperationId as the implicit ManifestId. Shared stages point directly to a canonical body; clone-of-clone never creates reference chains or depends on the original Stage remaining live.

The current `shared-manifest=2` feature flag identifies the `n` key layout; feature1 images are intentionally rejected by normal open. An independent `n` record, keyed by dataset+ManifestId, contains version1, logical length, chunk count and whole BLAKE3 hash (39byte key+49byte value). Every shared reader validates these dimensions against its Stage, then reads the existing canonical `m` block stream. A missing header, mismatched dimensions, bad locator/index or incomplete body fails closed. Source-wide validation remains proportional to chunk/manifest count; sharing is not an O(1) validation claim.

Clone publication still uses one caller transaction for operation allocation, shared header/Stage and namespace publication. Large/shared bodies avoid the old chunk descriptor Vec and block rewrites, while checking the entire source manifest, locator bounds/lengths, current index identities, total bytes and chunk count. The shared path reserves4KiB for its small local metadata; transaction reads/scans/tree/overlay keep their existing separate Store admission. A per-clone16entry direct-mapped stack cache reuses an exact handle's validated Locator/index proof only while the same writer is held and this traversal makes no locator/index mutations or external callbacks. Collisions miss and revalidate; every item still checks length, count and total bounds. The cache array is1536bytes on the tested target and its container plus a2KiB local allowance is statically bounded by the existing4KiB reservation. Small direct clones preserve their original encoded participant and workspace. There are no extra commits, worker/buffer limits or payload buffers.

For a compact direct clone, copied block bytes are `B(n)=ceil(n/16)*49+12*n`. First sharing adds an88byte independent header and16extra Stage bytes:104bytes. Therefore direct bodies with at most4chunks retain the old copy path (`B(4)=97`);5or more share (`B(5)=109`). Already shared bodies always retain sharing. Tests measure197additional native record bytes for an exact4chunk direct clone,204for the first large shared clone, and116for another alias, excluding unchanged namespace metadata.

These figures describe incremental cloning while source and target coexist. After source deletion/GC, a single remaining shared alias can retain104more live metadata bytes than a direct manifest. Multiple aliases reduce duplicated body metadata. Physical pages, COW amplification and latency must be measured separately from record bytes; universal disk or p99 improvement is not claimed.

An aborted original cannot delete canonical blocks protected by an independent header. Header-owned operation IDs cannot be reused while the original Stage is absent. The collector traces live shared bodies independently, retains Prepared roots, and reclaims header/blocks/payload after the final reference disappears. Input/source hashing and integrity requirements are unchanged.

Normal initialize/open reject the legacy v1 schema and never upgrade automatically. Explicit migration validates an independently copied image before atomically changing its Blob schema. The original image and old reader are preserved; ordinary reads do not reinterpret unknown formats. No in-place migration or compatibility downgrade is implied.

## Streaming preparation

The BlobPort interface is unchanged. FastCDC uses 16/64/256 KiB min/target/max chunks and independent Zstd frames with raw fallback. A normal prepare reads, hashes and compresses **outside** the global writer. It commits at most 16 chunks and at most 1 MiB logical data per progress batch. Each batch preflights index state, appends every new encoded payload first, then writes locators/index/Manifest/stage metadata and commits one root.

A concurrent insertion discovered during preflight is checked outside the writer, then the transaction is retried with a bounded verification-round count. Writer acquisition uses the Store's bounded waiter queue and a 2-second deadline. No client input or codec callback runs while the normal streaming writer is held.

PENDING progress is durable. Reopening or retrying the operation verifies the exact committed prefix chunk by chunk and continues from that prefix; changed prefix/input is rejected. An uncommitted input suffix cannot be reconstructed or compared after a crash and is read again from the caller. PREPARED is published only after the entire stream digest and all manifest progress have committed. Prepared bytes are readable before the commit notification. COMMITTED and ABORTED are irreversible terminal decisions; duplicate notifications are idempotent. A transport timeout never expires or deletes pending/prepared data.

All clones of one NativeBlob share four-operation admission and 64 operation stripes. Root epoch checks also prevent two independently opened instances from mixing concurrent progress for the same operation. The embedding owner should construct one instance and clone it. The Store's global memory budget still caps allocations across components; admitted work may receive ResourceExhausted under memory pressure and must retry with its original operation ID/input. Client input is not read if the operation cannot reserve its initial work.

## Atomic filesystem/object writes

`encode_small(dataset, bytes)` accepts at most 1 MiB and performs CDC, codec work and dedup verification before the writer is acquired. Its opaque `EncodedBlob` owns immutable encoded chunks and a Store memory lease. After codec/chunking workspace is freed, that lease is resized to actual retained payload/descriptors, so multiple 64 KiB filesystem patches do not each retain a full codec reservation.

The encoder reserves Zstd workspace immediately before a compression candidate
uses it. A buffered PUT can defer compression to storage preparation if the
reservation fails during intake. Candidate content and hash verification
still run before approval. RAW frames and existing verified chunks can complete
without a codec reservation.

`prepare_encoded_in(&mut Transaction, &EncodedBlob)` creates a complete COMMITTED stage in the caller's **uncommitted** root. It does not start or commit a nested transaction. The receipt becomes externally valid only when the caller publishes its namespace/inode/extents and commits that same transaction. Rollback removes data and metadata together from the authoritative root.

Prefer `prepare_many_encoded_in(tx, &[&EncodedBlob])` when publishing multiple blocks: up to 32 blobs, 2 MiB total logical bytes and 128 chunks. It appends all batch payload before any index COW pages, preventing per-compressed-chunk page padding. The transaction's configured operation/byte/appended-page limits still apply and may reject a large pathological batch. Cross-pool IDs are rejected before mutation. A dedup change since encoding returns Conflict before payload append; re-encode outside the writer and retry the complete atomic operation.

Internal operation IDs use the reserved high-bit counter and check existing stage IDs before allocation. Explicit CLI IDs occupying the same range are skipped with a bounded collision search. A failed/uncommitted transaction may reuse its private tentative ID later; no valid external receipt existed for it.

Files checkpoint prefixes containing repeated single-frame bodies can verify
each approved frame against canonical bytes under a snapshot before entering
the writer. The bounded proofs borrow the input frames. The writer still
resolves the index through its current overlay and validates the full Locator.
It reuses a body proof only for the original input with the same Locator.

## Read path and memory

A range seek uses reverse B+Tree lookup of the logical start, then streams Manifest blocks and resolves only overlapping handles. Each affected chunk's bounds, codec, decoded length and digest are checked. Full-object reads additionally verify the final stream hash and Manifest terminal chunk count. Corruption in an unrelated chunk does not force a small range to decode that chunk.

There is no all-hash map, all-handle map, all-Manifest vector, global Bloom filter or segment bitmap in this module. A streaming batch has at most 16 entries; atomic plans have at most 128 chunk entries; Manifest blocks have at most 16 entries; stage result pages have at most 128 records. Node/cache/state size does not increase with total stored chunk count.

Each write stream reserves 2 MiB for its chunk/batch/verification buffers. An additional 4 MiB lease covers the Zstd context and is acquired when a compression candidate uses it. A buffered PUT with deferred candidates releases the context before waiting for a storage slot and reacquires it only if verification leaves fresh payload to encode. Framed reads reserve 2 MiB through the final frame loan. A pinned NFS copy or a filesystem block read reserves at most two RAW input buffer capacities and allocation overhead, then grows the lease to 2 MiB before decoding its first compressed chunk. Metadata, tree, cache and result ownership are charged separately by the Store. EncodedBlob and StagePage own the leases for their buffers. Inspection counters track requested memory. The process RSS includes allocator, OS and library memory outside those counters.

## Cleanup and GC hooks

Abort persists ABORTED before cleanup. Cleanup removes at most 16 Manifest blocks per call and can be resumed through `cleanup_aborted`; it never deletes shared chunk payload/locators. Index/stage history and orphan chunks currently remain append-only. `stats` reports indexed chunk/encoded-byte counts and Manifest/stage counts, not physical live space or reclaimed device bytes.

`manifest(receipt)` exposes a bounded ManifestCursor for prepared/committed streams. `stage_manifest(dataset, operation)` additionally exposes a durable PENDING prefix for owner/GC traversal; that is not a user-visible prepared receipt. Native GC must preserve pending prefixes as well as prepared data and authoritative live filesystem/object roots.

`visit_receipt` yields raw Locators. `payload_reference(key, value)` extracts a locator's encoded physical range from a streamed raw metadata export. `relocate_locator_record` rewrites a validated locator after the owner has copied its complete encoded payload. `scan_stages` provides bounded state enumeration with an exclusive cursor.

These hooks do **not** authorize physical reuse. A safe collector still needs an authoritative live-root/read-view barrier, typed index/handle pruning, copying of live payload, rewriting all locator Addresses, atomic checkpoint publication, reader drain, and only then segment reuse or device removal. No physical free-list, unsafe TTL sweep, or pretend reclamation is implemented here.

## Validation

Integration tests use real Group images and Store roots. They cover compressed exact dedup and dataset isolation; short stable handles; indexed range reads; pending-prefix reopen/resume; changed input; irreversible decisions; same-root atomic rollback/commit with namespace data; packed multi-block payload; internal ID collisions; cross-pool rejection; retained memory accounting and backpressure; slow input without writer lock; corruption/tampering; injected data-flush failure/reopen; bounded abort cleanup; and typed relocation/reachability hooks. Real device power-cut behavior and scale p99/RSS still require owner-level tests.
