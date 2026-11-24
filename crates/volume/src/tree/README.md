# Immutable raw-page B+Tree

This module stores logical metadata on the native `PageRead`/`PageWrite` interface. It does not use an external metadata database, filesystem paths, all-key maps, free-page bitmaps, or a private unbounded cache. Tree mutations append immutable pages and return a new root; the volume transaction owns durable root publication and reclamation.

## API

```rust,ignore
let tree = Tree::new(root);
let next = tree.insert(&mut writer, key, value)?;
let next = next.delete(&mut writer, key)?;
let value = next.get(&reader, key)?;
let page = next.scan(&reader, after, 128)?;
let reverse_page = next.scan_reverse(&reader, before, 128)?;
let mut cursor = next.cursor(None)?;
while let Some((key, value)) = cursor.next(&reader)? { /* bounded single entry */ }
let rebuilt = next.rewrite(&mut writer)?;
```

`root()` returns `Option<Address>`; `Tree::empty()` has no page. `insert` and `delete` return a new `Tree` without changing an older root or overwriting its pages. Replacing an identical value or deleting an absent key returns the original root without appending pages.

`ScanPage` contains `entries: Vec<(Vec<u8>, Vec<u8>)>` and `next_cursor: Option<Vec<u8>>`. Forward scans are ascending and exclusive after the supplied key. Reverse scans are descending and exclusive before the supplied key; None starts at the maximum key. Both enforce limits 1–128. A continuation cursor is returned only if more entries exist. `cursor_reverse` provides the corresponding streaming reverse view.

`apply_batch(writer, &[Mutation { key, value: Option<&[u8]> }])` applies a strictly sorted, unique bounded delta. It partitions changes by existing child minimum boundaries, visits only touched subtrees, merges each affected leaf once, and reconstructs shared ancestors once. Untouched child addresses are retained. Encoded branch emitters keep ancestor buffers page-sized; this is neither a point-insert loop nor a full-tree bulk rebuild. Large deltas can emit multiple packed sibling pages and new root levels. All-no-op batches retain the original root without appending metadata pages.

The caller must already bound/lease the borrowed delta and reserve `Tree::batch_working_bytes(count)`: the ordinary working allowance plus a conservative 1,024 bytes per distinct mutation for merge/split/descriptors. The transaction layer charges this scratch in addition to its owned overlay. The extra working set scales with the configured transaction batch, not with total stored key count. Controlled tests show 128 shared-leaf updates append 3 metadata pages versus 257 for repeated point inserts on the identical initial tree; this is a page-write measurement, not a throughput or p99 result.

A Cursor does not retain a Rust borrow of its reader so that `rewrite` can alternate reads and appends through one writer. Callers must keep the same original volume/snapshot reader and its lease alive throughout cursor use. The transaction layer's owned Snapshot/Export supplies this lifetime boundary; attaching a Cursor to an unrelated PageRead is outside the contract.

Snapshot scans and exports reserve cursor workspace for up to 64 verified
pages with their key boundaries, two decoded nodes, the seek key and two
external comparison keys. The decoded-node bound uses the maximum slot
count enforced by the decoder. The backend and returned rows have their own
allowances. A cursor consumes each decoded leaf entry in place and transfers
inline key and value buffers to the returned row. External values still
validate their overflow chain before returning.

`bulk_load` consumes a strictly increasing iterator of `Result<(Vec<u8>, Vec<u8>)>`, rejecting duplicate or unordered keys. `rewrite` uses a streaming cursor and the same bulk builder. Neither collects the complete input. Each packed leaf/branch is appended once, apart from bounded fringe nodes; overflow payload pages scale with input bytes. This avoids the O(N log N) obsolete-page writes produced by replaying point inserts for a complete metadata rebuild.

`visit_pages` traverses all reachable node and key/value overflow pages with bounded raw-page frames. A page shared by multiple key descriptors may be reported more than once; the GC mark sink must handle duplicate addresses idempotently. The tree never creates an all-address in-memory HashSet.

## Encoding and validation

All tree pages are exactly 4 KiB with explicit magic, version, kind, level, item count, used length, padding rules, and a BLAKE3 page checksum. Persistent addresses use `Address::ENCODED_BYTES` and must be page-aligned, have nonzero generation, and fit inside a segment. Device/segment ownership and stale generation checks remain the backing reader's responsibility.

Leaves pack sorted key/value descriptors. Branches pack each child's minimum key and address. Key and value bytes up to 256 bytes remain inline. Larger keys use `(length, digest, first overflow address)` descriptors; larger values use checked length/address descriptors. The maximum key is 8,192 bytes, preserving a 4,096-byte application key plus typed table/namespace prefix. The maximum value is 65,536 bytes, sufficient for bounded application metadata and record envelopes.

Overflow pages encode remaining length, canonical chunk length, next-pointer tag/address, and page checksum. Readers validate type, bounds, exact chain termination, checksums, address alignment, cycles, and a fixed maximum page count before accepting a value. External keys also verify the digest in their descriptor. Invalid lengths are rejected before allocation. No value-sized allocation can exceed the 64 KiB limit.

Nodes validate strict key ordering. A visited child must have the level and exact minimum stated by its parent and remain below the inherited upper bound. Traversal rejects ancestor cycles and depths beyond `MAX_DEPTH = 64`. Point reads validate the traversed path and selected overflow value; `visit_pages` validates the entire reachable graph. A checksum or malformed off-path page is not discovered by an unrelated point lookup.

## Memory and I/O

`WORKING_BYTES = 2 MiB` is a conservative requested-heap work allowance, excluding caller-owned input, returned values, backend buffers/cache, and allocator overhead. It is not a proof of process RSS.

Point lookup uses a separate `POINT_WORKING_BYTES = 32 KiB` requested-heap
allowance. Leaves store a 32-byte-padded 1-byte key tag array followed by a
`u16` offset directory and sorted entries (`GAMJAT02`, up to 364 entries per
leaf). Verified inline leaves cache structural, tag, offset, and key-order
checks once per cached page, allowing point lookups to perform an O(1) parent
bounds check followed by SIMD tag filtering and O(1) offset jumps for exact key
comparison only on tag matches. Branch pages borrow inline separators with a
fixed stack table of at most 149 field offsets for binary search. Point lookup
retains only the next child's minimum/upper bounds and a stack of at most 64
ancestor addresses, never ancestor pages or all decoded node entries. The
entire page is parsed and checked before returning a value or a miss, including
unselected fields, tags, offsets, ordering, parent boundaries, level, checksum
and padding. Overflow descriptors use the same bounded decoder and digest/chain
checks as mutation and cursor paths; only the selected value becomes an owned
result. A compile-time bound covers two maximum-key scratch buffers, their
overflow-walk address lists, old/new inline bounds and margin. Returned values
and backend/cache memory are separately accounted. This allowance is not an RSS
cap or a tunable format field.

Ancestor frames retain one encoded 4 KiB page and bounded descriptors. A decoded node keeps indirect large-key descriptors rather than fanout × 8 KiB materialized keys. Comparisons materialize at most two bounded key scratch buffers. Point mutation and cursor paths decode one current node at a time. Batch updates decode each visited branch once and retain its bounded child descriptors across recursion; large keys remain indirect rather than materialized per child. Bulk loading keeps only one packed leaf and an encoded page/minimum descriptor per height. All these working sets are independent of total key count.

Returned scan results are separate: at most 128 key/value pairs, plus their vector overhead and continuation key. The transaction/budget facade reserves and leases their ownership; a caller retaining many results must not evade that global budget. Each streaming cursor result contains one bounded key and value.

Rare large external keys require additional checked overflow reads during ordering/search validation. This implementation makes no optimal I/O, fill-factor, or p99 claim. The backing volume may provide its own bounded shared page cache.

## Deletion and compaction

Splits balance encoded byte counts rather than a fixed key count. Deletion removes empty leaves/branches and collapses a unary root. Underfull nonempty siblings are not merged or redistributed on every delete; this keeps deletion correct and bounded but may leave sparse pages and unary fringe branches. `rewrite`/`bulk_load` repacks a live snapshot during metadata compaction. The volume must retain old-root reachability until all readers that own those snapshots have released their permits.

Append or decode failures do not publish a root. A failed mutation/build can leave unreachable appended pages; transaction recovery and later GC own their reclamation. Checksums detect corruption but are not authentication against a privileged writer deliberately rewriting checksums and data.

### Batch descriptor bound

A 4 KiB branch has at most `floor(4032 / (3 + 24)) = 149` child descriptors.
The decoder's encoded-byte limit also bounds the sum of inline key bytes; at
64-bit layouts the combined child-vector/inline-key bound is 15,505 bytes per
height. Batch frames retain these descriptors once, avoiding repeated whole-node
checksums, key comparisons and allocation for every child. No fanout × 8 KiB key
materialization is introduced.

`batch/memory.rs` computes a conservative 1,982,848-byte fixed requested-heap
bound at depth 64, including page frames, branch emitters, inline boundary/minimum
clones, fringe output capacity, old/merged/packed leaf vectors, one maximum value
and two maximum key scratch buffers. A compile-time assertion keeps this below
the existing 2,097,152-byte working allowance. Delta-attributable split outputs
remain covered by the existing additional 1,024 bytes per bounded mutation.
Allocator bookkeeping, caller-owned inputs/results and backend caches are separate;
this is not an RSS ceiling.

For a controlled one-key update with 8 KiB external separators and identical
initial trees, 300 keys require 384 page reads versus 2,778 before this change;
600 keys require 684 versus 10,278. This verifies linear separator work, not a
production throughput/p99 claim. Ordinary inline-key branches avoid the analogous
repeated decoding/allocation even when their comparisons cause no page reads.
