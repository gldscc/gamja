# Bounded native write groups

`write_batch` optionally publishes2–4 full, aligned, disjoint64KiB writes to one
inode in one authoritative root. Atomic writers default to2; the native Pool
advertises4 only under the existing default-size memory/operation/byte/transfer
budgets. Smaller configurations retain the old fallback. Neither the256KiB group
payload nor this capability changes per-RPC I/O, CDC, workers, connections,
32MiB global memory,512 operations,4MiB writes, or the native32-blob/2MiB ceiling.
The last ceiling alone is not a promise that arbitrary32-block FS batches fit.

The pair API retains its array result and delegates to the same publication
helper. Single writes remain unchanged. All receipts independently match the
input BLAKE3 hash, dataset and fixed length, and operation IDs must be unique.
The final inode is reloaded under the writer, touched once per logical write,
and published with all block mappings in one commit with the existing four
barriers. None is an upfront capability/shape refusal; any error after attempting
publication must never cause an automatic split/single-write retry. Pathological
ID collisions, deep COW trees, capacity pressure and I/O failure can still return
errors under the unchanged budgets.

`reserve_write_buffer` charges caller-requested actual Vec capacity plus allocation
and lease bookkeeping to that same Store. It returns a lease only when at least
half the configured memory remains free after reservation. Drop the actual buffer
before its lease. This is a point-in-time headroom check, not a guarantee against
other protocol reservations racing it. The caller must describe the first-record
scope honestly: charging after the original RPC reader allocated it cannot bound
that preceding allocation retroactively. Release buffers and leases after reply
construction, before potentially slow socket writes, whenever ownership permits.

Tests cover a real4-block/16-unique-CDC-chunk update within existing budgets,
normal pair compatibility, all receipt rejection fields, late inode counter
overflow, rename during encoding, reservation refusal/release, reopen/GC, and
publication failures recovering either the old graph or the complete new graph.
Unit counts and one-root publication are not runtime p99 or syscall claims.

## Memory-only preparation

The optional `prepare_batch` path returns a non-Clone `PreparedBatch` with private
owner/export/dataset/inode-generation binding, expected digests and an owned
participant. The filesystem's fixed 16-byte export identity is loaded and validated
on initialization/open, then copied without database reads. It has no supported
in-place mutation; the persistent schema and owner/dataset/stale checks are unchanged.
Native participants acquire a budgeted Store Snapshot **before**
encoding so verified locators cannot be reclaimed while a plan is retained.
The Snapshot is Send; no borrowed recovery/inode guard crosses the boundary.
Drop publishes nothing. Like holding any Snapshot, keeping a prepared plan can
block drain; explicit drop is required. A native max_read_views below2 refuses
this optional path and retains the original synchronous fallback.

Publication consumes the plan. If the retained pre-encoding Snapshot and current
Store generation match, no refresh lookup is needed. Otherwise it refreshes new
dedup candidates with exact byte comparison outside the writer. Generation lookup
errors propagate; plans without a retained pin always refresh. The existing
under-writer recheck still rejects subsequent races. Recovery/inode guards are acquired only for publication.
Truncation cleanup runs first. The authoritative WriteTransaction reloads the
node and checks incarnation/kind/private visibility and the caller's pure access
predicate **before** the participant can append/publish. The final node is still
reloaded and merged before the single commit. Full-block writes may linearize
after a concurrent truncate/rename, preserving latest base_visible and all other
attributes; partial and conditional operations do not use this path.

NFS exposes a one-shot optional PreparedWriteBatch. The native export keeps its
catalog admission lease through publication, and the real batch dispatcher uses
prepare+publish with authoritative permission checks. A None capability refusal
may use the old sync path; Some(Err) never retries. This first integration remains
synchronous in the connection worker: it does not add the proposed two-job
receiver/prepare/commit pipeline or promise single-TCP throughput gains.

## Groups across inodes

`prepare_write_group` accepts full, nonoverlapping blocks from multiple inodes
in one filesystem. It uses the existing two-to-four block bound and the same
snapshot, encoding and receipt validation as the single-inode preparation.
Publication locks distinct inode stripes in ascending order, checks each target's
generation and permissions within the writer, and commits all mappings and inode
attributes together. A group uses one COW root. On a standard single-member
Pool the integration test counts six sync calls for two separate writes and
three for the same two writes in a group. It also verifies that a refusal on
the second inode publishes neither write and that a torn or uncertain commit
reopens both old versions or both new versions.

The native NFS dispatcher can use this path with
`GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true`. It accepts only complete
adjacent records already queued on one TCP stream, with the same principal
and namespace owner. It retains the NFS state lock for a cross-inode group.
An inode-specific rejection occurs before any member publishes. The rejected
inode receives its own error and the other members receive `NFS4ERR_DELAY`.
Publication errors are returned and replayed without an independent-write
retry. Each successful reply describes the inode named by that RPC.
