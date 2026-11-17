# Frozen receipt roots

`visit_live_receipts(source, emit)` reads one already admitted `volume::Snapshot`.
It never opens a fresh Store snapshot, reopens FileSystem, reconciles an intent,
or writes a record. The collector may close ordinary admission before calling
it. Bounded `try_clone` views keep exactly the source root and device bounds.

The visitor streams direct large protocol-state receipt pointers, current user and
system Metadata OBJECTS, then filesystem
catalogue pages of at most 128 entries. For each dataset it streams every Node
base and dirty block, including unlinked/orphan and private staged inodes. One
row/decoded record is retained at a time by each typed table iterator; no map of
all datasets, inodes, or receipts is built. The caller must bound its own callback
buffers. Persisted table registries, schema/features, key lengths, identity and
receipt dataset consistency are checked before emitting a root.

A raw protocol-state pointer remains a Live root independently of its private backing
object head. Identical roots may be emitted more than once; callers must mark idempotently.

Live roots require readable native manifests. DecisionReplay roots are remaining
notification work and may already refer to a terminal/collected operation; the
collector decides that distinction using native stage state. Pending/prepared
native manifests are enumerated by the collector separately. Operations and
object-publication result history retain metadata results, not old body roots.

Any visitor/callback error invalidates the enumeration. The collector must abort
publication and must not release source segments based on a partial output.
