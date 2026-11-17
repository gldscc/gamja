# Shared object view over the persistent filesystem

`FileObjects::new(Arc<FileSystem<M,B>>)` implements `contracts::ObjectService`
for exactly one dataset. The same filesystem instance can be exported by NFS.
This is the file/redb reference backend; it does not implement or claim the
future direct Block PVC engine.

S3 keys map to POSIX path components: nonempty, at most 255 UTF-8 bytes per
component and 4096 bytes in total. Leading/trailing slash, empty components,
`.`/`..` and NUL are rejected. Intermediate directories are created as needed.
Files and directories cannot occupy the same name, so `a` and `a/b` cannot both
be objects. Symlinks are never followed by the S3 view. Existing directory names
are not exposed as zero-length S3 marker objects. A failed upload can leave
created parent directories, but never publishes a partial target file.

PUT streams through the filesystem's private detached stage and atomically
publishes its inode, application attributes, actual BLAKE3 digest, and directory
entry. No staging filename is exposed through lookup/readdir. Replacements keep
opened old inode data available to NFS until the final open reference closes.

`ObjectInfo` separates byte length, optional actual content hash, opaque version,
and storage reference. Filesystem versions include export identity, inode,
generation, change counter and size. CAS checks the complete version rather
than a change counter that could repeat after inode replacement. File mutation
through NFS invalidates the saved whole-file digest and S3 attributes; HEAD
does not rehash the file. Non-content changes retain content-associated attrs.

Application metadata is bounded to 16 KiB and published in the same filesystem
transaction as the target name. It is attached to the exact content revision.
The gateway therefore needs no separately committed object sidecar.

Reads protect inode lifetime and check the requested generation/change under the
same filesystem stripe lock as each 64 KiB frame. A concurrent mutation returns
Conflict rather than successful mixed-version data. A caller may have received
an old-version prefix before the error; HTTP must terminate that body as a
failed stream. This reference implementation does not retain full immutable
file snapshots across arbitrary mutations.

Listings return at most 128 objects, sorted by the complete key, with exclusive
cursors. The current baseline streams the tree with bounded path/depth state and
retains only the smallest page candidates. It deliberately handles punctuation
ordering (`a-` before `a/x`) correctly. Its scan cost is O(namespace entries) per
page; it is not a scalable latency optimization or a demonstrated p99 bound.
Lexical native directory ordering alone does not make a plain DFS globally
key-sorted. An efficient path index/traversal belongs to the next backend phase.

Tests use actual Metadata, Blob and filesystem stores for bidirectional writes,
hash invalidation, metadata persistence, CAS, atomic replacement, open inode
preservation, reader failure, mid-read mutation conflicts and reopen. The S3
crate also exercises the shared view through signed loopback HTTP. Kernel NFS
mount, power-loss, raw Block PVC, memory RSS and performance require their own
integration validation.


`ObjectService::publication()` exposes durable receiver idempotency. A request ID
is reserved before body staging and its original ObjectInfo is saved in the same
transaction as inode/dirent publication. Replays return that result without
reading input, even after unlink/replacement and restart. The final transaction
checks the ledger again, so simultaneous requests cannot republish one identity.
The ledger retains bounded metadata results only; it is excluded from live-body
roots. The additive object_publication_version=1 schema feature preserves prior
schema-2 records and rejects unknown feature versions.
