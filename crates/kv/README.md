# Typed table facade

`kv` preserves the small typed-table subset used by Metadata and FileSystem. The reference backend delegates to redb. The native backend shares an already opened `Arc<volume::Store>` and stores all roles' tables in that store's one COW root; it creates no redb database file and never formats a raw path.

```rust,ignore
let database = kv::Database::raw(store, b"metadata")?;
let transaction = database.begin_write()?;
{
    let mut table = transaction.open_table(SYSTEM)?;
    table.insert("schema", 1u64)?;
}
transaction.commit()?;
```

Supported native types are u64, u128, u32, UTF-8 strings and byte slices. Numeric keys are encoded big-endian for order; typed values retain redb's serialization. Values and numeric/string keys are validated before invoking typed decoders. Table registry rows persist key/value tags, exact typenames and row count, and missing/mismatched schemas return corruption errors. Namespace/role/table tags are length-delimited. Native table keys begin `KV01`; they cannot overlap the reserved Blob prefix beginning byte 0x80.

Write transactions can keep several different typed tables open. One `RefCell<volume::Transaction>` owns every mutation; there is no independent writer or commit per table. At most 64 table states are tracked per transaction. Row count changes are cached and flushed atomically once at commit, so `len` is O(1) and a batch does not rewrite the registry for every row. Dropping a write rolls back; native transactions require Immediate durability. Native writer admission uses the Store's bounded waiter queue with a two-second deadline.

`with_native` permits a trusted native-pool participant to append/update its reserved data within that same transaction. It must not mutate this facade's private registry/table rows, which would bypass row-count invariants, or wait for client input. File backends reject the hook explicitly. Nested mutable borrows return an error, and a callback error or caught panic poisons the facade transaction so that ignoring it cannot commit partial participant effects.

Read guards on the reference backend retain real redb guards. Native guards retain `volume::Value` or `Arc<volume::Scan>`, keeping the returned data's budget leases alive. Range cursors and bound keys use charged owned buffers. Iteration fetches a single bounded row at a time; reverse iteration seeks with `scan_reverse`, and mixed front/back iteration observes exact inclusive/exclusive bounds without a whole-table materialization. Explicit caller copies of returned values are outside the storage budget, as are unrelated allocations by embedding applications.

Only actual useful redb types are reexported; facade read methods are inherent. No placeholder compatibility traits are used. This is a migration facade, not a complete reimplementation of redb's API, multimap/savepoint support or custom native value codecs.

`begin_read_at(snapshot)` consumes an existing view from this exact native Store
instance. Equal Group UUIDs from independently opened/copied images do not prove
ownership. After all typed tables/ranges drop, `ReadTransaction::into_snapshot()`
returns that same view without another read admission; retaining a table/range
makes extraction fail explicitly. Reference transactions reject these native-only
operations. The existing static `read_from_snapshot` factory remains the trusted
maintenance visitor entry point for a supplied source view.
