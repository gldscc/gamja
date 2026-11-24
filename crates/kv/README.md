# Typed table facade

`kv` provides the typed-table layer used by `metadata` and `filesystem` directly over a shared `Arc<volume::Store>` COW root. It has zero external embedded-database dependencies, creates no separate database file, and never formats a raw path.

```rust,ignore
let database = kv::Database::raw(store, b"metadata")?;
let transaction = database.begin_write()?;
{
    let mut table = transaction.open_table(SYSTEM)?;
    table.insert("schema", 1u64)?;
}
transaction.commit()?;
```

Supported types are `u32`, `u64`, `u128`, `&str`, and `&[u8]`. Numeric keys are encoded big-endian for ordered scans while typed values use little-endian numeric bytes matching the `KVT1` registry codec (`"u32"`, `"u64"`, `"u128"`, `"&str"`, `"&[u8]"`). Values and numeric/string keys are validated before invoking typed decoders. Table registry rows persist key/value tags, exact typenames and row count, and missing/mismatched schemas return corruption errors. Namespace/role/table tags are length-delimited. Table keys begin with `KV01`; they cannot overlap reserved `pool` prefixes beginning with `0x80`.

Write transactions can keep several different typed tables open. One `RefCell<volume::Transaction>` owns every mutation; there is no independent writer or commit per table. At most 64 table states are tracked per transaction. Row count changes are cached and flushed atomically once at commit, so `len` is O(1) and a batch does not rewrite the registry for every row. Dropping a write rolls back; commits inherit `volume::Store`'s immediate witness durability. Writer admission uses the Store's bounded waiter queue with a two-second deadline.

`with_native` permits a trusted native-pool participant to append/update its reserved data within that same transaction. It must not mutate this facade's private registry/table rows, which would bypass row-count invariants, or wait for client input. Nested mutable borrows return an error, and a callback error or caught panic poisons the facade transaction so that ignoring it cannot commit partial participant effects.

Read guards retain `volume::Value` or `Arc<volume::Scan>`, keeping the returned data's budget leases alive. Range cursors and bound keys use charged owned buffers. Iteration fetches a single bounded row at a time; reverse iteration seeks with `scan_reverse`, and mixed front/back iteration observes exact inclusive/exclusive bounds without a whole-table materialization. Explicit caller copies of returned values are outside the storage budget, as are unrelated allocations by embedding applications.

`begin_read_at(snapshot)` consumes an existing view from this exact native Store instance. Equal Group UUIDs from independently opened/copied images do not prove ownership. After all typed tables/ranges drop, `ReadTransaction::into_snapshot()` returns that same view without another read admission; retaining a table/range makes extraction fail explicitly. The static `read_from_snapshot` factory remains the trusted maintenance visitor entry point for a supplied source view.
