use filesystem::model::Error;
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

/// Record only bounded, non-identifying evidence for transient backend failures.
pub(super) fn report(operation: &'static str, error: &Error) {
    let reason = match error {
        Error::Conflict => "conflict",
        Error::Storage(model::Error::ResourceExhausted(reason)) => match reason.as_str() {
            "raw store memory budget exhausted" => "store_memory",
            "raw store is draining" => "store_draining",
            "raw read-view limit reached" => "store_views",
            "raw writer is busy" => "writer_busy",
            "raw writer waiter limit reached" => "writer_waiters",
            "shard append limit reached" => "journal_slots",
            "journal append wait timed out" => "journal_wait_timeout",
            "journal append waiter limit reached" => "journal_waiters",
            "shard journal needs a checkpoint" => "journal_checkpoint",
            _ => "resource",
        },
        _ => return,
    };
    static ENABLED: OnceLock<bool> = OnceLock::new();
    static RECORDS: AtomicUsize = AtomicUsize::new(0);
    if !*ENABLED.get_or_init(|| std::env::var("GAMJA_NFS_SPLIT_TRACE").as_deref() == Ok("1"))
        || RECORDS.load(Ordering::Relaxed) >= 4096
        || RECORDS.fetch_add(1, Ordering::Relaxed) >= 4096
    {
        return;
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let trace = model::io::trace::current();
    let (id, xid) = trace.map_or((0, 0), |trace| (trace.id(), trace.xid()));
    eprintln!("nfs_backend_delay id={id} xid={xid} op={operation} reason={reason} wall_ns={stamp}");
}
