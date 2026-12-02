#![forbid(unsafe_code)]
//! Wait-free `ArcSwap` principal quarantine set for zero-ms ransomware containment.

use crate::security_shield::{QUARANTINED_PRINCIPAL_MESSAGE, QuarantinedPrincipal};
use arc_swap::ArcSwap;
use model::{Error, Result};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

/// Wait-free principal quarantine set backed by `arc_swap::ArcSwap`.
pub struct QuarantineSet {
    inner: ArcSwap<HashMap<Arc<str>, QuarantinedPrincipal>>,
    block_reads: AtomicBool,
}

impl Default for QuarantineSet {
    fn default() -> Self {
        Self::new()
    }
}

impl QuarantineSet {
    /// Create an empty quarantine set (reads remain inspectable by default).
    pub fn new() -> Self {
        Self {
            inner: ArcSwap::from_pointee(HashMap::new()),
            block_reads: AtomicBool::new(false),
        }
    }

    /// Wait-free check whether `principal_id` is currently quarantined.
    pub fn is_quarantined(&self, principal_id: &str) -> bool {
        self.inner.load().contains_key(principal_id)
    }

    /// Wait-free lookup returning the [`QuarantinedPrincipal`] record if present.
    pub fn get(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        self.inner.load().get(principal_id).cloned()
    }

    /// Atomically insert or update a quarantined principal record.
    pub fn quarantine(&self, record: QuarantinedPrincipal) -> Result<()> {
        record.validate()?;
        let key: Arc<str> = Arc::from(record.target.principal_id.as_str());
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(Arc::clone(&key), record.clone());
            next
        });
        Ok(())
    }

    /// Atomically remove `principal_id` from quarantine, returning the prior record if present.
    pub fn unquarantine(&self, principal_id: &str) -> Option<QuarantinedPrincipal> {
        let prev = self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.remove(principal_id);
            next
        });
        prev.get(principal_id).cloned()
    }

    /// Atomically replace the entire quarantine list (e.g., from controller sync).
    pub fn replace_list(&self, records: Vec<QuarantinedPrincipal>) -> Result<()> {
        let mut next = HashMap::with_capacity(records.len());
        for record in records {
            record.validate()?;
            let key: Arc<str> = Arc::from(record.target.principal_id.as_str());
            next.insert(key, record);
        }
        self.inner.store(Arc::new(next));
        Ok(())
    }

    /// Snapshot all currently quarantined principals sorted by `principal_id`.
    pub fn list(&self) -> Vec<QuarantinedPrincipal> {
        let mut items: Vec<QuarantinedPrincipal> = self.inner.load().values().cloned().collect();
        items.sort_unstable_by(|a, b| a.target.principal_id.cmp(&b.target.principal_id));
        items
    }

    /// Control whether quarantined principals are also blocked from read inspection.
    pub fn set_block_reads(&self, block: bool) {
        self.block_reads.store(block, Ordering::Release);
    }

    /// Returns `true` if quarantined principals are also blocked from reads.
    pub fn block_reads(&self) -> bool {
        self.block_reads.load(Ordering::Acquire)
    }

    /// Construct the canonical quarantine denial [`Error`].
    pub fn denied_error() -> Error {
        Error::Conflict(QUARANTINED_PRINCIPAL_MESSAGE.to_owned())
    }

    /// Returns `true` when `error` represents a ransomware-shield principal quarantine denial.
    pub fn is_quarantine_error(error: &Error) -> bool {
        matches!(error, Error::Conflict(msg) if msg == QUARANTINED_PRINCIPAL_MESSAGE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security_shield::QuarantineTarget;

    fn rec(p: &str, inc: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            target: QuarantineTarget {
                principal_id: p.into(),
                reason: "ransomware suspected".into(),
                worm_lock_id: Some("worm-1".into()),
            },
            incident_id: inc.into(),
            quarantined_at_ms: 1_700_000_000_000,
            quarantined_by: "native-decision-engine".into(),
        }
    }

    #[test]
    fn quarantine_crud_replace_and_error_helpers() {
        let set = QuarantineSet::new();
        assert!(
            !set.is_quarantined("charlie") && set.get("charlie").is_none() && set.list().is_empty()
        );
        for (p, inc) in [
            ("zoe", "inc-3"),
            ("alice", "inc-1"),
            ("mallory", "inc-2"),
            ("mallory", "inc-2b"),
        ] {
            set.quarantine(rec(p, inc)).unwrap();
        }
        assert_eq!(set.get("mallory").unwrap().incident_id, "inc-2b");
        assert_eq!(
            set.list()
                .iter()
                .map(|r| r.target.principal_id.as_str())
                .collect::<Vec<_>>(),
            ["alice", "mallory", "zoe"]
        );
        assert_eq!(set.unquarantine("mallory").unwrap().incident_id, "inc-2b");
        assert!(set.unquarantine("mallory").is_none());

        set.replace_list(vec![rec("zeta", "2"), rec("alpha", "1")])
            .unwrap();
        assert!(
            !set.is_quarantined("alice")
                && set
                    .list()
                    .iter()
                    .map(|r| r.target.principal_id.as_str())
                    .collect::<Vec<_>>()
                    == ["alpha", "zeta"]
        );
        let mut bad = rec("bad", "inc-bad");
        bad.target.principal_id.clear();
        assert!(set.replace_list(vec![bad]).is_err() && set.is_quarantined("alpha"));

        assert!(!set.block_reads());
        set.set_block_reads(true);
        assert!(set.block_reads());
        assert!(QuarantineSet::is_quarantine_error(
            &QuarantineSet::denied_error()
        ));
        assert!(!QuarantineSet::is_quarantine_error(
            &Error::InvalidArgument("other")
        ));
    }
}
