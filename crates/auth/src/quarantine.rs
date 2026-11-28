#![forbid(unsafe_code)]
//! Wait-free `ArcSwap` principal quarantine set for zero-ms ransomware containment.

use arc_swap::ArcSwap;
use contracts::security_shield::{QUARANTINED_PRINCIPAL_MESSAGE, QuarantinedPrincipal};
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
        let key: Arc<str> = Arc::from(record.principal_id.as_str());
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
            let key: Arc<str> = Arc::from(record.principal_id.as_str());
            next.insert(key, record);
        }
        self.inner.store(Arc::new(next));
        Ok(())
    }

    /// Snapshot all currently quarantined principals sorted by `principal_id`.
    pub fn list(&self) -> Vec<QuarantinedPrincipal> {
        let mut items: Vec<QuarantinedPrincipal> = self.inner.load().values().cloned().collect();
        items.sort_unstable_by(|a, b| a.principal_id.cmp(&b.principal_id));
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

/// Returns `true` when an S3/IAM action string is strictly read-only inspection.
pub(crate) fn is_read_only_s3_action(action: &str) -> bool {
    matches!(
        action,
        "s3:GetObject"
            | "s3:GetObjectVersion"
            | "s3:GetObjectAttributes"
            | "s3:GetObjectTagging"
            | "s3:GetBucketLocation"
            | "s3:ListBucket"
            | "s3:ListBucketVersions"
            | "s3:ListBucketMultipartUploads"
            | "s3:ListMultipartUploadParts"
            | "s3:ListAllMyBuckets"
            | "s3:HeadObject"
            | "s3:HeadBucket"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_record(principal_id: &str, incident_id: &str) -> QuarantinedPrincipal {
        QuarantinedPrincipal {
            principal_id: principal_id.to_owned(),
            reason: "ransomware suspected".to_owned(),
            incident_id: incident_id.to_owned(),
            worm_lock_id: Some("worm-1".to_owned()),
            quarantined_at_ms: 1_700_000_000_000,
            quarantined_by: "native-decision-engine".to_owned(),
        }
    }

    #[test]
    fn quarantine_lookup_update_and_sorted_list() {
        let set = QuarantineSet::new();
        assert!(!set.is_quarantined("charlie"));
        assert!(set.get("charlie").is_none());
        assert!(set.list().is_empty());

        set.quarantine(sample_record("zoe", "inc-3")).unwrap();
        set.quarantine(sample_record("alice", "inc-1")).unwrap();
        set.quarantine(sample_record("mallory", "inc-2")).unwrap();

        assert!(set.is_quarantined("alice"));
        assert!(set.is_quarantined("mallory"));
        assert!(set.is_quarantined("zoe"));
        assert!(!set.is_quarantined("bob"));
        assert_eq!(set.get("mallory").unwrap().incident_id, "inc-2");

        // Update existing principal in place.
        set.quarantine(sample_record("mallory", "inc-2b")).unwrap();
        assert_eq!(set.get("mallory").unwrap().incident_id, "inc-2b");

        // list() always returns records sorted by principal_id.
        let ids: Vec<String> = set.list().into_iter().map(|r| r.principal_id).collect();
        assert_eq!(ids, vec!["alice", "mallory", "zoe"]);

        let removed = set.unquarantine("mallory").expect("prior record");
        assert_eq!(removed.incident_id, "inc-2b");
        assert!(!set.is_quarantined("mallory"));
        assert!(set.unquarantine("mallory").is_none());

        let ids_after: Vec<String> = set.list().into_iter().map(|r| r.principal_id).collect();
        assert_eq!(ids_after, vec!["alice", "zoe"]);
    }

    #[test]
    fn replace_list_replaces_entries_and_preserves_sorted_list() {
        let set = QuarantineSet::new();
        set.quarantine(sample_record("old-user", "inc-0")).unwrap();

        set.replace_list(vec![
            sample_record("zeta", "inc-2"),
            sample_record("alpha", "inc-1"),
        ])
        .unwrap();

        assert!(!set.is_quarantined("old-user"));
        assert!(set.is_quarantined("alpha"));
        assert!(set.is_quarantined("zeta"));
        let ids: Vec<String> = set.list().into_iter().map(|r| r.principal_id).collect();
        assert_eq!(ids, vec!["alpha", "zeta"]);

        // Invalid replacement leaves existing set untouched.
        let mut bad = sample_record("bad", "inc-bad");
        bad.principal_id.clear();
        assert!(set.replace_list(vec![bad]).is_err());
        assert!(set.is_quarantined("alpha"));
        assert!(set.is_quarantined("zeta"));
    }

    #[test]
    fn quarantine_block_reads_and_error_helpers() {
        let set = QuarantineSet::default();
        assert!(!set.block_reads());
        set.set_block_reads(true);
        assert!(set.block_reads());

        let err = QuarantineSet::denied_error();
        assert!(QuarantineSet::is_quarantine_error(&err));
        assert!(!QuarantineSet::is_quarantine_error(
            &Error::InvalidArgument("other")
        ));
        assert!(is_read_only_s3_action("s3:GetObject"));
        assert!(!is_read_only_s3_action("s3:PutObject"));
    }
}
