#![forbid(unsafe_code)]
//! Wait-free `ArcSwap` principal quarantine set for zero-ms ransomware containment.

use arc_swap::ArcSwap;
use contracts::security_shield::{QUARANTINED_PRINCIPAL_MESSAGE, QuarantinedPrincipal};
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicBool, Ordering},
};

/// Wait-free principal quarantine set backed by `arc_swap::ArcSwap`.
pub struct QuarantineSet {
    inner: ArcSwap<BTreeMap<String, QuarantinedPrincipal>>,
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
            inner: ArcSwap::from_pointee(BTreeMap::new()),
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
        self.inner.rcu(|current| {
            let mut next = (**current).clone();
            next.insert(record.principal_id.clone(), record.clone());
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
        let mut next = BTreeMap::new();
        for record in records {
            record.validate()?;
            next.insert(record.principal_id.clone(), record);
        }
        self.inner.store(std::sync::Arc::new(next));
        Ok(())
    }

    /// Snapshot all currently quarantined principals sorted by `principal_id`.
    pub fn list(&self) -> Vec<QuarantinedPrincipal> {
        self.inner.load().values().cloned().collect()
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
