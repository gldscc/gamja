//! Bounded local BLAKE3 hash-chained audit ring for direct-agent admin mode,
//! backed by [`model::ring::BoundedRing`].

use crate::shared::now_ms;
use contracts::controller::{AuditEntry, AuditListReply, PeerRole};
use model::ring::BoundedRing;

const MAX_DIRECT_AUDIT_RING: usize = 1024;

pub(in crate::admin) struct DirectAuditRing {
    next_seq: u64,
    head_hash: [u8; 32],
    entries: BoundedRing<AuditEntry>,
}

impl Default for DirectAuditRing {
    fn default() -> Self {
        Self::with_capacity(MAX_DIRECT_AUDIT_RING)
    }
}

impl DirectAuditRing {
    fn with_capacity(capacity: usize) -> Self {
        Self {
            next_seq: 0,
            head_hash: [0; 32],
            entries: BoundedRing::new(capacity),
        }
    }

    pub(super) fn append(
        &mut self,
        actor: String,
        action: String,
        target: String,
        confirmation_digest: String,
        outcome: String,
        detail: String,
    ) -> AuditEntry {
        self.next_seq = self.next_seq.saturating_add(1);
        let mut entry = AuditEntry {
            seq: self.next_seq,
            timestamp_ms: now_ms(),
            actor,
            actor_role: PeerRole::Console,
            action,
            target,
            confirmation_digest: Some(confirmation_digest),
            outcome,
            detail,
            prev_hash: self.head_hash,
            entry_hash: [0; 32],
        };
        entry.entry_hash = entry.compute_hash();
        self.head_hash = entry.entry_hash;
        self.entries.push_back(entry.clone());
        entry
    }

    pub(in crate::admin) fn list(&self, after_seq: u64, limit: usize) -> AuditListReply {
        let mut matched: Vec<AuditEntry> = self
            .entries
            .iter()
            .filter(|e| e.seq > after_seq)
            .take(limit + 1)
            .cloned()
            .collect();
        let has_more = matched.len() > limit;
        if has_more {
            matched.truncate(limit);
        }
        AuditListReply {
            entries: matched,
            head_seq: self.next_seq,
            head_hash: self.head_hash,
            has_more,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_audit_ring_chains_hashes_evicts_fifo_and_paginates() {
        let default_ring = DirectAuditRing::default();
        assert_eq!(default_ring.entries.capacity(), MAX_DIRECT_AUDIT_RING);

        let mut ring = DirectAuditRing::with_capacity(3);
        let e1 = ring.append(
            "admin".into(),
            "op1".into(),
            "t1".into(),
            "d1".into(),
            "ok".into(),
            "one".into(),
        );
        let e2 = ring.append(
            "admin".into(),
            "op2".into(),
            "t2".into(),
            "d2".into(),
            "ok".into(),
            "two".into(),
        );
        let e3 = ring.append(
            "admin".into(),
            "op3".into(),
            "t3".into(),
            "d3".into(),
            "ok".into(),
            "three".into(),
        );
        let e4 = ring.append(
            "admin".into(),
            "op4".into(),
            "t4".into(),
            "d4".into(),
            "ok".into(),
            "four".into(),
        );

        assert_eq!(e1.seq, 1);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);
        assert_eq!(e4.prev_hash, e3.entry_hash);

        let page1 = ring.list(0, 2);
        assert_eq!(page1.entries.len(), 2);
        assert_eq!(page1.entries[0].seq, 2);
        assert_eq!(page1.entries[1].seq, 3);
        assert!(page1.has_more);
        assert_eq!(page1.head_seq, 4);
        assert_eq!(page1.head_hash, e4.entry_hash);

        let page2 = ring.list(3, 2);
        assert_eq!(page2.entries.len(), 1);
        assert_eq!(page2.entries[0].seq, 4);
        assert!(!page2.has_more);
        assert_eq!(page2.head_seq, 4);
    }
}
