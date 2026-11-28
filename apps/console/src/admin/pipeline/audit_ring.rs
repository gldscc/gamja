//! Bounded local BLAKE3 hash-chained audit ring for direct-agent admin mode.

use crate::shared::now_ms;
use contracts::controller::{AuditEntry, AuditListReply, PeerRole};
use std::collections::VecDeque;

const MAX_DIRECT_AUDIT_RING: usize = 1024;

#[derive(Default)]
pub(in crate::admin) struct DirectAuditRing {
    next_seq: u64,
    head_hash: [u8; 32],
    entries: VecDeque<AuditEntry>,
}

impl DirectAuditRing {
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
        if self.entries.len() >= MAX_DIRECT_AUDIT_RING {
            self.entries.pop_front();
        }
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
