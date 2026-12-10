//! Fail-closed `BLAKE3` hash-chained immutable audit log in `_gamja.vault.kms_audit`.
//!
//! Every token mint, secret R/W, KMS crypto call, PKI/SSH signature, and email verification
//! commits a `BLAKE3`-chained audit record BEFORE returning. If the commit fails, the
//! operation fails closed without releasing secret/token material.

use crate::tables::VaultStore;
use contracts::{
    audit::{AuditHashBuilder, GENESIS_HASH, HashChain},
    table::AttributeValue,
};
use model::{
    Error, Result,
    hex::{decode_array_lower, encode as hex_encode},
    time::now_ms,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const PK_AUDIT_LOG: &str = "AUDIT_LOG";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub seq: u64,
    pub timestamp_ms: u64,
    pub tenant: String,
    pub actor: String,
    pub action: String,
    pub target: String,
    pub outcome: String,
    pub prev_hash_hex: String,
    pub entry_hash_hex: String,
}

#[derive(Clone, Debug)]
pub struct AuditInput<'a> {
    pub tenant: &'a str,
    pub actor: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    pub outcome: &'a str,
}

/// Upper bound on conditional appends lost to concurrent replicas within one [`AuditLog::record`].
/// Each lost race re-reads the durable log tail, so a stale in-memory head never repeats.
const MAX_APPEND_RACES: usize = 8;

/// Fail-closed `BLAKE3` hash-chained audit writer and verifier.
///
/// Replica-safe: the durable log tail (`AUDIT_LOG`, newest `seq`) is the only chain head. The
/// in-memory head is a cache that is dropped whenever a conditional append conflicts (another
/// replica appended first) or ends with an unknown outcome, and is re-read from the tail.
pub struct AuditLog {
    store: VaultStore,
    head: Mutex<Option<HashChain>>,
}

impl AuditLog {
    pub fn new(store: VaultStore) -> Self {
        Self {
            store,
            head: Mutex::new(None),
        }
    }

    /// Commit a `BLAKE3`-linked audit record into `_gamja.vault.kms_audit`.
    ///
    /// The single conditional `PutItem` of the next `seq` is the commit point. Fails closed if it
    /// fails, or if concurrent replicas win more than [`MAX_APPEND_RACES`] appends in a row.
    pub fn record(&self, input: AuditInput<'_>) -> Result<AuditEvent> {
        let mut head = self.head.lock();
        for _ in 0..MAX_APPEND_RACES {
            let chain = match *head {
                Some(chain) => chain,
                None => *head.insert(self.load_tail()?),
            };
            let (next_seq, prev_hash) = chain.checked_next()?;
            let ts_ms = now_ms();
            let entry_hash = compute_entry_hash(&prev_hash, next_seq, ts_ms, &input);
            let event = AuditEvent {
                seq: next_seq,
                timestamp_ms: ts_ms,
                tenant: input.tenant.to_owned(),
                actor: input.actor.to_owned(),
                action: input.action.to_owned(),
                target: input.target.to_owned(),
                outcome: input.outcome.to_owned(),
                prev_hash_hex: hex_encode(&prev_hash),
                entry_hash_hex: hex_encode(&entry_hash),
            };
            let sk = format!("{next_seq:020}");
            let appended = self.store.put_json_if_absent(
                self.store.ids.vault_kms_audit,
                PK_AUDIT_LOG,
                &sk,
                &event,
                |item| {
                    item.insert("seq".to_owned(), AttributeValue::N(next_seq.to_string()));
                },
            );
            match appended {
                Ok(()) => {
                    *head = Some(HashChain::from_head(next_seq, entry_hash));
                    return Ok(event);
                }
                Err(Error::Conflict(_)) => *head = None,
                Err(error) => {
                    *head = None;
                    return Err(error);
                }
            }
        }
        Err(Error::ResourceExhausted(
            "audit chain append lost to concurrent replicas".into(),
        ))
    }

    /// Read the durable chain head: the newest `AUDIT_LOG` entry (zero-padded `seq` sort key).
    fn load_tail(&self) -> Result<HashChain> {
        let items =
            self.store
                .query_pk(self.store.ids.vault_kms_audit, PK_AUDIT_LOG, None, false, 1)?;
        let Some(item) = items.first() else {
            return Ok(HashChain::new());
        };
        let tail: AuditEvent = crate::tables::decode_payload(item)?;
        let entry_hash = decode_array_lower::<32>(&tail.entry_hash_hex, "audit entry hash")
            .map_err(|_| Error::corruption("audit log tail entry_hash is not a 32-byte hash"))?;
        Ok(HashChain::from_head(tail.seq, entry_hash))
    }

    pub fn list(&self, after_seq: u64, limit: usize) -> Result<Vec<AuditEvent>> {
        let items = self.store.query_pk(
            self.store.ids.vault_kms_audit,
            PK_AUDIT_LOG,
            None,
            true,
            limit.saturating_add(after_seq as usize).min(1024),
        )?;
        let mut out = Vec::new();
        for item in items {
            let ev: AuditEvent = crate::tables::decode_payload(&item)?;
            if ev.seq > after_seq {
                out.push(ev);
                if out.len() >= limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Re-compute and verify the contiguous `BLAKE3` hash chain from sequence 1.
    pub fn verify_chain(&self) -> Result<u64> {
        let events = self.list(0, 1024)?;
        let mut expected_prev = GENESIS_HASH;
        let mut expected_seq = 0u64;
        for ev in &events {
            expected_seq = expected_seq.saturating_add(1);
            if ev.seq != expected_seq {
                return Err(Error::corruption("audit log sequence gap detected"));
            }
            if ev.prev_hash_hex != hex_encode(&expected_prev) {
                return Err(Error::corruption("audit log prev_hash mismatch"));
            }
            let recomputed = compute_entry_hash(
                &expected_prev,
                ev.seq,
                ev.timestamp_ms,
                &AuditInput {
                    tenant: &ev.tenant,
                    actor: &ev.actor,
                    action: &ev.action,
                    target: &ev.target,
                    outcome: &ev.outcome,
                },
            );
            if ev.entry_hash_hex != hex_encode(&recomputed) {
                return Err(Error::corruption("audit log entry_hash mismatch"));
            }
            expected_prev = recomputed;
        }
        Ok(expected_seq)
    }
}

fn compute_entry_hash(
    prev_hash: &[u8; 32],
    seq: u64,
    timestamp_ms: u64,
    input: &AuditInput<'_>,
) -> [u8; 32] {
    let mut h = AuditHashBuilder::new(b"gamja-vault-audit-v1");
    h.push_bytes(prev_hash)
        .push_u64_be(seq)
        .push_u64_be(timestamp_ms);
    for field in [
        input.tenant,
        input.actor,
        input.action,
        input.target,
        input.outcome,
    ] {
        h.push_str_u32_be(field);
    }
    h.finalize()
}
