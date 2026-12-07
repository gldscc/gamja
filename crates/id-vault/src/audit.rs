//! Fail-closed `BLAKE3` hash-chained immutable audit log in `_gamja.vault.kms_audit`.
//!
//! Every token mint, secret R/W, KMS crypto call, PKI/SSH signature, and email verification
//! commits a `BLAKE3`-chained audit record BEFORE returning. If the commit fails, the
//! operation fails closed without releasing secret/token material.

use crate::tables::VaultStore;
use contracts::table::AttributeValue;
use model::{Error, Result, hex::encode as hex_encode, time::now_ms};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

const PK_AUDIT_LOG: &str = "AUDIT_LOG";
const PK_AUDIT_HEAD: &str = "AUDIT_HEAD";
const SK_HEAD: &str = "HEAD";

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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AuditHead {
    seq: u64,
    head_hash: [u8; 32],
}

#[derive(Default)]
struct ChainState {
    loaded: bool,
    seq: u64,
    head_hash: [u8; 32],
}

/// Fail-closed `BLAKE3` hash-chained audit writer and verifier.
pub struct AuditLog {
    store: VaultStore,
    state: Mutex<ChainState>,
}

impl AuditLog {
    pub fn new(store: VaultStore) -> Self {
        Self {
            store,
            state: Mutex::new(ChainState::default()),
        }
    }

    /// Commit a `BLAKE3`-linked audit record into `_gamja.vault.kms_audit`.
    ///
    /// Fails closed if the conditional `PutItem` or head update fails.
    pub fn record(&self, input: AuditInput<'_>) -> Result<AuditEvent> {
        let mut guard = self.state.lock();
        if !guard.loaded {
            if let Some(head) = self.store.get_json::<AuditHead>(
                self.store.ids.vault_kms_audit,
                PK_AUDIT_HEAD,
                SK_HEAD,
            )? {
                guard.seq = head.seq;
                guard.head_hash = head.head_hash;
            }
            guard.loaded = true;
        }
        let next_seq = guard.seq.saturating_add(1);
        let ts_ms = now_ms();
        let entry_hash = compute_entry_hash(&guard.head_hash, next_seq, ts_ms, &input);
        let event = AuditEvent {
            seq: next_seq,
            timestamp_ms: ts_ms,
            tenant: input.tenant.to_owned(),
            actor: input.actor.to_owned(),
            action: input.action.to_owned(),
            target: input.target.to_owned(),
            outcome: input.outcome.to_owned(),
            prev_hash_hex: hex_encode(&guard.head_hash),
            entry_hash_hex: hex_encode(&entry_hash),
        };
        let sk = format!("{next_seq:020}");
        let tbl = self.store.ids.vault_kms_audit;
        self.store
            .put_json_if_absent(tbl, PK_AUDIT_LOG, &sk, &event, |item| {
                item.insert("seq".to_owned(), AttributeValue::N(next_seq.to_string()));
            })?;
        self.store.put_json(
            tbl,
            PK_AUDIT_HEAD,
            SK_HEAD,
            &AuditHead {
                seq: next_seq,
                head_hash: entry_hash,
            },
            |_| {},
        )?;
        guard.seq = next_seq;
        guard.head_hash = entry_hash;
        Ok(event)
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
        let mut expected_prev = [0u8; 32];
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
    let mut h = blake3::Hasher::new();
    h.update(b"gamja-vault-audit-v1");
    h.update(prev_hash);
    h.update(&seq.to_be_bytes());
    h.update(&timestamp_ms.to_be_bytes());
    for field in [
        input.tenant,
        input.actor,
        input.action,
        input.target,
        input.outcome,
    ] {
        h.update(&(field.len() as u32).to_be_bytes());
        h.update(field.as_bytes());
    }
    *h.finalize().as_bytes()
}
