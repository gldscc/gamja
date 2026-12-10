//! Fail-closed `BLAKE3` hash-chained immutable audit log in `_gamja.vault.kms_audit`.
//!
//! Every token mint, secret R/W, KMS crypto call, PKI/SSH signature, and email verification
//! commits a `BLAKE3`-chained audit record BEFORE returning. If the commit fails, the
//! operation fails closed without releasing secret/token material.

use crate::tables::{VaultStore, encode_json_item};
use contracts::{
    audit::{AuditHashBuilder, GENESIS_HASH, HashChain},
    table::{AttributeValue, ConditionExpr, TransactWriteAction},
};
use model::{
    Error, Result,
    hex::{decode_array_lower, encode as hex_encode},
    time::now_ms,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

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

/// Chain-head pointer stored at `(PK_AUDIT_HEAD, SK_HEAD)`.
///
/// Advanced atomically alongside every `AUDIT_LOG` append so older binaries that bootstrap their
/// sequence number from `AUDIT_HEAD` stay aligned across rolling upgrades and rollbacks.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct AuditHead {
    seq: u64,
    head_hash: [u8; 32],
}

/// Upper bound on conditional appends lost to concurrent replicas within one [`AuditLog::record`].
/// Each lost race re-reads the durable log tail, so a stale in-memory head never repeats.
const MAX_APPEND_RACES: usize = 8;

/// Fail-closed `BLAKE3` hash-chained audit writer and verifier.
///
/// Replica-safe: the durable log tail (`AUDIT_LOG`, newest `seq`) is the authoritative chain head
/// for new writers, and each append atomically advances both `AUDIT_LOG` and `AUDIT_HEAD` in one
/// `TransactWrite` so older writers opening the store during rollout or rollback start from the
/// latest committed sequence. The in-memory head is a cache that is dropped whenever an append
/// conflicts (another writer appended first) or ends with an unknown outcome, and is re-read from
/// the tail.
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
    /// Atomically inserts the next `AUDIT_LOG` entry (conditional on absence) and advances
    /// `AUDIT_HEAD` monotonically in one `TransactWrite`. Fails closed if the transaction fails,
    /// or if concurrent writers win more than [`MAX_APPEND_RACES`] appends in a row.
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
            let tbl = self.store.ids.vault_kms_audit;
            let seq_attr = AttributeValue::N(next_seq.to_string());
            let log_item = encode_json_item(PK_AUDIT_LOG, &sk, &event, |item| {
                item.insert("seq".to_owned(), seq_attr.clone());
            })?;
            let head_item = encode_json_item(
                PK_AUDIT_HEAD,
                SK_HEAD,
                &AuditHead {
                    seq: next_seq,
                    head_hash: entry_hash,
                },
                |item| {
                    item.insert("seq".to_owned(), seq_attr.clone());
                },
            )?;
            let appended = self.store.transact_write(vec![
                TransactWriteAction::Put {
                    table_id: tbl,
                    item: log_item,
                    condition: Some(ConditionExpr {
                        expression: "attribute_not_exists(pk)".to_owned(),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::new(),
                    }),
                },
                TransactWriteAction::Put {
                    table_id: tbl,
                    item: head_item,
                    // Pre-upgrade writers omit the top-level `seq` attribute on `AUDIT_HEAD`, so
                    // `attribute_not_exists(#seq)` permits adopting a fresh or legacy head row
                    // while `AUDIT_LOG`'s `attribute_not_exists(pk)` guards against concurrent
                    // appends at the same sequence; `#seq < :seq` forbids any backward regression.
                    condition: Some(ConditionExpr {
                        expression: "attribute_not_exists(#seq) OR #seq < :seq".to_owned(),
                        expr_attr_names: BTreeMap::from([("#seq".to_owned(), "seq".to_owned())]),
                        expr_attr_values: BTreeMap::from([(":seq".to_owned(), seq_attr)]),
                    }),
                },
            ]);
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

pub(crate) fn compute_entry_hash(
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
