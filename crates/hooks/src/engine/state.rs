//! In-memory hook registry, deduplication cache, delivery history, and DLQ state.

use super::config::{HookDispatchReport, HookDispatcherConfig};
use crate::{circuit::CircuitBreaker, secret::HookSecret};
use contracts::{
    events::{CloudEvent, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry},
    secret::REDACTED,
};
use std::{
    collections::{BTreeMap, VecDeque},
    fmt,
};

#[derive(Clone)]
pub(super) struct RegisteredHook {
    pub(super) config: HookConfig,
    pub(super) secret: Option<HookSecret>,
    pub(super) circuit: CircuitBreaker,
}

impl fmt::Debug for RegisteredHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegisteredHook")
            .field("config", &self.config)
            .field("secret", &self.secret.as_ref().map(|_| REDACTED))
            .field("circuit", &self.circuit)
            .finish()
    }
}

pub(super) type DedupKey = (String, String, String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DedupEntry {
    pub(super) seen_ms: u64,
    pub(super) expires_at_ms: u64,
}

#[derive(Default)]
pub(super) struct EngineState {
    pub(super) hooks: BTreeMap<String, RegisteredHook>,
    pub(super) dedup_seen_ms: BTreeMap<DedupKey, DedupEntry>,
    pub(super) dlq: VecDeque<HookDlqEntry>,
    pub(super) deliveries: VecDeque<HookDeliveryRecord>,
}

pub(super) struct DeliveryOutcome {
    pub(super) delivered: bool,
    pub(super) attempts_run: u32,
    pub(super) last_http_status: Option<u16>,
    pub(super) last_error: String,
}

impl EngineState {
    pub(super) fn prune_dedup_entries(&mut self, now_ms: u64) {
        self.dedup_seen_ms
            .retain(|_, entry| entry.expires_at_ms > now_ms);
    }

    pub(super) fn record_dedup_entry(
        &mut self,
        key: DedupKey,
        entry: DedupEntry,
        max_entries: usize,
    ) {
        if max_entries == 0 {
            self.dedup_seen_ms.clear();
            return;
        }
        if !self.dedup_seen_ms.contains_key(&key) {
            while self.dedup_seen_ms.len() >= max_entries {
                let oldest_key = self
                    .dedup_seen_ms
                    .iter()
                    .min_by_key(|(k, v)| (v.expires_at_ms, v.seen_ms, *k))
                    .map(|(k, _)| k.clone());
                let Some(evict_key) = oldest_key else {
                    break;
                };
                self.dedup_seen_ms.remove(&evict_key);
            }
        }
        self.dedup_seen_ms.insert(key, entry);
    }

    /// Returns `true` when the event is suppressed as a duplicate within `dedup_window_secs`.
    pub(super) fn check_and_record_dedup(
        &mut self,
        hook_id: &str,
        event: &CloudEvent,
        dedup_window_secs: u64,
        now_ms: u64,
        max_entries: usize,
    ) -> bool {
        if dedup_window_secs == 0 {
            return false;
        }
        let key = (
            hook_id.to_owned(),
            event.event_type.clone(),
            event.subject.clone(),
        );
        let window_ms = dedup_window_secs.saturating_mul(1000);
        if let Some(&entry) = self.dedup_seen_ms.get(&key)
            && entry.expires_at_ms > now_ms
            && now_ms.saturating_sub(entry.seen_ms) < window_ms
        {
            return true;
        }
        self.record_dedup_entry(
            key,
            DedupEntry {
                seen_ms: now_ms,
                expires_at_ms: now_ms.saturating_add(window_ms),
            },
            max_entries,
        );
        false
    }

    pub(super) fn record_delivery_outcome(
        &mut self,
        config: &HookDispatcherConfig,
        hook_id: &str,
        event: &CloudEvent,
        id_suffix: &str,
        now_ms: u64,
        outcome: DeliveryOutcome,
    ) -> HookDispatchReport {
        let DeliveryOutcome {
            delivered,
            attempts_run,
            last_http_status,
            last_error,
        } = outcome;
        if let Some(hook) = self.hooks.get_mut(hook_id) {
            if delivered {
                hook.circuit.record_success();
            } else {
                hook.circuit.record_failure(now_ms);
            }
        }

        let record = HookDeliveryRecord {
            delivery_id: format!("del-{id_suffix}"),
            hook_id: hook_id.to_owned(),
            event_id: event.id.clone(),
            event_type: event.event_type.clone(),
            status: if delivered {
                HookDeliveryStatus::Delivered
            } else {
                HookDeliveryStatus::DeadLetter
            },
            attempt: attempts_run,
            http_status: last_http_status,
            error: if delivered {
                None
            } else {
                Some(last_error.clone())
            },
            updated_at_ms: now_ms,
        };
        if self.deliveries.len() >= config.max_delivery_history {
            self.deliveries.pop_front();
        }
        self.deliveries.push_back(record.clone());

        let dlq_entry = if delivered {
            None
        } else {
            let entry = HookDlqEntry {
                entry_id: format!("dlq-{id_suffix}"),
                hook_id: hook_id.to_owned(),
                event: event.clone(),
                attempts: attempts_run,
                last_error,
                last_http_status,
                failed_at_ms: now_ms,
            };
            if self.dlq.len() >= config.max_dlq_entries {
                self.dlq.pop_front();
            }
            self.dlq.push_back(entry.clone());
            Some(entry)
        };

        HookDispatchReport {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: false,
            skipped_filter: false,
            skipped_circuit_open: false,
            record: Some(record),
            dlq_entry,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit::CircuitBreakerConfig;
    use contracts::events::{HookEventFilter, HookTargetPreset};

    #[test]
    fn registered_hook_debug_redacts_secret() {
        let secret_val = "whsec_super_sensitive_hmac_key_12345";
        let hook = RegisteredHook {
            config: HookConfig {
                id: "hook-1".into(),
                name: "alerts".into(),
                preset: HookTargetPreset::default(),
                url: "https://hooks.example.test/v1/events".into(),
                secret_masked: Some("whse...2345".into()),
                enabled: true,
                dedup_window_secs: 0,
                filter: HookEventFilter::default(),
            },
            secret: Some(HookSecret::new(secret_val)),
            circuit: CircuitBreaker::new(CircuitBreakerConfig::default()),
        };
        let dbg = format!("{hook:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains(secret_val));
    }
}
