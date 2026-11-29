#![forbid(unsafe_code)]
//! Native Hook & Alert Engine: filtering, dedup suppression, circuit breaking,
//! exponential backoff retries, DLQ storage + replay, and reqwest/rustls HTTP dispatch.

use crate::{
    circuit::{CircuitBreaker, CircuitBreakerConfig, CircuitState},
    error::{HookError, Result},
    format::format_hook_payload,
    secret::{GAMJA_SIGNATURE_HEADER, HookSecret, sign_hmac_sha256},
};
use contracts::events::{
    CloudEvent, HookConfig, HookDeliveryRecord, HookDeliveryStatus, HookDlqEntry, HookEventFilter,
    HookUpsertRequest,
};
use reqwest::Client;
use std::{
    collections::{BTreeMap, VecDeque},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;

/// Default hard cap for the in-memory deduplication cache.
pub const DEFAULT_MAX_DEDUP_ENTRIES: usize = 10_000;

/// Maximum number of webhook deliveries executed concurrently during event fanout.
const MAX_CONCURRENT_FANOUT: usize = 16;

/// Configuration for [`HookEngine`].
#[derive(Clone, Debug)]
pub struct HookDispatcherConfig {
    pub max_retries: u32,
    pub base_backoff_ms: u64,
    pub max_backoff_ms: u64,
    pub request_timeout: Duration,
    pub circuit_breaker: CircuitBreakerConfig,
    pub max_dlq_entries: usize,
    pub max_delivery_history: usize,
    pub max_dedup_entries: usize,
}

impl Default for HookDispatcherConfig {
    fn default() -> Self {
        Self {
            max_retries: 3,
            base_backoff_ms: 50,
            max_backoff_ms: 2_000,
            request_timeout: Duration::from_secs(5),
            circuit_breaker: CircuitBreakerConfig::default(),
            max_dlq_entries: 1024,
            max_delivery_history: 2048,
            max_dedup_entries: DEFAULT_MAX_DEDUP_ENTRIES,
        }
    }
}

#[derive(Clone, Debug)]
struct RegisteredHook {
    config: HookConfig,
    secret: Option<HookSecret>,
    circuit: CircuitBreaker,
}

/// Per-hook outcome from dispatching a [`CloudEvent`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookDispatchReport {
    pub hook_id: String,
    pub suppressed_dedup: bool,
    pub skipped_filter: bool,
    pub skipped_circuit_open: bool,
    pub record: Option<HookDeliveryRecord>,
    pub dlq_entry: Option<HookDlqEntry>,
}

type DedupKey = (String, String, String);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DedupEntry {
    seen_ms: u64,
    expires_at_ms: u64,
}

#[derive(Default)]
struct EngineState {
    hooks: BTreeMap<String, RegisteredHook>,
    dedup_seen_ms: BTreeMap<DedupKey, DedupEntry>,
    dlq: VecDeque<HookDlqEntry>,
    deliveries: VecDeque<HookDeliveryRecord>,
}

impl EngineState {
    fn prune_dedup_entries(&mut self, now_ms: u64) {
        self.dedup_seen_ms
            .retain(|_, entry| entry.expires_at_ms > now_ms);
    }

    fn record_dedup_entry(&mut self, key: DedupKey, entry: DedupEntry, max_entries: usize) {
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
}

/// Thread-safe Hook & Alert Engine supporting presets, HMAC signing, dedup, circuit breaking, and DLQ.
#[derive(Clone)]
pub struct HookEngine {
    config: HookDispatcherConfig,
    http: Client,
    state: Arc<Mutex<EngineState>>,
    seq: Arc<AtomicU64>,
}

/// Canonical alias for [`HookEngine`].
pub type HookDispatcher = HookEngine;

impl HookEngine {
    pub fn new(config: HookDispatcherConfig) -> Result<Self> {
        let http = Client::builder()
            .use_rustls_tls()
            .timeout(config.request_timeout)
            .build()
            .map_err(|e| HookError::Http(format!("failed to build HTTP client: {e}")))?;
        Ok(Self {
            config,
            http,
            state: Arc::new(Mutex::new(EngineState::default())),
            seq: Arc::new(AtomicU64::new(1)),
        })
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, EngineState>> {
        self.state
            .lock()
            .map_err(|_| HookError::Internal("hook engine lock poisoned".into()))
    }

    /// Register or replace a hook target configuration (preserving circuit breaker if unchanged).
    pub fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        req.validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        let masked = req.to_masked_config();
        let secret = req.secret.as_deref().map(HookSecret::new);
        let mut state = self.lock_state()?;
        let circuit = state
            .hooks
            .get(&req.id)
            .map(|existing| existing.circuit.clone())
            .unwrap_or_else(|| CircuitBreaker::new(self.config.circuit_breaker));
        state.hooks.insert(
            req.id.clone(),
            RegisteredHook {
                config: masked.clone(),
                secret,
                circuit,
            },
        );
        Ok(masked)
    }

    pub fn remove_hook(&self, hook_id: &str) -> Result<bool> {
        let mut state = self.lock_state()?;
        Ok(state.hooks.remove(hook_id).is_some())
    }

    pub fn get_hook(&self, hook_id: &str) -> Option<HookConfig> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.hooks.get(hook_id).map(|h| h.config.clone()))
    }

    pub fn list_hooks(&self) -> Vec<HookConfig> {
        self.state
            .lock()
            .map(|s| s.hooks.values().map(|h| h.config.clone()).collect())
            .unwrap_or_default()
    }

    pub fn circuit_state(&self, hook_id: &str) -> Option<CircuitState> {
        self.state
            .lock()
            .ok()
            .and_then(|s| s.hooks.get(hook_id).map(|h| h.circuit.state()))
    }

    pub fn list_dlq(&self) -> Vec<HookDlqEntry> {
        self.state
            .lock()
            .map(|s| s.dlq.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn list_deliveries(&self) -> Vec<HookDeliveryRecord> {
        self.state
            .lock()
            .map(|s| s.deliveries.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn dedup_cache_len(&self) -> usize {
        self.state
            .lock()
            .map(|s| s.dedup_seen_ms.len())
            .unwrap_or(0)
    }

    /// Evaluate whether `event` matches `filter` (`min_severity`, `event_types`, `subjects`).
    pub fn matches_filter(filter: &HookEventFilter, event: &CloudEvent) -> bool {
        if event.severity < filter.min_severity {
            return false;
        }
        if !filter.event_types.is_empty()
            && !filter
                .event_types
                .iter()
                .any(|pat| wildcard_match(pat, &event.event_type))
        {
            return false;
        }
        if !filter.subjects.is_empty()
            && !filter
                .subjects
                .iter()
                .any(|pat| wildcard_match(pat, &event.subject))
        {
            return false;
        }
        true
    }

    /// Dispatch `event` to all matching enabled hooks using current wall-clock time.
    pub async fn dispatch_event(&self, event: &CloudEvent) -> Result<Vec<HookDispatchReport>> {
        self.dispatch_event_at(event, now_unix_ms()).await
    }

    /// Dispatch `event` to all matching enabled hooks using caller-supplied `now_ms`.
    pub async fn dispatch_event_at(
        &self,
        event: &CloudEvent,
        now_ms: u64,
    ) -> Result<Vec<HookDispatchReport>> {
        event
            .validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        let enabled_hooks: Vec<HookConfig> = self
            .list_hooks()
            .into_iter()
            .filter(|hook| hook.enabled)
            .collect();
        if enabled_hooks.is_empty() {
            return Ok(Vec::new());
        }

        let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_FANOUT));
        let mut join_set = tokio::task::JoinSet::new();
        let total = enabled_hooks.len();
        let shared_event = Arc::new(event.clone());

        for (idx, hook) in enabled_hooks.into_iter().enumerate() {
            let engine = self.clone();
            let event = Arc::clone(&shared_event);
            let permit_sem = Arc::clone(&sem);
            join_set.spawn(async move {
                let _permit = permit_sem
                    .acquire_owned()
                    .await
                    .map_err(|e| HookError::Internal(format!("fanout semaphore closed: {e}")))?;
                let report = engine
                    .dispatch_to_hook(&hook.id, &event, now_ms, true)
                    .await?;
                Ok::<(usize, HookDispatchReport), HookError>((idx, report))
            });
        }

        let mut ordered: Vec<Option<HookDispatchReport>> = vec![None; total];
        while let Some(res) = join_set.join_next().await {
            let (idx, report) =
                res.map_err(|e| HookError::Internal(format!("hook fanout task failed: {e}")))??;
            ordered[idx] = Some(report);
        }

        Ok(ordered.into_iter().flatten().collect())
    }

    /// Deliver a test or targeted event to a specific hook, bypassing filter & dedup checks.
    pub async fn send_test_event(
        &self,
        hook_id: &str,
        event: &CloudEvent,
    ) -> Result<HookDispatchReport> {
        event
            .validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        self.dispatch_to_hook(hook_id, event, now_unix_ms(), false)
            .await
    }

    /// Replay a single DLQ entry by `entry_id`; removes it from the DLQ when delivered.
    pub async fn replay_dlq(&self, entry_id: &str) -> Result<HookDeliveryRecord> {
        self.replay_dlq_at(entry_id, now_unix_ms()).await
    }

    /// Replay a single DLQ entry by `entry_id` at caller-supplied `now_ms`.
    pub async fn replay_dlq_at(&self, entry_id: &str, now_ms: u64) -> Result<HookDeliveryRecord> {
        let entry = {
            let state = self.lock_state()?;
            state
                .dlq
                .iter()
                .find(|e| e.entry_id == entry_id)
                .cloned()
                .ok_or_else(|| HookError::NotFound(format!("DLQ entry {entry_id} not found")))?
        };
        let report = self
            .dispatch_to_hook(&entry.hook_id, &entry.event, now_ms, false)
            .await?;
        if report.skipped_circuit_open {
            return Err(HookError::CircuitOpen(format!(
                "hook {} circuit breaker is open during DLQ replay",
                entry.hook_id
            )));
        }
        let record = report
            .record
            .ok_or_else(|| HookError::Internal("missing delivery record on DLQ replay".into()))?;
        if record.status == HookDeliveryStatus::Delivered {
            let mut state = self.lock_state()?;
            state.dlq.retain(|e| e.entry_id != entry_id);
        }
        Ok(record)
    }

    async fn dispatch_to_hook(
        &self,
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        apply_filter_and_dedup: bool,
    ) -> Result<HookDispatchReport> {
        let (config, secret) = {
            let mut state = self.lock_state()?;
            if apply_filter_and_dedup && !state.dedup_seen_ms.is_empty() {
                state.prune_dedup_entries(now_ms);
            }
            let hook = state
                .hooks
                .get(hook_id)
                .ok_or_else(|| HookError::NotFound(format!("hook {hook_id} not found")))?;
            if apply_filter_and_dedup && !Self::matches_filter(&hook.config.filter, event) {
                return Ok(HookDispatchReport {
                    hook_id: hook_id.to_owned(),
                    suppressed_dedup: false,
                    skipped_filter: true,
                    skipped_circuit_open: false,
                    record: None,
                    dlq_entry: None,
                });
            }
            let dedup_window_secs = hook.config.dedup_window_secs;
            if apply_filter_and_dedup && dedup_window_secs > 0 {
                let key = (
                    hook_id.to_owned(),
                    event.event_type.clone(),
                    event.subject.clone(),
                );
                let window_ms = dedup_window_secs.saturating_mul(1000);
                if let Some(&entry) = state.dedup_seen_ms.get(&key)
                    && entry.expires_at_ms > now_ms
                    && now_ms.saturating_sub(entry.seen_ms) < window_ms
                {
                    return Ok(HookDispatchReport {
                        hook_id: hook_id.to_owned(),
                        suppressed_dedup: true,
                        skipped_filter: false,
                        skipped_circuit_open: false,
                        record: None,
                        dlq_entry: None,
                    });
                }
                state.record_dedup_entry(
                    key,
                    DedupEntry {
                        seen_ms: now_ms,
                        expires_at_ms: now_ms.saturating_add(window_ms),
                    },
                    self.config.max_dedup_entries,
                );
            }
            let hook_mut = state
                .hooks
                .get_mut(hook_id)
                .ok_or_else(|| HookError::NotFound(format!("hook {hook_id} not found")))?;
            if !hook_mut.circuit.allow_request(now_ms) {
                return Ok(HookDispatchReport {
                    hook_id: hook_id.to_owned(),
                    suppressed_dedup: false,
                    skipped_filter: false,
                    skipped_circuit_open: true,
                    record: None,
                    dlq_entry: None,
                });
            }
            (hook_mut.config.clone(), hook_mut.secret.clone())
        };

        let payload_value = format_hook_payload(config.preset, event)?;
        let payload_bytes = serde_json::to_vec(&payload_value).map_err(|e| {
            HookError::InvalidArgument(format!("failed to serialize hook payload: {e}"))
        })?;
        let signature = secret
            .as_ref()
            .filter(|s| !s.is_empty())
            .map(|s| sign_hmac_sha256(s.as_bytes(), &payload_bytes));

        let total_attempts = self.config.max_retries.saturating_add(1);
        let mut last_http_status = None;
        let mut last_error = String::new();
        let mut delivered = false;
        let mut attempts_run = 0u32;

        for attempt in 1..=total_attempts {
            attempts_run = attempt;
            let mut req = self
                .http
                .post(&config.url)
                .header("Content-Type", "application/json")
                .header("X-Gamja-Event-Id", &event.id)
                .header("X-Gamja-Event-Type", &event.event_type)
                .body(payload_bytes.clone());
            if let Some(sig) = &signature {
                req = req.header(GAMJA_SIGNATURE_HEADER, sig);
            }

            match req.send().await {
                Ok(resp) => {
                    let code = resp.status().as_u16();
                    last_http_status = Some(code);
                    if resp.status().is_success() {
                        delivered = true;
                        break;
                    }
                    last_error = format!("HTTP {code}");
                }
                Err(err) => {
                    last_http_status = None;
                    last_error = format!("transport error: {err}");
                }
            }

            if attempt < total_attempts {
                let shift = (attempt - 1).min(16);
                let backoff = self
                    .config
                    .base_backoff_ms
                    .saturating_mul(1u64 << shift)
                    .min(self.config.max_backoff_ms);
                if backoff > 0 {
                    tokio::time::sleep(Duration::from_millis(backoff)).await;
                }
            }
        }

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let delivery_id = format!("del-{seq}");
        let mut state = self.lock_state()?;
        if let Some(hook) = state.hooks.get_mut(hook_id) {
            if delivered {
                hook.circuit.record_success();
            } else {
                hook.circuit.record_failure(now_ms);
            }
        }

        let record = HookDeliveryRecord {
            delivery_id,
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
        if state.deliveries.len() >= self.config.max_delivery_history {
            state.deliveries.pop_front();
        }
        state.deliveries.push_back(record.clone());

        let dlq_entry = if delivered {
            None
        } else {
            let entry = HookDlqEntry {
                entry_id: format!("dlq-{seq}"),
                hook_id: hook_id.to_owned(),
                event: event.clone(),
                attempts: attempts_run,
                last_error,
                last_http_status,
                failed_at_ms: now_ms,
            };
            if state.dlq.len() >= self.config.max_dlq_entries {
                state.dlq.pop_front();
            }
            state.dlq.push_back(entry.clone());
            Some(entry)
        };

        Ok(HookDispatchReport {
            hook_id: hook_id.to_owned(),
            suppressed_dedup: false,
            skipped_filter: false,
            skipped_circuit_open: false,
            record: Some(record),
            dlq_entry,
        })
    }
}

/// Glob wildcard matching (`*` matches zero or more characters) with zero heap allocations.
pub fn wildcard_match(pattern: &str, value: &str) -> bool {
    let p = pattern.as_bytes();
    let v = value.as_bytes();
    let (mut pi, mut vi) = (0usize, 0usize);
    let (mut star_pi, mut star_vi) = (None, 0usize);

    while vi < v.len() {
        if pi < p.len() && p[pi] == v[vi] {
            pi += 1;
            vi += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            star_vi = vi;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_vi += 1;
            vi = star_vi;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::wildcard_match;

    #[test]
    fn wildcard_match_ascii_and_stars() {
        assert!(wildcard_match("", ""));
        assert!(wildcard_match("*", ""));
        assert!(wildcard_match("***", ""));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match("io.gamja.node.*", "io.gamja.node.degraded"));
        assert!(wildcard_match("*.degraded", "io.gamja.node.degraded"));
        assert!(wildcard_match("*node*", "io.gamja.node.degraded"));
        assert!(wildcard_match("a**b*c", "axxxbyyyc"));
        assert!(wildcard_match("a*b*c", "abc"));

        assert!(!wildcard_match("", "a"));
        assert!(!wildcard_match("io.gamja.node.*", "io.gamja.pool.degraded"));
        assert!(!wildcard_match("*.degraded", "io.gamja.node.healthy"));
        assert!(!wildcard_match("a**b*c", "axxxbyyy"));
        assert!(!wildcard_match("exact", "exact-extra"));
    }

    #[test]
    fn wildcard_match_multibyte_utf8_korean_and_emoji() {
        assert!(wildcard_match("노드-*", "노드-서울-01"));
        assert!(wildcard_match("*-장애-*", "클러스터-장애-발생"));
        assert!(wildcard_match("*한글*", "prefix-한글-suffix"));
        assert!(wildcard_match("alert-🚨-*", "alert-🚨-critical"));
        assert!(wildcard_match("*-🚀", "deploy-🚀"));
        assert!(wildcard_match("노드-*-🚀-*", "노드-42-🚀-완료"));
        assert!(wildcard_match("é*é", "éé"));

        assert!(!wildcard_match("노드-*", "풀-서울-01"));
        assert!(!wildcard_match("*-🚀", "deploy-🛸"));
        assert!(!wildcard_match("한글", "한굴"));
        assert!(!wildcard_match("🚨*", "🚧-warn"));
    }
}
