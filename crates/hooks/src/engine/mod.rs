#![forbid(unsafe_code)]
//! Native Hook & Alert Engine: stateless delivery worker providing filtering, dedup suppression,
//! circuit breaking, exponential backoff retries, and `transport::http_client` HTTP/TLS dispatch.
//! Persistent DLQ authority lives exclusively in `gamja-controller`'s Raft-replicated `HOOK_DLQ`.

mod config;
mod delivery;
mod filter;
mod state;
#[cfg(test)]
mod tests;

pub use config::{DEFAULT_MAX_DEDUP_ENTRIES, HookDispatchReport, HookDispatcherConfig};
pub use filter::wildcard_match;

use crate::{
    circuit::{CircuitBreaker, CircuitState},
    error::{HookError, Result},
};
use contracts::{
    REDACTED, SecretString,
    events::{CloudEvent, HookConfig, HookDlqEntry, HookEventFilter, HookUpsertRequest},
};
use model::time::now_ms;
use state::{EngineState, RegisteredHook};
#[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for HookEngine state.
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};
use tokio::sync::Semaphore;
use transport::http_client::{
    HostResolver, HttpClient, HttpClientConfig, SsrfSafeResolver, TlsMode,
};

static NEXT_ENGINE_INSTANCE: AtomicU64 = AtomicU64::new(1);

/// Stateless Hook & Alert delivery worker supporting presets, HMAC signing, dedup, and circuit breaking.
///
/// Failed deliveries are returned as [`HookDispatchReport::dlq_entry`] so the owning control plane
/// (Raft `HOOK_DLQ`) acts as the sole persistent DLQ authority.
#[derive(Clone)]
pub struct HookEngine {
    pub(super) config: HookDispatcherConfig,
    pub(super) http: HttpClient,
    #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for HookEngine state.
    state: Arc<Mutex<EngineState>>,
    pub(super) seq: Arc<AtomicU64>,
    pub(super) instance_tag: u64,
}

/// Canonical alias for [`HookEngine`].
pub type HookDispatcher = HookEngine;

impl HookEngine {
    pub fn new(config: HookDispatcherConfig) -> Result<Self> {
        let resolver = Arc::new(SsrfSafeResolver::new(config.allow_loopback));
        Self::build(config, resolver)
    }

    /// Construct a [`HookEngine`] wrapping `inner_resolver` inside [`SsrfSafeResolver`]
    /// so every resolved IP is still validated and pinned against SSRF ranges.
    pub fn with_host_resolver(
        config: HookDispatcherConfig,
        inner_resolver: Arc<dyn HostResolver>,
    ) -> Result<Self> {
        let resolver = Arc::new(SsrfSafeResolver::with_inner(
            config.allow_loopback,
            inner_resolver,
        ));
        Self::build(config, resolver)
    }

    fn build(config: HookDispatcherConfig, resolver: Arc<SsrfSafeResolver>) -> Result<Self> {
        let http = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: !config.allow_loopback,
            request_timeout: config.request_timeout,
            max_response_bytes: 1024 * 1024,
            resolver: Some(resolver),
            ..HttpClientConfig::default()
        })
        .map_err(|e| HookError::Http(format!("failed to build HTTP client: {e}")))?;
        let instance_id = NEXT_ENGINE_INSTANCE.fetch_add(1, Ordering::Relaxed);
        let instance_tag = ((now_ms() & 0xffff_ffff) << 16) | (instance_id & 0xffff);
        Ok(Self {
            config,
            http,
            #[allow(clippy::disallowed_types)] // Deliberate fail-closed panic fence for HookEngine state.
            state: Arc::new(Mutex::new(EngineState::default())),
            seq: Arc::new(AtomicU64::new(1)),
            instance_tag,
        })
    }

    /// Monotonically advance the internal delivery/DLQ sequence floor (e.g., from persisted Raft metadata).
    pub fn seed_seq(&self, min_next_seq: u64) {
        self.seq.fetch_max(min_next_seq.max(1), Ordering::AcqRel);
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, EngineState>> {
        self.state
            .lock()
            .map_err(|_| HookError::Internal("hook engine lock poisoned".into()))
    }

    /// Register or replace a hook target configuration (preserving circuit breaker and existing HMAC secret when omitted/redacted/empty).
    pub fn upsert_hook(&self, req: &HookUpsertRequest) -> Result<HookConfig> {
        let mut state = self.lock_state()?;
        let existing = state.hooks.get(&req.id);
        let mut normalized = req.clone();
        if let Some(prev) = existing
            && is_preserved_secret_input(req.secret.as_ref(), prev.config.secret_masked.as_deref())
        {
            normalized.secret = prev.secret.clone();
        }
        normalized
            .validate_with_loopback(self.config.allow_loopback)
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        let masked = normalized.to_masked_config();
        let secret = normalized.secret;
        let circuit = existing
            .map(|h| h.circuit.clone())
            .unwrap_or_else(|| CircuitBreaker::new(self.config.circuit_breaker));
        state.hooks.insert(
            normalized.id.clone(),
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

    pub fn dedup_cache_len(&self) -> usize {
        self.state
            .lock()
            .map(|s| s.dedup_seen_ms.len())
            .unwrap_or(0)
    }

    /// Evaluate whether `event` matches `filter` (`min_severity`, `event_types`, `subjects`, `tenant_scope`).
    pub fn matches_filter(filter: &HookEventFilter, event: &CloudEvent) -> bool {
        filter::matches_event_filter(filter, event)
    }

    /// Evaluate whether `event` matches `hook`'s canonical tenant scope binding and event filter.
    pub fn matches_hook(hook: &HookConfig, event: &CloudEvent) -> bool {
        filter::matches_hook_filter(&hook.id, &hook.filter, event)
    }

    /// Dispatch `event` to all matching enabled hooks using current wall-clock time.
    pub async fn dispatch_event(&self, event: &CloudEvent) -> Result<Vec<HookDispatchReport>> {
        self.dispatch_event_at(event, now_ms()).await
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

        const MAX_CONCURRENT_FANOUT: usize = 16;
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
        self.dispatch_to_hook(hook_id, event, now_ms(), false).await
    }

    /// Replay a persisted [`HookDlqEntry`] supplied by the external DLQ authority using current time.
    pub async fn replay_dlq_entry(&self, entry: &HookDlqEntry) -> Result<HookDispatchReport> {
        self.replay_dlq_entry_at(entry, now_ms()).await
    }

    /// Replay a persisted [`HookDlqEntry`] at caller-supplied `now_ms`.
    ///
    /// On repeated failure, preserves `entry.entry_id` and accumulates `entry.attempts` on
    /// `report.dlq_entry` so the caller can atomically update Raft `HOOK_DLQ`.
    pub async fn replay_dlq_entry_at(
        &self,
        entry: &HookDlqEntry,
        now_ms: u64,
    ) -> Result<HookDispatchReport> {
        entry
            .event
            .validate()
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        let mut report = self
            .dispatch_to_hook(&entry.hook_id, &entry.event, now_ms, false)
            .await?;
        if report.skipped_circuit_open {
            return Err(HookError::CircuitOpen(format!(
                "hook {} circuit breaker is open during DLQ replay",
                entry.hook_id
            )));
        }
        if let Some(ref mut next_dlq) = report.dlq_entry {
            next_dlq.entry_id = entry.entry_id.clone();
            next_dlq.attempts = entry.attempts.saturating_add(next_dlq.attempts);
        }
        Ok(report)
    }
}

fn is_preserved_secret_input(
    incoming: Option<&SecretString>,
    existing_masked: Option<&str>,
) -> bool {
    let Some(secret) = incoming else {
        return true;
    };
    let raw = secret.expose_secret();
    raw.is_empty() || raw == REDACTED || existing_masked.is_some_and(|masked| masked == raw)
}
