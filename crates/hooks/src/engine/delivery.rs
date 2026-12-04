//! Webhook payload formatting, HMAC signing, exponential-backoff HTTP delivery, and dispatch.

use super::{HookDispatchReport, HookEngine, filter::matches_event_filter, state::DeliveryOutcome};
use crate::{
    error::{HookError, Result},
    format::format_hook_payload,
    secret::{GAMJA_SIGNATURE_HEADER, HookSecret, sign_hmac_sha256},
};
use contracts::events::{CloudEvent, HookConfig};
use model::ExponentialBackoff;
use std::sync::atomic::Ordering;
use transport::http_client::{Bytes, HttpRequest};

enum HookGateOutcome {
    Deliver(HookConfig, Option<HookSecret>),
    SkippedFilter,
    SuppressedDedup,
    SkippedCircuitOpen,
}

impl HookEngine {
    pub(super) async fn dispatch_to_hook(
        &self,
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        apply_filter_and_dedup: bool,
    ) -> Result<HookDispatchReport> {
        let (config, secret) =
            match self.gate_hook_delivery(hook_id, event, now_ms, apply_filter_and_dedup)? {
                HookGateOutcome::Deliver(config, secret) => (config, secret),
                HookGateOutcome::SkippedFilter => {
                    return Ok(HookDispatchReport::skipped_filter(hook_id));
                }
                HookGateOutcome::SuppressedDedup => {
                    return Ok(HookDispatchReport::suppressed_dedup(hook_id));
                }
                HookGateOutcome::SkippedCircuitOpen => {
                    return Ok(HookDispatchReport::skipped_circuit_open(hook_id));
                }
            };

        let payload_bytes = serialize_payload(&config, event)?;
        let signature = sign_payload(secret.as_ref(), &payload_bytes);
        contracts::events::validate_hook_url_with_loopback(&config.url, self.config.allow_loopback)
            .map_err(|e| HookError::InvalidArgument(e.to_string()))?;
        let outcome = self
            .send_with_retries(&config.url, event, &payload_bytes, signature.as_deref())
            .await;

        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let mut state = self.lock_state()?;
        Ok(state.record_delivery_outcome(&self.config, hook_id, event, seq, now_ms, outcome))
    }

    fn gate_hook_delivery(
        &self,
        hook_id: &str,
        event: &CloudEvent,
        now_ms: u64,
        apply_filter_and_dedup: bool,
    ) -> Result<HookGateOutcome> {
        let mut state = self.lock_state()?;
        if apply_filter_and_dedup && !state.dedup_seen_ms.is_empty() {
            state.prune_dedup_entries(now_ms);
        }
        let hook = state
            .hooks
            .get(hook_id)
            .ok_or_else(|| HookError::NotFound(format!("hook {hook_id} not found")))?;
        if apply_filter_and_dedup && !matches_event_filter(&hook.config.filter, event) {
            return Ok(HookGateOutcome::SkippedFilter);
        }
        let dedup_window_secs = hook.config.dedup_window_secs;
        if apply_filter_and_dedup
            && state.check_and_record_dedup(
                hook_id,
                event,
                dedup_window_secs,
                now_ms,
                self.config.max_dedup_entries,
            )
        {
            return Ok(HookGateOutcome::SuppressedDedup);
        }
        let hook_mut = state
            .hooks
            .get_mut(hook_id)
            .ok_or_else(|| HookError::NotFound(format!("hook {hook_id} not found")))?;
        if !hook_mut.circuit.allow_request(now_ms) {
            return Ok(HookGateOutcome::SkippedCircuitOpen);
        }
        Ok(HookGateOutcome::Deliver(
            hook_mut.config.clone(),
            hook_mut.secret.clone(),
        ))
    }

    async fn send_with_retries(
        &self,
        url: &str,
        event: &CloudEvent,
        payload_bytes: &[u8],
        signature: Option<&str>,
    ) -> DeliveryOutcome {
        let total_attempts = self.config.max_retries.saturating_add(1);
        let mut backoff = ExponentialBackoff::from_millis(
            self.config.base_backoff_ms,
            self.config.max_backoff_ms,
        );
        let mut last_http_status = None;
        let mut last_error = String::new();
        let mut delivered = false;
        let mut attempts_run = 0u32;

        for attempt in 1..=total_attempts {
            attempts_run = attempt;
            let req = HttpRequest::post(url)
                .header("Content-Type", "application/json")
                .and_then(|r| r.header("X-Gamja-Event-Id", &event.id))
                .and_then(|r| r.header("X-Gamja-Event-Type", &event.event_type))
                .and_then(|r| match signature {
                    Some(sig) => r.header(GAMJA_SIGNATURE_HEADER, sig),
                    None => Ok(r),
                })
                .map(|r| r.body(Bytes::copy_from_slice(payload_bytes)));

            match req {
                Ok(req) => match self.http.send(req).await {
                    Ok(resp) => {
                        let code = resp.status.as_u16();
                        last_http_status = Some(code);
                        if resp.status.is_success() {
                            delivered = true;
                            break;
                        }
                        last_error = format!("HTTP {code}");
                    }
                    Err(err) => {
                        last_http_status = None;
                        last_error = format!("transport error: {err}");
                    }
                },
                Err(err) => {
                    last_http_status = None;
                    last_error = format!("transport error: {err}");
                }
            }

            if attempt < total_attempts {
                let delay = backoff.next_delay();
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
            }
        }

        DeliveryOutcome {
            delivered,
            attempts_run,
            last_http_status,
            last_error,
        }
    }
}

fn serialize_payload(config: &HookConfig, event: &CloudEvent) -> Result<Vec<u8>> {
    let payload_value = format_hook_payload(config.preset, event)?;
    serde_json::to_vec(&payload_value)
        .map_err(|e| HookError::InvalidArgument(format!("failed to serialize hook payload: {e}")))
}

fn sign_payload(secret: Option<&HookSecret>, payload_bytes: &[u8]) -> Option<String> {
    secret
        .filter(|s| !s.is_empty())
        .map(|s| sign_hmac_sha256(s.as_bytes(), payload_bytes))
}
