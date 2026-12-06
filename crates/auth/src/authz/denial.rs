//! Rate-limited `io.gamja.authz.denied` `CloudEvent` emission backed by `ShardedTtlClockCache`.

use contracts::{
    authz::{DenyReason, Principal},
    events::{CloudEvent, EventSeverity},
};
use model::{
    cache::ShardedTtlClockCache,
    time::{Clock, SystemClock},
};
use serde::Serialize;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

const DENIAL_EVENT_TYPE: &str = "io.gamja.authz.denied";
const DENIAL_EVENT_SOURCE: &str = "gamja-auth";
const DENIAL_CACHE_CAPACITY: usize = 4_096;

/// Callback sink receiving rate-limited `io.gamja.authz.denied` [`CloudEvent`]s.
pub type DenialEventSink = Arc<dyn Fn(CloudEvent) + Send + Sync>;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DenialRateKey {
    principal_arn: String,
    action: String,
    reason: DenyReason,
}

#[derive(Clone, Debug, Serialize)]
struct AuthzDeniedData<'a> {
    principal_arn: &'a str,
    namespace: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_name: Option<&'a str>,
    auth_method: &'static str,
    action: &'a str,
    resource: &'a str,
    reason: DenyReason,
}

/// Rate-limited emitter for `io.gamja.authz.denied` audit CloudEvents.
pub struct DenialEmitter {
    limiter: ShardedTtlClockCache<DenialRateKey, ()>,
    sink: Option<DenialEventSink>,
    clock: Arc<dyn Clock>,
    seq: AtomicU64,
    emitted: AtomicU64,
    suppressed: AtomicU64,
}

impl DenialEmitter {
    pub fn new(ttl: Duration, sink: Option<DenialEventSink>) -> Self {
        Self::with_clock(ttl, sink, Arc::new(SystemClock))
    }

    pub fn with_clock(ttl: Duration, sink: Option<DenialEventSink>, clock: Arc<dyn Clock>) -> Self {
        Self {
            limiter: ShardedTtlClockCache::new(DENIAL_CACHE_CAPACITY, ttl),
            sink,
            clock,
            seq: AtomicU64::new(1),
            emitted: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
        }
    }

    pub fn emitted_count(&self) -> u64 {
        self.emitted.load(Ordering::Acquire)
    }

    pub fn suppressed_count(&self) -> u64 {
        self.suppressed.load(Ordering::Acquire)
    }

    pub fn emit(&self, principal: &Principal, action: &str, resource: &str, reason: DenyReason) {
        let key = DenialRateKey {
            principal_arn: principal.arn().to_owned(),
            action: action.to_owned(),
            reason,
        };
        if self.limiter.get(&key).is_some() {
            self.suppressed.fetch_add(1, Ordering::AcqRel);
            return;
        }
        self.limiter.insert(key, ());
        self.emitted.fetch_add(1, Ordering::AcqRel);

        let Some(ref sink) = self.sink else {
            return;
        };
        let now_ms = self.clock.now_ms();
        let seq = self.seq.fetch_add(1, Ordering::AcqRel);
        let severity = match reason {
            DenyReason::Quarantine | DenyReason::Staleness => EventSeverity::Critical,
            _ => EventSeverity::Warning,
        };
        let data = AuthzDeniedData {
            principal_arn: principal.arn(),
            namespace: principal.namespace(),
            role_name: principal.role_name(),
            auth_method: principal.auth_method().as_str(),
            action,
            resource,
            reason,
        };
        let event_id = format!("authz-deny-{now_ms}-{seq}");
        if let Ok(event) = CloudEvent::from_typed(
            event_id,
            DENIAL_EVENT_SOURCE,
            DENIAL_EVENT_TYPE,
            now_ms,
            principal.arn(),
            severity,
            &data,
        ) {
            sink(event);
        }
    }
}
