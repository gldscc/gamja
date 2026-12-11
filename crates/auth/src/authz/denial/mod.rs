//! Rate-limited `io.gamja.authz.denied` `CloudEvent` emission and bounded persistent
//! `_gamja.auth.denials` access-denial store/writer.

pub mod codec;
pub mod store;
pub mod writer;

pub use codec::{
    EncodedTrace, MAX_DENIAL_TRACE_BYTES, compress_trace_raw, decode_trace, encode_trace,
    encode_trace_with_cap,
};
pub use store::{
    ACCESS_DENIAL_TTL_SECS, AccessDenialPage, AccessDenialRecord, AccessDenialStore,
    DEFAULT_DENIAL_PAGE_LIMIT, DenialStoragePort, ListDenialsQuery, MAX_DENIAL_PAGE_LIMIT,
};
pub use writer::{
    DENIAL_PRINCIPAL_RATE_LIMIT_PER_SEC, DENIAL_QUEUE_CAPACITY, DenialWriter, DenialWriterMetrics,
    DenialWriterMetricsSnapshot, EnqueueOutcome,
};

use super::types::AuthzRequest;
use contracts::{
    authz::{DenyKind, DenyReason, EvalTrace, Principal},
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

/// Infallible non-blocking sink receiving structured [`AccessDenialRecord`] entries from `Authorizer`.
pub trait DenialRecordSink: Send + Sync {
    fn record(&self, principal_arn: &str, build: &mut dyn FnMut() -> AccessDenialRecord);
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct DenialRateKey {
    principal_arn: String,
    action: String,
    reason: DenyKind,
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
    reason: DenyKind,
}

/// Rate-limited emitter for `io.gamja.authz.denied` audit CloudEvents and optional persistent
/// structured denial records (via [`DenialRecordSink`]).
pub struct DenialEmitter {
    limiter: ShardedTtlClockCache<DenialRateKey, ()>,
    sink: Option<DenialEventSink>,
    record_sink: Option<Arc<dyn DenialRecordSink>>,
    clock: Arc<dyn Clock>,
    seq: AtomicU64,
}

impl DenialEmitter {
    pub fn new(ttl: Duration, sink: Option<DenialEventSink>) -> Self {
        Self::with_clock(ttl, sink, Arc::new(SystemClock))
    }

    pub fn with_clock(ttl: Duration, sink: Option<DenialEventSink>, clock: Arc<dyn Clock>) -> Self {
        Self {
            limiter: ShardedTtlClockCache::new(DENIAL_CACHE_CAPACITY, ttl),
            sink,
            record_sink: None,
            clock,
            seq: AtomicU64::new(1),
        }
    }

    /// Attach a non-blocking structured [`DenialRecordSink`] (e.g., [`DenialWriter`]).
    pub fn with_record_sink(mut self, record_sink: Arc<dyn DenialRecordSink>) -> Self {
        self.record_sink = Some(record_sink);
        self
    }

    pub fn record_sink(&self) -> Option<&Arc<dyn DenialRecordSink>> {
        self.record_sink.as_ref()
    }

    /// Emit a rate-limited, trace-redacted `io.gamja.authz.denied` CloudEvent to the event sink.
    pub fn emit(&self, principal: &Principal, action: &str, resource: &str, reason: &DenyReason) {
        let Some(ref sink) = self.sink else {
            return;
        };
        let key = DenialRateKey {
            principal_arn: principal.arn().to_owned(),
            action: action.to_owned(),
            reason: reason.kind,
        };
        if !self.limiter.insert_if_absent(key, ()) {
            return;
        }
        let now_ms = self.clock.now_ms();
        let seq = self.seq.fetch_add(1, Ordering::AcqRel);
        let severity = match reason.kind {
            DenyKind::Quarantine | DenyKind::Staleness => EventSeverity::Critical,
            _ => EventSeverity::Warning,
        };
        let data = AuthzDeniedData {
            principal_arn: principal.arn(),
            namespace: principal.namespace(),
            role_name: principal.role_name(),
            auth_method: principal.auth_method().as_str(),
            action,
            resource,
            reason: reason.kind,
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

    /// Single authorization-deny telemetry hook invoked by `Authorizer::authorize_with_freshness`.
    ///
    /// Emits the redacted CloudEvent (if configured) and, when a [`DenialRecordSink`] is attached,
    /// defers trace construction and [`AccessDenialRecord`] assembly until after sink admission so
    /// rejected denials perform no trace or record allocation and admitted traces move directly
    /// into the sink without cloning. Never blocks or fails.
    pub fn record_denial(
        &self,
        principal: &Principal,
        req: &AuthzRequest<'_>,
        deny_reason: DenyKind,
        at_ms: u64,
        mut build_trace: impl FnMut() -> EvalTrace,
    ) {
        self.emit(
            principal,
            req.action,
            req.resource,
            &DenyReason::new(deny_reason),
        );
        if let Some(ref record_sink) = self.record_sink {
            record_sink.record(principal.arn(), &mut || {
                let trace = build_trace();
                AccessDenialRecord::from_deny(principal, req, deny_reason, trace, at_ms)
            });
        }
    }

    #[cfg(test)]
    pub(crate) fn limiter_len(&self) -> usize {
        self.limiter.len()
    }

    #[cfg(test)]
    pub(crate) fn clear_limiter(&self) {
        self.limiter.clear();
    }
}

/// Bundled access-denial store and bounded async writer owned by [`crate::Authority`].
pub(crate) struct AuthorityDenials {
    pub(crate) store: Arc<AccessDenialStore>,
    pub(crate) writer: Arc<DenialWriter>,
}

impl AuthorityDenials {
    /// Assemble the default authority access-denial store, bounded async writer, and emitter.
    pub(crate) fn assemble(
        tables: contracts::table::PlatformTableClient,
        event_sink: Option<DenialEventSink>,
        record_sink_override: Option<Arc<dyn DenialRecordSink>>,
    ) -> (Self, Arc<DenialEmitter>) {
        let store = Arc::new(AccessDenialStore::new(tables));
        let writer = Arc::new(DenialWriter::spawn(store.clone()));
        let record_sink: Arc<dyn DenialRecordSink> =
            record_sink_override.unwrap_or_else(|| writer.clone());
        let emitter = Arc::new(
            DenialEmitter::new(
                Duration::from_secs(super::types::DEFAULT_DENIAL_EVENT_TTL_SECS),
                event_sink,
            )
            .with_record_sink(record_sink),
        );
        (Self { store, writer }, emitter)
    }
}

impl crate::Authority {
    /// Return the persistent `_gamja.auth.denials` [`AccessDenialStore`].
    pub fn denial_store(&self) -> &Arc<AccessDenialStore> {
        &self.denials.store
    }

    /// Return the bounded async [`DenialWriter`].
    pub fn denial_writer(&self) -> &Arc<DenialWriter> {
        &self.denials.writer
    }

    /// Render Prometheus metrics for the access-denial writer (`authz_denials_dropped_total`, etc.).
    pub fn render_denial_metrics(&self) -> String {
        self.denials.writer.metrics().render_prometheus()
    }
}
