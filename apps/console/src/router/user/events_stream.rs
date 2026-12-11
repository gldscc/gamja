#![forbid(unsafe_code)]
//! Namespace-scoped User Space CloudEvents SSE stream (`GET /console/api/user/events/stream`).
//!
//! Fans in per-node `LiveEventRing` slices over the existing `:7000` agent RPC channel, enforces
//! server-side `(account, namespace)` isolation and fail-closed `lambda:GetFunction` IAM checks
//! on every matched function via [`crate::shared::auth_gate::authorize_action`], supports
//! `Last-Event-ID` resume while retained in the rings, and emits a 1-second SSE heartbeat.

use super::UserHttpAuth;
use crate::{
    router::{
        UserRouterState,
        codec::{RouterBoxBody as BoxBody, apply_security_headers, parse_query, query_param},
    },
    shared::auth_gate::{authorize_action, ensure_security_fresh},
    user_ops::{ApiResult, UserApiError},
};
use auth::Authority;
use bytes::Bytes;
use contracts::{
    authz::{Arn, normalize_account_to_namespace, parse_arn},
    events::{LiveEventsPollRequest, LiveEventsPollResponse, TraceCloudEvent},
    iam_actions::lambda as lambda_actions,
};
use gateway_kit::security::SecuritySyncTracker;
use http::{HeaderValue, Response};
use hyper::body::Frame;
use model::{Error, Result};
use std::{
    collections::BTreeMap,
    convert::Infallible,
    future::Future,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::sync::{mpsc, watch};
use transport::LiveEventsClient;

pub(crate) const USER_EVENTS_STREAM_PATH: &str = "/console/api/user/events/stream";
const DEFAULT_REGION: &str = "us-east-1";
const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const POLL_BATCH_LIMIT: usize = 256;
const SUBSCRIBER_CHANNEL_CAP: usize = 128;
const MAX_USER_SSE_SUBSCRIBERS: usize = 128;
const MAX_QUERY_PARAM_BYTES: usize = 256;
const MAX_LAST_EVENT_ID_BYTES: usize = 128;

/// Dependency-inverted fan-in source polling per-node agent event rings.
pub(crate) trait UserEventsSource: Send + Sync + 'static {
    fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        per_node_after_seq: &BTreeMap<String, u64>,
    ) -> Result<Vec<(String, LiveEventsPollResponse)>>;
}

/// Production [`UserEventsSource`] backed by [`LiveEventsClient`] on the existing `:7000` channel.
pub(crate) struct AgentPoolEventsSource {
    client: LiveEventsClient,
}

impl AgentPoolEventsSource {
    pub(crate) fn new(client: LiveEventsClient) -> Self {
        Self { client }
    }
}

impl UserEventsSource for AgentPoolEventsSource {
    fn poll_all_nodes(
        &self,
        base_req: &LiveEventsPollRequest,
        per_node_after_seq: &BTreeMap<String, u64>,
    ) -> Result<Vec<(String, LiveEventsPollResponse)>> {
        self.client.poll_all_nodes(base_req, per_node_after_seq)
    }
}

/// Dependency-inverted fail-closed `lambda:GetFunction` evaluator reusing console IAM authz.
pub(crate) trait FunctionAuthzEvaluator: Send + Sync + 'static {
    fn authorize_get_function<'a>(
        &'a self,
        caller: &'a UserHttpAuth,
        function_arn: &'a str,
    ) -> Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>>;
}

/// Production [`FunctionAuthzEvaluator`] delegating to `authorize_action` and `ensure_security_fresh`.
struct AuthorityFunctionAuthz {
    authority: Arc<Authority>,
    security_sync: Arc<SecuritySyncTracker>,
}

impl FunctionAuthzEvaluator for AuthorityFunctionAuthz {
    fn authorize_get_function<'a>(
        &'a self,
        caller: &'a UserHttpAuth,
        function_arn: &'a str,
    ) -> Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>> {
        let authority = Arc::clone(&self.authority);
        let security_sync = Arc::clone(&self.security_sync);
        let caller = caller.clone();
        let resource = function_arn.to_owned();
        Box::pin(async move {
            ensure_security_fresh(&security_sync)?;
            authorize_action(&authority, &caller, lambda_actions::GET_FUNCTION, &resource).await
        })
    }
}

/// Runtime parameters for opening one user CloudEvents SSE stream.
#[derive(Clone, Debug)]
pub(crate) struct UserEventsStreamConfig {
    pub(crate) default_region: String,
    pub(crate) poll_interval: Duration,
    pub(crate) heartbeat_interval: Duration,
}

impl Default for UserEventsStreamConfig {
    fn default() -> Self {
        Self {
            default_region: DEFAULT_REGION.to_owned(),
            poll_interval: DEFAULT_POLL_INTERVAL,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct StreamScope {
    pub(crate) account: String,
    pub(crate) namespace: String,
    pub(crate) types_glob: Option<String>,
    pub(crate) function_name: Option<String>,
    pub(crate) last_event_id: Option<String>,
}

struct SubscriberGuard {
    active: Arc<AtomicUsize>,
}

impl SubscriberGuard {
    fn try_acquire(active: Arc<AtomicUsize>) -> Result<Self> {
        active
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                (cur < MAX_USER_SSE_SUBSCRIBERS).then_some(cur + 1)
            })
            .map_err(|_| {
                Error::ResourceExhausted(
                    format!("user SSE subscriber limit ({MAX_USER_SSE_SUBSCRIBERS}) reached")
                        .into(),
                )
            })?;
        Ok(Self { active })
    }
}

impl Drop for SubscriberGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::SeqCst);
    }
}

struct ReceiverFrameStream {
    rx: mpsc::Receiver<std::result::Result<Frame<Bytes>, Infallible>>,
    _guard: Option<SubscriberGuard>,
}

impl hyper::body::Body for ReceiverFrameStream {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(None) => {
                self._guard = None;
                Poll::Ready(None)
            }
            other => other,
        }
    }
}

/// Extract optional `Last-Event-ID` header value with strict length and control-char validation.
pub(super) fn parse_last_event_id(headers: &http::HeaderMap) -> Result<Option<String>> {
    let Some(raw) = headers.get("last-event-id") else {
        return Ok(None);
    };
    let text = raw
        .to_str()
        .map_err(|_| Error::InvalidArgument("invalid Last-Event-ID header".into()))?
        .trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > MAX_LAST_EVENT_ID_BYTES || text.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidArgument(
            "invalid Last-Event-ID header".into(),
        ));
    }
    Ok(Some(text.to_owned()))
}

fn parse_stream_query(query: &str) -> Result<(Option<String>, Option<String>)> {
    let params = parse_query(query);
    let types = validate_query_opt("types", query_param(&params, "types"))?;
    let function = validate_query_opt("function", query_param(&params, "function"))?;
    Ok((types, function))
}

fn validate_query_opt(name: &str, value: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = value.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if raw.len() > MAX_QUERY_PARAM_BYTES || raw.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidArgument(
            format!("invalid '{name}' query parameter").into(),
        ));
    }
    Ok(Some(raw.to_owned()))
}

async fn resolve_caller_scope(
    authority: &Authority,
    caller: &UserHttpAuth,
) -> ApiResult<(String, String)> {
    if let Some(principal) = &caller.authz_principal {
        let ns = normalize_account_to_namespace(principal.namespace()).to_owned();
        if ns.is_empty() {
            return Err(Error::Unauthorized.into());
        }
        return Ok((ns.clone(), ns));
    }
    let session = authority.user_session(&caller.cookie).await?;
    if let Some(role_arn) = session.role.as_deref() {
        let parsed = parse_arn(role_arn).map_err(|_| Error::Unauthorized)?;
        let ns = normalize_account_to_namespace(&parsed.namespace).to_owned();
        if ns.is_empty() {
            return Err(Error::Unauthorized.into());
        }
        return Ok((ns.clone(), ns));
    }
    if session.is_admin && session.principal == "admin" {
        return Ok(("root".to_owned(), "root".to_owned()));
    }
    Err(Error::Unauthorized.into())
}

impl UserRouterState {
    pub(super) async fn handle_user_events_stream(
        &self,
        auth: &UserHttpAuth,
        query: &str,
        last_event_id: Option<&str>,
        branch_hdr: Option<&str>,
        as_of_hdr: Option<u64>,
    ) -> ApiResult<Response<BoxBody>> {
        if as_of_hdr.is_some() {
            return Err(Error::InvalidArgument(
                "x-gamja-as-of is not supported on this endpoint".into(),
            )
            .into());
        }
        if branch_hdr.is_some() {
            return Err(Error::InvalidArgument(
                "x-gamja-branch is not supported on this endpoint".into(),
            )
            .into());
        }
        ensure_security_fresh(&self.cfg.security_sync)?;
        let (account, namespace) = resolve_caller_scope(&self.authority, auth).await?;
        let (types_glob, function_name) = parse_stream_query(query)?;
        let scope = StreamScope {
            account,
            namespace,
            types_glob,
            function_name,
            last_event_id: last_event_id.map(ToOwned::to_owned),
        };
        let client = self.user_ops.pool.live_events_client()?;
        let source: Arc<dyn UserEventsSource> = Arc::new(AgentPoolEventsSource::new(client));
        let authz: Arc<dyn FunctionAuthzEvaluator> = Arc::new(AuthorityFunctionAuthz {
            authority: Arc::clone(&self.authority),
            security_sync: Arc::clone(&self.cfg.security_sync),
        });
        open_user_events_sse(
            auth.clone(),
            scope,
            source,
            authz,
            self.stopping.clone(),
            Arc::clone(&self.active_sse_subscribers),
            UserEventsStreamConfig::default(),
        )
        .await
    }
}

/// Core testable SSE stream builder enforcing upfront authz, `Last-Event-ID` resume, 1s heartbeat,
/// server-side account+namespace filtering, and fail-closed per-event `lambda:GetFunction`.
pub(crate) async fn open_user_events_sse(
    caller: UserHttpAuth,
    scope: StreamScope,
    source: Arc<dyn UserEventsSource>,
    authz: Arc<dyn FunctionAuthzEvaluator>,
    stopping: watch::Receiver<bool>,
    active_subscribers: Arc<AtomicUsize>,
    cfg: UserEventsStreamConfig,
) -> ApiResult<Response<BoxBody>> {
    if let Some(fn_name) = scope.function_name.as_deref() {
        let fn_arn =
            Arn::function(&cfg.default_region, &scope.namespace, fn_name, None).to_gamja_arn();
        if !authz.authorize_get_function(&caller, &fn_arn).await? {
            return Err(UserApiError::Forbidden(
                "missing lambda:GetFunction permission for requested function",
            ));
        }
    }

    let guard = SubscriberGuard::try_acquire(active_subscribers)?;

    // Initial ring poll before returning 200 OK: either resume from Last-Event-ID or anchor at tail.
    let mut cursors = BTreeMap::<String, u64>::new();
    let (initial_events, resync_id) = initial_ring_sync(&source, &scope, &mut cursors).await?;

    let (tx, rx) = mpsc::channel(SUBSCRIBER_CHANNEL_CAP);
    tokio::spawn(run_stream_forwarder(StreamForwarder {
        caller,
        scope,
        source,
        authz,
        tx,
        stopping,
        cursors,
        initial_events,
        resync_id,
        cfg,
    }));

    let body = BoxBody::new(ReceiverFrameStream {
        rx,
        _guard: Some(guard),
    });
    Ok(sse_response(body))
}

async fn initial_ring_sync(
    source: &Arc<dyn UserEventsSource>,
    scope: &StreamScope,
    cursors: &mut BTreeMap<String, u64>,
) -> Result<(Vec<TraceCloudEvent>, Option<String>)> {
    let req = LiveEventsPollRequest {
        account: scope.account.clone(),
        namespace: scope.namespace.clone(),
        types_glob: scope.types_glob.clone(),
        function_name: scope.function_name.clone(),
        after_seq: 0,
        last_event_id: scope.last_event_id.clone(),
        limit: POLL_BATCH_LIMIT,
        tail_only: scope.last_event_id.is_none(),
    };
    let replies = poll_source_blocking(Arc::clone(source), req, BTreeMap::new()).await?;
    let mut resumed_any = false;
    let mut ordered = Vec::new();
    for (node_id, reply) in replies {
        cursors.insert(node_id.clone(), reply.next_seq);
        if reply.resumed_from_id {
            resumed_any = true;
            for item in reply.events {
                ordered.push((
                    item.event.time.clone(),
                    node_id.clone(),
                    item.seq,
                    item.event,
                ));
            }
        }
    }
    ordered.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
    let events = ordered.into_iter().map(|(_, _, _, ev)| ev).collect();
    let resync_id = match (&scope.last_event_id, resumed_any) {
        (Some(id), false) => Some(id.clone()),
        _ => None,
    };
    Ok((events, resync_id))
}

async fn poll_source_blocking(
    source: Arc<dyn UserEventsSource>,
    req: LiveEventsPollRequest,
    cursors: BTreeMap<String, u64>,
) -> Result<Vec<(String, LiveEventsPollResponse)>> {
    tokio::task::spawn_blocking(move || source.poll_all_nodes(&req, &cursors))
        .await
        .map_err(|_| Error::ResourceExhausted("live events fan-in task failed".into()))?
}

struct StreamForwarder {
    caller: UserHttpAuth,
    scope: StreamScope,
    source: Arc<dyn UserEventsSource>,
    authz: Arc<dyn FunctionAuthzEvaluator>,
    tx: mpsc::Sender<std::result::Result<Frame<Bytes>, Infallible>>,
    stopping: watch::Receiver<bool>,
    cursors: BTreeMap<String, u64>,
    initial_events: Vec<TraceCloudEvent>,
    resync_id: Option<String>,
    cfg: UserEventsStreamConfig,
}

async fn run_stream_forwarder(mut fwd: StreamForwarder) {
    if !send_or_stop(
        &fwd.tx,
        &mut fwd.stopping,
        Bytes::from_static(b": connected\n\n"),
    )
    .await
    {
        return;
    }
    if let Some(missed_id) = fwd.resync_id.take() {
        let payload = serde_json::json!({
            "reason": "last_event_id_not_found",
            "last_event_id": missed_id,
        });
        let frame = Bytes::from(format!("event: resync\ndata: {payload}\n\n"));
        if !send_or_stop(&fwd.tx, &mut fwd.stopping, frame).await {
            return;
        }
    }
    let initial = std::mem::take(&mut fwd.initial_events);
    if !deliver_authorized_batch(&mut fwd, initial).await {
        return;
    }

    let now = tokio::time::Instant::now();
    let mut next_heartbeat = now + fwd.cfg.heartbeat_interval;
    let mut next_poll = now + fwd.cfg.poll_interval;

    loop {
        if *fwd.stopping.borrow() || fwd.tx.is_closed() {
            break;
        }
        tokio::select! {
            biased;
            _ = fwd.stopping.changed() => break,
            () = fwd.tx.closed() => break,
            () = tokio::time::sleep_until(next_heartbeat) => {
                if !send_or_stop(&fwd.tx, &mut fwd.stopping, Bytes::from_static(b": heartbeat\n\n")).await {
                    break;
                }
                next_heartbeat += fwd.cfg.heartbeat_interval;
            }
            () = tokio::time::sleep_until(next_poll) => {
                let req = LiveEventsPollRequest {
                    account: fwd.scope.account.clone(),
                    namespace: fwd.scope.namespace.clone(),
                    types_glob: fwd.scope.types_glob.clone(),
                    function_name: fwd.scope.function_name.clone(),
                    after_seq: 0,
                    last_event_id: None,
                    limit: POLL_BATCH_LIMIT,
                    tail_only: false,
                };
                let replies = match poll_source_blocking(
                    Arc::clone(&fwd.source),
                    req,
                    fwd.cursors.clone(),
                ).await {
                    Ok(replies) => replies,
                    Err(_) => break,
                };
                let mut ordered = Vec::new();
                for (node_id, reply) in replies {
                    fwd.cursors.insert(node_id.clone(), reply.next_seq);
                    for item in reply.events {
                        ordered.push((item.event.time.clone(), node_id.clone(), item.seq, item.event));
                    }
                }
                ordered.sort_by(|a, b| (&a.0, &a.1, a.2).cmp(&(&b.0, &b.1, b.2)));
                let batch: Vec<TraceCloudEvent> =
                    ordered.into_iter().map(|(_, _, _, ev)| ev).collect();
                if !deliver_authorized_batch(&mut fwd, batch).await {
                    break;
                }
                next_poll = tokio::time::Instant::now() + fwd.cfg.poll_interval;
            }
        }
    }
}

async fn deliver_authorized_batch(fwd: &mut StreamForwarder, events: Vec<TraceCloudEvent>) -> bool {
    for event in events {
        // Defensive server-side account+namespace and query filter before IAM evaluation.
        if !event.matches_filter(
            &fwd.scope.account,
            &fwd.scope.namespace,
            fwd.scope.types_glob.as_deref(),
            fwd.scope.function_name.as_deref(),
        ) {
            continue;
        }
        let fn_arn = event.data.canonical_function_arn(&fwd.cfg.default_region);
        match fwd.authz.authorize_get_function(&fwd.caller, &fn_arn).await {
            Ok(true) => {}
            // Fail closed: missing lambda:GetFunction or authz evaluation error ends the stream.
            Ok(false) | Err(_) => return false,
        }
        let Ok(json_line) = serde_json::to_string(&event) else {
            return false;
        };
        let frame = Bytes::from(format!(
            "id: {}\nevent: cloudevent\ndata: {json_line}\n\n",
            event.id
        ));
        if !send_or_stop(&fwd.tx, &mut fwd.stopping, frame).await {
            return false;
        }
    }
    true
}

async fn send_or_stop(
    tx: &mpsc::Sender<std::result::Result<Frame<Bytes>, Infallible>>,
    stopping: &mut watch::Receiver<bool>,
    data: Bytes,
) -> bool {
    if *stopping.borrow() {
        return false;
    }
    tokio::select! {
        biased;
        _ = stopping.changed() => false,
        res = tx.send(Ok(Frame::data(data))) => res.is_ok(),
    }
}

fn sse_response(body: BoxBody) -> Response<BoxBody> {
    let mut resp = Response::new(body);
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream; charset=utf-8"),
    );
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    apply_security_headers(&mut resp);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::events::{LiveEventRing, TraceEventData, TraceEventType, payload_digest_sha256};
    use http_body_util::BodyExt;
    use std::collections::HashSet;

    struct RingEventsSource {
        rings: Vec<(String, Arc<LiveEventRing>)>,
    }

    impl UserEventsSource for RingEventsSource {
        fn poll_all_nodes(
            &self,
            base_req: &LiveEventsPollRequest,
            per_node_after_seq: &BTreeMap<String, u64>,
        ) -> Result<Vec<(String, LiveEventsPollResponse)>> {
            let mut out = Vec::with_capacity(self.rings.len());
            for (node_id, ring) in &self.rings {
                let mut req = base_req.clone();
                if req.last_event_id.is_none() && !req.tail_only {
                    req.after_seq = per_node_after_seq
                        .get(node_id)
                        .copied()
                        .unwrap_or(base_req.after_seq);
                }
                out.push((node_id.clone(), ring.poll(&req)));
            }
            Ok(out)
        }
    }

    struct StubAuthz {
        allowed_arns: HashSet<String>,
        force_error: bool,
    }

    impl FunctionAuthzEvaluator for StubAuthz {
        fn authorize_get_function<'a>(
            &'a self,
            _caller: &'a UserHttpAuth,
            function_arn: &'a str,
        ) -> Pin<Box<dyn Future<Output = ApiResult<bool>> + Send + 'a>> {
            let err = self.force_error;
            let allowed = self.allowed_arns.contains(function_arn);
            Box::pin(async move {
                if err {
                    return Err(UserApiError::Core(Error::Unauthorized));
                }
                Ok(allowed)
            })
        }
    }

    fn test_caller() -> UserHttpAuth {
        UserHttpAuth {
            principal: "alice".to_owned(),
            cookie: String::new(),
            csrf_token: String::new(),
            signing_access_key: None,
            signing_credential: None,
            authz_principal: None,
        }
    }

    fn test_event(
        id: &str,
        account: &str,
        ns: &str,
        fn_name: &str,
        ty: TraceEventType,
    ) -> TraceCloudEvent {
        let mut data = TraceEventData::for_function(account, ns, fn_name, ty.default_status());
        data.region = Some("us-east-1".into());
        data.invocation_id = Some(format!("req-{id}"));
        data.payload_digest = Some(payload_digest_sha256(b"{\"secret\":\"hidden-value\"}"));
        TraceCloudEvent::new_at(
            id,
            "/gamja/function",
            ty,
            "2026-01-02T03:04:05.000Z",
            format!("{ns}/function/{fn_name}"),
            data,
        )
    }

    async fn next_frame_text(body: &mut BoxBody) -> Option<String> {
        let frame = body.frame().await?.ok()?;
        let data = frame.into_data().ok()?;
        Some(String::from_utf8_lossy(&data).into_owned())
    }

    fn allow_arns(ns: &str, fns: &[&str]) -> Arc<dyn FunctionAuthzEvaluator> {
        let allowed_arns = fns
            .iter()
            .map(|f| Arn::function("us-east-1", ns, f, None).to_gamja_arn())
            .collect();
        Arc::new(StubAuthz {
            allowed_arns,
            force_error: false,
        })
    }

    #[tokio::test]
    async fn live_invocation_events_stream_started_and_succeeded_within_one_second() {
        let ring = Arc::new(LiveEventRing::new(64));
        let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
            rings: vec![("node-1".into(), Arc::clone(&ring))],
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: Some("gamja.function.invocation.*".into()),
                function_name: Some("resize".into()),
                last_event_id: None,
            },
            source,
            allow_arns("acct-a", &["resize"]),
            stop_rx,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig {
                poll_interval: Duration::from_millis(20),
                heartbeat_interval: Duration::from_secs(5),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
        .expect("stream opens");

        assert_eq!(
            resp.headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok()),
            Some("text/event-stream; charset=utf-8")
        );
        let mut body = resp.into_body();
        assert_eq!(
            next_frame_text(&mut body).await.as_deref(),
            Some(": connected\n\n")
        );

        let started_at = std::time::Instant::now();
        ring.push(test_event(
            "ev-start",
            "acct-a",
            "acct-a",
            "resize",
            TraceEventType::FunctionInvocationStarted,
        ));
        ring.push(test_event(
            "ev-ok",
            "acct-a",
            "acct-a",
            "resize",
            TraceEventType::FunctionInvocationSucceeded,
        ));

        let f1 = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
            .await
            .expect("started within 1s")
            .expect("frame 1");
        let f2 = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
            .await
            .expect("succeeded within 1s")
            .expect("frame 2");
        assert!(started_at.elapsed() < Duration::from_secs(1));
        assert!(f1.contains("id: ev-start"));
        assert!(f1.contains("gamja.function.invocation.started"));
        assert!(!f1.contains("hidden-value"));
        assert!(f2.contains("id: ev-ok"));
        assert!(f2.contains("gamja.function.invocation.succeeded"));
        assert!(!f2.contains("hidden-value"));

        let _ = stop_tx.send(true);
    }

    #[tokio::test]
    async fn cross_account_and_namespace_events_are_never_delivered() {
        let ring = Arc::new(LiveEventRing::new(64));
        let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
            rings: vec![("node-1".into(), Arc::clone(&ring))],
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: None,
                last_event_id: None,
            },
            source,
            allow_arns("acct-a", &["fn-a"]),
            stop_rx,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig {
                poll_interval: Duration::from_millis(15),
                heartbeat_interval: Duration::from_secs(5),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
        .expect("stream opens");

        let mut body = resp.into_body();
        let _ = next_frame_text(&mut body).await;

        ring.push(test_event(
            "foreign-acct",
            "acct-b",
            "acct-b",
            "fn-b",
            TraceEventType::FunctionInvocationSucceeded,
        ));
        ring.push(test_event(
            "foreign-ns",
            "acct-a",
            "ns-other",
            "fn-a",
            TraceEventType::FunctionInvocationSucceeded,
        ));
        ring.push(test_event(
            "own-ok",
            "acct-a",
            "acct-a",
            "fn-a",
            TraceEventType::FunctionInvocationSucceeded,
        ));

        let f = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
            .await
            .expect("own event arrives")
            .expect("frame");
        assert!(f.contains("id: own-ok"));
        assert!(!f.contains("foreign-acct"));
        assert!(!f.contains("foreign-ns"));

        let _ = stop_tx.send(true);
    }

    #[tokio::test]
    async fn missing_get_function_fails_closed_upfront_and_midstream() {
        let ring = Arc::new(LiveEventRing::new(64));
        let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
            rings: vec![("node-1".into(), Arc::clone(&ring))],
        });

        // 1. Explicit ?function=secret without lambda:GetFunction fails upfront with 403.
        let (_tx1, rx1) = watch::channel(false);
        let err = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: Some("secret".into()),
                last_event_id: None,
            },
            Arc::clone(&source),
            allow_arns("acct-a", &["allowed"]),
            rx1,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig::default(),
        )
        .await
        .expect_err("must reject missing GetFunction upfront");
        assert!(matches!(err, UserApiError::Forbidden(_)));

        // 2. Unfiltered stream encounters matched function without GetFunction -> ends stream.
        let (_tx2, rx2) = watch::channel(false);
        let resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: None,
                last_event_id: None,
            },
            Arc::clone(&source),
            allow_arns("acct-a", &["allowed"]),
            rx2,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig {
                poll_interval: Duration::from_millis(15),
                heartbeat_interval: Duration::from_secs(5),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
        .expect("stream opens");

        let mut body = resp.into_body();
        let _ = next_frame_text(&mut body).await;

        ring.push(test_event(
            "ev-allowed",
            "acct-a",
            "acct-a",
            "allowed",
            TraceEventType::FunctionInvocationSucceeded,
        ));
        ring.push(test_event(
            "ev-secret",
            "acct-a",
            "acct-a",
            "secret",
            TraceEventType::FunctionInvocationSucceeded,
        ));

        let first = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
            .await
            .expect("allowed frame")
            .expect("some frame");
        assert!(first.contains("id: ev-allowed"));

        // Stream MUST end immediately without delivering ev-secret.
        let closed = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
            .await
            .expect("stream closes promptly");
        assert!(
            closed.is_none(),
            "expected stream EOF after missing GetFunction, got {closed:?}"
        );
    }

    #[tokio::test]
    async fn authz_error_fails_closed_and_ends_stream() {
        let ring = Arc::new(LiveEventRing::new(64));
        let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
            rings: vec![("node-1".into(), Arc::clone(&ring))],
        });
        let (_tx, rx) = watch::channel(false);
        let resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: None,
                last_event_id: None,
            },
            source,
            Arc::new(StubAuthz {
                allowed_arns: HashSet::new(),
                force_error: true,
            }),
            rx,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig {
                poll_interval: Duration::from_millis(15),
                heartbeat_interval: Duration::from_secs(5),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
        .expect("unfiltered stream opens");

        let mut body = resp.into_body();
        let _ = next_frame_text(&mut body).await;

        ring.push(test_event(
            "ev-err",
            "acct-a",
            "acct-a",
            "fn-a",
            TraceEventType::FunctionInvocationStarted,
        ));

        let closed = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut body))
            .await
            .expect("stream closes promptly on authz error");
        assert!(closed.is_none());
    }

    #[tokio::test]
    async fn last_event_id_resume_hit_and_miss() {
        let ring = Arc::new(LiveEventRing::new(3));
        for id in ["ev-1", "ev-2", "ev-3", "ev-4"] {
            ring.push(test_event(
                id,
                "acct-a",
                "acct-a",
                "fn-a",
                TraceEventType::FunctionInvocationSucceeded,
            ));
        }
        // Retained in ring: ev-2, ev-3, ev-4 (ev-1 evicted).
        let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
            rings: vec![("node-1".into(), Arc::clone(&ring))],
        });

        // Hit on ev-2 -> replays ev-3 and ev-4 without resync.
        let (tx1, rx1) = watch::channel(false);
        let hit_resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: None,
                last_event_id: Some("ev-2".into()),
            },
            Arc::clone(&source),
            allow_arns("acct-a", &["fn-a"]),
            rx1,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig {
                poll_interval: Duration::from_millis(20),
                heartbeat_interval: Duration::from_secs(5),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
        .expect("resume hit opens");
        let mut hit_body = hit_resp.into_body();
        assert_eq!(
            next_frame_text(&mut hit_body).await.as_deref(),
            Some(": connected\n\n")
        );
        let r1 = next_frame_text(&mut hit_body).await.expect("ev-3");
        let r2 = next_frame_text(&mut hit_body).await.expect("ev-4");
        assert!(r1.contains("id: ev-3"));
        assert!(r2.contains("id: ev-4"));
        let _ = tx1.send(true);

        // Miss on evicted ev-1 -> emits event: resync and streams subsequent live ev-5.
        let (tx2, rx2) = watch::channel(false);
        let miss_resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: None,
                last_event_id: Some("ev-1".into()),
            },
            Arc::clone(&source),
            allow_arns("acct-a", &["fn-a"]),
            rx2,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig {
                poll_interval: Duration::from_millis(20),
                heartbeat_interval: Duration::from_secs(5),
                ..UserEventsStreamConfig::default()
            },
        )
        .await
        .expect("resume miss opens");
        let mut miss_body = miss_resp.into_body();
        assert_eq!(
            next_frame_text(&mut miss_body).await.as_deref(),
            Some(": connected\n\n")
        );
        let resync = next_frame_text(&mut miss_body).await.expect("resync frame");
        assert!(resync.contains("event: resync"));
        assert!(resync.contains("ev-1"));

        ring.push(test_event(
            "ev-5",
            "acct-a",
            "acct-a",
            "fn-a",
            TraceEventType::FunctionInvocationStarted,
        ));
        let live = tokio::time::timeout(Duration::from_secs(1), next_frame_text(&mut miss_body))
            .await
            .expect("live ev-5")
            .expect("frame");
        assert!(live.contains("id: ev-5"));
        let _ = tx2.send(true);
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_cadence_is_one_second_with_paused_clock() {
        let ring = Arc::new(LiveEventRing::new(16));
        let source: Arc<dyn UserEventsSource> = Arc::new(RingEventsSource {
            rings: vec![("node-1".into(), Arc::clone(&ring))],
        });
        let (stop_tx, stop_rx) = watch::channel(false);
        let resp = open_user_events_sse(
            test_caller(),
            StreamScope {
                account: "acct-a".into(),
                namespace: "acct-a".into(),
                types_glob: None,
                function_name: None,
                last_event_id: None,
            },
            source,
            allow_arns("acct-a", &["fn-a"]),
            stop_rx,
            Arc::new(AtomicUsize::new(0)),
            UserEventsStreamConfig::default(),
        )
        .await
        .expect("stream opens");

        let mut body = resp.into_body();
        assert_eq!(
            next_frame_text(&mut body).await.as_deref(),
            Some(": connected\n\n")
        );

        // Before 1 s elapses, no heartbeat frame has been sent.
        tokio::time::advance(Duration::from_millis(900)).await;
        tokio::task::yield_now().await;
        assert!(
            tokio::time::timeout(Duration::from_millis(10), next_frame_text(&mut body))
                .await
                .is_err(),
            "heartbeat fired before 1s"
        );

        // Crossing the 1 s mark emits the first heartbeat.
        tokio::time::advance(Duration::from_millis(100)).await;
        let hb1 = next_frame_text(&mut body).await.expect("heartbeat 1");
        assert_eq!(hb1, ": heartbeat\n\n");

        // Advancing another 1 s emits the second heartbeat.
        tokio::time::advance(Duration::from_secs(1)).await;
        let hb2 = next_frame_text(&mut body).await.expect("heartbeat 2");
        assert_eq!(hb2, ": heartbeat\n\n");

        let _ = stop_tx.send(true);
    }
}
