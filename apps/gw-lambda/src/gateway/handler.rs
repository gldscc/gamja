use super::service::GatewayService;
use crate::{LambdaGatewayConfig, auth_sigv4};
use auth::sigv4::SigV4Request;
use bytes::Bytes;
use function::{
    LambdaError,
    aws::{LambdaHttpRequest, LambdaHttpResponse, dispatch},
};
use gateway_kit::{
    http::{Http1ServerConfig, serve_http1},
    sigv4::{GatewaySigV4Authorizer, QuarantineMode},
};
use http::{Method, Request, Response};
use http_body_util::Full;
use hyper::body::Incoming;
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use streaming::http::{BodyReadError, collect_limited_body};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    time::{Instant, timeout, timeout_at},
};

pub struct LambdaGatewayApp {
    service: Arc<GatewayService>,
    verifier: GatewaySigV4Authorizer,
    active: Arc<Semaphore>,
    max_active_requests: u32,
    request_timeout: Duration,
    sequence: AtomicU64,
}

impl LambdaGatewayApp {
    pub fn new(
        service: Arc<GatewayService>,
        verifier: GatewaySigV4Authorizer,
        config: &LambdaGatewayConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            service,
            verifier,
            active: Arc::new(Semaphore::new(config.max_active_requests)),
            max_active_requests: config.max_active_requests as u32,
            request_timeout: Duration::from_secs(config.request_timeout_seconds),
            sequence: AtomicU64::new(1),
        })
    }

    pub(super) async fn drain(&self, remaining: Duration) -> Result<()> {
        let permits = timeout(
            remaining,
            self.active.acquire_many(self.max_active_requests),
        )
        .await
        .map_err(|_| Error::backend_message("Lambda requests exceeded the drain deadline"))?
        .map_err(Error::backend)?;
        self.active.close();
        drop(permits);
        Ok(())
    }

    async fn handle(
        self: Arc<Self>,
        request: Request<Incoming>,
        peer: Option<SocketAddr>,
    ) -> LambdaHttpResponse {
        let id = format!("gjlambda-{}", self.sequence.fetch_add(1, Ordering::Relaxed));
        let deadline = Instant::now() + self.request_timeout;
        let Ok(permit) = Arc::clone(&self.active).try_acquire_owned() else {
            return LambdaHttpResponse::error(
                &LambdaError::TooManyRequests("Gateway active request limit reached".into()),
                &id,
            );
        };
        let (parts, body) = request.into_parts();
        let limit = self.service.policy().max_body_bytes;
        let body = match timeout_at(deadline, collect_limited_body(body, limit)).await {
            Ok(Ok(body)) => body,
            Ok(Err(error)) => {
                let error = if error == BodyReadError::TooLarge {
                    LambdaError::RequestTooLarge(format!(
                        "Request must be smaller than {limit} bytes"
                    ))
                } else {
                    LambdaError::invalid("Could not read Lambda request body")
                };
                return LambdaHttpResponse::error(&error, &id);
            }
            Err(_) => return LambdaHttpResponse::error(&deadline_error(), &id),
        };
        let req = LambdaHttpRequest {
            request_id: id.clone(),
            method: parts.method,
            path: parts.uri.path().to_owned(),
            query: parts.uri.query().unwrap_or_default().to_owned(),
            headers: parts.headers,
            body,
        };
        // Keep tracking invocations and writes if the connection drops or the response times out.
        let task = tokio::spawn(async move {
            let _permit = permit;
            self.dispatch(req, peer).await
        });
        match timeout_at(deadline, task).await {
            Ok(Ok(response)) => response,
            Ok(Err(error)) => {
                LambdaHttpResponse::error(&LambdaError::Service(error.to_string()), &id)
            }
            Err(_) => LambdaHttpResponse::error(&deadline_error(), &id),
        }
    }

    async fn dispatch(
        &self,
        req: LambdaHttpRequest,
        peer: Option<SocketAddr>,
    ) -> LambdaHttpResponse {
        let transport =
            self.verifier
                .resolve_transport(peer.map(|addr| addr.ip()), &req.headers, false);
        let sig_request = SigV4Request {
            method: req.method.as_str(),
            path: &req.path,
            query: &req.query,
            headers: &req.headers,
            body: &req.body,
        };
        // POST includes Invoke, which can produce side effects through the execution role.
        let is_write = req.method != Method::GET;
        let session = match self
            .verifier
            .verify_session_at(
                sig_request,
                QuarantineMode::WriteOrConfiguredReads { is_write },
                model::time::now_secs(),
            )
            .await
        {
            Ok(session) => session,
            Err(error) => {
                return LambdaHttpResponse::error(&auth_sigv4::map_error(error), &req.request_id);
            }
        };
        dispatch(&self.service, &req, session.namespace(), |route| {
            auth_sigv4::authorize(&self.verifier, &session, route, transport)
        })
        .await
    }
}

fn deadline_error() -> LambdaError {
    LambdaError::Service("Lambda gateway request timed out".into())
}

pub async fn serve_http(
    listener: TcpListener,
    app: Arc<LambdaGatewayApp>,
    max_connections: usize,
    header_timeout: Duration,
    drain_timeout: Duration,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_http1(
        listener,
        Http1ServerConfig {
            max_connections,
            header_timeout,
            drain_timeout,
        },
        stopping,
        move |request, peer| {
            let app = Arc::clone(&app);
            async move {
                let response = app.handle(request, peer).await;
                let mut http = Response::new(Full::<Bytes>::new(response.body));
                *http.status_mut() = response.status;
                *http.headers_mut() = response.headers;
                http
            }
        },
    )
    .await
}
