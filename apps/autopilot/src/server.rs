//! Hyper HTTP/1.1 API (`:8082`) and `:9090` OpenMetrics/probes server.

use crate::{
    config::AutopilotTokenConfig,
    service::{
        ApproveRequest, AskRequest, AutopilotMetrics, AutopilotService, DecideRequest,
        RejectRequest, SetModeRequest, TicketIngestPayload,
    },
};
use bytes::Bytes;
use contracts::validation::validate_segment_id;
use http::{Method, Request, Response, StatusCode};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use model::{Error, Result};
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::TcpListener,
    sync::{Semaphore, watch},
    task::JoinHandle,
};
use transport::{
    BoxHttpBody, MetricsServerHandle,
    http_json::{gateway_error_response, text_response},
    json_response, parse_json_body, parse_optional_json_body, read_bounded_body,
};

const MAX_JSON_BODY: usize = 64 * 1024;
const MAX_CONNS: usize = 64;
const FORBIDDEN_ACTOR_HEADER: &str = "x-gamja-actor";
const DEFAULT_OPERATOR_PRINCIPAL: &str = "autopilot-operator";

/// Running HTTP/1.1 server handle for the `:8082` API.
pub struct AutopilotHttpServer {
    address: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}

impl AutopilotHttpServer {
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub async fn shutdown(self) -> Result<()> {
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("autopilot http server failed".into()))?
    }
}

/// Start the `:8082` Autopilot HTTP/1.1 JSON API server.
pub async fn start_api_server(
    bind: SocketAddr,
    service: Arc<AutopilotService>,
    ingest_token: Option<AutopilotTokenConfig>,
    operator_token: Option<AutopilotTokenConfig>,
    drain_timeout: Duration,
) -> Result<AutopilotHttpServer> {
    let listener = TcpListener::bind(bind).await.map_err(Error::backend)?;
    let address = listener.local_addr().map_err(Error::backend)?;
    let (stop, mut stopping) = watch::channel(false);
    let slots = Arc::new(Semaphore::new(MAX_CONNS));
    let state = Arc::new(ApiState {
        service,
        ingest_token,
        operator_token,
    });

    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = stopping.changed() => break,
                (stream, _) = streaming::net::accept_resilient(&listener), if tasks.len() < MAX_CONNS => {
                    let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else { continue };
                    let state = Arc::clone(&state);
                    let mut conn_stop = stopping.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        let svc = service_fn(move |req| {
                            let state = Arc::clone(&state);
                            async move { Ok::<_, Infallible>(state.handle(req).await) }
                        });
                        let builder = transport::hardened_http1_api_builder();
                        let conn = builder.serve_connection(TokioIo::new(stream), svc);
                        tokio::pin!(conn);
                        tokio::select! {
                            _ = tokio::time::sleep(Duration::from_secs(120)) => {}
                            _ = conn.as_mut() => {}
                            _ = transport::wait_for_shutdown_signal(&mut conn_stop) => {
                                conn.as_mut().graceful_shutdown();
                                let _ = tokio::time::timeout(drain_timeout, conn.as_mut()).await;
                            }
                        }
                    });
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            }
        }
        while tasks.join_next().await.is_some() {}
        Ok(())
    });

    Ok(AutopilotHttpServer {
        address,
        stop,
        task,
    })
}

/// Start the `:9090` probes (`/livez`, `/readyz`) and OpenMetrics (`/metrics`) server.
pub fn start_ops_server(
    bind: SocketAddr,
    metrics: Arc<AutopilotMetrics>,
) -> Result<MetricsServerHandle> {
    transport::start_metrics_server(bind, metrics)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteRole {
    Ingest,
    Operator,
}

struct ApiState {
    service: Arc<AutopilotService>,
    ingest_token: Option<AutopilotTokenConfig>,
    operator_token: Option<AutopilotTokenConfig>,
}

impl ApiState {
    async fn handle(&self, req: Request<Incoming>) -> Response<BoxHttpBody> {
        let route_role = classify_route(req.method(), req.uri().path());
        let verified_principal = match self.authorize(&req, route_role) {
            Ok(principal) => principal.map(str::to_owned),
            Err(status) => {
                let msg = if status == 403 {
                    "forbidden"
                } else {
                    "unauthorized"
                };
                return text_response(status, msg);
            }
        };
        if req.headers().contains_key(FORBIDDEN_ACTOR_HEADER) {
            return gateway_error_response(&Error::InvalidArgument(
                "X-Gamja-Actor header is forbidden; operator identity comes from operator_token"
                    .into(),
            ));
        }
        match self.dispatch(req, verified_principal.as_deref()).await {
            Ok(val) => match json_response(StatusCode::OK, &val) {
                Ok(resp) => resp,
                Err(err) => gateway_error_response(&err),
            },
            Err(err) => gateway_error_response(&err),
        }
    }

    fn authorize(
        &self,
        req: &Request<Incoming>,
        route_role: Option<RouteRole>,
    ) -> std::result::Result<Option<&str>, u16> {
        let presented = extract_bearer(req);
        let matches_ingest = presented.is_some_and(|tok| {
            self.ingest_token
                .as_ref()
                .is_some_and(|cfg| model::crypto::ct_str_eq(tok, cfg.secret.expose_secret()))
        });
        let matches_operator = presented.is_some_and(|tok| {
            self.operator_token
                .as_ref()
                .is_some_and(|cfg| model::crypto::ct_str_eq(tok, cfg.secret.expose_secret()))
        });
        match route_role {
            Some(RouteRole::Ingest) => {
                if matches_operator && !matches_ingest {
                    return Err(403);
                }
                match &self.ingest_token {
                    Some(cfg) if matches_ingest => Ok(Some(cfg.principal.as_str())),
                    Some(_) => Err(401),
                    None if self.operator_token.is_some() => Err(401),
                    None => Ok(None),
                }
            }
            Some(RouteRole::Operator) => {
                if matches_ingest && !matches_operator {
                    return Err(403);
                }
                match &self.operator_token {
                    Some(cfg) if matches_operator => Ok(Some(cfg.principal.as_str())),
                    Some(_) => Err(401),
                    None if self.ingest_token.is_some() => Err(401),
                    None => Ok(None),
                }
            }
            None => {
                if (self.ingest_token.is_none() && self.operator_token.is_none())
                    || matches_ingest
                    || matches_operator
                {
                    Ok(None)
                } else {
                    Err(401)
                }
            }
        }
    }

    async fn dispatch(
        &self,
        req: Request<Incoming>,
        verified_principal: Option<&str>,
    ) -> Result<serde_json::Value> {
        let is_get = *req.method() == Method::GET;
        let is_post = *req.method() == Method::POST;
        let path = req.uri().path().to_owned();

        let body_bytes = if is_post {
            let bytes = read_bounded_body(req.into_body(), MAX_JSON_BODY).await?;
            reject_actor_body_field(&bytes)?;
            bytes
        } else {
            Bytes::new()
        };

        let actor = verified_principal.unwrap_or(DEFAULT_OPERATOR_PRINCIPAL);

        match (is_get, is_post, path.as_str()) {
            (false, true, "/v1/autopilot/tickets") => {
                let payload: TicketIngestPayload = parse_json_body(&body_bytes)?;
                self.service.ingest_ticket(payload).await
            }
            (false, true, "/v1/autopilot/decide") => {
                let req: DecideRequest = parse_optional_json_body(&body_bytes)?;
                self.service.decide(req).await
            }
            (false, true, "/v1/autopilot/mode") => {
                let req: SetModeRequest = parse_json_body(&body_bytes)?;
                let reply = self.service.set_mode(req).await?;
                serde_json::to_value(reply).map_err(Error::backend)
            }
            (false, true, "/v1/autopilot/ask") => {
                let ask: AskRequest = parse_json_body(&body_bytes)?;
                self.service.ask_with_actor(ask, Some(actor)).await
            }
            (true, false, "/v1/autopilot/prescriptions") => {
                let reply = self.service.prescriptions().await?;
                serde_json::to_value(reply).map_err(Error::backend)
            }
            (true, false, "/v1/autopilot/status") => {
                let st = self.service.status().await?;
                serde_json::to_value(st).map_err(Error::backend)
            }
            (false, true, p) if p.starts_with("/v1/autopilot/approvals/") => {
                let rest = p.strip_prefix("/v1/autopilot/approvals/").unwrap_or("");
                if let Some(id) = rest.strip_suffix("/approve") {
                    validate_segment_id(id)?;
                    let _: ApproveRequest = parse_optional_json_body(&body_bytes)?;
                    self.service.approve_card(id, actor).await
                } else if let Some(id) = rest.strip_suffix("/reject") {
                    validate_segment_id(id)?;
                    let req: RejectRequest = parse_optional_json_body(&body_bytes)?;
                    let reason = req
                        .reason
                        .as_deref()
                        .unwrap_or("rejected by autopilot operator");
                    self.service.reject_card(id, actor, reason).await
                } else {
                    Err(Error::NotFound)
                }
            }
            _ => Err(Error::NotFound),
        }
    }
}

fn classify_route(method: &Method, path: &str) -> Option<RouteRole> {
    match (method, path) {
        (&Method::POST, "/v1/autopilot/tickets") => Some(RouteRole::Ingest),
        (&Method::GET, "/v1/autopilot/status" | "/v1/autopilot/prescriptions")
        | (&Method::POST, "/v1/autopilot/decide" | "/v1/autopilot/mode" | "/v1/autopilot/ask") => {
            Some(RouteRole::Operator)
        }
        (&Method::POST, p)
            if p.starts_with("/v1/autopilot/approvals/")
                && (p.ends_with("/approve") || p.ends_with("/reject")) =>
        {
            Some(RouteRole::Operator)
        }
        _ => None,
    }
}

fn extract_bearer(req: &Request<Incoming>) -> Option<&str> {
    req.headers()
        .get(http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| raw.strip_prefix("Bearer "))
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn reject_actor_body_field(body_bytes: &[u8]) -> Result<()> {
    if body_bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    if let Ok(serde_json::Value::Object(obj)) =
        serde_json::from_slice::<serde_json::Value>(body_bytes)
        && obj.contains_key("actor")
    {
        return Err(Error::InvalidArgument(
            "actor field is forbidden in autopilot request body".into(),
        ));
    }
    Ok(())
}
