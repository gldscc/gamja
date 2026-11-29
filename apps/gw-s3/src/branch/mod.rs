//! HTTP `x-gamja-branch` & `x-gamja-as-of` parsing, RBAC enforcement, and branch S3 proxy.

mod handlers;
mod http_wire;
mod upstream_proxy;

#[cfg(test)]
mod tests;

use self::handlers::{ResponseMode, process_branched_request};
use self::http_wire::{
    ProxyTimeouts, ReadHeadError, parse_request_head, percent_decode, read_http_head_from,
    should_keep_alive, write_error_xml,
};
use self::upstream_proxy::proxy_single_request_to_inner;
use contracts::{
    ObjectService,
    branch::{BranchId, BranchSelector},
    containers::Directory,
};
use model::{DatasetId, Error, Result};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
};

pub const HDR_GAMJA_BRANCH: &str = "x-gamja-branch";
pub const HDR_GAMJA_AS_OF: &str = "x-gamja-as-of";
const MAX_BRANCH_PROXY_CONNECTIONS: usize = 1024;
const MAX_KEEPALIVE_REQUESTS_PER_CONN: usize = 1000;
const DRAIN_GRACE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub(crate) struct BranchProxyState {
    pub objects: Arc<dyn ObjectService>,
    pub catalog: Arc<dyn Directory + Send + Sync>,
    pub buckets: BTreeMap<String, DatasetId>,
    pub static_credentials: Vec<s3::Credential>,
    pub authority: Option<Arc<auth::Authority>>,
    pub quarantine: Arc<auth::QuarantineSet>,
    pub writers: Arc<crate::shield::RecentWriterTracker>,
    pub shield: Arc<crate::shield::GatewayShieldDetector>,
    pub inner_s3_addr: SocketAddr,
}

/// Parse and validate `x-gamja-branch` and `x-gamja-as-of` from HTTP headers.
pub fn parse_branch_headers(headers: &[(String, String)]) -> Result<BranchSelector> {
    let mut branch_name: Option<String> = None;
    let mut as_of_ms: Option<u64> = None;
    let mut seen_branch = false;
    let mut seen_as_of = false;

    for (k, v) in headers {
        if k.eq_ignore_ascii_case(HDR_GAMJA_BRANCH) {
            if seen_branch {
                return Err(Error::InvalidArgument("duplicate x-gamja-branch header"));
            }
            seen_branch = true;
            let trimmed = v.trim();
            let parsed = BranchId::parse(trimmed)?;
            if !parsed.is_main() {
                branch_name = Some(parsed.as_str().to_owned());
            }
        } else if k.eq_ignore_ascii_case(HDR_GAMJA_AS_OF) {
            if seen_as_of {
                return Err(Error::InvalidArgument("duplicate x-gamja-as-of header"));
            }
            seen_as_of = true;
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("latest") {
                as_of_ms = None;
            } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let ts = trimmed
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of timestamp"))?;
                as_of_ms = Some(ts);
            } else {
                return Err(Error::InvalidArgument(
                    "x-gamja-as-of must be a Unix millisecond integer or 'latest'",
                ));
            }
        }
    }

    Ok(BranchSelector {
        branch_name,
        as_of_ms,
    })
}

pub(crate) async fn serve_branch_proxy(
    listener: TcpListener,
    state: Arc<BranchProxyState>,
    stopping: watch::Receiver<bool>,
) -> Result<()> {
    serve_branch_proxy_with_timeouts(listener, state, stopping, ProxyTimeouts::default()).await
}

async fn serve_branch_proxy_with_timeouts(
    listener: TcpListener,
    state: Arc<BranchProxyState>,
    mut stopping: watch::Receiver<bool>,
    timeouts: ProxyTimeouts,
) -> Result<()> {
    if *stopping.borrow() {
        return Ok(());
    }
    let permits = Arc::new(Semaphore::new(MAX_BRANCH_PROXY_CONNECTIONS));
    let mut tasks = JoinSet::new();

    loop {
        tokio::select! {
            biased;
            _ = stopping.changed() => {
                if *stopping.borrow() {
                    break;
                }
            }
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
            (stream, _) = streaming::net::accept_resilient(&listener), if tasks.len() < MAX_BRANCH_PROXY_CONNECTIONS => {
                let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let st = Arc::clone(&state);
                let stop_rx = stopping.clone();
                tasks.spawn(async move {
                    let _permit = permit;
                    handle_connection(stream, st, stop_rx, timeouts).await;
                });
            }
        }
    }

    let _ = tokio::time::timeout(DRAIN_GRACE_TIMEOUT, async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn handle_connection(
    mut client: TcpStream,
    state: Arc<BranchProxyState>,
    mut stopping: watch::Receiver<bool>,
    timeouts: ProxyTimeouts,
) {
    let mut carry = Vec::with_capacity(4096);
    for req_idx in 0..MAX_KEEPALIVE_REQUESTS_PER_CONN {
        let head_bytes = match read_http_head_from(
            &mut client,
            &mut carry,
            req_idx > 0,
            timeouts,
            &mut stopping,
        )
        .await
        {
            Ok(h) => h,
            Err(ReadHeadError::CleanEof) => return,
            Err(ReadHeadError::Timeout) => {
                write_error_xml(
                    &mut client,
                    408,
                    "Request Timeout",
                    "RequestTimeout",
                    "request header timeout",
                    false,
                    timeouts.write,
                )
                .await;
                return;
            }
            Err(ReadHeadError::BadRequest(msg)) => {
                write_error_xml(
                    &mut client,
                    400,
                    "Bad Request",
                    "InvalidArgument",
                    &msg,
                    false,
                    timeouts.write,
                )
                .await;
                return;
            }
        };

        let parsed = match parse_request_head(&head_bytes) {
            Ok(p) => p,
            Err(err) => {
                write_error_xml(
                    &mut client,
                    400,
                    "Bad Request",
                    "InvalidArgument",
                    &err.to_string(),
                    false,
                    timeouts.write,
                )
                .await;
                return;
            }
        };

        let client_keep_alive = should_keep_alive(&parsed.version, &parsed.headers)
            && req_idx + 1 < MAX_KEEPALIVE_REQUESTS_PER_CONN;

        let selector = match parse_branch_headers(&parsed.headers) {
            Ok(s) => s,
            Err(err) => {
                write_error_xml(
                    &mut client,
                    400,
                    "Bad Request",
                    "InvalidArgument",
                    &err.to_string(),
                    false,
                    timeouts.write,
                )
                .await;
                return;
            }
        };

        let (raw_path, _) = parsed
            .target
            .split_once('?')
            .unwrap_or((parsed.target.as_str(), ""));
        if let Ok(decoded_path) = percent_decode(raw_path)
            && decoded_path.contains('\x1e')
        {
            write_error_xml(
                &mut client,
                400,
                "Bad Request",
                "InvalidArgument",
                "object key must not contain control separator",
                false,
                timeouts.write,
            )
            .await;
            return;
        }

        if selector.is_main_latest() {
            let keep = proxy_single_request_to_inner(
                &mut client,
                &mut carry,
                &head_bytes,
                &parsed,
                state.inner_s3_addr,
                client_keep_alive,
                timeouts,
            )
            .await;
            if !keep {
                return;
            }
            continue;
        }

        let mode = ResponseMode {
            keep_alive: client_keep_alive,
            write_timeout: timeouts.write,
        };
        let keep = process_branched_request(
            &mut client,
            &mut carry,
            &state,
            &selector,
            parsed,
            timeouts,
            mode,
        )
        .await;
        if !keep {
            return;
        }
    }
}
