//! HTTP `x-gamja-branch` & `x-gamja-as-of` parsing, RBAC enforcement, and branch S3 proxy.

use crate::branch_http::{
    MAX_BRANCH_BODY_BYTES, ParsedRequestHead, ProxyTimeouts, RawHttpRequest, ReadHeadError,
    branch_response_headers, map_object_error, parse_bucket_key_query_parts, parse_request_head,
    percent_decode, pre_authorize_request, proxy_single_request_to_inner,
    read_full_body_with_limit, read_http_head_from, should_keep_alive, verify_payload_or_signature,
    write_all_timed, write_error_xml, xml_escape,
};
use contracts::{
    ObjectService,
    branch::{BranchId, BranchSelector, MAIN_BRANCH},
    containers::Directory,
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, Result};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{Semaphore, watch},
    task::JoinSet,
};

pub const HDR_GAMJA_BRANCH: &str = "x-gamja-branch";
pub const HDR_GAMJA_AS_OF: &str = "x-gamja-as-of";
const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";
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

#[derive(Clone, Copy)]
struct ResponseMode {
    keep_alive: bool,
    write_timeout: Duration,
}

impl ResponseMode {
    fn conn_header(self) -> &'static str {
        if self.keep_alive {
            "keep-alive"
        } else {
            "close"
        }
    }
}

struct BranchedTarget {
    bucket: String,
    key: Option<String>,
    query: BTreeMap<String, String>,
    dataset: DatasetId,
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

fn encode_branch_key_envelope(selector: &BranchSelector, key: &str) -> Result<String> {
    selector.validate()?;
    if key.contains('\x1e') {
        return Err(Error::InvalidArgument(
            "object key must not contain control separator",
        ));
    }
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    Ok(format!(
        "{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e{key}"
    ))
}

fn strip_branch_prefix<'a>(raw_key: &'a str, selector: &BranchSelector) -> &'a str {
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    let expected = format!("{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e");
    raw_key.strip_prefix(&expected).unwrap_or(raw_key)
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
                    handle_connection_with_timeouts(stream, st, stop_rx, timeouts).await;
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

async fn handle_connection_with_timeouts(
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

async fn process_branched_request(
    client: &mut TcpStream,
    carry: &mut Vec<u8>,
    state: &BranchProxyState,
    selector: &BranchSelector,
    parsed: ParsedRequestHead,
    timeouts: ProxyTimeouts,
    mode: ResponseMode,
) -> bool {
    let (bucket, key_opt, query) = match parse_bucket_key_query_parts(&parsed.target) {
        Ok(v) => v,
        Err(err) => {
            write_error_xml(
                client,
                400,
                "Bad Request",
                "InvalidArgument",
                &err.to_string(),
                false,
                mode.write_timeout,
            )
            .await;
            return false;
        }
    };

    let pre_auth = match pre_authorize_request(state, &parsed, &bucket, key_opt.as_deref()).await {
        Ok(ctx) => ctx,
        Err((status, reason, code, msg)) => {
            write_error_xml(
                client,
                status,
                reason,
                code,
                &msg,
                false,
                mode.write_timeout,
            )
            .await;
            return false;
        }
    };

    if pre_auth.is_write && selector.as_of_ms.is_some() {
        write_error_xml(
            client,
            400,
            "Bad Request",
            "InvalidArgument",
            "cannot mutate historical x-gamja-as-of branch view",
            false,
            mode.write_timeout,
        )
        .await;
        return false;
    }

    let body = match read_full_body_with_limit(
        client,
        &parsed.headers,
        carry,
        MAX_BRANCH_BODY_BYTES,
        timeouts.body_read,
    )
    .await
    {
        Ok(b) => b,
        Err(err) => {
            let (status, reason, code, msg) = err.status_and_code();
            write_error_xml(
                client,
                status,
                reason,
                code,
                &msg,
                false,
                mode.write_timeout,
            )
            .await;
            return false;
        }
    };

    let req = RawHttpRequest {
        method: parsed.method,
        target: parsed.target,
        headers: parsed.headers,
        body,
    };

    if let Err((status, reason, code, msg)) =
        verify_payload_or_signature(state, &req, &bucket, key_opt.as_deref(), &pre_auth)
    {
        write_error_xml(
            client,
            status,
            reason,
            code,
            &msg,
            false,
            mode.write_timeout,
        )
        .await;
        return false;
    }

    let dataset = match resolve_bucket_dataset(state, &bucket).await {
        Ok(d) => d,
        Err(Error::NotFound) => {
            return write_error_xml(
                client,
                404,
                "Not Found",
                "NoSuchBucket",
                "bucket not found",
                mode.keep_alive,
                mode.write_timeout,
            )
            .await
                && mode.keep_alive;
        }
        Err(err) => {
            return write_error_xml(
                client,
                500,
                "Internal Server Error",
                "InternalError",
                &err.to_string(),
                mode.keep_alive,
                mode.write_timeout,
            )
            .await
                && mode.keep_alive;
        }
    };

    let target = BranchedTarget {
        bucket,
        key: key_opt,
        query,
        dataset,
    };
    handle_branched_request(client, state, selector, &req, target, mode).await
}

async fn handle_branched_request(
    client: &mut TcpStream,
    state: &BranchProxyState,
    selector: &BranchSelector,
    req: &RawHttpRequest,
    target: BranchedTarget,
    mode: ResponseMode,
) -> bool {
    let branch_hdr = branch_response_headers(selector);
    let conn = mode.conn_header();
    let ds = target.dataset;

    match (req.method.as_str(), target.key) {
        ("GET", None) => {
            let prefix = target.query.get("prefix").cloned().unwrap_or_default();
            let after = target
                .query
                .get("continuation-token")
                .or_else(|| target.query.get("marker"))
                .cloned();
            let limit = target
                .query
                .get("max-keys")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(128)
                .clamp(1, 128);
            let env_prefix = match encode_branch_key_envelope(selector, &prefix) {
                Ok(p) => p,
                Err(err) => {
                    return write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive;
                }
            };
            let env_after = match after
                .as_deref()
                .map(|a| encode_branch_key_envelope(selector, a))
                .transpose()
            {
                Ok(a) => a,
                Err(err) => {
                    return write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive;
                }
            };
            let objects = Arc::clone(&state.objects);
            let page_res = tokio::task::spawn_blocking(move || {
                objects.list_objects(ds, &env_prefix, env_after.as_deref(), limit)
            })
            .await;
            match page_res {
                Ok(Ok(page)) => {
                    let mut contents = String::new();
                    for obj in &page.objects {
                        let clean_key = strip_branch_prefix(&obj.key, selector);
                        let etag = chunk_etag(obj.content_hash);
                        contents.push_str(&format!(
                            "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"{}\"</ETag></Contents>",
                            xml_escape(clean_key),
                            obj.size,
                            xml_escape(&etag)
                        ));
                    }
                    let truncated = page.next_cursor.is_some();
                    let next_xml = page
                        .next_cursor
                        .as_deref()
                        .map(|c| {
                            format!(
                                "<NextContinuationToken>{}</NextContinuationToken>",
                                xml_escape(strip_branch_prefix(c, selector))
                            )
                        })
                        .unwrap_or_default();
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>{}{}</ListBucketResult>",
                        xml_escape(&target.bucket),
                        xml_escape(&prefix),
                        page.objects.len(),
                        limit,
                        truncated,
                        next_xml,
                        contents
                    );
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n{}Connection: {conn}\r\n\r\n",
                        xml.len(),
                        branch_hdr
                    );
                    write_all_timed(client, hdr.as_bytes(), mode.write_timeout).await
                        && write_all_timed(client, xml.as_bytes(), mode.write_timeout).await
                        && mode.keep_alive
                }
                Ok(Err(err)) => {
                    map_object_error(client, err, mode.keep_alive, mode.write_timeout).await
                        && mode.keep_alive
                }
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive
                }
            }
        }
        ("HEAD", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    return write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive;
                }
            };
            let objects = Arc::clone(&state.objects);
            let res = tokio::task::spawn_blocking(move || objects.head_object(ds, &env_key)).await;
            match res {
                Ok(Ok(info)) => {
                    let etag = chunk_etag(info.content_hash);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{}\"\r\n{}Connection: {conn}\r\n\r\n",
                        info.size, etag, branch_hdr
                    );
                    write_all_timed(client, hdr.as_bytes(), mode.write_timeout).await
                        && mode.keep_alive
                }
                Ok(Err(err)) => {
                    map_object_error(client, err, mode.keep_alive, mode.write_timeout).await
                        && mode.keep_alive
                }
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive
                }
            }
        }
        ("GET", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    return write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive;
                }
            };
            let objects = Arc::clone(&state.objects);
            let res = tokio::task::spawn_blocking(move || {
                let info = objects.head_object(ds, &env_key)?;
                let mut out = Vec::with_capacity(info.size as usize);
                objects.get_range(&info, 0, info.size, &mut out)?;
                Ok::<_, Error>((info, out))
            })
            .await;
            match res {
                Ok(Ok((info, data))) => {
                    let etag = chunk_etag(info.content_hash);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{}\"\r\n{}Connection: {conn}\r\n\r\n",
                        data.len(),
                        etag,
                        branch_hdr
                    );
                    write_all_timed(client, hdr.as_bytes(), mode.write_timeout).await
                        && write_all_timed(client, &data, mode.write_timeout).await
                        && mode.keep_alive
                }
                Ok(Err(err)) => {
                    map_object_error(client, err, mode.keep_alive, mode.write_timeout).await
                        && mode.keep_alive
                }
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive
                }
            }
        }
        ("PUT", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    return write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive;
                }
            };
            let objects = Arc::clone(&state.objects);
            let payload = req.body.clone();
            let res = tokio::task::spawn_blocking(move || {
                objects.put_object_bytes(ds, &env_key, &payload, ObjectCondition::Any, &[])
            })
            .await;
            match res {
                Ok(Ok(info)) => {
                    let etag = chunk_etag(info.content_hash);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"{}\"\r\n{}Connection: {conn}\r\n\r\n",
                        etag, branch_hdr
                    );
                    write_all_timed(client, hdr.as_bytes(), mode.write_timeout).await
                        && mode.keep_alive
                }
                Ok(Err(err)) => {
                    map_object_error(client, err, mode.keep_alive, mode.write_timeout).await
                        && mode.keep_alive
                }
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive
                }
            }
        }
        ("DELETE", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    return write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive;
                }
            };
            let objects = Arc::clone(&state.objects);
            let res = tokio::task::spawn_blocking(move || {
                objects.delete_object(ds, &env_key, ObjectCondition::Any)
            })
            .await;
            match res {
                Ok(Ok(())) | Ok(Err(Error::NotFound)) => {
                    let hdr = format!(
                        "HTTP/1.1 204 No Content\r\n{}Connection: {conn}\r\n\r\n",
                        branch_hdr
                    );
                    write_all_timed(client, hdr.as_bytes(), mode.write_timeout).await
                        && mode.keep_alive
                }
                Ok(Err(err)) => {
                    map_object_error(client, err, mode.keep_alive, mode.write_timeout).await
                        && mode.keep_alive
                }
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                        mode.keep_alive,
                        mode.write_timeout,
                    )
                    .await
                        && mode.keep_alive
                }
            }
        }
        _ => {
            write_error_xml(
                client,
                405,
                "Method Not Allowed",
                "MethodNotAllowed",
                "unsupported branch S3 operation",
                mode.keep_alive,
                mode.write_timeout,
            )
            .await
                && mode.keep_alive
        }
    }
}

fn chunk_etag(hash: Option<ChunkId>) -> String {
    match hash {
        Some(h) => auth::sigv4::hex_encode_lower(&h.0),
        None => String::new(),
    }
}

async fn resolve_bucket_dataset(state: &BranchProxyState, bucket: &str) -> Result<DatasetId> {
    if let Some(&ds) = state.buckets.get(bucket) {
        return Ok(ds);
    }
    let catalog = Arc::clone(&state.catalog);
    let bname = bucket.to_owned();
    tokio::task::spawn_blocking(move || catalog.bucket(&bname))
        .await
        .map_err(|_| Error::ResourceExhausted("catalog lookup worker failed".into()))?
}

#[cfg(test)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod tests {
    use super::*;
    use crate::branch_http::hmac_sha256;
    use auth::sigv4::{hex_encode_lower, sha256_hex};
    use contracts::containers::{Container, Create, Kind as ContainerKind};
    use model::{FileReference, ObjectInfo, ObjectPage};
    use std::{
        io::{Read, Write},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

    #[derive(Default)]
    struct TestObjects {
        data: Mutex<ObjectMap>,
    }

    impl ObjectService for TestObjects {
        fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
            self.data
                .lock()
                .unwrap()
                .get(&(dataset.0, key.to_owned()))
                .map(|(info, _)| info.clone())
                .ok_or(Error::NotFound)
        }

        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &mut dyn Read,
            _condition: ObjectCondition,
            metadata: &[u8],
        ) -> Result<ObjectInfo> {
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            let hash = ChunkId::from_bytes(&buf);
            let mut map = self.data.lock().unwrap();
            let seq = map.len() as u64 + 1;
            let info = ObjectInfo::from_file(
                dataset,
                key.to_owned(),
                FileReference {
                    export_id: [1; 16],
                    inode: seq,
                    generation: seq,
                    change: seq,
                },
                buf.len() as u64,
                Some(hash),
                metadata.to_vec(),
                Some(1_700_000_000),
            )?;
            map.insert((dataset.0, key.to_owned()), (info.clone(), buf));
            Ok(info)
        }

        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> Result<()> {
            let map = self.data.lock().unwrap();
            let (_, bytes) = map
                .get(&(object.dataset_id.0, object.key.clone()))
                .ok_or(Error::NotFound)?;
            let start = offset as usize;
            let end = start.saturating_add(length as usize).min(bytes.len());
            output.write_all(&bytes[start..end])?;
            Ok(())
        }

        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            _condition: ObjectCondition,
        ) -> Result<()> {
            self.data
                .lock()
                .unwrap()
                .remove(&(dataset.0, key.to_owned()))
                .map(|_| ())
                .ok_or(Error::NotFound)
        }

        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> Result<ObjectPage> {
            let map = self.data.lock().unwrap();
            let mut objs = Vec::new();
            for ((ds, k), (info, _)) in map.iter() {
                if *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
                {
                    objs.push(info.clone());
                    if objs.len() >= limit {
                        break;
                    }
                }
            }
            Ok(ObjectPage {
                objects: objs,
                next_cursor: None,
            })
        }

        fn rename_object(
            &self,
            _dataset: DatasetId,
            _source: &str,
            _destination: &str,
        ) -> Result<()> {
            Err(Error::InvalidArgument("unsupported"))
        }
    }

    struct TestDirectory;

    impl Directory for TestDirectory {
        fn containers(&self, _kind: ContainerKind) -> Result<Vec<Container>> {
            Ok(Vec::new())
        }
        fn create(&self, _request: Create) -> Result<Container> {
            Err(Error::InvalidArgument("unsupported"))
        }
        fn delete(&self, _kind: ContainerKind, _name: &str, _revision: u64) -> Result<()> {
            Err(Error::InvalidArgument("unsupported"))
        }
        fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
            Ok(Box::new(()))
        }
    }

    fn sign_request_headers(
        method: &str,
        host: &str,
        target: &str,
        payload_hash: &str,
        ak: &str,
        sk: &str,
    ) -> (String, String) {
        let amz_date = "20261129T030000Z";
        let date = &amz_date[..8];
        let region = "us-east-1";
        let service = "s3";
        let signed = "host;x-amz-content-sha256;x-amz-date";
        let canon_hdrs =
            format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
        let canon_req = format!("{method}\n{target}\n\n{canon_hdrs}\n{signed}\n{payload_hash}");
        let canon_hash = sha256_hex(canon_req.as_bytes());
        let scope = format!("{date}/{region}/{service}/aws4_request");
        let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{canon_hash}");
        let k_date = hmac_sha256(format!("AWS4{sk}").as_bytes(), date.as_bytes()).unwrap();
        let k_region = hmac_sha256(&k_date, region.as_bytes()).unwrap();
        let k_service = hmac_sha256(&k_region, service.as_bytes()).unwrap();
        let k_signing = hmac_sha256(&k_service, b"aws4_request").unwrap();
        let sig = hex_encode_lower(&hmac_sha256(&k_signing, sts.as_bytes()).unwrap());
        let auth = format!(
            "AWS4-HMAC-SHA256 Credential={ak}/{scope}, SignedHeaders={signed}, Signature={sig}"
        );
        (amz_date.to_owned(), auth)
    }

    fn make_test_state(
        inner_s3_addr: SocketAddr,
        objects: Arc<TestObjects>,
    ) -> Arc<BranchProxyState> {
        let mut buckets = BTreeMap::new();
        buckets.insert("demo".to_owned(), DatasetId(1));
        Arc::new(BranchProxyState {
            objects,
            catalog: Arc::new(TestDirectory),
            buckets,
            static_credentials: vec![s3::Credential {
                access_key: "AKWRITE01".to_owned(),
                secret_key: "SKWRITE01".to_owned(),
                buckets: vec!["demo".to_owned()],
                read: true,
                write: true,
            }],
            authority: None,
            quarantine: Arc::new(auth::QuarantineSet::new()),
            writers: Arc::new(crate::shield::RecentWriterTracker::new()),
            shield: Arc::new(crate::shield::GatewayShieldDetector::with_defaults()),
            inner_s3_addr,
        })
    }

    async fn read_single_http_response(stream: &mut TcpStream) -> (String, Vec<u8>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF waiting for response head");
            buf.extend_from_slice(&tmp[..n]);
        };
        let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let content_len = head_str
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.trim()
                    .eq_ignore_ascii_case("content-length")
                    .then(|| v.trim().parse::<usize>().unwrap())
            })
            .unwrap_or(0);
        let mut body = buf[head_end + 4..].to_vec();
        while body.len() < content_len {
            let n = tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0, "unexpected EOF reading response body");
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);
        (head_str, body)
    }

    #[tokio::test]
    async fn unauthenticated_huge_content_length_returns_403_without_reading_body() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let objects = Arc::new(TestObjects::default());
        let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
        let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "PUT /demo/huge.bin HTTP/1.1\r\nHost: {proxy_addr}\r\nx-gamja-branch: exp\r\nContent-Length: 999999999999\r\n\r\n"
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let (head, _) = read_single_http_response(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 403 Forbidden"), "head: {head}");

        let _ = stop_tx.send(true);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn authenticated_huge_content_length_returns_413_without_oom() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let objects = Arc::new(TestObjects::default());
        let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
        let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

        let host = proxy_addr.to_string();
        let (amz_date, auth) = sign_request_headers(
            "PUT",
            &host,
            "/demo/huge.bin",
            "UNSIGNED-PAYLOAD",
            "AKWRITE01",
            "SKWRITE01",
        );
        let huge_len = MAX_BRANCH_BODY_BYTES + 1;
        let req = format!(
            "PUT /demo/huge.bin HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nAuthorization: {auth}\r\nContent-Length: {huge_len}\r\n\r\n"
        );
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();

        let (head, body) = read_single_http_response(&mut client).await;
        assert!(
            head.starts_with("HTTP/1.1 413 Payload Too Large"),
            "head: {head}"
        );
        assert!(String::from_utf8_lossy(&body).contains("EntityTooLarge"));

        let _ = stop_tx.send(true);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn malicious_chunk_size_overflow_returns_400_no_panic() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let objects = Arc::new(TestObjects::default());
        let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
        let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

        let host = proxy_addr.to_string();
        let (amz_date, auth) = sign_request_headers(
            "PUT",
            &host,
            "/demo/badchunk.bin",
            "UNSIGNED-PAYLOAD",
            "AKWRITE01",
            "SKWRITE01",
        );
        let req = format!(
            "PUT /demo/badchunk.bin HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: UNSIGNED-PAYLOAD\r\nAuthorization: {auth}\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffff\r\n"
        );
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client.write_all(req.as_bytes()).await.unwrap();

        let (head, _) = read_single_http_response(&mut client).await;
        assert!(head.starts_with("HTTP/1.1 400 Bad Request"), "head: {head}");

        let _ = stop_tx.send(true);
        srv.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn keepalive_main_followed_by_branch_is_isolated() {
        let inner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inner_addr = inner_listener.local_addr().unwrap();
        let inner_hits = Arc::new(AtomicUsize::new(0));
        let inner_hits_srv = Arc::clone(&inner_hits);
        let inner_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = inner_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&inner_hits_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let _ = sock.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nmain-v1")
                        .await;
                });
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let objects = Arc::new(TestObjects::default());
        let state = make_test_state(inner_addr, Arc::clone(&objects));
        let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

        let host = proxy_addr.to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        // Request #1: main latest over Keep-Alive
        let req1 =
            format!("GET /demo/k.txt HTTP/1.1\r\nHost: {host}\r\nConnection: keep-alive\r\n\r\n");
        client.write_all(req1.as_bytes()).await.unwrap();
        let (head1, body1) = read_single_http_response(&mut client).await;
        assert!(head1.starts_with("HTTP/1.1 200 OK"), "head1: {head1}");
        assert!(
            head1
                .to_ascii_lowercase()
                .contains("connection: keep-alive"),
            "head1: {head1}"
        );
        assert_eq!(body1, b"main-v1");

        // Request #2 on the SAME TCP socket: PUT to branch `exp`
        let payload = b"exp-v2";
        let payload_hash = sha256_hex(payload);
        let (amz_date, auth) = sign_request_headers(
            "PUT",
            &host,
            "/demo/k.txt",
            &payload_hash,
            "AKWRITE01",
            "SKWRITE01",
        );
        let req2 = format!(
            "PUT /demo/k.txt HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload_hash}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\n\r\n",
            payload.len()
        );
        client.write_all(req2.as_bytes()).await.unwrap();
        client.write_all(payload).await.unwrap();
        let (head2, _) = read_single_http_response(&mut client).await;
        assert!(head2.starts_with("HTTP/1.1 200 OK"), "head2: {head2}");
        assert!(
            head2.to_ascii_lowercase().contains("x-gamja-branch: exp"),
            "head2: {head2}"
        );

        // Request #3 on the SAME TCP socket: GET from branch `exp`
        let empty_hash = sha256_hex(b"");
        let (amz_date3, auth3) = sign_request_headers(
            "GET",
            &host,
            "/demo/k.txt",
            &empty_hash,
            "AKWRITE01",
            "SKWRITE01",
        );
        let req3 = format!(
            "GET /demo/k.txt HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date3}\r\nx-amz-content-sha256: {empty_hash}\r\nAuthorization: {auth3}\r\nConnection: close\r\n\r\n"
        );
        client.write_all(req3.as_bytes()).await.unwrap();
        let (head3, body3) = read_single_http_response(&mut client).await;
        assert!(head3.starts_with("HTTP/1.1 200 OK"), "head3: {head3}");
        assert!(
            head3.to_ascii_lowercase().contains("x-gamja-branch: exp"),
            "head3: {head3}"
        );
        assert_eq!(body3, b"exp-v2");

        // Inner main server MUST have only seen Request #1!
        assert_eq!(inner_hits.load(Ordering::SeqCst), 1);

        let _ = stop_tx.send(true);
        srv.await.unwrap().unwrap();
        inner_srv.abort();
    }

    #[tokio::test]
    async fn keepalive_main_put_and_pipelined_branch_put_are_isolated() {
        let inner_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inner_addr = inner_listener.local_addr().unwrap();
        let inner_hits = Arc::new(AtomicUsize::new(0));
        let inner_hits_srv = Arc::clone(&inner_hits);
        let inner_srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = inner_listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&inner_hits_srv);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 4096];
                    loop {
                        let Ok(n) = sock.read(&mut tmp).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                            && buf.len() >= pos + 4 + 7
                        {
                            break;
                        }
                    }
                    hits.fetch_add(1, Ordering::SeqCst);
                    let _ = sock
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let objects = Arc::new(TestObjects::default());
        let state = make_test_state(inner_addr, Arc::clone(&objects));
        let srv = tokio::spawn(serve_branch_proxy(proxy_listener, state, stop_rx));

        let host = proxy_addr.to_string();
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();

        // Pipeline Request #1 (main PUT Content-Length: 7) and Request #2 (exp PUT) in one TCP write.
        let req1 = format!(
            "PUT /demo/main.txt HTTP/1.1\r\nHost: {host}\r\nContent-Length: 7\r\n\r\nmain-v1"
        );
        let payload2 = b"exp-pipe";
        let payload2_hash = sha256_hex(payload2);
        let (amz_date, auth) = sign_request_headers(
            "PUT",
            &host,
            "/demo/main.txt",
            &payload2_hash,
            "AKWRITE01",
            "SKWRITE01",
        );
        let req2 = format!(
            "PUT /demo/main.txt HTTP/1.1\r\nHost: {host}\r\nx-gamja-branch: exp\r\nx-amz-date: {amz_date}\r\nx-amz-content-sha256: {payload2_hash}\r\nAuthorization: {auth}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload2.len()
        );
        let mut combined = Vec::new();
        combined.extend_from_slice(req1.as_bytes());
        combined.extend_from_slice(req2.as_bytes());
        combined.extend_from_slice(payload2);
        client.write_all(&combined).await.unwrap();

        let (head1, _) = read_single_http_response(&mut client).await;
        assert!(head1.starts_with("HTTP/1.1 200 OK"), "head1: {head1}");
        let (head2, _) = read_single_http_response(&mut client).await;
        assert!(head2.starts_with("HTTP/1.1 200 OK"), "head2: {head2}");
        assert!(
            head2.to_ascii_lowercase().contains("x-gamja-branch: exp"),
            "head2: {head2}"
        );

        assert_eq!(inner_hits.load(Ordering::SeqCst), 1);
        let stored = objects
            .data
            .lock()
            .unwrap()
            .get(&(1, format!("{BRANCH_ENVELOPE_PREFIX}exp\x1e\x1emain.txt")))
            .map(|(_, data)| data.clone());
        assert_eq!(stored.as_deref(), Some(b"exp-pipe".as_slice()));

        let _ = stop_tx.send(true);
        srv.await.unwrap().unwrap();
        inner_srv.abort();
    }

    #[tokio::test]
    async fn slowloris_partial_header_returns_408_cleanly() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let (stop_tx, stop_rx) = watch::channel(false);
        let objects = Arc::new(TestObjects::default());
        let state = make_test_state("127.0.0.1:1".parse().unwrap(), objects);
        let timeouts = ProxyTimeouts {
            head_read: Duration::from_millis(50),
            ..Default::default()
        };
        let srv = tokio::spawn(serve_branch_proxy_with_timeouts(
            proxy_listener,
            state,
            stop_rx,
            timeouts,
        ));

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(b"GET /demo/k.txt HTTP/1.1\r\nHost: localhost\r\n")
            .await
            .unwrap();

        let (head, _) = read_single_http_response(&mut client).await;
        assert!(
            head.starts_with("HTTP/1.1 408 Request Timeout"),
            "head: {head}"
        );

        let _ = stop_tx.send(true);
        srv.await.unwrap().unwrap();
    }
}
