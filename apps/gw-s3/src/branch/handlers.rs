//! S3 branched request dispatcher and method handlers (`LIST`/`HEAD`/`GET`/`PUT`/`DELETE`).

use super::BranchProxyState;
use super::http_wire::{
    MAX_BRANCH_BODY_BYTES, ParsedRequestHead, ProxyTimeouts, RawHttpRequest,
    branch_response_headers, map_object_error, parse_bucket_key_query, pre_authorize_request,
    read_full_body_with_limit, verify_payload_or_signature, write_all_timed, write_error_xml,
    xml_escape,
};
use contracts::branch::{BranchSelector, MAIN_BRANCH};
use model::{ChunkId, DatasetId, Error, ObjectCondition, Result};
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use tokio::net::TcpStream;

pub(super) const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";

#[derive(Clone, Copy)]
pub(super) struct ResponseMode {
    pub keep_alive: bool,
    pub write_timeout: Duration,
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

struct BranchContext<'a> {
    state: &'a BranchProxyState,
    selector: &'a BranchSelector,
    dataset: DatasetId,
    mode: ResponseMode,
}

pub(super) fn encode_branch_key_envelope(selector: &BranchSelector, key: &str) -> Result<String> {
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

async fn write_invalid_arg(client: &mut TcpStream, mode: ResponseMode, err: Error) -> bool {
    write_error_xml(
        client,
        400,
        "Bad Request",
        "InvalidArgument",
        &err.to_string(),
        mode.keep_alive,
        mode.write_timeout,
    )
    .await
        && mode.keep_alive
}

async fn write_worker_failed(client: &mut TcpStream, mode: ResponseMode) -> bool {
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

pub(super) async fn process_branched_request(
    client: &mut TcpStream,
    carry: &mut Vec<u8>,
    state: &BranchProxyState,
    selector: &BranchSelector,
    parsed: ParsedRequestHead,
    timeouts: ProxyTimeouts,
    mode: ResponseMode,
) -> bool {
    let (bucket, key_opt, query) = match parse_bucket_key_query(&parsed.target) {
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
    let ctx = BranchContext {
        state,
        selector,
        dataset: target.dataset,
        mode,
    };
    match (req.method.as_str(), target.key.as_deref()) {
        ("GET", None) => list_objects(client, &ctx, &target.bucket, &target.query).await,
        ("HEAD", Some(key)) => head_object(client, &ctx, key).await,
        ("GET", Some(key)) => get_object(client, &ctx, key).await,
        ("PUT", Some(key)) => put_object(client, &ctx, key, &req.body).await,
        ("DELETE", Some(key)) => delete_object(client, &ctx, key).await,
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

async fn list_objects(
    client: &mut TcpStream,
    ctx: &BranchContext<'_>,
    bucket: &str,
    query: &BTreeMap<String, String>,
) -> bool {
    let prefix = query.get("prefix").cloned().unwrap_or_default();
    let after = query
        .get("continuation-token")
        .or_else(|| query.get("marker"))
        .cloned();
    let limit = query
        .get("max-keys")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(128)
        .clamp(1, 128);

    let env_prefix = match encode_branch_key_envelope(ctx.selector, &prefix) {
        Ok(p) => p,
        Err(err) => return write_invalid_arg(client, ctx.mode, err).await,
    };
    let env_after = match after
        .as_deref()
        .map(|a| encode_branch_key_envelope(ctx.selector, a))
        .transpose()
    {
        Ok(a) => a,
        Err(err) => return write_invalid_arg(client, ctx.mode, err).await,
    };

    let objects = Arc::clone(&ctx.state.objects);
    let ds = ctx.dataset;
    let page_res = tokio::task::spawn_blocking(move || {
        objects.list_objects(ds, &env_prefix, env_after.as_deref(), limit)
    })
    .await;

    let page = match page_res {
        Ok(Ok(page)) => page,
        Ok(Err(err)) => {
            return map_object_error(client, err, ctx.mode.keep_alive, ctx.mode.write_timeout)
                .await
                && ctx.mode.keep_alive;
        }
        Err(_) => return write_worker_failed(client, ctx.mode).await,
    };

    let mut contents = String::new();
    for obj in &page.objects {
        let clean_key = strip_branch_prefix(&obj.key, ctx.selector);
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
                xml_escape(strip_branch_prefix(c, ctx.selector))
            )
        })
        .unwrap_or_default();
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>{}{}</ListBucketResult>",
        xml_escape(bucket),
        xml_escape(&prefix),
        page.objects.len(),
        limit,
        truncated,
        next_xml,
        contents
    );
    let branch_hdr = branch_response_headers(ctx.selector);
    let conn = ctx.mode.conn_header();
    let hdr = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n{}Connection: {conn}\r\n\r\n",
        xml.len(),
        branch_hdr
    );
    write_all_timed(client, hdr.as_bytes(), ctx.mode.write_timeout).await
        && write_all_timed(client, xml.as_bytes(), ctx.mode.write_timeout).await
        && ctx.mode.keep_alive
}

async fn head_object(client: &mut TcpStream, ctx: &BranchContext<'_>, key: &str) -> bool {
    let env_key = match encode_branch_key_envelope(ctx.selector, key) {
        Ok(k) => k,
        Err(err) => return write_invalid_arg(client, ctx.mode, err).await,
    };
    let objects = Arc::clone(&ctx.state.objects);
    let ds = ctx.dataset;
    let res = tokio::task::spawn_blocking(move || objects.head_object(ds, &env_key)).await;
    match res {
        Ok(Ok(info)) => {
            let etag = chunk_etag(info.content_hash);
            let branch_hdr = branch_response_headers(ctx.selector);
            let conn = ctx.mode.conn_header();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{}\"\r\n{}Connection: {conn}\r\n\r\n",
                info.size, etag, branch_hdr
            );
            write_all_timed(client, hdr.as_bytes(), ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Ok(Err(err)) => {
            map_object_error(client, err, ctx.mode.keep_alive, ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Err(_) => write_worker_failed(client, ctx.mode).await,
    }
}

async fn get_object(client: &mut TcpStream, ctx: &BranchContext<'_>, key: &str) -> bool {
    let env_key = match encode_branch_key_envelope(ctx.selector, key) {
        Ok(k) => k,
        Err(err) => return write_invalid_arg(client, ctx.mode, err).await,
    };
    let objects = Arc::clone(&ctx.state.objects);
    let ds = ctx.dataset;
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
            let branch_hdr = branch_response_headers(ctx.selector);
            let conn = ctx.mode.conn_header();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{}\"\r\n{}Connection: {conn}\r\n\r\n",
                data.len(),
                etag,
                branch_hdr
            );
            write_all_timed(client, hdr.as_bytes(), ctx.mode.write_timeout).await
                && write_all_timed(client, &data, ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Ok(Err(err)) => {
            map_object_error(client, err, ctx.mode.keep_alive, ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Err(_) => write_worker_failed(client, ctx.mode).await,
    }
}

async fn put_object(
    client: &mut TcpStream,
    ctx: &BranchContext<'_>,
    key: &str,
    body: &[u8],
) -> bool {
    let env_key = match encode_branch_key_envelope(ctx.selector, key) {
        Ok(k) => k,
        Err(err) => return write_invalid_arg(client, ctx.mode, err).await,
    };
    let objects = Arc::clone(&ctx.state.objects);
    let ds = ctx.dataset;
    let payload = body.to_vec();
    let res = tokio::task::spawn_blocking(move || {
        objects.put_object_bytes(ds, &env_key, &payload, ObjectCondition::Any, &[])
    })
    .await;
    match res {
        Ok(Ok(info)) => {
            let etag = chunk_etag(info.content_hash);
            let branch_hdr = branch_response_headers(ctx.selector);
            let conn = ctx.mode.conn_header();
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"{}\"\r\n{}Connection: {conn}\r\n\r\n",
                etag, branch_hdr
            );
            write_all_timed(client, hdr.as_bytes(), ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Ok(Err(err)) => {
            map_object_error(client, err, ctx.mode.keep_alive, ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Err(_) => write_worker_failed(client, ctx.mode).await,
    }
}

async fn delete_object(client: &mut TcpStream, ctx: &BranchContext<'_>, key: &str) -> bool {
    let env_key = match encode_branch_key_envelope(ctx.selector, key) {
        Ok(k) => k,
        Err(err) => return write_invalid_arg(client, ctx.mode, err).await,
    };
    let objects = Arc::clone(&ctx.state.objects);
    let ds = ctx.dataset;
    let res = tokio::task::spawn_blocking(move || {
        objects.delete_object(ds, &env_key, ObjectCondition::Any)
    })
    .await;
    match res {
        Ok(Ok(())) | Ok(Err(Error::NotFound)) => {
            let branch_hdr = branch_response_headers(ctx.selector);
            let conn = ctx.mode.conn_header();
            let hdr = format!(
                "HTTP/1.1 204 No Content\r\n{}Connection: {conn}\r\n\r\n",
                branch_hdr
            );
            write_all_timed(client, hdr.as_bytes(), ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Ok(Err(err)) => {
            map_object_error(client, err, ctx.mode.keep_alive, ctx.mode.write_timeout).await
                && ctx.mode.keep_alive
        }
        Err(_) => write_worker_failed(client, ctx.mode).await,
    }
}
