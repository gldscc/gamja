//! PostgreSQL v3 wire protocol (`:5432`) frame reader and writer.

use super::preauth::{
    MAX_AUTH_FRAME_BYTES, MAX_STARTUP_PACKET_BYTES, PreAuthBytes, PreAuthLease,
    PreAuthMemoryBudget, STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES, read_bounded_preauth_body,
    startup_param_entry_bytes,
};
use contracts::rdb::{RdbError, RdbErrorCode, RdbResult};
use gateway_kit::http::BodyByteBudget;
use std::{collections::BTreeMap, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt};

pub const PG_PROTOCOL_V3: i32 = 196_608;
pub const PG_SSL_REQUEST: i32 = 80_877_103;
pub const PG_CANCEL_REQUEST: i32 = 80_877_102;
/// Minimum configurable post-auth pgwire frontend frame ceiling (`64 KiB`).
pub const MIN_PG_FRAME_BYTES: usize = 64 * 1024;
/// Default post-auth pgwire frontend frame ceiling (`4 MiB`).
pub const DEFAULT_MAX_PG_FRAME_BYTES: usize = 4 * 1024 * 1024;
/// Maximum configurable post-auth pgwire frontend frame ceiling (`8 MiB`).
pub const MAX_PG_FRAME_BYTES_CEILING: usize = 8 * 1024 * 1024;
/// Default node-wide shared memory admission budget across active pgwire frames (`32 MiB`).
pub const DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES: usize = 32 * 1024 * 1024;
/// Maximum scratch buffer capacity retained per idle pgwire connection (`64 KiB`).
pub const PG_FRAME_IDLE_RETAIN_BYTES: usize = 64 * 1024;

/// Clamp a configured pgwire frame ceiling into `[MIN_PG_FRAME_BYTES, MAX_PG_FRAME_BYTES_CEILING]`.
pub const fn clamp_max_pg_frame_bytes(bytes: usize) -> usize {
    if bytes < MIN_PG_FRAME_BYTES {
        MIN_PG_FRAME_BYTES
    } else if bytes > MAX_PG_FRAME_BYTES_CEILING {
        MAX_PG_FRAME_BYTES_CEILING
    } else {
        bytes
    }
}

/// Initial untagged packet sent by a PostgreSQL client upon TCP connect.
#[derive(Debug)]
pub enum StartupPacket {
    SslRequest,
    CancelRequest {
        pid: i32,
        secret: i32,
    },
    Startup {
        params: BTreeMap<String, String>,
        lease: PreAuthLease,
    },
}

/// Tagged frontend message sent after startup completes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FrontendMessage {
    Password(Vec<u8>),
    Query(String),
    Parse {
        name: String,
        sql: String,
        param_oids: Vec<u32>,
    },
    Bind {
        portal: String,
        statement: String,
        param_formats: Vec<i16>,
        params: Vec<Option<Vec<u8>>>,
        result_formats: Vec<i16>,
    },
    Describe {
        kind: u8,
        name: String,
    },
    Execute {
        portal: String,
        max_rows: i32,
    },
    Close {
        kind: u8,
        name: String,
    },
    Flush,
    Sync,
    CopyData(Vec<u8>),
    CopyDone,
    CopyFail(String),
    Terminate,
}

/// Read the untagged startup packet (`SSLRequest`, `CancelRequest`, or `StartupMessage`).
///
/// Validates the packet code and exact/bounded length before allocating any payload buffer,
/// accounts both raw input and owned parsed parameters against `budget`, and keeps the
/// parameter lease attached to `StartupPacket::Startup`.
pub async fn read_startup_packet<R: AsyncRead + Unpin>(
    reader: &mut R,
    budget: &Arc<PreAuthMemoryBudget>,
) -> RdbResult<StartupPacket> {
    let len = reader
        .read_i32()
        .await
        .map_err(|e| RdbError::internal(format!("failed reading PG startup length: {e}")))?;
    if len < 8 {
        return Err(RdbError::syntax("invalid PostgreSQL startup packet length"));
    }
    let code = reader
        .read_i32()
        .await
        .map_err(|e| RdbError::internal(format!("failed reading PG startup code: {e}")))?;
    match code {
        PG_SSL_REQUEST => {
            if len != 8 {
                return Err(RdbError::syntax("malformed SSLRequest packet length"));
            }
            Ok(StartupPacket::SslRequest)
        }
        PG_CANCEL_REQUEST => {
            if len != 16 {
                return Err(RdbError::syntax("malformed CancelRequest packet length"));
            }
            let mut body = [0u8; 8];
            reader.read_exact(&mut body).await.map_err(|e| {
                RdbError::internal(format!("failed reading PG CancelRequest payload: {e}"))
            })?;
            let pid = i32::from_be_bytes([body[0], body[1], body[2], body[3]]);
            let secret = i32::from_be_bytes([body[4], body[5], body[6], body[7]]);
            Ok(StartupPacket::CancelRequest { pid, secret })
        }
        PG_PROTOCOL_V3 => {
            let total_len = len as usize;
            if total_len > MAX_STARTUP_PACKET_BYTES {
                return Err(RdbError::syntax(
                    "PostgreSQL startup packet exceeds maximum length",
                ));
            }
            let body = read_bounded_preauth_body(
                reader,
                total_len - 8,
                budget,
                "failed reading PG startup payload",
            )
            .await?;
            let mut params = BTreeMap::new();
            let mut params_lease = budget.lease();
            let mut pos = 0;
            while pos < body.len() && body[pos] != 0 {
                let (k, next) = read_cstr_slice(&body, pos)?;
                let (v, after) = read_cstr_slice(&body, next)?;
                let base_overhead =
                    usize::from(params.is_empty()) * STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES;
                let entry_bytes =
                    base_overhead.saturating_add(startup_param_entry_bytes(k.len(), v.len()));
                if !params_lease.try_reserve(entry_bytes) {
                    return Err(RdbError::internal("pgwire pre-auth memory budget exceeded"));
                }
                let (key, val) = (k.to_owned(), v.to_owned());
                let extra_cap =
                    key.capacity().saturating_sub(k.len()) + val.capacity().saturating_sub(v.len());
                if extra_cap > 0 && !params_lease.try_reserve(extra_cap) {
                    return Err(RdbError::internal("pgwire pre-auth memory budget exceeded"));
                }
                let key_cap = key.capacity();
                if let Some(prev) = params.insert(key, val) {
                    params_lease.release(startup_param_entry_bytes(key_cap, prev.capacity()));
                }
                pos = after;
            }
            drop(body);
            Ok(StartupPacket::Startup {
                params,
                lease: params_lease,
            })
        }
        other => Err(RdbError::feature_not_supported(format!(
            "unsupported PostgreSQL protocol version {other}"
        ))),
    }
}

/// Read an unauthenticated password/SASL (`'p'`) message with strict frame and budget bounds,
/// returning owned bytes paired with their live [`PreAuthLease`].
pub async fn read_auth_password_message<R: AsyncRead + Unpin>(
    reader: &mut R,
    budget: &Arc<PreAuthMemoryBudget>,
    expected_label: &str,
) -> RdbResult<PreAuthBytes> {
    let mut tag_buf = [0u8; 1];
    match reader.read(&mut tag_buf).await {
        Ok(0) => {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                format!("missing {expected_label}"),
            ));
        }
        Ok(_) => {}
        Err(e) => return Err(RdbError::internal(format!("PG auth read error: {e}"))),
    }
    if tag_buf[0] != b'p' {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            format!("expected {expected_label}"),
        ));
    }
    let len = reader
        .read_i32()
        .await
        .map_err(|e| RdbError::internal(format!("PG auth length read error: {e}")))?;
    if len < 4 || (len as usize) > MAX_AUTH_FRAME_BYTES {
        return Err(RdbError::syntax(
            "invalid PostgreSQL authentication message length",
        ));
    }
    read_bounded_preauth_body(
        reader,
        (len as usize) - 4,
        budget,
        "PG auth payload read error",
    )
    .await
}

/// Bounded per-connection PostgreSQL v3 frame reader gated by a shared node-wide
/// [`BodyByteBudget`], shrinking oversized scratch buffers after each frame so
/// idle connections never retain peak-sized allocations.
pub struct PgFrameReader {
    max_frame_bytes: usize,
    budget: Arc<BodyByteBudget>,
    buf: Vec<u8>,
}

impl PgFrameReader {
    pub fn new(max_frame_bytes: usize, budget: Arc<BodyByteBudget>) -> Self {
        Self {
            max_frame_bytes: clamp_max_pg_frame_bytes(max_frame_bytes),
            budget,
            buf: Vec::new(),
        }
    }

    pub const fn max_frame_bytes(&self) -> usize {
        self.max_frame_bytes
    }

    /// Read the next tagged frontend message, returning `Ok(None)` on clean EOF.
    pub async fn read_message<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
    ) -> RdbResult<Option<FrontendMessage>> {
        let mut tag_buf = [0u8; 1];
        match reader.read(&mut tag_buf).await {
            Ok(0) => return Ok(None),
            Ok(_) => {}
            Err(e) => return Err(RdbError::internal(format!("PG read error: {e}"))),
        }
        let tag = tag_buf[0];
        let len = reader
            .read_i32()
            .await
            .map_err(|e| RdbError::internal(format!("PG length read error: {e}")))?;
        if len < 4 {
            return Err(RdbError::syntax("invalid PostgreSQL message length"));
        }
        let frame_len = len as usize;
        if frame_len > self.max_frame_bytes {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!(
                    "PostgreSQL frame length {frame_len} exceeds limit of {} bytes",
                    self.max_frame_bytes
                ),
            ));
        }
        let body_len = frame_len - 4;
        let _lease = self.budget.try_reserve(body_len).ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::OutOfMemory,
                "pgwire frame memory admission budget exceeded",
            )
        })?;
        self.buf.clear();
        self.buf.resize(body_len, 0);
        if body_len > 0
            && let Err(e) = reader.read_exact(&mut self.buf[..body_len]).await
        {
            self.shrink_idle_buffer();
            return Err(RdbError::internal(format!("PG payload read error: {e}")));
        }
        let parsed = parse_frontend_message(tag, &self.buf[..body_len]).map(Some);
        self.shrink_idle_buffer();
        parsed
    }

    fn shrink_idle_buffer(&mut self) {
        self.buf.clear();
        if self.buf.capacity() > PG_FRAME_IDLE_RETAIN_BYTES {
            self.buf = Vec::new();
        }
    }
}

fn parse_frontend_message(tag: u8, body: &[u8]) -> RdbResult<FrontendMessage> {
    match tag {
        b'p' => Ok(FrontendMessage::Password(body.to_vec())),
        b'Q' => {
            let (sql, _) = read_cstr(body, 0)?;
            Ok(FrontendMessage::Query(sql))
        }
        b'P' => {
            let (name, pos) = read_cstr(body, 0)?;
            let (sql, mut pos) = read_cstr(body, pos)?;
            let nparams = read_i16(body, &mut pos)?;
            if nparams < 0 {
                return Err(RdbError::syntax("negative Parse parameter count"));
            }
            let mut param_oids = Vec::with_capacity(nparams as usize);
            for _ in 0..nparams {
                param_oids.push(read_u32(body, &mut pos)?);
            }
            Ok(FrontendMessage::Parse {
                name,
                sql,
                param_oids,
            })
        }
        b'B' => parse_bind_message(body),
        b'D' => {
            let kind = *body
                .first()
                .ok_or_else(|| RdbError::syntax("empty Describe message"))?;
            let (name, _) = read_cstr(body, 1)?;
            Ok(FrontendMessage::Describe { kind, name })
        }
        b'E' => {
            let (portal, mut pos) = read_cstr(body, 0)?;
            let max_rows = read_i32(body, &mut pos)?;
            Ok(FrontendMessage::Execute { portal, max_rows })
        }
        b'C' => {
            let kind = *body
                .first()
                .ok_or_else(|| RdbError::syntax("empty Close message"))?;
            let (name, _) = read_cstr(body, 1)?;
            Ok(FrontendMessage::Close { kind, name })
        }
        b'H' => Ok(FrontendMessage::Flush),
        b'S' => Ok(FrontendMessage::Sync),
        b'd' => Ok(FrontendMessage::CopyData(body.to_vec())),
        b'c' => Ok(FrontendMessage::CopyDone),
        b'f' => {
            let (msg, _) = read_cstr(body, 0)?;
            Ok(FrontendMessage::CopyFail(msg))
        }
        b'X' => Ok(FrontendMessage::Terminate),
        other => Err(RdbError::feature_not_supported(format!(
            "unsupported PostgreSQL frontend message tag 0x{other:02x}"
        ))),
    }
}

fn parse_bind_message(body: &[u8]) -> RdbResult<FrontendMessage> {
    let (portal, pos) = read_cstr(body, 0)?;
    let (statement, mut pos) = read_cstr(body, pos)?;
    let nfmt = read_i16(body, &mut pos)?;
    if nfmt < 0 {
        return Err(RdbError::syntax("negative Bind format count"));
    }
    let mut param_formats = Vec::with_capacity(nfmt as usize);
    for _ in 0..nfmt {
        param_formats.push(read_i16(body, &mut pos)?);
    }
    let nparams = read_i16(body, &mut pos)?;
    if nparams < 0 {
        return Err(RdbError::syntax("negative Bind parameter count"));
    }
    let mut params = Vec::with_capacity(nparams as usize);
    for _ in 0..nparams {
        let len = read_i32(body, &mut pos)?;
        if len < 0 {
            params.push(None);
        } else {
            let end = pos.saturating_add(len as usize);
            if end > body.len() {
                return Err(RdbError::syntax("truncated Bind parameter value"));
            }
            params.push(Some(body[pos..end].to_vec()));
            pos = end;
        }
    }
    let nres = read_i16(body, &mut pos)?;
    if nres < 0 {
        return Err(RdbError::syntax("negative Bind result format count"));
    }
    let mut result_formats = Vec::with_capacity(nres as usize);
    for _ in 0..nres {
        result_formats.push(read_i16(body, &mut pos)?);
    }
    Ok(FrontendMessage::Bind {
        portal,
        statement,
        param_formats,
        params,
        result_formats,
    })
}

/// Parse a `SASLInitialResponse` body (`'p'` payload): `(mechanism, client_first_bytes)`.
pub fn parse_sasl_initial_response(body: &[u8]) -> RdbResult<(&str, &[u8])> {
    let (mech, mut pos) = read_cstr_slice(body, 0)?;
    let len = read_i32(body, &mut pos)?;
    if len < 0 {
        return Ok((mech, &[]));
    }
    let end = pos.saturating_add(len as usize);
    if end > body.len() {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "truncated SASLInitialResponse",
        ));
    }
    Ok((mech, &body[pos..end]))
}

/// Extract a C-string password from a `PasswordMessage` (`'p'`) body.
pub fn parse_cleartext_password(body: &[u8]) -> RdbResult<&str> {
    let (pw, _) = read_cstr_slice(body, 0)?;
    Ok(pw)
}

fn read_cstr_slice(buf: &[u8], start: usize) -> RdbResult<(&str, usize)> {
    if start > buf.len() {
        return Err(RdbError::syntax("truncated PostgreSQL string"));
    }
    let rel = buf[start..]
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| RdbError::syntax("unterminated PostgreSQL C-string"))?;
    let s = std::str::from_utf8(&buf[start..start + rel])
        .map_err(|_| RdbError::invalid_text_rep("invalid UTF-8 in PostgreSQL message"))?;
    Ok((s, start + rel + 1))
}

fn read_cstr(buf: &[u8], start: usize) -> RdbResult<(String, usize)> {
    let (s, next) = read_cstr_slice(buf, start)?;
    Ok((s.to_owned(), next))
}

fn read_i16(buf: &[u8], pos: &mut usize) -> RdbResult<i16> {
    let end = pos.saturating_add(2);
    if end > buf.len() {
        return Err(RdbError::syntax("truncated i16 in PostgreSQL message"));
    }
    let val = i16::from_be_bytes([buf[*pos], buf[*pos + 1]]);
    *pos = end;
    Ok(val)
}

fn read_i32(buf: &[u8], pos: &mut usize) -> RdbResult<i32> {
    let end = pos.saturating_add(4);
    if end > buf.len() {
        return Err(RdbError::syntax("truncated i32 in PostgreSQL message"));
    }
    let val = i32::from_be_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos = end;
    Ok(val)
}

fn read_u32(buf: &[u8], pos: &mut usize) -> RdbResult<u32> {
    read_i32(buf, pos).map(|v| v as u32)
}

pub use super::backend_buf::{
    BackendBuf, DEFAULT_MAX_PENDING_OUTPUT_BYTES, FLUSH_HIGH_WATER_BYTES,
};

pub fn resolve_format(formats: &[i16], col_idx: usize) -> i16 {
    match formats.len() {
        0 => 0,
        1 => formats[0],
        _ => formats.get(col_idx).copied().unwrap_or(0),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn encode_query_frame(sql: &str) -> Vec<u8> {
        let len = (4 + sql.len() + 1) as i32;
        let mut frame = Vec::with_capacity(1 + len as usize);
        frame.push(b'Q');
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(sql.as_bytes());
        frame.push(0);
        frame
    }

    #[test]
    fn clamp_max_pg_frame_bytes_enforces_bounds() {
        assert_eq!(clamp_max_pg_frame_bytes(0), MIN_PG_FRAME_BYTES);
        assert_eq!(clamp_max_pg_frame_bytes(1024), MIN_PG_FRAME_BYTES);
        assert_eq!(
            clamp_max_pg_frame_bytes(DEFAULT_MAX_PG_FRAME_BYTES),
            DEFAULT_MAX_PG_FRAME_BYTES
        );
        assert_eq!(
            clamp_max_pg_frame_bytes(32 * 1024 * 1024),
            MAX_PG_FRAME_BYTES_CEILING
        );
    }

    #[tokio::test]
    async fn pg_frame_reader_rejects_oversized_frame_with_sqlstate_53200() {
        let budget = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
        let mut reader = PgFrameReader::new(MIN_PG_FRAME_BYTES, Arc::clone(&budget));
        assert_eq!(reader.max_frame_bytes(), MIN_PG_FRAME_BYTES);

        let oversized_len = (MIN_PG_FRAME_BYTES + 1) as i32;
        let mut raw = Vec::new();
        raw.push(b'Q');
        raw.extend_from_slice(&oversized_len.to_be_bytes());
        let mut cursor = std::io::Cursor::new(raw);

        let err = reader.read_message(&mut cursor).await.unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);
        assert_eq!(err.sqlstate(), "53200");
        assert_eq!(budget.in_use(), 0);
    }

    #[tokio::test]
    async fn pg_frame_reader_enforces_shared_budget_under_concurrency_and_releases() {
        // Budget allows one 128 KiB frame at a time, not two concurrently.
        let budget = Arc::new(BodyByteBudget::new(160 * 1024));
        let mut reader_a = PgFrameReader::new(DEFAULT_MAX_PG_FRAME_BYTES, Arc::clone(&budget));
        let mut reader_b = PgFrameReader::new(DEFAULT_MAX_PG_FRAME_BYTES, Arc::clone(&budget));

        let payload_len = 128 * 1024;
        let sql_a = "a".repeat(payload_len);
        let frame_a = encode_query_frame(&sql_a);

        // Stream A sends only the header first so reader_a holds its 128 KiB budget lease
        // while awaiting the body bytes.
        let (mut writer_a, mut stream_a) = tokio::io::duplex(256 * 1024);
        writer_a.write_all(&frame_a[..5]).await.unwrap();

        let task_a = tokio::spawn(async move {
            let msg = reader_a.read_message(&mut stream_a).await?;
            Ok::<_, RdbError>((msg, reader_a.buf.capacity()))
        });

        // Wait until task_a has reserved its lease against the shared budget.
        for _ in 0..50 {
            if budget.in_use() >= payload_len {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert_eq!(budget.in_use(), payload_len + 1);

        // Concurrent reader_b requesting another 128 KiB frame must fail closed with 53200.
        let frame_b = encode_query_frame(&"b".repeat(payload_len));
        let mut cursor_b = std::io::Cursor::new(frame_b.clone());
        let err = reader_b.read_message(&mut cursor_b).await.unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);
        assert_eq!(err.sqlstate(), "53200");

        // Complete stream A so its lease is released and oversized buffer is shrunk.
        writer_a.write_all(&frame_a[5..]).await.unwrap();
        let (msg_a, cap_a) = task_a.await.unwrap().unwrap();
        assert_eq!(msg_a, Some(FrontendMessage::Query(sql_a)));
        assert!(cap_a <= PG_FRAME_IDLE_RETAIN_BYTES);
        assert_eq!(budget.in_use(), 0);

        // Now reader_b succeeds once the shared budget is freed.
        let mut cursor_b_retry = std::io::Cursor::new(frame_b);
        let msg_b = reader_b.read_message(&mut cursor_b_retry).await.unwrap();
        assert!(matches!(msg_b, Some(FrontendMessage::Query(_))));
        assert_eq!(budget.in_use(), 0);
    }

    #[tokio::test]
    async fn pg_frame_reader_shrinks_oversized_buffer_and_reuses_small_buffer() {
        let budget = Arc::new(BodyByteBudget::new(DEFAULT_PG_FRAME_MEMORY_BUDGET_BYTES));
        let mut reader = PgFrameReader::new(DEFAULT_MAX_PG_FRAME_BYTES, Arc::clone(&budget));

        let large_sql = "x".repeat(256 * 1024);
        let mut large_cursor = std::io::Cursor::new(encode_query_frame(&large_sql));
        let msg = reader.read_message(&mut large_cursor).await.unwrap();
        assert_eq!(msg, Some(FrontendMessage::Query(large_sql)));
        assert_eq!(reader.buf.capacity(), 0);

        let small_sql = "SELECT 1";
        let mut small_cursor = std::io::Cursor::new(encode_query_frame(small_sql));
        let msg = reader.read_message(&mut small_cursor).await.unwrap();
        assert_eq!(msg, Some(FrontendMessage::Query(small_sql.into())));
        let retained_cap = reader.buf.capacity();
        assert!(retained_cap > 0 && retained_cap <= PG_FRAME_IDLE_RETAIN_BYTES);
        assert_eq!(budget.in_use(), 0);
    }
}
