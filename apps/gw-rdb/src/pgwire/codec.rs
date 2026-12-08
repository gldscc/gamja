//! PostgreSQL v3 wire protocol (`:5432`) frame reader and writer.

use super::preauth::{
    MAX_AUTH_FRAME_BYTES, MAX_STARTUP_PACKET_BYTES, PreAuthBytes, PreAuthLease,
    PreAuthMemoryBudget, STARTUP_PARAM_MAP_BASE_OVERHEAD_BYTES, read_bounded_preauth_body,
    startup_param_entry_bytes,
};
use bytes::{BufMut, BytesMut};
use contracts::rdb::{RdbColumnMeta, RdbError, RdbErrorCode, RdbResult};
use std::{collections::BTreeMap, sync::Arc};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PG_PROTOCOL_V3: i32 = 196_608;
pub const PG_SSL_REQUEST: i32 = 80_877_103;
pub const PG_CANCEL_REQUEST: i32 = 80_877_102;
const MAX_PG_FRAME_BYTES: usize = 32 * 1024 * 1024;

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

/// Read the next tagged frontend message, returning `Ok(None)` on clean EOF.
pub async fn read_frontend_message<R: AsyncRead + Unpin>(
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
    if len < 4 || (len as usize) > MAX_PG_FRAME_BYTES {
        return Err(RdbError::syntax("invalid PostgreSQL message length"));
    }
    let body_len = (len as usize) - 4;
    let mut body = vec![0u8; body_len];
    if body_len > 0 {
        reader
            .read_exact(&mut body)
            .await
            .map_err(|e| RdbError::internal(format!("PG payload read error: {e}")))?;
    }
    parse_frontend_message(tag, body).map(Some)
}

fn parse_frontend_message(tag: u8, body: Vec<u8>) -> RdbResult<FrontendMessage> {
    match tag {
        b'p' => Ok(FrontendMessage::Password(body)),
        b'Q' => {
            let (sql, _) = read_cstr(&body, 0)?;
            Ok(FrontendMessage::Query(sql))
        }
        b'P' => {
            let (name, pos) = read_cstr(&body, 0)?;
            let (sql, mut pos) = read_cstr(&body, pos)?;
            let nparams = read_i16(&body, &mut pos)?;
            if nparams < 0 {
                return Err(RdbError::syntax("negative Parse parameter count"));
            }
            let mut param_oids = Vec::with_capacity(nparams as usize);
            for _ in 0..nparams {
                param_oids.push(read_u32(&body, &mut pos)?);
            }
            Ok(FrontendMessage::Parse {
                name,
                sql,
                param_oids,
            })
        }
        b'B' => parse_bind_message(&body),
        b'D' => {
            let kind = *body
                .first()
                .ok_or_else(|| RdbError::syntax("empty Describe message"))?;
            let (name, _) = read_cstr(&body, 1)?;
            Ok(FrontendMessage::Describe { kind, name })
        }
        b'E' => {
            let (portal, mut pos) = read_cstr(&body, 0)?;
            let max_rows = read_i32(&body, &mut pos)?;
            Ok(FrontendMessage::Execute { portal, max_rows })
        }
        b'C' => {
            let kind = *body
                .first()
                .ok_or_else(|| RdbError::syntax("empty Close message"))?;
            let (name, _) = read_cstr(&body, 1)?;
            Ok(FrontendMessage::Close { kind, name })
        }
        b'H' => Ok(FrontendMessage::Flush),
        b'S' => Ok(FrontendMessage::Sync),
        b'd' => Ok(FrontendMessage::CopyData(body)),
        b'c' => Ok(FrontendMessage::CopyDone),
        b'f' => {
            let (msg, _) = read_cstr(&body, 0)?;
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

/// Buffered PostgreSQL backend message encoder.
pub struct BackendBuf {
    buf: BytesMut,
}

impl Default for BackendBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendBuf {
    pub fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(1024),
        }
    }

    pub async fn flush_to<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> RdbResult<()> {
        if !self.buf.is_empty() {
            w.write_all(&self.buf)
                .await
                .map_err(|e| RdbError::internal(format!("PG write error: {e}")))?;
            self.buf.clear();
        }
        w.flush()
            .await
            .map_err(|e| RdbError::internal(format!("PG flush error: {e}")))?;
        Ok(())
    }

    fn write_frame(&mut self, tag: u8, payload: impl FnOnce(&mut BytesMut)) {
        self.buf.put_u8(tag);
        let len_pos = self.buf.len();
        self.buf.put_i32(0);
        payload(&mut self.buf);
        let frame_len = (self.buf.len() - len_pos) as i32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&frame_len.to_be_bytes());
    }

    pub fn auth_ok(&mut self) {
        self.write_frame(b'R', |b| b.put_i32(0));
    }

    pub fn auth_cleartext(&mut self) {
        self.write_frame(b'R', |b| b.put_i32(3));
    }

    pub fn auth_sasl_scram(&mut self) {
        self.write_frame(b'R', |b| {
            b.put_i32(10);
            b.put_slice(b"SCRAM-SHA-256\0\0");
        });
    }

    pub fn auth_sasl_continue(&mut self, data: &str) {
        self.write_frame(b'R', |b| {
            b.put_i32(11);
            b.put_slice(data.as_bytes());
        });
    }

    pub fn auth_sasl_final(&mut self, data: &str) {
        self.write_frame(b'R', |b| {
            b.put_i32(12);
            b.put_slice(data.as_bytes());
        });
    }

    pub fn parameter_status(&mut self, key: &str, value: &str) {
        self.write_frame(b'S', |b| {
            b.put_slice(key.as_bytes());
            b.put_u8(0);
            b.put_slice(value.as_bytes());
            b.put_u8(0);
        });
    }

    pub fn backend_key_data(&mut self, pid: i32, secret: i32) {
        self.write_frame(b'K', |b| {
            b.put_i32(pid);
            b.put_i32(secret);
        });
    }

    pub fn ready_for_query(&mut self, tx_status: u8) {
        self.write_frame(b'Z', |b| b.put_u8(tx_status));
    }

    pub fn row_description(&mut self, columns: &[RdbColumnMeta], formats: &[i16]) {
        self.write_frame(b'T', |b| {
            b.put_i16(columns.len() as i16);
            for (idx, col) in columns.iter().enumerate() {
                let fmt = resolve_format(formats, idx);
                b.put_slice(col.name.as_bytes());
                b.put_u8(0);
                b.put_i32(col.table_oid as i32);
                b.put_i16(col.attr_num);
                b.put_i32(col.type_oid as i32);
                b.put_i16(super::types::pg_type_size(col.type_oid));
                b.put_i32(-1);
                b.put_i16(fmt);
            }
        });
    }

    pub fn data_row(&mut self, encoded_fields: &[Option<Vec<u8>>]) {
        self.write_frame(b'D', |b| {
            b.put_i16(encoded_fields.len() as i16);
            for field in encoded_fields {
                match field {
                    None => b.put_i32(-1),
                    Some(bytes) => {
                        b.put_i32(bytes.len() as i32);
                        b.put_slice(bytes);
                    }
                }
            }
        });
    }

    pub fn command_complete(&mut self, tag: &str) {
        self.write_frame(b'C', |b| {
            b.put_slice(tag.as_bytes());
            b.put_u8(0);
        });
    }

    pub fn empty_query_response(&mut self) {
        self.write_frame(b'I', |_| {});
    }

    pub fn parse_complete(&mut self) {
        self.write_frame(b'1', |_| {});
    }

    pub fn bind_complete(&mut self) {
        self.write_frame(b'2', |_| {});
    }

    pub fn close_complete(&mut self) {
        self.write_frame(b'3', |_| {});
    }

    pub fn no_data(&mut self) {
        self.write_frame(b'n', |_| {});
    }

    pub fn portal_suspended(&mut self) {
        self.write_frame(b's', |_| {});
    }

    pub fn parameter_description(&mut self, oids: &[u32]) {
        self.write_frame(b't', |b| {
            b.put_i16(oids.len() as i16);
            for &oid in oids {
                b.put_i32(oid as i32);
            }
        });
    }

    pub fn copy_in_response(&mut self, num_cols: i16) {
        self.write_frame(b'G', |b| {
            b.put_i8(0); // text format
            b.put_i16(num_cols);
            for _ in 0..num_cols {
                b.put_i16(0);
            }
        });
    }

    pub fn copy_out_response(&mut self, num_cols: i16) {
        self.write_frame(b'H', |b| {
            b.put_i8(0); // text format
            b.put_i16(num_cols);
            for _ in 0..num_cols {
                b.put_i16(0);
            }
        });
    }

    pub fn copy_data(&mut self, bytes: &[u8]) {
        self.write_frame(b'd', |b| b.put_slice(bytes));
    }

    pub fn copy_done(&mut self) {
        self.write_frame(b'c', |_| {});
    }

    pub fn error_response(&mut self, err: &RdbError) {
        self.write_frame(b'E', |b| {
            write_err_field(b, b'S', "ERROR");
            write_err_field(b, b'V', "ERROR");
            write_err_field(b, b'C', err.sqlstate());
            write_err_field(b, b'M', &err.message);
            if let Some(detail) = &err.detail {
                write_err_field(b, b'D', detail);
            }
            if let Some(hint) = &err.hint {
                write_err_field(b, b'H', hint);
            }
            b.put_u8(0);
        });
    }
}

pub fn resolve_format(formats: &[i16], col_idx: usize) -> i16 {
    match formats.len() {
        0 => 0,
        1 => formats[0],
        _ => formats.get(col_idx).copied().unwrap_or(0),
    }
}

fn write_err_field(buf: &mut BytesMut, code: u8, val: &str) {
    buf.put_u8(code);
    buf.put_slice(val.as_bytes());
    buf.put_u8(0);
}
