//! Bounded PostgreSQL v3 backend message encoder.

use super::codec::resolve_format;
use bytes::{BufMut, BytesMut};
use contracts::rdb::{RdbColumnMeta, RdbError, RdbErrorCode, RdbResult};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Hard per-session cap on buffered pending outbound pgwire bytes before failing closed.
pub const DEFAULT_MAX_PENDING_OUTPUT_BYTES: usize = 8 * 1024 * 1024;
/// High-water mark for streaming flushes during multi-row result emission.
pub const FLUSH_HIGH_WATER_BYTES: usize = 256 * 1024;
/// Shrink retained buffer capacity after a flush if it grew past this threshold.
const SHRINK_CAPACITY_THRESHOLD_BYTES: usize = 1024 * 1024;
const INITIAL_CAPACITY_BYTES: usize = 1024;

/// Buffered PostgreSQL backend message encoder with deterministic pending-byte cap.
pub struct BackendBuf {
    buf: BytesMut,
    max_pending_bytes: usize,
    overflowed: bool,
}

impl Default for BackendBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl BackendBuf {
    pub fn new() -> Self {
        Self::with_max_pending_bytes(DEFAULT_MAX_PENDING_OUTPUT_BYTES)
    }

    pub fn with_max_pending_bytes(max_pending_bytes: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(INITIAL_CAPACITY_BYTES.min(max_pending_bytes.max(64))),
            max_pending_bytes,
            overflowed: false,
        }
    }

    pub fn len(&self) -> usize {
        self.buf.len()
    }

    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn max_pending_bytes(&self) -> usize {
        self.max_pending_bytes
    }

    pub fn is_overflowed(&self) -> bool {
        self.overflowed
    }

    pub fn should_flush(&self) -> bool {
        self.buf.len() >= FLUSH_HIGH_WATER_BYTES.min(self.max_pending_bytes)
    }

    pub fn check_overflow(&self) -> RdbResult<()> {
        if self.overflowed {
            return Err(RdbError::new(
                RdbErrorCode::OutOfMemory,
                format!(
                    "pgwire pending outbound buffer exceeded limit ({} bytes)",
                    self.max_pending_bytes
                ),
            ));
        }
        Ok(())
    }

    /// Clear any pending bytes and encode a single terminal protocol error frame.
    pub fn reset_for_fatal_error(&mut self, err: &RdbError) {
        self.buf.clear();
        self.overflowed = false;
        self.write_frame_unbounded(b'E', |b| {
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

    pub async fn flush_to<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> RdbResult<()> {
        if !self.buf.is_empty() {
            w.write_all(&self.buf)
                .await
                .map_err(|e| RdbError::internal(format!("PG write error: {e}")))?;
            self.buf.clear();
            if self.buf.capacity() > SHRINK_CAPACITY_THRESHOLD_BYTES {
                self.buf = BytesMut::with_capacity(INITIAL_CAPACITY_BYTES);
            }
        }
        w.flush()
            .await
            .map_err(|e| RdbError::internal(format!("PG flush error: {e}")))?;
        Ok(())
    }

    pub async fn flush_if_high_water<W: AsyncWrite + Unpin>(&mut self, w: &mut W) -> RdbResult<()> {
        if self.should_flush() && !self.overflowed {
            self.flush_to(w).await?;
        }
        Ok(())
    }

    fn write_frame(&mut self, tag: u8, payload: impl FnOnce(&mut BytesMut)) {
        if self.overflowed {
            return;
        }
        let start = self.buf.len();
        self.buf.put_u8(tag);
        let len_pos = self.buf.len();
        self.buf.put_i32(0);
        payload(&mut self.buf);
        let frame_len_usize = self.buf.len() - len_pos;
        if self.buf.len() > self.max_pending_bytes || i32::try_from(frame_len_usize).is_err() {
            self.buf.truncate(start);
            self.overflowed = true;
            return;
        }
        let frame_len = frame_len_usize as i32;
        self.buf[len_pos..len_pos + 4].copy_from_slice(&frame_len.to_be_bytes());
    }

    fn write_frame_unbounded(&mut self, tag: u8, payload: impl FnOnce(&mut BytesMut)) {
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

fn write_err_field(buf: &mut BytesMut, code: u8, val: &str) {
    buf.put_u8(code);
    buf.put_slice(val.as_bytes());
    buf.put_u8(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn backend_buf_fails_closed_at_pending_cap_and_flushes_at_high_water() {
        let mut buf = BackendBuf::with_max_pending_bytes(128);
        for _ in 0..40 {
            buf.parse_complete();
        }
        assert!(buf.is_overflowed());
        assert!(buf.len() <= 128);
        let err = buf.check_overflow().unwrap_err();
        assert_eq!(err.code, RdbErrorCode::OutOfMemory);

        buf.reset_for_fatal_error(&err);
        assert!(!buf.is_overflowed());
        let mut sink = Vec::new();
        buf.flush_to(&mut sink).await.unwrap();
        assert_eq!(sink.first().copied(), Some(b'E'));

        // High-water streaming flush keeps pending memory bounded across many rows.
        let mut stream_buf = BackendBuf::with_max_pending_bytes(512 * 1024);
        let mut out = Vec::new();
        let cell = vec![Some(vec![b'a'; 1024])];
        for _ in 0..400 {
            stream_buf.data_row(&cell);
            stream_buf.check_overflow().unwrap();
            stream_buf.flush_if_high_water(&mut out).await.unwrap();
            assert!(stream_buf.len() < FLUSH_HIGH_WATER_BYTES);
        }
        stream_buf.flush_to(&mut out).await.unwrap();
        assert!(out.len() > 400 * 1024);
    }
}
