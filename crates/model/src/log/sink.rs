//! Structured log emission sinks (`stderr`, bounded in-process capture taps, and generic `std::io::Write` targets).

use super::{Field, LogFormat, LogLevel, format::format_record_into};
use crate::time::now_ms;
use parking_lot::Mutex;
use std::{
    io::{self, Write as IoWrite},
    sync::atomic::{AtomicU64, AtomicUsize, Ordering},
};

const MAX_CAPTURE_BYTES: usize = 1024 * 1024;

struct CaptureTap {
    id: u64,
    min_level: LogLevel,
    buf: String,
}

static NEXT_CAPTURE_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_CAPTURES: AtomicUsize = AtomicUsize::new(0);
static CAPTURE_TAPS: Mutex<Vec<CaptureTap>> = Mutex::new(Vec::new());

/// Scoped in-process tap capturing formatted [`model::log`] records at or above
/// `min_level` across all threads. Bounded to 1 MiB per capture guard and
/// deregistered automatically on drop.
pub struct LogCapture {
    id: u64,
}

impl LogCapture {
    /// Start capturing formatted [`model::log`] records at or above `min_level`.
    pub fn new(min_level: LogLevel) -> Self {
        let id = NEXT_CAPTURE_ID.fetch_add(1, Ordering::Relaxed);
        let mut taps = CAPTURE_TAPS.lock();
        taps.push(CaptureTap {
            id,
            min_level,
            buf: String::new(),
        });
        ACTIVE_CAPTURES.fetch_add(1, Ordering::Release);
        Self { id }
    }

    /// Return a snapshot of all log lines captured so far.
    pub fn snapshot(&self) -> String {
        let taps = CAPTURE_TAPS.lock();
        taps.iter()
            .find(|tap| tap.id == self.id)
            .map(|tap| tap.buf.clone())
            .unwrap_or_default()
    }
}

impl Drop for LogCapture {
    fn drop(&mut self) {
        let mut taps = CAPTURE_TAPS.lock();
        if let Some(pos) = taps.iter().position(|tap| tap.id == self.id) {
            taps.swap_remove(pos);
            ACTIVE_CAPTURES.fetch_sub(1, Ordering::Release);
        }
    }
}

/// Structured log record payload passed to [`log_to`].
#[derive(Clone, Copy, Debug)]
pub struct LogEntry<'a> {
    pub timestamp_ms: u64,
    pub level: LogLevel,
    pub component: &'a str,
    pub message: &'a str,
    pub fields: &'a [Field<'a>],
}

/// Write a single structured log record terminated by `\n` to `writer` when `entry.level >= min_level`.
///
/// Returns `true` when the record passed level filtering and was written.
#[cfg(test)]
pub fn log_to<W: IoWrite>(
    writer: &mut W,
    format: LogFormat,
    min_level: LogLevel,
    entry: &LogEntry<'_>,
) -> bool {
    if !entry.level.is_enabled(min_level) {
        return false;
    }
    let mut line = String::with_capacity(
        98 + entry.component.len() + entry.message.len() + entry.fields.len() * 24,
    );
    format_record_into(
        format,
        entry.timestamp_ms,
        entry.level,
        entry.component,
        entry.message,
        entry.fields,
        &mut line,
    );
    line.push('\n');
    let _ = writer.write_all(line.as_bytes());
    true
}

/// Emit a structured log record to `stderr` (and any active [`LogCapture`] taps)
/// in a single atomic write when enabled.
pub fn log(level: LogLevel, component: &str, message: &str, fields: &[Field<'_>]) {
    let min_level = LogLevel::min_level();
    let emit_stderr = level.is_enabled(min_level);
    let has_taps = ACTIVE_CAPTURES.load(Ordering::Acquire) > 0;
    if !emit_stderr && !has_taps {
        return;
    }
    let format = LogFormat::current();
    let timestamp_ms = now_ms();
    let mut line = String::with_capacity(98 + component.len() + message.len() + fields.len() * 24);
    format_record_into(
        format,
        timestamp_ms,
        level,
        component,
        message,
        fields,
        &mut line,
    );
    line.push('\n');
    if has_taps {
        let mut taps = CAPTURE_TAPS.lock();
        for tap in taps.iter_mut() {
            if level.is_enabled(tap.min_level)
                && tap.buf.len().saturating_add(line.len()) <= MAX_CAPTURE_BYTES
            {
                tap.buf.push_str(&line);
            }
        }
    }
    if emit_stderr {
        let mut stderr = io::stderr().lock();
        let _ = stderr.write_all(line.as_bytes());
    }
}

/// Emit a `DEBUG` log record.
pub fn debug(component: &str, message: &str, fields: &[Field<'_>]) {
    log(LogLevel::Debug, component, message, fields);
}

/// Emit an `INFO` log record.
pub fn info(component: &str, message: &str, fields: &[Field<'_>]) {
    log(LogLevel::Info, component, message, fields);
}

/// Emit a `WARN` log record.
pub fn warn(component: &str, message: &str, fields: &[Field<'_>]) {
    log(LogLevel::Warn, component, message, fields);
}

/// Emit an `ERROR` log record.
pub fn error(component: &str, message: &str, fields: &[Field<'_>]) {
    log(LogLevel::Error, component, message, fields);
}
