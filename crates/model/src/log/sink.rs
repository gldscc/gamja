//! Structured log emission sinks (`stderr` and generic `std::io::Write` targets).

use super::{Field, LogFormat, LogLevel, format::format_record_into};
use crate::time::now_ms;
use std::io::{self, Write as IoWrite};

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

/// Emit a structured log record to `stderr` in a single atomic write when enabled.
pub fn log(level: LogLevel, component: &str, message: &str, fields: &[Field<'_>]) {
    let min_level = LogLevel::min_level();
    if !level.is_enabled(min_level) {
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
    let mut stderr = io::stderr().lock();
    let _ = stderr.write_all(line.as_bytes());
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
