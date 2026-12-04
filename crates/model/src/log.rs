//! Lightweight, zero-dependency structured stderr logger for Gamja daemons.
//!
//! Configuration via environment variables (read once on first log emission):
//! - `GAMJA_LOG_FORMAT`: `text` (default) or `json` (RFC 8259 single-line JSONL).
//! - `GAMJA_LOG_LEVEL`: `debug`, `info` (default), `warn`, or `error`.
#![forbid(unsafe_code)]

use crate::{
    env::{LOG_FORMAT, LOG_LEVEL},
    time::{UtcDateTime, now_ms},
};
use std::{
    fmt::{self, Write as FmtWrite},
    io::{self, Write as IoWrite},
    sync::OnceLock,
};

const LOWER_HEX: &[u8; 16] = b"0123456789abcdef";

/// Output encoding for structured daemon logs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// Human-readable single-line text with `key=value` fields.
    Text,
    /// Machine-parseable single-line JSON (JSONL).
    Json,
}

impl LogFormat {
    /// Parse a `GAMJA_LOG_FORMAT` value (`"text"` or `"json"`, case-insensitive).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("json") {
            Some(Self::Json)
        } else if trimmed.eq_ignore_ascii_case("text") {
            Some(Self::Text)
        } else {
            None
        }
    }

    /// Process-wide format configured by `GAMJA_LOG_FORMAT` (default: [`Self::Text`]).
    pub fn current() -> Self {
        static FORMAT: OnceLock<LogFormat> = OnceLock::new();
        *FORMAT.get_or_init(|| {
            std::env::var(LOG_FORMAT)
                .ok()
                .and_then(|raw| Self::parse(&raw))
                .unwrap_or(Self::Text)
        })
    }
}

/// Severity level for structured log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LogLevel {
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
}

impl LogLevel {
    /// Lowercase level token used in JSON output.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Uppercase level token used in text output.
    pub const fn as_upper_str(self) -> &'static str {
        match self {
            Self::Debug => "DEBUG",
            Self::Info => "INFO",
            Self::Warn => "WARN",
            Self::Error => "ERROR",
        }
    }

    /// Parse a `GAMJA_LOG_LEVEL` value (`debug`, `info`, `warn`/`warning`, `error`).
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("debug") {
            Some(Self::Debug)
        } else if trimmed.eq_ignore_ascii_case("info") {
            Some(Self::Info)
        } else if trimmed.eq_ignore_ascii_case("warn") || trimmed.eq_ignore_ascii_case("warning") {
            Some(Self::Warn)
        } else if trimmed.eq_ignore_ascii_case("error") {
            Some(Self::Error)
        } else {
            None
        }
    }

    /// Process-wide minimum level configured by `GAMJA_LOG_LEVEL` (default: [`Self::Info`]).
    pub fn min_level() -> Self {
        static LEVEL: OnceLock<LogLevel> = OnceLock::new();
        *LEVEL.get_or_init(|| {
            std::env::var(LOG_LEVEL)
                .ok()
                .and_then(|raw| Self::parse(&raw))
                .unwrap_or(Self::Info)
        })
    }

    /// Returns `true` when a record at `self` passes the `min_level` threshold.
    pub const fn is_enabled(self, min_level: Self) -> bool {
        (self as u8) >= (min_level as u8)
    }
}

/// Borrowed typed value for a structured log [`Field`].
#[derive(Clone, Copy)]
pub enum FieldValue<'a> {
    Str(&'a str),
    Display(&'a dyn fmt::Display),
    Debug(&'a dyn fmt::Debug),
    I64(i64),
    U64(u64),
    U128(u128),
    Usize(usize),
    Bool(bool),
}

impl fmt::Debug for FieldValue<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Str(v) => f.debug_tuple("Str").field(v).finish(),
            Self::Display(v) => write!(f, "Display({v})"),
            Self::Debug(v) => write!(f, "Debug({v:?})"),
            Self::I64(v) => f.debug_tuple("I64").field(v).finish(),
            Self::U64(v) => f.debug_tuple("U64").field(v).finish(),
            Self::U128(v) => f.debug_tuple("U128").field(v).finish(),
            Self::Usize(v) => f.debug_tuple("Usize").field(v).finish(),
            Self::Bool(v) => f.debug_tuple("Bool").field(v).finish(),
        }
    }
}

/// Key/value structured attribute attached to a log record.
#[derive(Debug, Clone, Copy)]
pub struct Field<'a> {
    pub key: &'a str,
    pub value: FieldValue<'a>,
}

impl<'a> Field<'a> {
    /// Construct a string-slice field.
    pub const fn str(key: &'a str, value: &'a str) -> Self {
        Self {
            key,
            value: FieldValue::Str(value),
        }
    }

    /// Construct a field formatted via [`fmt::Display`].
    pub fn display(key: &'a str, value: &'a dyn fmt::Display) -> Self {
        Self {
            key,
            value: FieldValue::Display(value),
        }
    }

    /// Construct a field formatted via [`fmt::Debug`].
    pub fn debug(key: &'a str, value: &'a dyn fmt::Debug) -> Self {
        Self {
            key,
            value: FieldValue::Debug(value),
        }
    }

    /// Construct a signed 64-bit integer field.
    pub const fn i64(key: &'a str, value: i64) -> Self {
        Self {
            key,
            value: FieldValue::I64(value),
        }
    }

    /// Construct an unsigned 64-bit integer field.
    pub const fn u64(key: &'a str, value: u64) -> Self {
        Self {
            key,
            value: FieldValue::U64(value),
        }
    }

    /// Construct an unsigned 128-bit integer field.
    pub const fn u128(key: &'a str, value: u128) -> Self {
        Self {
            key,
            value: FieldValue::U128(value),
        }
    }

    /// Construct a `usize` integer field.
    pub const fn usize(key: &'a str, value: usize) -> Self {
        Self {
            key,
            value: FieldValue::Usize(value),
        }
    }

    /// Construct a boolean field.
    pub const fn bool(key: &'a str, value: bool) -> Self {
        Self {
            key,
            value: FieldValue::Bool(value),
        }
    }
}

/// Escape `value` per RFC 8259 Section 7 (JSON string contents, without outer quotes).
pub fn escape_json_str(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let b = c as u8;
                out.push_str("\\u00");
                out.push(LOWER_HEX[(b >> 4) as usize] as char);
                out.push(LOWER_HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

struct JsonStringWriter<'a>(&'a mut String);

impl FmtWrite for JsonStringWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        escape_json_str(s, self.0);
        Ok(())
    }
}

/// Format Unix epoch milliseconds as an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
pub fn format_timestamp_ms(unix_ms: u64, out: &mut String) {
    let dt = UtcDateTime::from_unix_secs(unix_ms / 1_000);
    let millis = unix_ms % 1_000;
    let _ = write!(
        out,
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        dt.year, dt.month, dt.day, dt.hour, dt.minute, dt.second, millis
    );
}

fn push_text_single_line(value: &str, out: &mut String) {
    for ch in value.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\x7f' => {
                let b = c as u8;
                out.push_str("\\x");
                out.push(LOWER_HEX[(b >> 4) as usize] as char);
                out.push(LOWER_HEX[(b & 0x0f) as usize] as char);
            }
            c => out.push(c),
        }
    }
}

fn needs_text_quotes(value: &str) -> bool {
    value.is_empty()
        || value
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'"' | b'\\' | b'='))
}

fn push_text_str_value(value: &str, out: &mut String) {
    if needs_text_quotes(value) {
        out.push('"');
        escape_json_str(value, out);
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn push_text_field_value(value: FieldValue<'_>, out: &mut String) {
    match value {
        FieldValue::Str(s) => push_text_str_value(s, out),
        FieldValue::Display(v) => {
            let rendered = v.to_string();
            push_text_str_value(&rendered, out);
        }
        FieldValue::Debug(v) => {
            let rendered = format!("{v:?}");
            push_text_str_value(&rendered, out);
        }
        FieldValue::I64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U128(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Usize(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Bool(v) => out.push_str(if v { "true" } else { "false" }),
    }
}

fn push_json_field_value(value: FieldValue<'_>, out: &mut String) {
    match value {
        FieldValue::Str(s) => {
            out.push('"');
            escape_json_str(s, out);
            out.push('"');
        }
        FieldValue::Display(v) => {
            out.push('"');
            let _ = write!(JsonStringWriter(out), "{v}");
            out.push('"');
        }
        FieldValue::Debug(v) => {
            out.push('"');
            let _ = write!(JsonStringWriter(out), "{v:?}");
            out.push('"');
        }
        FieldValue::I64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U64(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::U128(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Usize(v) => {
            let _ = write!(out, "{v}");
        }
        FieldValue::Bool(v) => out.push_str(if v { "true" } else { "false" }),
    }
}

fn format_record_into(
    format: LogFormat,
    timestamp_ms: u64,
    level: LogLevel,
    component: &str,
    message: &str,
    fields: &[Field<'_>],
    out: &mut String,
) {
    match format {
        LogFormat::Text => {
            format_timestamp_ms(timestamp_ms, out);
            out.push(' ');
            out.push_str(level.as_upper_str());
            out.push(' ');
            push_text_single_line(component, out);
            if !message.is_empty() {
                out.push(' ');
                push_text_single_line(message, out);
            }
            for field in fields {
                out.push(' ');
                push_text_single_line(field.key, out);
                out.push('=');
                push_text_field_value(field.value, out);
            }
        }
        LogFormat::Json => {
            out.push_str("{\"timestamp\":\"");
            format_timestamp_ms(timestamp_ms, out);
            out.push_str("\",\"level\":\"");
            out.push_str(level.as_str());
            out.push_str("\",\"component\":\"");
            escape_json_str(component, out);
            out.push_str("\",\"message\":\"");
            escape_json_str(message, out);
            out.push('"');
            if !fields.is_empty() {
                out.push_str(",\"fields\":{");
                for (index, field) in fields.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push('"');
                    escape_json_str(field.key, out);
                    out.push_str("\":");
                    push_json_field_value(field.value, out);
                }
                out.push('}');
            }
            out.push('}');
        }
    }
}

/// Format a single structured log record (without trailing newline).
pub fn format_record(
    format: LogFormat,
    timestamp_ms: u64,
    level: LogLevel,
    component: &str,
    message: &str,
    fields: &[Field<'_>],
) -> String {
    let mut out = String::with_capacity(96 + component.len() + message.len() + fields.len() * 24);
    format_record_into(
        format,
        timestamp_ms,
        level,
        component,
        message,
        fields,
        &mut out,
    );
    out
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::parse_rfc3339_utc;

    const SAMPLE_TS_MS: u64 = 1_709_164_800_042; // 2024-02-29T00:00:00.042Z

    #[test]
    fn parse_format_and_level_handle_case_whitespace_and_invalid_values() {
        assert_eq!(LogFormat::parse("json"), Some(LogFormat::Json));
        assert_eq!(LogFormat::parse(" JSON "), Some(LogFormat::Json));
        assert_eq!(LogFormat::parse("text"), Some(LogFormat::Text));
        assert_eq!(LogFormat::parse("TeXt"), Some(LogFormat::Text));
        assert_eq!(LogFormat::parse("xml"), None);
        assert_eq!(LogFormat::parse(""), None);

        assert_eq!(LogLevel::parse("debug"), Some(LogLevel::Debug));
        assert_eq!(LogLevel::parse("INFO"), Some(LogLevel::Info));
        assert_eq!(LogLevel::parse("warn"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::parse("WARNING"), Some(LogLevel::Warn));
        assert_eq!(LogLevel::parse(" error "), Some(LogLevel::Error));
        assert_eq!(LogLevel::parse("trace"), None);
    }

    #[test]
    fn escape_json_str_escapes_quotes_backslashes_and_control_characters() {
        let mut out = String::new();
        escape_json_str("a\"b\\c\x08d\x0ce\nf\rg\th\x00\x1f감자", &mut out);
        assert_eq!(out, r#"a\"b\\c\bd\fe\nf\rg\th\u0000\u001f감자"#);
    }

    #[test]
    fn format_timestamp_ms_produces_valid_rfc3339_utc() {
        let mut ts = String::new();
        format_timestamp_ms(SAMPLE_TS_MS, &mut ts);
        assert_eq!(ts, "2024-02-29T00:00:00.042Z");
        assert_eq!(parse_rfc3339_utc(&ts).unwrap(), 1_709_164_800);
    }

    #[test]
    fn text_formatting_renders_readable_single_line_with_fields() {
        let opt: Option<&str> = Some("127.0.0.1:9090");
        let err = crate::Error::Conflict("leader stepped down\nretry".into());
        let line = format_record(
            LogFormat::Text,
            SAMPLE_TS_MS,
            LogLevel::Warn,
            "gamja-agent",
            "ready\nnext",
            &[
                Field::str("node_id", "node-1"),
                Field::str("empty", ""),
                Field::display("error", &err),
                Field::debug("metrics", &opt),
                Field::u64("epoch", 7),
                Field::i64("delta", -3),
                Field::u128("elapsed_us", 12_345),
                Field::usize("workers", 4),
                Field::bool("ok", true),
            ],
        );
        assert!(!line.contains('\n') && !line.contains('\r'));
        assert_eq!(
            line,
            "2024-02-29T00:00:00.042Z WARN gamja-agent ready\\nnext node_id=node-1 empty=\"\" error=\"conflict: leader stepped down\\nretry\" metrics=\"Some(\\\"127.0.0.1:9090\\\")\" epoch=7 delta=-3 elapsed_us=12345 workers=4 ok=true"
        );
    }

    #[test]
    fn json_formatting_renders_valid_jsonl_with_and_without_fields() {
        let plain = format_record(
            LogFormat::Json,
            SAMPLE_TS_MS,
            LogLevel::Info,
            "gamja-console",
            "listening on http://127.0.0.1:8080",
            &[],
        );
        assert_eq!(
            plain,
            r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"info","component":"gamja-console","message":"listening on http://127.0.0.1:8080"}"#
        );

        let err = crate::Error::InvalidArgument("bad \"key\"\nline2".into());
        let metrics: Option<&str> = Some("127.0.0.1:9090");
        let with_fields = format_record(
            LogFormat::Json,
            SAMPLE_TS_MS,
            LogLevel::Error,
            "gamja-controller",
            "failed\t\"op\"",
            &[
                Field::str("node", "n1"),
                Field::display("error", &err),
                Field::debug("metrics", &metrics),
                Field::u64("term", 9),
                Field::i64("skew_ms", -15),
                Field::u128("wait_us", 99),
                Field::usize("count", 2),
                Field::bool("fenced", false),
            ],
        );
        assert!(!with_fields.contains('\n') && !with_fields.contains('\r'));
        assert_eq!(
            with_fields,
            r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"error","component":"gamja-controller","message":"failed\t\"op\"","fields":{"node":"n1","error":"invalid argument: bad \"key\"\nline2","metrics":"Some(\"127.0.0.1:9090\")","term":9,"skew_ms":-15,"wait_us":99,"count":2,"fenced":false}}"#
        );
    }

    #[test]
    fn log_to_filters_by_min_level_and_writes_single_terminated_line() {
        let mut buf = Vec::new();
        assert!(!log_to(
            &mut buf,
            LogFormat::Json,
            LogLevel::Warn,
            &LogEntry {
                timestamp_ms: SAMPLE_TS_MS,
                level: LogLevel::Debug,
                component: "test",
                message: "ignored debug",
                fields: &[],
            },
        ));
        assert!(!log_to(
            &mut buf,
            LogFormat::Json,
            LogLevel::Warn,
            &LogEntry {
                timestamp_ms: SAMPLE_TS_MS,
                level: LogLevel::Info,
                component: "test",
                message: "ignored info",
                fields: &[],
            },
        ));
        assert!(buf.is_empty());

        assert!(log_to(
            &mut buf,
            LogFormat::Json,
            LogLevel::Warn,
            &LogEntry {
                timestamp_ms: SAMPLE_TS_MS,
                level: LogLevel::Warn,
                component: "test",
                message: "emitted warn",
                fields: &[Field::u64("attempt", 1)],
            },
        ));
        assert!(log_to(
            &mut buf,
            LogFormat::Text,
            LogLevel::Warn,
            &LogEntry {
                timestamp_ms: SAMPLE_TS_MS,
                level: LogLevel::Error,
                component: "test",
                message: "emitted error",
                fields: &[Field::bool("fatal", true)],
            },
        ));

        let output = String::from_utf8(buf).unwrap();
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(
            lines[0],
            r#"{"timestamp":"2024-02-29T00:00:00.042Z","level":"warn","component":"test","message":"emitted warn","fields":{"attempt":1}}"#
        );
        assert_eq!(
            lines[1],
            "2024-02-29T00:00:00.042Z ERROR test emitted error fatal=true"
        );
        assert!(output.ends_with('\n'));
    }
}
