//! Zero-copy streaming RESP2 & RESP3 frame decoder with fail-closed bounds.

use std::fmt;
use std::ops::Range;

use bytes::{Buf, Bytes, BytesMut};

use super::value::RespValue;

/// Maximum allowed byte length of a bulk string, bulk error, or verbatim string (`4 MiB`).
pub const MAX_BULK_BYTES: usize = 4 * 1024 * 1024;

/// Maximum allowed number of elements in an array, map, set, push, or inline command.
pub const MAX_ARRAY_LEN: usize = 1_024;

/// Maximum allowed byte length of a single line (inline command or simple/header line, `64 KiB`).
pub const MAX_INLINE_LINE_BYTES: usize = 64 * 1024;

/// Maximum allowed recursive nesting depth for aggregate frames.
pub const MAX_NESTING_DEPTH: usize = 8;

/// Structured protocol decode error returned fail-closed before allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RespDecodeError {
    /// Bulk payload length exceeded `MAX_BULK_BYTES`.
    BulkTooLarge { len: usize, max: usize },
    /// Aggregate length or inline argument count exceeded `MAX_ARRAY_LEN`.
    ArrayTooLarge { len: usize, max: usize },
    /// Header or inline line exceeded `MAX_INLINE_LINE_BYTES`.
    InlineLineTooLarge { len: usize, max: usize },
    /// Nested aggregate depth exceeded `MAX_NESTING_DEPTH`.
    NestingTooDeep { max: usize },
    /// Malformed or negative length header (e.g. `< -1` or non-integer).
    InvalidLength(String),
    /// Missing or malformed `\r\n` terminator.
    InvalidCrlf,
    /// Invalid integer, double, or big-number payload.
    InvalidNumber(String),
    /// Invalid RESP3 boolean (`#t` or `#f` required).
    InvalidBoolean,
    /// Invalid RESP3 null (`_\r\n` required).
    InvalidNull,
    /// Invalid RESP3 verbatim string (requires `fmt3:data`).
    InvalidVerbatim,
    /// Unterminated quote or bad escape in an inline command.
    InvalidInlineSyntax(String),
}

impl fmt::Display for RespDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BulkTooLarge { len, max } => {
                write!(f, "RESP bulk length {len} exceeds maximum {max} bytes")
            }
            Self::ArrayTooLarge { len, max } => {
                write!(f, "RESP aggregate length {len} exceeds maximum {max}")
            }
            Self::InlineLineTooLarge { len, max } => {
                write!(f, "RESP line length {len} exceeds maximum {max} bytes")
            }
            Self::NestingTooDeep { max } => {
                write!(f, "RESP nesting depth exceeds maximum {max}")
            }
            Self::InvalidLength(detail) => write!(f, "invalid RESP length: {detail}"),
            Self::InvalidCrlf => write!(f, "invalid or missing CRLF terminator"),
            Self::InvalidNumber(detail) => write!(f, "invalid RESP number: {detail}"),
            Self::InvalidBoolean => write!(f, "invalid RESP3 boolean (expected #t or #f)"),
            Self::InvalidNull => write!(f, "invalid RESP3 null (expected _\\r\\n)"),
            Self::InvalidVerbatim => {
                write!(
                    f,
                    "invalid RESP3 verbatim string (expected 3-byte format + ':')"
                )
            }
            Self::InvalidInlineSyntax(detail) => write!(f, "invalid inline command: {detail}"),
        }
    }
}

impl std::error::Error for RespDecodeError {}

enum ParsedSpan {
    SimpleString(Range<usize>),
    SimpleError(Range<usize>),
    Integer(i64),
    BulkString(Range<usize>),
    Null,
    NullArray,
    Array(Vec<ParsedSpan>),
    Boolean(bool),
    Double(f64),
    BigNumber(Range<usize>),
    BulkError(Range<usize>),
    VerbatimString { format: [u8; 3], data: Range<usize> },
    Map(Vec<(ParsedSpan, ParsedSpan)>),
    Set(Vec<ParsedSpan>),
    Push(Vec<ParsedSpan>),
    InlineArgs(Vec<InlineArg>),
}

enum InlineArg {
    Slice(Range<usize>),
    Owned(Vec<u8>),
}

impl ParsedSpan {
    fn materialize(self, frame: &Bytes) -> RespValue {
        match self {
            Self::SimpleString(r) => RespValue::SimpleString(frame.slice(r)),
            Self::SimpleError(r) => RespValue::SimpleError(frame.slice(r)),
            Self::Integer(n) => RespValue::Integer(n),
            Self::BulkString(r) => RespValue::BulkString(frame.slice(r)),
            Self::Null => RespValue::Null,
            Self::NullArray => RespValue::NullArray,
            Self::Array(items) => {
                RespValue::Array(items.into_iter().map(|s| s.materialize(frame)).collect())
            }
            Self::Boolean(b) => RespValue::Boolean(b),
            Self::Double(d) => RespValue::Double(d),
            Self::BigNumber(r) => RespValue::BigNumber(frame.slice(r)),
            Self::BulkError(r) => RespValue::BulkError(frame.slice(r)),
            Self::VerbatimString { format, data } => RespValue::VerbatimString {
                format,
                data: frame.slice(data),
            },
            Self::Map(pairs) => RespValue::Map(
                pairs
                    .into_iter()
                    .map(|(k, v)| (k.materialize(frame), v.materialize(frame)))
                    .collect(),
            ),
            Self::Set(items) => {
                RespValue::Set(items.into_iter().map(|s| s.materialize(frame)).collect())
            }
            Self::Push(items) => {
                RespValue::Push(items.into_iter().map(|s| s.materialize(frame)).collect())
            }
            Self::InlineArgs(args) => RespValue::Array(
                args.into_iter()
                    .map(|a| match a {
                        InlineArg::Slice(r) => RespValue::BulkString(frame.slice(r)),
                        InlineArg::Owned(v) => RespValue::BulkString(Bytes::from(v)),
                    })
                    .collect(),
            ),
        }
    }
}

/// Decode a single complete RESP2, RESP3, or inline command frame from `buf`.
///
/// Returns `Ok(Some(value))` and advances `buf` by the exact consumed bytes on a complete frame.
/// Returns `Ok(None)` without mutating `buf` (except skipping empty inline `\r\n` lines) when
/// more bytes are needed.
/// Returns `Err(RespDecodeError)` immediately on malformed or oversized frames before allocating.
pub fn decode_frame(buf: &mut BytesMut) -> Result<Option<RespValue>, RespDecodeError> {
    loop {
        if buf.is_empty() {
            return Ok(None);
        }
        // Skip empty inline lines (`\r\n`) at top level.
        if buf.starts_with(b"\r\n") {
            buf.advance(2);
            continue;
        }
        let Some((span, consumed)) = scan_top_level(buf)? else {
            return Ok(None);
        };
        let frame = buf.split_to(consumed).freeze();
        return Ok(Some(span.materialize(&frame)));
    }
}

fn is_resp_prefix(b: u8) -> bool {
    matches!(
        b,
        b'+' | b'-'
            | b':'
            | b'$'
            | b'*'
            | b'_'
            | b'#'
            | b','
            | b'('
            | b'!'
            | b'='
            | b'%'
            | b'~'
            | b'>'
    )
}

fn scan_top_level(data: &[u8]) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    if is_resp_prefix(data[0]) {
        scan_value(data, 0, 0)
    } else {
        scan_inline(data)
    }
}

/// Find `\r\n` starting at `pos`, enforcing `MAX_INLINE_LINE_BYTES` before `\r\n` even arrives.
fn find_crlf(data: &[u8], pos: usize) -> Result<Option<(usize, usize)>, RespDecodeError> {
    let slice = &data[pos..];
    let limit = slice.len().min(MAX_INLINE_LINE_BYTES + 2);
    for i in 0..limit {
        if slice[i] == b'\n' {
            if i == 0 || slice[i - 1] != b'\r' {
                return Err(RespDecodeError::InvalidCrlf);
            }
            let line_len = i - 1;
            if line_len > MAX_INLINE_LINE_BYTES {
                return Err(RespDecodeError::InlineLineTooLarge {
                    len: line_len,
                    max: MAX_INLINE_LINE_BYTES,
                });
            }
            return Ok(Some((pos + line_len, pos + i + 1)));
        }
    }
    if slice.len() > MAX_INLINE_LINE_BYTES + 1 {
        return Err(RespDecodeError::InlineLineTooLarge {
            len: slice.len(),
            max: MAX_INLINE_LINE_BYTES,
        });
    }
    Ok(None)
}

fn parse_i64_line(bytes: &[u8]) -> Result<i64, RespDecodeError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| RespDecodeError::InvalidNumber("non-UTF-8 integer".to_owned()))?;
    s.parse::<i64>()
        .map_err(|_| RespDecodeError::InvalidNumber(s.to_owned()))
}

fn parse_len_header(bytes: &[u8], allow_null: bool) -> Result<Option<usize>, RespDecodeError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| RespDecodeError::InvalidLength("non-UTF-8 length".to_owned()))?;
    let n = s
        .parse::<i64>()
        .map_err(|_| RespDecodeError::InvalidLength(s.to_owned()))?;
    if n == -1 && allow_null {
        return Ok(None);
    }
    if n < 0 {
        return Err(RespDecodeError::InvalidLength(s.to_owned()));
    }
    usize::try_from(n)
        .map(Some)
        .map_err(|_| RespDecodeError::InvalidLength(s.to_owned()))
}

fn scan_value(
    data: &[u8],
    pos: usize,
    depth: usize,
) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(RespDecodeError::NestingTooDeep {
            max: MAX_NESTING_DEPTH,
        });
    }
    if pos >= data.len() {
        return Ok(None);
    }
    let tag = data[pos];
    let Some((line_end, next_pos)) = find_crlf(data, pos + 1)? else {
        return Ok(None);
    };
    let line = &data[pos + 1..line_end];

    match tag {
        b'+' => Ok(Some((
            ParsedSpan::SimpleString((pos + 1)..line_end),
            next_pos,
        ))),
        b'-' => Ok(Some((
            ParsedSpan::SimpleError((pos + 1)..line_end),
            next_pos,
        ))),
        b':' => Ok(Some((ParsedSpan::Integer(parse_i64_line(line)?), next_pos))),
        b'_' => {
            if !line.is_empty() {
                return Err(RespDecodeError::InvalidNull);
            }
            Ok(Some((ParsedSpan::Null, next_pos)))
        }
        b'#' => match line {
            b"t" => Ok(Some((ParsedSpan::Boolean(true), next_pos))),
            b"f" => Ok(Some((ParsedSpan::Boolean(false), next_pos))),
            _ => Err(RespDecodeError::InvalidBoolean),
        },
        b',' => {
            let s = std::str::from_utf8(line)
                .map_err(|_| RespDecodeError::InvalidNumber("non-UTF-8 double".to_owned()))?;
            let val = match s {
                "inf" => f64::INFINITY,
                "-inf" => f64::NEG_INFINITY,
                "nan" => f64::NAN,
                _ => s
                    .parse::<f64>()
                    .map_err(|_| RespDecodeError::InvalidNumber(s.to_owned()))?,
            };
            Ok(Some((ParsedSpan::Double(val), next_pos)))
        }
        b'(' => {
            let digits = line.strip_prefix(b"-").unwrap_or(line);
            if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
                return Err(RespDecodeError::InvalidNumber(
                    "malformed big number".to_owned(),
                ));
            }
            Ok(Some((ParsedSpan::BigNumber((pos + 1)..line_end), next_pos)))
        }
        b'$' => scan_bulk(data, line, next_pos, true, BulkKind::String),
        b'!' => scan_bulk(data, line, next_pos, false, BulkKind::Error),
        b'=' => scan_bulk(data, line, next_pos, false, BulkKind::Verbatim),
        b'*' => scan_aggregate(data, line, next_pos, depth, true, AggregateKind::Array),
        b'~' => scan_aggregate(data, line, next_pos, depth, false, AggregateKind::Set),
        b'>' => scan_aggregate(data, line, next_pos, depth, false, AggregateKind::Push),
        b'%' => scan_map(data, line, next_pos, depth),
        _ => Err(RespDecodeError::InvalidLength(format!(
            "unexpected RESP type byte 0x{tag:02x}"
        ))),
    }
}

enum BulkKind {
    String,
    Error,
    Verbatim,
}

fn scan_bulk(
    data: &[u8],
    header: &[u8],
    body_start: usize,
    allow_null: bool,
    kind: BulkKind,
) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    let Some(len) = parse_len_header(header, allow_null)? else {
        return Ok(Some((ParsedSpan::Null, body_start)));
    };
    if len > MAX_BULK_BYTES {
        return Err(RespDecodeError::BulkTooLarge {
            len,
            max: MAX_BULK_BYTES,
        });
    }
    if matches!(kind, BulkKind::Verbatim) && len < 4 {
        return Err(RespDecodeError::InvalidVerbatim);
    }
    let Some(end_with_crlf) = body_start.checked_add(len).and_then(|v| v.checked_add(2)) else {
        return Err(RespDecodeError::BulkTooLarge {
            len,
            max: MAX_BULK_BYTES,
        });
    };
    if data.len() < end_with_crlf {
        return Ok(None);
    }
    let body_end = body_start + len;
    if &data[body_end..end_with_crlf] != b"\r\n" {
        return Err(RespDecodeError::InvalidCrlf);
    }
    let span = match kind {
        BulkKind::String => ParsedSpan::BulkString(body_start..body_end),
        BulkKind::Error => ParsedSpan::BulkError(body_start..body_end),
        BulkKind::Verbatim => {
            if data[body_start + 3] != b':' {
                return Err(RespDecodeError::InvalidVerbatim);
            }
            let format = [data[body_start], data[body_start + 1], data[body_start + 2]];
            ParsedSpan::VerbatimString {
                format,
                data: (body_start + 4)..body_end,
            }
        }
    };
    Ok(Some((span, end_with_crlf)))
}

enum AggregateKind {
    Array,
    Set,
    Push,
}

fn scan_aggregate(
    data: &[u8],
    header: &[u8],
    mut cursor: usize,
    depth: usize,
    allow_null: bool,
    kind: AggregateKind,
) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    let Some(count) = parse_len_header(header, allow_null)? else {
        return Ok(Some((ParsedSpan::NullArray, cursor)));
    };
    if count > MAX_ARRAY_LEN {
        return Err(RespDecodeError::ArrayTooLarge {
            len: count,
            max: MAX_ARRAY_LEN,
        });
    }
    if depth + 1 > MAX_NESTING_DEPTH {
        return Err(RespDecodeError::NestingTooDeep {
            max: MAX_NESTING_DEPTH,
        });
    }
    // Never pre-allocate based on untrusted wire count before elements arrive.
    let mut items = Vec::new();
    for _ in 0..count {
        let Some((elem, next)) = scan_value(data, cursor, depth + 1)? else {
            return Ok(None);
        };
        items.push(elem);
        cursor = next;
    }
    let span = match kind {
        AggregateKind::Array => ParsedSpan::Array(items),
        AggregateKind::Set => ParsedSpan::Set(items),
        AggregateKind::Push => ParsedSpan::Push(items),
    };
    Ok(Some((span, cursor)))
}

fn scan_map(
    data: &[u8],
    header: &[u8],
    mut cursor: usize,
    depth: usize,
) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    let Some(count) = parse_len_header(header, false)? else {
        return Err(RespDecodeError::InvalidLength("-1".to_owned()));
    };
    if count > MAX_ARRAY_LEN {
        return Err(RespDecodeError::ArrayTooLarge {
            len: count,
            max: MAX_ARRAY_LEN,
        });
    }
    if depth + 1 > MAX_NESTING_DEPTH {
        return Err(RespDecodeError::NestingTooDeep {
            max: MAX_NESTING_DEPTH,
        });
    }
    let mut pairs = Vec::new();
    for _ in 0..count {
        let Some((k, next_k)) = scan_value(data, cursor, depth + 1)? else {
            return Ok(None);
        };
        let Some((v, next_v)) = scan_value(data, next_k, depth + 1)? else {
            return Ok(None);
        };
        pairs.push((k, v));
        cursor = next_v;
    }
    Ok(Some((ParsedSpan::Map(pairs), cursor)))
}

fn scan_inline(data: &[u8]) -> Result<Option<(ParsedSpan, usize)>, RespDecodeError> {
    let Some((line_end, next_pos)) = find_crlf(data, 0)? else {
        return Ok(None);
    };
    let line = &data[..line_end];
    let mut args = Vec::new();
    let mut i = 0;
    while i < line.len() {
        while i < line.len() && line[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= line.len() {
            break;
        }
        if args.len() >= MAX_ARRAY_LEN {
            return Err(RespDecodeError::ArrayTooLarge {
                len: args.len() + 1,
                max: MAX_ARRAY_LEN,
            });
        }
        if line[i] == b'"' {
            i += 1;
            let mut out = Vec::new();
            let mut closed = false;
            while i < line.len() {
                let b = line[i];
                if b == b'"' {
                    i += 1;
                    closed = true;
                    break;
                }
                if b == b'\\' {
                    i += 1;
                    if i >= line.len() {
                        return Err(RespDecodeError::InvalidInlineSyntax(
                            "trailing backslash in double-quoted string".to_owned(),
                        ));
                    }
                    let esc = match line[i] {
                        b'n' => b'\n',
                        b'r' => b'\r',
                        b't' => b'\t',
                        other => other,
                    };
                    out.push(esc);
                    i += 1;
                } else {
                    out.push(b);
                    i += 1;
                }
            }
            if !closed {
                return Err(RespDecodeError::InvalidInlineSyntax(
                    "unterminated double quote".to_owned(),
                ));
            }
            args.push(InlineArg::Owned(out));
        } else if line[i] == b'\'' {
            i += 1;
            let start = i;
            while i < line.len() && line[i] != b'\'' {
                i += 1;
            }
            if i >= line.len() {
                return Err(RespDecodeError::InvalidInlineSyntax(
                    "unterminated single quote".to_owned(),
                ));
            }
            args.push(InlineArg::Slice(start..i));
            i += 1;
        } else {
            let start = i;
            while i < line.len() && !line[i].is_ascii_whitespace() {
                i += 1;
            }
            args.push(InlineArg::Slice(start..i));
        }
    }
    Ok(Some((ParsedSpan::InlineArgs(args), next_pos)))
}
