//! RESP2 and RESP3 value types and protocol version definitions.

use bytes::Bytes;
use serde::{Deserialize, Serialize};

/// Negotiated RESP wire protocol version for a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum RespVersion {
    /// RESP2 wire protocol (default for new connections).
    #[default]
    Resp2,
    /// RESP3 wire protocol (enabled via `HELLO 3`).
    Resp3,
}

/// Zero-copy RESP2 / RESP3 protocol value.
#[derive(Debug, Clone, PartialEq)]
pub enum RespValue {
    /// `+OK\r\n`
    SimpleString(Bytes),
    /// `-ERR message\r\n`
    SimpleError(Bytes),
    /// `:42\r\n`
    Integer(i64),
    /// `$5\r\nhello\r\n`
    BulkString(Bytes),
    /// `$-1\r\n` (RESP2) or `_\r\n` (RESP3)
    Null,
    /// `*-1\r\n` (RESP2) or `_\r\n` (RESP3)
    NullArray,
    /// `*N\r\n...`
    Array(Vec<RespValue>),
    /// `#t\r\n` / `#f\r\n` (RESP3; encoded as `:1`/`:0` in RESP2)
    Boolean(bool),
    /// `,3.14\r\n` (RESP3; encoded as bulk string in RESP2)
    Double(f64),
    /// `(12345678901234567890\r\n` (RESP3; encoded as bulk string in RESP2)
    BigNumber(Bytes),
    /// `!21\r\nSYNTAX invalid syntax\r\n` (RESP3; encoded as simple error in RESP2)
    BulkError(Bytes),
    /// `=15\r\ntxt:Some string\r\n` (RESP3; encoded as bulk string in RESP2)
    VerbatimString {
        /// Three-byte encoding tag such as `*b"txt"` or `*b"mkd"`.
        format: [u8; 3],
        /// Payload bytes after the `:` separator.
        data: Bytes,
    },
    /// `%N\r\n<k><v>...` (RESP3; encoded as flat `*2N` array in RESP2)
    Map(Vec<(RespValue, RespValue)>),
    /// `~N\r\n...` (RESP3; encoded as `*N` array in RESP2)
    Set(Vec<RespValue>),
    /// `>N\r\n...` (RESP3 push frame; encoded as `*N` array in RESP2)
    Push(Vec<RespValue>),
}

impl RespValue {
    /// `+OK\r\n`
    pub fn ok() -> Self {
        Self::SimpleString(Bytes::from_static(b"OK"))
    }

    /// `+PONG\r\n`
    pub fn pong() -> Self {
        Self::SimpleString(Bytes::from_static(b"PONG"))
    }

    /// Create a simple string response.
    pub fn simple_string(s: impl Into<Bytes>) -> Self {
        Self::SimpleString(s.into())
    }

    /// Create a simple error response (without leading `-`).
    pub fn error(msg: impl Into<Bytes>) -> Self {
        Self::SimpleError(msg.into())
    }

    /// Create a bulk string response.
    pub fn bulk(data: impl Into<Bytes>) -> Self {
        Self::BulkString(data.into())
    }

    /// Create an integer response.
    pub fn integer(n: i64) -> Self {
        Self::Integer(n)
    }

    /// Extract command arguments from an array of bulk/simple strings.
    pub fn into_command_args(&self) -> Option<Vec<Bytes>> {
        let Self::Array(items) = self else {
            return None;
        };
        if items.is_empty() {
            return None;
        }
        let mut args = Vec::with_capacity(items.len());
        for item in items {
            match item {
                Self::BulkString(b) | Self::SimpleString(b) => args.push(b.clone()),
                _ => return None,
            }
        }
        Some(args)
    }
}
