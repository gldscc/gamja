#![forbid(unsafe_code)]
//! Transport-independent identifiers, operation decisions, and errors.
pub mod atomic;
pub mod backoff;
pub mod bandwidth;
pub mod binary;
pub mod cache;
pub mod cache_padded;
pub mod cdc;
pub mod crypto;
pub mod encoding;
pub mod env;
pub mod fs;
pub mod hash;
pub mod hex;
pub mod io;
pub mod lock_order;
pub mod log;
pub mod object;
pub mod pattern;
pub mod publication;
pub mod ring;
pub mod sync;
pub mod time;
pub mod token_bucket;
pub use atomic::{AtomicPeak, ShardedCounter};
pub use backoff::ExponentialBackoff;
pub use bandwidth::BandwidthBucket;
pub use cache::{
    ClockCache, ShardedCache, ShardedTtlClockCache, ShardedWeightedClockCache, TtlCache,
    WeightedCache,
};
pub use cache_padded::{CACHE_LINE_ALIGN, CachePadded};
pub use hash::{
    FxIntHasher, IntHashMap, IntHashSet, int_hash_map_with_capacity, int_hash_set_with_capacity,
    splitmix64,
};
pub use lock_order::{
    LockDomain, OrderedMutex, OrderedMutexGuard, OrderedRwLock, OrderedRwLockReadGuard,
    OrderedRwLockWriteGuard,
};
pub use object::*;
pub use publication::*;
pub use ring::BoundedRing;
pub use sync::{LockExt, MutexExt, RwLockExt};
pub use token_bucket::{AtomicTokenBucket, RateLimitDecision};

use std::{error::Error as StdError, fmt, io as std_io};

/// Cache-friendly stripe chunk size (`64 KiB`) shared by erasure coding and replication streaming.
pub const STRIPE_CHUNK_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DatasetId(pub u64);

impl DatasetId {
    /// Reserved dataset identifier for cluster-internal protocol/system metadata.
    pub const SYSTEM: Self = Self(u64::MAX);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(pub u128);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChunkId(pub [u8; 32]);

impl ChunkId {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        Self(*blake3::hash(bytes).as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadRequest {
    pub dataset_id: DatasetId,
    pub operation_id: OperationId,
    pub key: String,
    /// Zero requires a missing key; otherwise the current generation must match.
    pub expected_generation: u64,
}

impl UploadRequest {
    pub fn validate(&self) -> Result<()> {
        if self.key.is_empty() || self.key.len() > 4096 {
            return Err(Error::InvalidArgument(
                "key must contain 1..=4096 UTF-8 bytes",
            ));
        }
        Ok(())
    }
}

/// Identifies a durable, immutable prepared stream, readable before finalization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreparedReceipt {
    pub dataset_id: DatasetId,
    pub operation_id: OperationId,
    pub content_hash: ChunkId,
    pub logical_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedObject {
    pub dataset_id: DatasetId,
    pub key: String,
    pub generation: u64,
    pub receipt: PreparedReceipt,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OperationDecision {
    Pending(UploadRequest),
    Committed(CommittedObject),
    Aborted(UploadRequest),
}

pub type OperationCursor = (DatasetId, OperationId);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamespacePage {
    pub objects: Vec<CommittedObject>,
    pub next_cursor: Option<String>,
}

#[derive(Debug)]
pub enum Error {
    Unauthorized,
    InvalidArgument(&'static str),
    InvalidInput(Box<str>),
    NotFound,
    Conflict(String),
    Corruption(String),
    ResourceExhausted(String),
    OutcomeUnknown(String),
    Io(std_io::Error),
    Backend(Box<dyn StdError + Send + Sync>),
}

impl Error {
    const SEGMENT_RESERVE_MESSAGE: &str =
        "emergency collection segment reserve reached; drain/collect or grow";

    /// Construct a client/operator input error that preserves the underlying
    /// parse or validation cause alongside a static context label.
    pub fn invalid_input(context: &'static str, cause: impl fmt::Display) -> Self {
        Self::InvalidInput(format!("{context}: {cause}").into_boxed_str())
    }

    pub fn segment_reserve_exhausted() -> Self {
        Self::ResourceExhausted(Self::SEGMENT_RESERVE_MESSAGE.into())
    }

    pub fn is_reserve_exhausted(&self) -> bool {
        matches!(self, Self::ResourceExhausted(message) if message == Self::SEGMENT_RESERVE_MESSAGE)
    }

    /// Standard HTTP status code for this domain error.
    ///
    /// Protocol-specific gateways (e.g. S3, DynamoDB, OCI Registry, WebDAV, STS,
    /// internal controller/RPC) may override individual variants where required
    /// by their wire specification.
    pub const fn http_status(&self) -> u16 {
        match self {
            Self::Unauthorized => 401,
            Self::InvalidArgument(_) | Self::InvalidInput(_) => 400,
            Self::NotFound => 404,
            Self::Conflict(_) => 409,
            Self::ResourceExhausted(_) => 429,
            Self::Corruption(_) | Self::OutcomeUnknown(_) | Self::Io(_) | Self::Backend(_) => 503,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unauthorized => f.write_str("unauthorized"),
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::InvalidInput(message) => write!(f, "invalid input: {message}"),
            Self::NotFound => f.write_str("not found"),
            Self::Conflict(message) => write!(f, "conflict: {message}"),
            Self::Corruption(message) => write!(f, "corruption: {message}"),
            Self::ResourceExhausted(message) => write!(f, "resource exhausted: {message}"),
            Self::OutcomeUnknown(message) => write!(f, "operation outcome unknown: {message}"),
            Self::Io(error) => error.fmt(f),
            Self::Backend(error) => error.fmt(f),
        }
    }
}

impl StdError for Error {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Backend(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

impl From<std_io::Error> for Error {
    fn from(error: std_io::Error) -> Self {
        Self::Io(error)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn object_key_limit_is_in_bytes() {
        let mut request = UploadRequest {
            dataset_id: DatasetId(1),
            operation_id: OperationId(1),
            key: "감".repeat(1365),
            expected_generation: 0,
        };
        assert!(request.validate().is_ok());
        request.key.push('자');
        assert!(request.validate().is_err());
        request.key.clear();
        assert!(request.validate().is_err());
    }

    #[test]
    fn error_http_status_maps_all_variants() {
        assert_eq!(Error::Unauthorized.http_status(), 401);
        assert_eq!(Error::InvalidArgument("bad").http_status(), 400);
        let input_err = Error::invalid_input("invalid config", "line 4: bad integer");
        assert_eq!(input_err.http_status(), 400);
        assert_eq!(
            input_err.to_string(),
            "invalid input: invalid config: line 4: bad integer"
        );
        assert!(matches!(input_err, Error::InvalidInput(_)));
        assert_eq!(Error::NotFound.http_status(), 404);
        assert_eq!(Error::Conflict("dup".into()).http_status(), 409);
        assert_eq!(Error::ResourceExhausted("busy".into()).http_status(), 429);
        assert_eq!(Error::Corruption("bad crc".into()).http_status(), 503);
        assert_eq!(Error::OutcomeUnknown("uncertain".into()).http_status(), 503);
        assert_eq!(Error::Io(std_io::Error::other("io")).http_status(), 503);
        assert_eq!(
            Error::Backend(Box::new(std_io::Error::other("backend"))).http_status(),
            503
        );
    }

    #[test]
    fn dataset_id_system_is_max_u64() {
        assert_eq!(DatasetId::SYSTEM, DatasetId(u64::MAX));
    }
}
