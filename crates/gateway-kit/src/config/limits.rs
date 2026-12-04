use crate::{
    default_connections, default_spool_bytes, default_stream_bytes, default_stream_count,
    default_timeout_secs, default_workers, runtime::GatewayRuntime,
};
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Maximum explicit Tokio I/O worker threads allowed by gateway configuration.
pub const MAX_IO_WORKER_THREADS: usize = 64;
/// Minimum streaming body chunk buffer size in bytes (`4 KiB`).
pub const MIN_STREAM_BUFFER_BYTES: usize = 4096;
/// Maximum streaming body chunk buffer size in bytes (`256 KiB`).
pub const MAX_STREAM_BUFFER_BYTES: usize = 256 * 1024;
/// Minimum streaming body buffer count (`1`).
pub const MIN_STREAM_BUFFER_COUNT: usize = 1;
/// Maximum streaming body buffer count (`8`).
pub const MAX_STREAM_BUFFER_COUNT: usize = 8;

const fn default_active_requests() -> usize {
    8
}

/// Shared async runtime concurrency limits (`max_blocking_workers` and optional `io_worker_threads`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeLimits {
    #[serde(default = "default_workers")]
    pub max_blocking_workers: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub io_worker_threads: Option<usize>,
}

impl Default for RuntimeLimits {
    fn default() -> Self {
        Self::with_blocking_workers(default_workers())
    }
}

impl RuntimeLimits {
    /// Construct runtime limits with an explicit blocking-worker default and auto I/O workers.
    pub const fn with_blocking_workers(max_blocking_workers: usize) -> Self {
        Self {
            max_blocking_workers,
            io_worker_threads: None,
        }
    }

    /// Construct runtime limits from explicit blocking-worker and optional I/O worker counts.
    pub const fn new(max_blocking_workers: usize, io_worker_threads: Option<usize>) -> Self {
        Self {
            max_blocking_workers,
            io_worker_threads,
        }
    }

    /// Validate `max_blocking_workers` in `1..=max_blocking_upper` and `io_worker_threads` in `1..=64`.
    pub const fn validate(&self, max_blocking_upper: usize, err_msg: &'static str) -> Result<()> {
        if self.max_blocking_workers == 0 || self.max_blocking_workers > max_blocking_upper {
            return Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(err_msg)));
        }
        if let Some(workers) = self.io_worker_threads
            && (workers == 0 || workers > MAX_IO_WORKER_THREADS)
        {
            return Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(err_msg)));
        }
        Ok(())
    }

    /// Build a multi-thread [`GatewayRuntime`] matching these limits.
    pub fn into_runtime(self) -> GatewayRuntime {
        GatewayRuntime::from_io_limits(self.io_worker_threads, self.max_blocking_workers)
    }
}

/// Inclusive validation bounds for [`TransferLimits::validate`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferBounds {
    pub max_connections: usize,
    pub max_active_requests: usize,
    pub max_storage_workers: usize,
    pub min_stream_buffer_bytes: usize,
    pub max_stream_buffer_bytes: usize,
    pub min_stream_buffer_count: usize,
    pub max_stream_buffer_count: usize,
    pub max_request_timeout_seconds: u64,
    pub min_spool_bytes: u64,
    pub max_spool_bytes: u64,
}

impl TransferBounds {
    /// Construct bounds using the workspace-standard streaming buffer ranges (`4 KiB..=256 KiB`, `1..=8`).
    pub const fn standard(
        max_connections: usize,
        max_active_requests: usize,
        max_storage_workers: usize,
        max_request_timeout_seconds: u64,
        min_spool_bytes: u64,
        max_spool_bytes: u64,
    ) -> Self {
        Self {
            max_connections,
            max_active_requests,
            max_storage_workers,
            min_stream_buffer_bytes: MIN_STREAM_BUFFER_BYTES,
            max_stream_buffer_bytes: MAX_STREAM_BUFFER_BYTES,
            min_stream_buffer_count: MIN_STREAM_BUFFER_COUNT,
            max_stream_buffer_count: MAX_STREAM_BUFFER_COUNT,
            max_request_timeout_seconds,
            min_spool_bytes,
            max_spool_bytes,
        }
    }
}

/// Deserialization helper for gateways composing [`TransferLimits`] with service-specific
/// `max_active_requests` or `request_timeout_seconds` defaults.
#[derive(Deserialize)]
pub struct TransferLimitsWire {
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default)]
    pub max_active_requests: Option<usize>,
    #[serde(default = "default_workers")]
    pub storage_workers: usize,
    #[serde(default = "default_stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "default_stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default)]
    pub request_timeout_seconds: Option<u64>,
    #[serde(default = "default_spool_bytes")]
    pub max_spool_bytes: u64,
}

impl TransferLimitsWire {
    /// Materialize [`TransferLimits`] using service-specific defaults when omitted.
    pub fn into_limits(
        self,
        default_active_requests: usize,
        default_request_timeout_seconds: u64,
    ) -> TransferLimits {
        TransferLimits {
            max_connections: self.max_connections,
            max_active_requests: self.max_active_requests.unwrap_or(default_active_requests),
            storage_workers: self.storage_workers,
            stream_buffer_bytes: self.stream_buffer_bytes,
            stream_buffer_count: self.stream_buffer_count,
            request_timeout_seconds: self
                .request_timeout_seconds
                .unwrap_or(default_request_timeout_seconds),
            max_spool_bytes: self.max_spool_bytes,
        }
    }
}

/// Shared connection, request-concurrency, worker, streaming-buffer, timeout, and spool limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransferLimits {
    #[serde(default = "default_connections")]
    pub max_connections: usize,
    #[serde(default = "default_active_requests")]
    pub max_active_requests: usize,
    #[serde(default = "default_workers")]
    pub storage_workers: usize,
    #[serde(default = "default_stream_bytes")]
    pub stream_buffer_bytes: usize,
    #[serde(default = "default_stream_count")]
    pub stream_buffer_count: usize,
    #[serde(default = "default_timeout_secs")]
    pub request_timeout_seconds: u64,
    #[serde(default = "default_spool_bytes")]
    pub max_spool_bytes: u64,
}

impl Default for TransferLimits {
    fn default() -> Self {
        Self {
            max_connections: default_connections(),
            max_active_requests: default_active_requests(),
            storage_workers: default_workers(),
            stream_buffer_bytes: default_stream_bytes(),
            stream_buffer_count: default_stream_count(),
            request_timeout_seconds: default_timeout_secs(),
            max_spool_bytes: default_spool_bytes(),
        }
    }
}

impl TransferLimits {
    /// Validate all streaming connection, concurrency, buffer, timeout, and spool bounds.
    pub fn validate(&self, bounds: &TransferBounds, err_msg: &'static str) -> Result<()> {
        if !(1..=bounds.max_connections).contains(&self.max_connections)
            || !(1..=bounds.max_active_requests).contains(&self.max_active_requests)
            || !(1..=bounds.max_storage_workers).contains(&self.storage_workers)
            || !(bounds.min_stream_buffer_bytes..=bounds.max_stream_buffer_bytes)
                .contains(&self.stream_buffer_bytes)
            || !(bounds.min_stream_buffer_count..=bounds.max_stream_buffer_count)
                .contains(&self.stream_buffer_count)
            || !(1..=bounds.max_request_timeout_seconds).contains(&self.request_timeout_seconds)
            || !(bounds.min_spool_bytes..=bounds.max_spool_bytes).contains(&self.max_spool_bytes)
        {
            return Err(Error::InvalidArgument(std::borrow::Cow::Borrowed(err_msg)));
        }
        Ok(())
    }
}
