//! Bounded memory and deadline controls for unauthenticated PostgreSQL v3 handshakes.

use contracts::rdb::{RdbError, RdbResult};
use std::{
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Maximum total byte length (including the 8-byte header) of an unauthenticated
/// PostgreSQL v3 `StartupMessage`.
pub const MAX_STARTUP_PACKET_BYTES: usize = 64 * 1024;

/// Maximum total byte length (including the 4-byte length field) of an unauthenticated
/// password/SASL authentication frame (`'p'`).
pub const MAX_AUTH_FRAME_BYTES: usize = 64 * 1024;

/// Process-wide aggregate pre-auth buffering cap across all concurrent accepted pgwire sockets.
pub const DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES: usize = 4 * 1024 * 1024;

const PREAUTH_READ_CHUNK_BYTES: usize = 4096;

/// Handshake resource limits applied to every accepted unauthenticated pgwire connection.
#[derive(Clone, Debug)]
pub struct PgWireLimits {
    pub handshake_timeout: Duration,
    pub preauth_memory_budget: Arc<PreAuthMemoryBudget>,
}

impl PgWireLimits {
    pub fn new(handshake_timeout: Duration) -> Self {
        Self {
            handshake_timeout,
            preauth_memory_budget: Arc::new(PreAuthMemoryBudget::new(
                DEFAULT_PREAUTH_MEMORY_BUDGET_BYTES,
            )),
        }
    }

    pub fn with_preauth_memory_budget(mut self, budget: Arc<PreAuthMemoryBudget>) -> Self {
        self.preauth_memory_budget = budget;
        self
    }
}

/// Lock-free aggregate memory budget for in-flight unauthenticated pgwire buffers.
#[derive(Debug)]
pub struct PreAuthMemoryBudget {
    limit: usize,
    used: AtomicUsize,
}

impl PreAuthMemoryBudget {
    pub const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
        }
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Acquire)
    }

    pub const fn guard(&self) -> PreAuthMemoryGuard<'_> {
        PreAuthMemoryGuard {
            budget: self,
            reserved: 0,
        }
    }
}

/// RAII reservation against a [`PreAuthMemoryBudget`]; releases all reserved bytes on drop.
#[derive(Debug)]
pub struct PreAuthMemoryGuard<'a> {
    budget: &'a PreAuthMemoryBudget,
    reserved: usize,
}

impl PreAuthMemoryGuard<'_> {
    pub fn try_reserve(&mut self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        let updated = self
            .budget
            .used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                cur.checked_add(bytes)
                    .filter(|&next| next <= self.budget.limit)
            });
        if updated.is_ok() {
            self.reserved += bytes;
            true
        } else {
            false
        }
    }
}

impl Drop for PreAuthMemoryGuard<'_> {
    fn drop(&mut self) {
        if self.reserved > 0 {
            self.budget.used.fetch_sub(self.reserved, Ordering::AcqRel);
        }
    }
}

/// Read `exact_len` untrusted pre-auth bytes incrementally in bounded chunks,
/// accounting every buffered byte against `budget` before extending heap storage.
pub async fn read_bounded_preauth_body<'a, R: AsyncRead + Unpin>(
    reader: &mut R,
    exact_len: usize,
    budget: &'a PreAuthMemoryBudget,
    err_ctx: &str,
) -> RdbResult<(Vec<u8>, PreAuthMemoryGuard<'a>)> {
    let mut guard = budget.guard();
    if exact_len == 0 {
        return Ok((Vec::new(), guard));
    }

    let mut body = Vec::new();
    let mut chunk = [0u8; PREAUTH_READ_CHUNK_BYTES];
    while body.len() < exact_len {
        let to_read = (exact_len - body.len()).min(chunk.len());
        let n = reader
            .read(&mut chunk[..to_read])
            .await
            .map_err(|e| RdbError::internal(format!("{err_ctx}: {e}")))?;
        if n == 0 {
            return Err(RdbError::internal(format!("{err_ctx}: unexpected EOF")));
        }
        if !guard.try_reserve(n) {
            return Err(RdbError::internal("pgwire pre-auth memory budget exceeded"));
        }
        body.reserve_exact(n);
        body.extend_from_slice(&chunk[..n]);
    }
    Ok((body, guard))
}
