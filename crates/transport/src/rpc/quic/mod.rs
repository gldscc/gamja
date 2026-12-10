//! Primary QUIC TLS 1.3 mTLS transport for `:7000` `GJRPC01` multiplexed streams.

mod client;
mod server;

pub(crate) use client::{QuicCallSpec, connect_client, execute_unary_or_stream};
pub(crate) use server::{accept_connection, bind_server_endpoint, build_server_config};

use super::{
    frame::{FrameHeader, QosTier, STREAM_CHUNK_BYTES},
    protocol::{FrameEmit, FrameParts, FrameReadErrorMessages, read_frame_with_buf},
};
use bytes::{Bytes, BytesMut};
use model::{Error, Result};
use std::time::Duration;

const MIN_CONNECTION_BUDGET_BYTES: u32 = 512 * 1024;
const MAX_CONNECTION_BUDGET_BYTES: u32 = 24 * 1024 * 1024;
const CONTROL_CONNECTION_BUDGET_BYTES: u32 = 4 * 1024 * 1024;
const BULK_DATA_CONNECTION_BUDGET_BYTES: u32 = 16 * 1024 * 1024;
const PER_STREAM_CREDIT_BYTES: u32 = 32 * 1024;
const MIN_CONCURRENT_BIDI_STREAMS: u32 = 16;
const MAX_CONCURRENT_BIDI_STREAMS: u32 = 256;

/// QUIC connection workload profile driving per-connection flow-control windows
/// and bidirectional stream concurrency limits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuicProfile {
    /// Tight control-plane budget (`4 MiB` total per connection).
    Control,
    /// Bounded bulk-data multiplexed RPC budget (`16 MiB` total per connection).
    BulkData,
}

/// Canonical per-connection QUIC memory budget SSOT deriving flow-control
/// windows and stream concurrency strictly from an explicit byte ceiling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QuicMemoryBudget {
    connection_budget: u32,
    stream_receive_window: u32,
    receive_window: u32,
    send_window: u64,
    max_concurrent_bidi_streams: u32,
}

impl QuicMemoryBudget {
    /// Derive bounded QUIC windows and stream caps from a workload profile.
    pub const fn for_profile(profile: QuicProfile) -> Self {
        let budget = match profile {
            QuicProfile::Control => CONTROL_CONNECTION_BUDGET_BYTES,
            QuicProfile::BulkData => BULK_DATA_CONNECTION_BUDGET_BYTES,
        };
        Self::from_connection_budget(budget)
    }

    /// Derive bounded QUIC windows and stream caps from an explicit per-connection
    /// byte ceiling, clamped to `[512 KiB, 24 MiB]`.
    pub const fn from_connection_budget(raw_budget: u32) -> Self {
        let connection_budget = if raw_budget < MIN_CONNECTION_BUDGET_BYTES {
            MIN_CONNECTION_BUDGET_BYTES
        } else if raw_budget > MAX_CONNECTION_BUDGET_BYTES {
            MAX_CONNECTION_BUDGET_BYTES
        } else {
            raw_budget
        };
        let receive_window = connection_budget / 2;
        let send_window = (connection_budget - receive_window) as u64;
        let min_stream = STREAM_CHUNK_BYTES as u32;
        let quarter = receive_window / 4;
        let stream_receive_window = if quarter < min_stream {
            if min_stream < receive_window {
                min_stream
            } else {
                receive_window
            }
        } else {
            quarter
        };
        let raw_streams = receive_window / PER_STREAM_CREDIT_BYTES;
        let max_concurrent_bidi_streams = if raw_streams < MIN_CONCURRENT_BIDI_STREAMS {
            MIN_CONCURRENT_BIDI_STREAMS
        } else if raw_streams > MAX_CONCURRENT_BIDI_STREAMS {
            MAX_CONCURRENT_BIDI_STREAMS
        } else {
            raw_streams
        };
        Self {
            connection_budget,
            stream_receive_window,
            receive_window,
            send_window,
            max_concurrent_bidi_streams,
        }
    }

    /// Total per-connection flow-control byte ceiling (`receive_window + send_window`).
    pub const fn connection_budget(self) -> u32 {
        self.connection_budget
    }

    /// Per-stream QUIC receive window in bytes (`<= receive_window`).
    pub const fn stream_receive_window(self) -> u32 {
        self.stream_receive_window
    }

    /// Aggregate per-connection QUIC receive window in bytes.
    pub const fn receive_window(self) -> u32 {
        self.receive_window
    }

    /// Aggregate per-connection QUIC send window in bytes.
    pub const fn send_window(self) -> u64 {
        self.send_window
    }

    /// Maximum concurrent bidirectional streams permitted per connection.
    pub const fn max_concurrent_bidi_streams(self) -> u32 {
        self.max_concurrent_bidi_streams
    }
}

const QUIC_FRAME_ERRORS: FrameReadErrorMessages = FrameReadErrorMessages {
    header_timeout: "GJRPC01 QUIC frame header timed out",
    header_eof: "GJRPC01 QUIC stream interrupted",
    body_timeout: "GJRPC01 QUIC frame body timed out",
    body_eof: "GJRPC01 QUIC body interrupted",
};

pub(crate) enum QuicConnectFailure {
    Unauthorized,
    Unreachable,
}

fn quic_priority(qos: QosTier) -> i32 {
    match qos {
        QosTier::P0 => 10,
        QosTier::P1 => 0,
        QosTier::P2 => -10,
    }
}

fn transport_config(idle_timeout: Duration, profile: QuicProfile) -> quinn::TransportConfig {
    let budget = QuicMemoryBudget::for_profile(profile);
    let mut cfg = quinn::TransportConfig::default();
    cfg.max_concurrent_bidi_streams(budget.max_concurrent_bidi_streams().into());
    cfg.max_concurrent_uni_streams(0u32.into());
    cfg.stream_receive_window(quinn::VarInt::from_u32(budget.stream_receive_window()));
    cfg.receive_window(quinn::VarInt::from_u32(budget.receive_window()));
    cfg.send_window(budget.send_window());
    let bounded = idle_timeout.max(Duration::from_secs(30));
    if let Ok(idle) = quinn::IdleTimeout::try_from(bounded) {
        cfg.max_idle_timeout(Some(idle));
    }
    cfg.keep_alive_interval(Some(Duration::from_secs(5)));
    cfg
}

async fn read_quic_frame(
    recv: &mut quinn::RecvStream,
    buf: &mut BytesMut,
    timeout: Duration,
) -> Result<(FrameHeader, Bytes)> {
    read_frame_with_buf(recv, buf, timeout, &QUIC_FRAME_ERRORS, || false).await
}

impl FrameEmit for quinn::SendStream {
    async fn emit(&mut self, parts: FrameParts) -> Result<()> {
        write_quic_frame_parts(self, parts).await
    }
}

async fn write_quic_frame_parts(send: &mut quinn::SendStream, parts: FrameParts) -> Result<()> {
    let raw = parts.header.encode();
    let hdr_bytes = Bytes::copy_from_slice(&raw);
    match (parts.head.is_empty(), parts.body.is_empty()) {
        (true, true) => {
            send.write_all(&raw)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
        (false, true) => {
            let mut chunks = [hdr_bytes, parts.head];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
        (true, false) => {
            let mut chunks = [hdr_bytes, parts.body];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
        (false, false) => {
            let mut chunks = [hdr_bytes, parts.head, parts.body];
            send.write_all_chunks(&mut chunks)
                .await
                .map_err(|_| Error::OutcomeUnknown("GJRPC01 QUIC write failed".into()))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
