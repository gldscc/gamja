use std::io::ErrorKind;
use std::net::SocketAddr;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};

/// Backoff duration applied after resource-exhaustion or non-transient accept errors.
pub const ACCEPT_BACKOFF: Duration = Duration::from_millis(50);

/// Socket abstraction for applying low-latency TCP options across `tokio` and `std` streams.
pub trait LowLatencyTcpStream {
    /// Enable or disable `TCP_NODELAY` (Nagle's algorithm).
    fn set_tcp_nodelay(&self, nodelay: bool) -> std::io::Result<()>;
}

impl LowLatencyTcpStream for TcpStream {
    #[inline]
    fn set_tcp_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        self.set_nodelay(nodelay)
    }
}

impl LowLatencyTcpStream for std::net::TcpStream {
    #[inline]
    fn set_tcp_nodelay(&self, nodelay: bool) -> std::io::Result<()> {
        self.set_nodelay(nodelay)
    }
}

/// Apply low-latency socket tuning (`TCP_NODELAY`) to an accepted or dialed TCP stream.
#[inline]
pub fn configure_low_latency_tcp<S: LowLatencyTcpStream + ?Sized>(
    stream: &S,
) -> std::io::Result<()> {
    stream.set_tcp_nodelay(true)
}

/// Classification of a TCP `accept()` failure for resilient server loops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcceptErrorAction {
    /// Transient per-connection error (e.g. client RST before accept); retry immediately.
    RetryImmediate,
    /// Resource-pressure or OS-level error (e.g. `EMFILE`/`ENFILE`); sleep briefly before retrying.
    Backoff,
}

/// Classify a TCP `accept()` `std::io::Error` into immediate retry vs short backoff.
pub fn classify_accept_error(err: &std::io::Error) -> AcceptErrorAction {
    match err.kind() {
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::Interrupted => AcceptErrorAction::RetryImmediate,
        _ => AcceptErrorAction::Backoff,
    }
}

/// Accept a TCP connection without propagating transient socket errors or `TCP_NODELAY`
/// failures caused by abrupt peer resets, keeping server accept loops alive.
pub async fn accept_resilient(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        // Canonical resilient accept wrapper; all other TCP accept loops must call accept_resilient.
        #[allow(clippy::disallowed_methods)]
        match listener.accept().await {
            Ok((stream, peer)) => {
                if configure_low_latency_tcp(&stream).is_err() {
                    continue;
                }
                return (stream, peer);
            }
            Err(err) => match classify_accept_error(&err) {
                AcceptErrorAction::RetryImmediate => continue,
                AcceptErrorAction::Backoff => tokio::time::sleep(ACCEPT_BACKOFF).await,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Error;

    #[test]
    fn classify_accept_error_distinguishes_transient_and_backoff_errors() {
        for kind in [
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::BrokenPipe,
            ErrorKind::Interrupted,
        ] {
            assert_eq!(
                classify_accept_error(&Error::from(kind)),
                AcceptErrorAction::RetryImmediate
            );
        }

        for kind in [
            ErrorKind::Other,
            ErrorKind::PermissionDenied,
            ErrorKind::WouldBlock,
            ErrorKind::TimedOut,
        ] {
            assert_eq!(
                classify_accept_error(&Error::from(kind)),
                AcceptErrorAction::Backoff
            );
        }
    }

    #[tokio::test]
    async fn accept_resilient_sets_nodelay_and_survives_abrupt_client_drop() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let dropped = TcpStream::connect(addr).await.unwrap();
        drop(dropped);

        let client = TcpStream::connect(addr).await.unwrap();
        let client_addr = client.local_addr().unwrap();

        let (accepted_first, peer_first) = accept_resilient(&listener).await;
        assert!(accepted_first.nodelay().unwrap());

        let (accepted_second, peer_second) = if peer_first == client_addr {
            (accepted_first, peer_first)
        } else {
            accept_resilient(&listener).await
        };
        assert_eq!(peer_second, client_addr);
        assert!(accepted_second.nodelay().unwrap());
    }

    #[test]
    fn configure_low_latency_tcp_sets_nodelay_on_std_stream() {
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::net::TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();

        configure_low_latency_tcp(&client).unwrap();
        configure_low_latency_tcp(&server).unwrap();

        assert!(client.nodelay().unwrap());
        assert!(server.nodelay().unwrap());
    }

    #[tokio::test]
    async fn configure_low_latency_tcp_sets_nodelay_on_tokio_stream() {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = accept_resilient(&listener).await;

        configure_low_latency_tcp(&client).unwrap();

        assert!(client.nodelay().unwrap());
        assert!(server.nodelay().unwrap());
    }
}
