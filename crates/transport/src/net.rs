//! Single-authority low-latency TCP socket configuration shared across servers and clients.
#![forbid(unsafe_code)]

pub use streaming::net::{LowLatencyTcpStream, configure_low_latency_tcp};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn configure_low_latency_tcp_sets_nodelay_on_std_stream() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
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
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (server, _) = streaming::net::accept_resilient(&listener).await;

        configure_low_latency_tcp(&client).unwrap();

        assert!(client.nodelay().unwrap());
        assert!(server.nodelay().unwrap());
    }
}
