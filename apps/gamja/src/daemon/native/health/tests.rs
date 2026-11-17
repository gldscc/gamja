use super::*;
use std::sync::mpsc;

async fn request(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut socket = TcpStream::connect(address).await.unwrap();
    socket.write_all(request).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(1),
        socket.take(1024).read_to_end(&mut response),
    )
    .await
    .unwrap()
    .unwrap();
    response
}
#[test]
fn readiness_tracks_lifecycle_without_waiting_for_storage_writer() {
    let directory = tempfile::tempdir().unwrap();
    let group =
        volume::device::Group::create_image(directory.path().join("image"), 128 * 1024 * 1024)
            .unwrap();
    let store = Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let server = Server::bind("127.0.0.1:0".parse().unwrap(), Arc::downgrade(&store))
                .await
                .unwrap();
            let address = server.local_addr();
            assert!(
                request(address, b"GET /livez HTTP/1.1\r\nHost: local\r\n\r\n")
                    .await
                    .starts_with(b"HTTP/1.1 200 ")
            );
            assert!(
                request(address, b"GET /readyz HTTP/1.1\r\nHost: local\r\n\r\n")
                    .await
                    .starts_with(b"HTTP/1.1 503 ")
            );
            server.ready(true);
            let (held, holding) = mpsc::channel();
            let (release, releasing) = mpsc::channel();
            let writer_store = store.clone();
            let writer = std::thread::spawn(move || {
                let transaction = writer_store.begin_write().unwrap();
                held.send(()).unwrap();
                releasing.recv().unwrap();
                drop(transaction);
            });
            holding.recv().unwrap();
            assert!(
                request(address, b"GET /readyz HTTP/1.1\r\nHost: local\r\n\r\n")
                    .await
                    .starts_with(b"HTTP/1.1 200 ")
            );
            assert!(
                request(address, b"GET /other HTTP/1.1\r\nHost: local\r\n\r\n")
                    .await
                    .starts_with(b"HTTP/1.1 404 ")
            );
            assert!(
                request(address, b"POST /livez HTTP/1.1\r\nHost: local\r\n\r\n")
                    .await
                    .starts_with(b"HTTP/1.1 405 ")
            );
            let head = request(address, b"HEAD /livez HTTP/1.1\r\nHost: local\r\n\r\n").await;
            assert!(head.ends_with(b"\r\n\r\n"));
            let mut oversized = b"GET /livez HTTP/1.1\r\nX: ".to_vec();
            oversized.resize(MAX_HEADER, b'a');
            assert!(request(address, &oversized).await.is_empty());
            server.ready(false);
            assert!(
                request(address, b"GET /readyz HTTP/1.1\r\nHost: local\r\n\r\n")
                    .await
                    .starts_with(b"HTTP/1.1 503 ")
            );
            release.send(()).unwrap();
            writer.join().unwrap();
            server.shutdown().await.unwrap();
            assert!(TcpStream::connect(address).await.is_err());
        });
}
