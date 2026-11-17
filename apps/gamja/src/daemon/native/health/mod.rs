//! Small, bounded process probes. They never acquire the storage writer or inspect the index.
use model::{Error, Result};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::{JoinHandle, JoinSet},
};

const MAX_HEADER: usize = 4096;
const MAX_CONNECTIONS: usize = 8;
const TIMEOUT: Duration = Duration::from_secs(2);

struct State {
    ready: AtomicBool,
    store: Weak<volume::Store>,
}
pub struct Server {
    address: SocketAddr,
    state: Arc<State>,
    stop: watch::Sender<bool>,
    task: JoinHandle<Result<()>>,
}
impl Server {
    pub async fn bind(address: SocketAddr, store: Weak<volume::Store>) -> Result<Self> {
        let listener = TcpListener::bind(address).await?;
        let address = listener.local_addr()?;
        let state = Arc::new(State {
            ready: AtomicBool::new(false),
            store,
        });
        let current = state.clone();
        let (stop, mut stopping) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    _ = stopping.changed() => break,
                    accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                        let (socket, _) = accepted?;
                        let state = current.clone();
                        connections.spawn(async move {
                            let _ = tokio::time::timeout(TIMEOUT, respond(socket, &state)).await;
                        });
                    },
                    Some(_) = connections.join_next(), if !connections.is_empty() => {},
                }
            }
            connections.abort_all();
            while connections.join_next().await.is_some() {}
            Ok(())
        });
        Ok(Self {
            address,
            state,
            stop,
            task,
        })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }
    pub fn ready(&self, ready: bool) {
        self.state.ready.store(ready, Ordering::Release);
    }
    pub async fn shutdown(self) -> Result<()> {
        self.ready(false);
        let _ = self.stop.send(true);
        self.task
            .await
            .map_err(|_| Error::ResourceExhausted("health listener failed".into()))?
    }
}

async fn respond(mut socket: TcpStream, state: &State) -> Result<()> {
    let mut header = [0u8; MAX_HEADER];
    let mut used = 0;
    loop {
        let read = socket.read(&mut header[used..]).await?;
        if read == 0 {
            return Ok(());
        }
        used += read;
        if header[..used]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            break;
        }
        if used == header.len() {
            return Ok(());
        }
    }
    let Some(line) = header[..used].split(|byte| *byte == b'\n').next() else {
        return Ok(());
    };
    let Ok(line) = std::str::from_utf8(line) else {
        return Ok(());
    };
    let mut parts = line.split_ascii_whitespace();
    let (method, path, version) = (parts.next(), parts.next(), parts.next());
    if !matches!(version, Some("HTTP/1.0" | "HTTP/1.1")) || parts.next().is_some() {
        return Ok(());
    }
    let (code, reason, body) = if !matches!(method, Some("GET" | "HEAD")) {
        (405, "Method Not Allowed", "method not allowed\n")
    } else {
        match path {
            Some("/livez") => (200, "OK", "alive\n"),
            Some("/readyz")
                if state.ready.load(Ordering::Acquire)
                    && state
                        .store
                        .upgrade()
                        .is_some_and(|store| !store.is_fenced()) =>
            {
                (200, "OK", "ready\n")
            }
            Some("/readyz") => (503, "Service Unavailable", "not ready\n"),
            _ => (404, "Not Found", "not found\n"),
        }
    };
    let response = format!(
        "HTTP/1.1 {code} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        body.len(),
        if method == Some("HEAD") { "" } else { body }
    );
    socket.write_all(response.as_bytes()).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
