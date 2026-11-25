//! Loopback HTTP health probe (`/livez` and `/readyz`) with a single end-to-end deadline
//! and zero DNS or external HTTP client dependency.

use model::{Error, Result};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

pub fn run(url: &str) -> Result<()> {
    let (host, route) = url
        .strip_prefix("http://")
        .and_then(|value| value.split_once('/'))
        .ok_or(Error::InvalidArgument(
            "probe requires an HTTP loopback URL",
        ))?;
    let address: SocketAddr = host
        .parse()
        .map_err(|_| Error::InvalidArgument("probe requires a literal loopback IP and port"))?;
    if !address.ip().is_loopback() || !matches!(route, "livez" | "readyz") {
        return Err(Error::InvalidArgument(
            "probe supports only loopback /livez and /readyz",
        ));
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut socket = TcpStream::connect_timeout(&address, remaining(deadline)?)?;
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    write!(
        socket,
        "GET /{route} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut line = [0u8; 129];
    let mut used = 0;
    let end = loop {
        socket.set_read_timeout(Some(remaining(deadline)?))?;
        let read = socket.read(&mut line[used..])?;
        if read == 0 {
            return Err(Error::ResourceExhausted(
                "incomplete process probe response".into(),
            ));
        }
        used += read;
        if let Some(end) = line[..used].iter().position(|b| *b == b'\n') {
            break end + 1;
        }
        if used == line.len() {
            return Err(Error::ResourceExhausted(
                "oversized process probe response".into(),
            ));
        }
    };
    if end > 128 || !line[..end].starts_with(b"HTTP/1.1 200 ") {
        return Err(Error::ResourceExhausted(
            "process probe is not healthy".into(),
        ));
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error::ResourceExhausted("process probe timed out".into()));
    }
    Ok(remaining)
}
