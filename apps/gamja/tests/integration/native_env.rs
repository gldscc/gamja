//! Actual binary env-only startup/probes/shutdown without mutating the test process environment.
use std::{
    ffi::OsString,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Owner(Child);
impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn command(values: &[(OsString, OsString)]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_gamja"));
    for (name, _) in std::env::vars_os() {
        if name.as_encoded_bytes().starts_with(b"GAMJA_CONFIG__") {
            command.env_remove(name);
        }
    }
    command.envs(values.iter().cloned());
    command
}
fn settings(
    image: &Path,
    socket: &Path,
    health: std::net::SocketAddr,
) -> Vec<(OsString, OsString)> {
    [
        (
            "GAMJA_CONFIG__DEVICES",
            serde_json::to_string(&vec![image]).unwrap(),
        ),
        (
            "GAMJA_CONFIG__CONTROL_SOCKET",
            socket.to_str().unwrap().into(),
        ),
        ("GAMJA_CONFIG__DRAIN_TIMEOUT_SECONDS", "10".into()),
        ("GAMJA_CONFIG__AUTH__BIND", "127.0.0.1:0".into()),
        (
            "GAMJA_CONFIG__AUTH__PUBLIC_ORIGIN",
            "http://127.0.0.1:33333".into(),
        ),
        ("GAMJA_CONFIG__AUTH__ALLOW_INSECURE_LOOPBACK", "true".into()),
        ("GAMJA_CONFIG__HEALTH__BIND", health.to_string()),
        ("GAMJA_CONFIG__CONSOLE__ENABLED", "false".into()),
    ]
    .into_iter()
    .map(|(key, value)| (key.into(), value.into()))
    .collect()
}
fn get(address: &str, path: &str) -> u16 {
    let mut socket = TcpStream::connect(address).unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        socket,
        "GET {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut bytes = Vec::new();
    socket.take(4096).read_to_end(&mut bytes).unwrap();
    std::str::from_utf8(&bytes)
        .unwrap()
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap()
}
#[test]
fn env_only_binary_validates_without_devices_serves_probes_and_sigterm_releases_owner() {
    let directory = tempfile::Builder::new()
        .prefix("gamja-env-")
        .tempdir_in("/tmp")
        .unwrap();
    let image = directory.path().join("pool.img");
    let socket = directory.path().join("control/owner.sock");
    let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
    let health = reserved.local_addr().unwrap();
    drop(reserved);
    let env = settings(&image, &socket, health);
    let checked = command(&env)
        .args(["native", "check-config"])
        .output()
        .unwrap();
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert!(!image.exists());
    assert!(!socket.exists());
    let missing = command(&env).args(["native", "serve"]).output().unwrap();
    assert!(!missing.status.success());
    assert!(!image.exists());
    assert!(!socket.exists());
    let pool =
        pool::Pool::create_image(&image, 512 * 1024 * 1024, volume::Limits::default()).unwrap();
    let group = pool.id();
    drop(pool);
    let mut owner = Owner(
        command(&env)
            .args(["native", "serve"])
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(15);
    let status = loop {
        if let Some(status) = owner.0.try_wait().unwrap() {
            let mut error = String::new();
            owner
                .0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut error)
                .unwrap();
            panic!("native env owner exited {status}: {error}");
        }
        let result = command(&[])
            .args(["native", "control"])
            .arg(&socket)
            .arg("status")
            .output()
            .unwrap();
        if result.status.success() {
            break serde_json::from_slice::<serde_json::Value>(&result.stdout).unwrap();
        }
        assert!(
            Instant::now() < deadline,
            "env-only native owner did not become ready"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    assert_eq!(status["ok"], true);
    assert_eq!(status["phase"], "serving");
    for path in ["readyz", "livez"] {
        let response = command(&[])
            .args(["native", "probe", &format!("http://{health}/{path}")])
            .output()
            .unwrap();
        assert!(
            response.status.success(),
            "{}",
            String::from_utf8_lossy(&response.stderr)
        );
    }
    assert_eq!(get(status["auth"].as_str().unwrap(), "/console/"), 404);
    assert!(pool::Pool::open(std::slice::from_ref(&image), volume::Limits::default()).is_err());
    let signal = Command::new("/bin/kill")
        .args(["-TERM", &owner.0.id().to_string()])
        .status()
        .unwrap();
    assert!(signal.success());
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = owner.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "SIGTERM did not drain successfully: {status}"
            );
            break;
        }
        assert!(Instant::now() < deadline, "SIGTERM owner did not stop");
        std::thread::sleep(Duration::from_millis(20));
    }
    let reopened =
        pool::Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
    assert_eq!(reopened.id(), group);
}
