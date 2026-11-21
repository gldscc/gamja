//! Durable placement authority. Data owners never query it for I/O.
mod topology;

use model::{Error, Result};
use serde::Deserialize;
use std::{
    ffi::OsString,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use transport::{
    ServerConfig,
    control::{self, Client, Request, TlsFiles},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    bind: SocketAddr,
    state: PathBuf,
    token_file: PathBuf,
    admin_token_file: PathBuf,
    tls: Option<TlsFiles>,
}

pub fn run(args: &[OsString]) -> Result<()> {
    match args {
        [op, inventory] if op == "plan" => {
            println!("{}", placement::plan_json(Path::new(inventory))?);
            Ok(())
        }
        [op, config] if op == "serve" => serve(Path::new(config)),
        [op, config] if op == "probe" => Client::load(Path::new(config))?.call(&Request::Probe),
        [op, config, record, admin] if op == "register" || op == "place" => {
            let client = Client::load(Path::new(config))?;
            let admin = control::read_token(Path::new(admin))?;
            let record = control::read_file(Path::new(record), 16 * 1024)?;
            let invalid = |_| Error::InvalidArgument("invalid control topology record");
            let request = if op == "register" {
                Request::Register {
                    owner: serde_json::from_slice(&record).map_err(invalid)?,
                    admin,
                }
            } else {
                Request::Place {
                    placement: serde_json::from_slice(&record).map_err(invalid)?,
                    admin,
                }
            };
            client.call(&request)
        }
        _ => Err(Error::InvalidArgument(
            "control-plane plan <inventory.json> | serve <server.json> | probe <client.json> | register|place <client.json> <record.json> <admin-token-file>",
        )),
    }
}

fn serve(path: &Path) -> Result<()> {
    let config: Settings = serde_json::from_slice(&control::read_file(path, 16 * 1024)?)
        .map_err(|_| Error::InvalidArgument("invalid control server configuration"))?;
    let token = control::read_token(&config.token_file)?;
    let admin = control::read_token(&config.admin_token_file)?;
    if token == admin {
        return Err(Error::InvalidArgument(
            "control admin and peer tokens must differ",
        ));
    }
    let topology = topology::Topology::open(&config.state, &admin)?;
    let mut server_config = ServerConfig::loopback(config.bind.port(), token);
    server_config.bind = config.bind;
    server_config.max_workers = 2;
    server_config.request_timeout = Duration::from_secs(3);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        let server = control::start(server_config, config.tls.as_ref(), Arc::new(move |request| {
            topology.handle(request)
        }))?;
        eprintln!("storage control listening on {}", server.address());
        loop {
            tokio::select! {
                result = tokio::signal::ctrl_c() => { result?; break; }
                _ = terminate.recv() => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => {
                    if server.is_finished() {
                        return server.shutdown().and(Err(Error::OutcomeUnknown("control listener stopped".into())));
                    }
                }
            }
        }
        server.shutdown()
    })
}
