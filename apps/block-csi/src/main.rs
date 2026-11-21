use gamja_block_csi::{DRIVER, config::ControllerConfig, controller::Controller, csi};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};
use tokio::net::UnixListener;
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{Request, Response, Status, transport::Server};

struct Identity {
    controller: bool,
}

#[tonic::async_trait]
impl csi::identity_server::Identity for Identity {
    async fn get_plugin_info(
        &self,
        _: Request<csi::GetPluginInfoRequest>,
    ) -> Result<Response<csi::GetPluginInfoResponse>, Status> {
        Ok(Response::new(csi::GetPluginInfoResponse {
            name: DRIVER.into(),
            vendor_version: env!("CARGO_PKG_VERSION").into(),
            manifest: Default::default(),
        }))
    }
    async fn get_plugin_capabilities(
        &self,
        _: Request<csi::GetPluginCapabilitiesRequest>,
    ) -> Result<Response<csi::GetPluginCapabilitiesResponse>, Status> {
        use csi::plugin_capability::{Service, Type, service};
        Ok(Response::new(csi::GetPluginCapabilitiesResponse {
            capabilities: if self.controller {
                vec![csi::PluginCapability {
                    r#type: Some(Type::Service(Service {
                        r#type: service::Type::ControllerService as i32,
                    })),
                }]
            } else {
                Vec::new()
            },
        }))
    }
    async fn probe(
        &self,
        _: Request<csi::ProbeRequest>,
    ) -> Result<Response<csi::ProbeResponse>, Status> {
        Ok(Response::new(csi::ProbeResponse { ready: Some(true) }))
    }
}

// Keep the socket path exclusive during startup, including when replacing a stale socket.
struct CsiSocket {
    path: PathBuf,
    _owner: File,
}

impl CsiSocket {
    fn bind(path: &Path) -> io::Result<(Self, UnixListenerStream)> {
        if !path.is_absolute() {
            return Err(io::Error::other("CSI socket must be absolute"));
        }
        let owner = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(path.with_extension("lock"))?;
        owner.try_lock().map_err(io::Error::other)?;
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_socket() => {
                match std::os::unix::net::UnixStream::connect(path) {
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                        fs::remove_file(path)?
                    }
                    _ => return Err(io::Error::other("CSI socket already has an active owner")),
                }
            }
            Ok(_) => return Err(io::Error::other("CSI socket path is occupied")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let listener = UnixListener::bind(path)?;
        let guard = Self {
            path: path.to_owned(),
            _owner: owner,
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok((guard, UnixListenerStream::new(listener)))
    }
}

impl Drop for CsiSocket {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

async fn shutdown() {
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("CSI SIGTERM handler");
    tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
}

async fn controller(config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config = ControllerConfig::read(config)?;
    let failover = config
        .failover_config
        .as_deref()
        .map(gamja_block_csi::failover::Failover::open)
        .transpose()?
        .map(Arc::new);
    let owner = Controller::open(&config, failover.clone())?;
    let (_socket, incoming) = CsiSocket::bind(&config.socket)?;
    let watcher = failover.map(|policy| tokio::spawn(policy.watch()));
    let result = Server::builder()
        .add_service(csi::identity_server::IdentityServer::new(Identity {
            controller: true,
        }))
        .add_service(
            csi::controller_server::ControllerServer::new(owner)
                .max_decoding_message_size(64 * 1024),
        )
        .serve_with_incoming_shutdown(incoming, shutdown())
        .await;
    if let Some(watcher) = watcher {
        watcher.abort();
    }
    result?;
    Ok(())
}

#[cfg(target_os = "linux")]
async fn node(config: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let config: gamja_block_csi::node::WorkerConfig = gamja_block_csi::config::read_config(config)?;
    let path = config.socket.clone();
    let worker = gamja_block_csi::node::Node::open(config)?;
    let (_socket, incoming) = CsiSocket::bind(&path)?;
    Server::builder()
        .add_service(csi::identity_server::IdentityServer::new(Identity {
            controller: false,
        }))
        .add_service(csi::node_server::NodeServer::new(worker).max_decoding_message_size(64 * 1024))
        .serve_with_incoming_shutdown(incoming, shutdown())
        .await?;
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if let [role, configuration, relocation] = args.as_slice()
        && role == "publish-relocation"
    {
        let result = ControllerConfig::read(Path::new(configuration)).and_then(|config| {
            let change = gamja_block_csi::config::read_config(Path::new(relocation))?;
            Controller::rebind(&config, change)
        });
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("gamja-block-csi: {error}");
                ExitCode::FAILURE
            }
        };
    }
    let [role, config] = args.as_slice() else {
        eprintln!(
            "usage: gamja-block-csi controller|node <config.toml> | publish-relocation <config.toml> <move.toml>"
        );
        return ExitCode::FAILURE;
    };
    let result = match role.to_str() {
        Some("controller") => controller(Path::new(config)).await,
        #[cfg(target_os = "linux")]
        Some("node") => node(Path::new(config)).await,
        _ => Err("expected CSI controller or Linux node role".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("gamja-block-csi: {error}");
            ExitCode::FAILURE
        }
    }
}
