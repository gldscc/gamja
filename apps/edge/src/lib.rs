#![forbid(unsafe_code)]
//! `gamja-edge` — Pure-Rust Pingora + `rustls` edge proxy binary & unified routing SSOT.

pub mod config;
mod listener;
pub mod probes;
pub mod proxy;
pub mod router;
pub mod security;
pub mod tcp_config;
pub mod tcp_frontdoor;
pub mod tls;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use model::{Error, Result};
use pingora_core::apps::HttpServerOptions;
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::prelude::background_service;
use pingora_core::server::configuration::ServerConf;
use pingora_core::server::{RunArgs, Server, ShutdownSignal, ShutdownSignalWatch, ShutdownWatch};
use pingora_core::services::background::BackgroundService;
use pingora_proxy::HttpProxy;
use tokio::sync::{Notify, Semaphore};

use crate::config::{DownstreamTlsMode, EdgeConfig};
use crate::listener::{BoundProxyService, bind_serving_listener};
use crate::probes::{EdgeMetrics, start_probe_server};
use crate::proxy::EdgeProxy;
use crate::router::EdgeRole;
use crate::tcp_config::TcpProtocol;
use crate::tcp_frontdoor::{PerIpTracker, TcpFrontdoorService, TcpFrontdoorShared};
use crate::tls::{
    UpstreamCertStore, build_downstream_pg_direct_rustls_server_config,
    build_downstream_rustls_server_config, ensure_downstream_tls_files,
    install_rustls_ring_provider,
};

const USAGE: &str = "\
Usage:
  gamja-edge serve --role <control|data> [config.toml]
  gamja-edge check-config --role <control|data> [config.toml]
  gamja-edge probe <http://host:port/livez|readyz>
  gamja-edge --help";

enum CliCommand {
    Serve {
        role: EdgeRole,
        config_path: Option<PathBuf>,
    },
    CheckConfig {
        role: EdgeRole,
        config_path: Option<PathBuf>,
    },
    Probe {
        url: String,
    },
    Help,
}

/// CLI entrypoint invoked by `main.rs` via `gateway_kit::run_daemon`.
pub fn run(args: &[OsString]) -> Result<()> {
    match parse_cli(args)? {
        CliCommand::Help => {
            println!("{USAGE}");
            Ok(())
        }
        CliCommand::CheckConfig { role, config_path } => {
            let cfg = load_config(role, config_path.as_deref())?;
            println!(
                "gamja-edge config ok (role={}, bind={}, upstream_tls={})",
                cfg.role.as_str(),
                cfg.bind,
                cfg.upstream_tls
            );
            Ok(())
        }
        CliCommand::Probe { url } => run_probe(&url),
        CliCommand::Serve { role, config_path } => {
            let cfg = load_config(role, config_path.as_deref())?;
            serve(cfg)
        }
    }
}

fn load_config(role: EdgeRole, config_path: Option<&std::path::Path>) -> Result<EdgeConfig> {
    match config_path {
        Some(path) => EdgeConfig::read(path, Some(role)),
        None => EdgeConfig::from_env(role),
    }
}

fn parse_cli(args: &[OsString]) -> Result<CliCommand> {
    let mut it = args.iter().skip(1);
    let Some(cmd) = it.next().and_then(|s| s.to_str()) else {
        return Ok(CliCommand::Help);
    };
    match cmd {
        "-h" | "--help" | "help" => Ok(CliCommand::Help),
        "probe" => {
            let url = it.next().and_then(|s| s.to_str()).ok_or_else(|| {
                Error::InvalidArgument(format!("missing probe URL\n{USAGE}").into())
            })?;
            Ok(CliCommand::Probe {
                url: url.to_string(),
            })
        }
        "serve" | "check-config" => {
            let mut role: Option<EdgeRole> = None;
            let mut config_path: Option<PathBuf> = None;
            while let Some(arg) = it.next() {
                let s = arg.to_string_lossy();
                if s == "-h" || s == "--help" {
                    return Ok(CliCommand::Help);
                }
                if s == "--role" {
                    let val = it.next().and_then(|v| v.to_str()).ok_or_else(|| {
                        Error::InvalidArgument("--role requires `control` or `data`".into())
                    })?;
                    role = Some(parse_role_strict(val)?);
                } else if let Some(val) = s.strip_prefix("--role=") {
                    role = Some(parse_role_strict(val)?);
                } else if s.starts_with('-') {
                    return Err(Error::InvalidArgument(
                        format!("unknown flag `{s}`\n{USAGE}").into(),
                    ));
                } else if config_path.is_none() {
                    config_path = Some(PathBuf::from(arg));
                } else {
                    return Err(Error::InvalidArgument(
                        format!("unexpected argument `{s}`\n{USAGE}").into(),
                    ));
                }
            }
            let role = role.ok_or_else(|| {
                Error::InvalidArgument(
                    format!(
                        "--role <control|data> is mandatory (combined mode is forbidden)\n{USAGE}"
                    )
                    .into(),
                )
            })?;
            if cmd == "serve" {
                Ok(CliCommand::Serve { role, config_path })
            } else {
                Ok(CliCommand::CheckConfig { role, config_path })
            }
        }
        other => Err(Error::InvalidArgument(
            format!("unknown subcommand `{other}`\n{USAGE}").into(),
        )),
    }
}

fn parse_role_strict(raw: &str) -> Result<EdgeRole> {
    EdgeRole::parse(raw).ok_or_else(|| {
        Error::InvalidArgument(
            format!(
                "invalid --role `{raw}`: expected `control` or `data` (combined mode is forbidden)"
            )
            .into(),
        )
    })
}

fn run_probe(url: &str) -> Result<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| Error::backend_message(format!("probe runtime: {e}")))?;
    rt.block_on(async {
        let uri: http::Uri = url.parse().map_err(|e| {
            Error::InvalidArgument(format!("invalid probe URL `{url}`: {e}").into())
        })?;
        let host = uri
            .host()
            .ok_or_else(|| Error::InvalidArgument("probe URL missing host".into()))?;
        let port = uri.port_u16().unwrap_or(80);
        let stream = tokio::net::TcpStream::connect((host, port))
            .await
            .map_err(|e| Error::backend_message(format!("probe connect {host}:{port}: {e}")))?;
        let io = hyper_util::rt::TokioIo::new(stream);
        let (mut sender, conn) = hyper::client::conn::http1::handshake(io)
            .await
            .map_err(|e| Error::backend_message(format!("probe handshake: {e}")))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let path = uri
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str);
        let req = http::Request::builder()
            .method(http::Method::GET)
            .uri(path)
            .header(http::header::HOST, host)
            .body(http_body_util::Empty::<bytes::Bytes>::new())
            .map_err(|e| Error::backend_message(format!("probe request: {e}")))?;
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| Error::backend_message(format!("probe send: {e}")))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(Error::backend_message(format!(
                "probe `{url}` returned HTTP {}",
                resp.status()
            )))
        }
    })
}

struct CertReloadService {
    store: Arc<UpstreamCertStore>,
    cert_path: PathBuf,
    key_path: PathBuf,
    interval: Duration,
    metrics: Arc<EdgeMetrics>,
}

#[async_trait]
impl BackgroundService for CertReloadService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                () = tokio::time::sleep(self.interval) => {
                    match self.store.reload_if_changed(&self.cert_path, &self.key_path) {
                        Ok(Some(gen_id)) => {
                            self.metrics.set_cert_generation(gen_id);
                            model::log::info(
                                "gamja-edge",
                                "rotated upstream mTLS certificate",
                                &[model::log::Field::u64("cert_generation", gen_id)],
                            );
                        }
                        Ok(None) => {}
                        Err(err) => {
                            model::log::warn(
                                "gamja-edge",
                                "upstream mTLS cert reload failed; keeping last valid pair",
                                &[model::log::Field::display("error", &err)],
                            );
                        }
                    }
                }
            }
        }
    }
}

/// Custom signal watch that maps BOTH `SIGTERM` and `SIGINT` (plus an optional test trigger)
/// to `ShutdownSignal::GracefulTerminate` and immediately clears `/readyz` before drain begins.
struct GracefulShutdownWatch {
    metrics: Arc<EdgeMetrics>,
    trigger: Option<Arc<Notify>>,
}

#[async_trait]
impl ShutdownSignalWatch for GracefulShutdownWatch {
    async fn recv(&self) -> ShutdownSignal {
        #[cfg(unix)]
        {
            use tokio::signal::unix::{SignalKind, signal};
            let mut sigterm = signal(SignalKind::terminate()).ok();
            let mut sigint = signal(SignalKind::interrupt()).ok();
            let wait_sigterm = async {
                match sigterm.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            let wait_sigint = async {
                match sigint.as_mut() {
                    Some(s) => {
                        let _ = s.recv().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            if let Some(ref notify) = self.trigger {
                tokio::select! {
                    () = wait_sigterm => {}
                    () = wait_sigint => {}
                    () = notify.notified() => {}
                }
            } else {
                tokio::select! {
                    () = wait_sigterm => {}
                    () = wait_sigint => {}
                }
            }
        }
        #[cfg(not(unix))]
        {
            if let Some(ref notify) = self.trigger {
                notify.notified().await;
            } else {
                let _ = tokio::signal::ctrl_c().await;
            }
        }
        self.metrics.set_ready(false);
        ShutdownSignal::GracefulTerminate
    }
}

/// Build a bootstrapped Pingora [`Server`] wired with [`EdgeProxy`] and the configured
/// downstream listener (TLS or plaintext h2c/http1.1).
///
/// The actual serving TCP socket is bound here once and moved directly into [`BoundProxyService`]
/// so bind conflicts fail startup cleanly and readiness reflects only this daemon's own listener.
pub fn build_proxy_server(
    cfg: &EdgeConfig,
    cert_store: Option<Arc<UpstreamCertStore>>,
    metrics: Arc<EdgeMetrics>,
) -> Result<Server> {
    install_rustls_ring_provider();
    if cfg.tcp.is_enabled() && cfg.role != EdgeRole::Data {
        return Err(Error::InvalidArgument(
            "TCP data front-door listeners are forbidden under --role control".into(),
        ));
    }
    let server_conf = ServerConf {
        threads: 2,
        grace_period_seconds: Some(cfg.drain_timeout_seconds),
        graceful_shutdown_timeout_seconds: Some(cfg.drain_timeout_seconds),
        ..Default::default()
    };

    let mut server = Server::new_with_opt_and_conf(None, server_conf);
    server.bootstrap();

    let proxy = EdgeProxy::new(cfg, cert_store.clone(), Arc::clone(&metrics));
    let mut http_proxy = HttpProxy::new(proxy, Arc::clone(&server.configuration));
    http_proxy.handle_init_modules();

    let (tls_acceptor, downstream_tls_files) = match &cfg.downstream_tls {
        DownstreamTlsMode::Plaintext => {
            let mut opts = HttpServerOptions::default();
            opts.h2c = true;
            http_proxy.server_options = Some(opts);
            (None, None)
        }
        DownstreamTlsMode::Tls {
            cert_path,
            key_path,
            auto_cert_dir,
        } => {
            let dns_sans = cfg.configured_dns_sans();
            let (cert_file, key_file) = ensure_downstream_tls_files(
                cert_path.as_deref(),
                key_path.as_deref(),
                auto_cert_dir,
                &dns_sans,
            )?;
            let cert_str = cert_file.to_str().ok_or_else(|| {
                Error::InvalidArgument("downstream cert path is not valid UTF-8".into())
            })?;
            let key_str = key_file.to_str().ok_or_else(|| {
                Error::InvalidArgument("downstream key path is not valid UTF-8".into())
            })?;
            let mut tls_settings = TlsSettings::intermediate(cert_str, key_str)
                .map_err(|e| Error::backend_message(format!("downstream TLS settings: {e}")))?;
            tls_settings.enable_h2();
            (
                Some(Arc::new(tls_settings.build())),
                Some((cert_file, key_file)),
            )
        }
    };

    let listener = bind_serving_listener(cfg.bind)?;
    let bound_addr = listener.local_addr().unwrap_or(cfg.bind);
    let service = BoundProxyService::new(
        "Pingora HTTP Proxy Service",
        bound_addr,
        listener,
        tls_acceptor,
        http_proxy,
        Arc::clone(&metrics),
    );
    server.add_service(service);

    if cfg.tcp.is_enabled() {
        let (tcp_cert, tcp_key) = match (&cfg.tcp.tls_cert_path, &cfg.tcp.tls_key_path) {
            (Some(c), Some(k)) => (c.clone(), k.clone()),
            _ => downstream_tls_files.ok_or_else(|| {
                Error::InvalidArgument(
                    "TCP front-door requires external TLS certificate/key".into(),
                )
            })?,
        };
        let server_tls = build_downstream_rustls_server_config(&tcp_cert, &tcp_key)?;
        let pg_direct_server_tls = if cfg.tcp.pgwire.is_some() {
            Some(build_downstream_pg_direct_rustls_server_config(
                &tcp_cert, &tcp_key,
            )?)
        } else {
            None
        };
        let upstream_certs = cert_store.clone().ok_or_else(|| {
            Error::InvalidArgument("TCP front-door requires upstream mTLS cert store".into())
        })?;
        let semaphore = Arc::new(Semaphore::new(cfg.tcp.max_tcp_connections));
        let per_ip = PerIpTracker::new(cfg.tcp.max_conns_per_ip);
        for (protocol, listener_opt) in [
            (TcpProtocol::Pgwire, &cfg.tcp.pgwire),
            (TcpProtocol::Kvstore, &cfg.tcp.kvstore),
        ] {
            if let Some(listener_cfg) = listener_opt {
                let shared = Arc::new(TcpFrontdoorShared {
                    protocol,
                    listener_cfg: listener_cfg.clone(),
                    server_tls: Arc::clone(&server_tls),
                    pg_direct_server_tls: if protocol == TcpProtocol::Pgwire {
                        pg_direct_server_tls.clone()
                    } else {
                        None
                    },
                    upstream_certs: Arc::clone(&upstream_certs),
                    semaphore: Arc::clone(&semaphore),
                    per_ip: Arc::clone(&per_ip),
                    preauth_timeout: cfg.tcp.preauth_timeout(),
                    connect_timeout: cfg.tcp.connect_timeout(),
                    drain_timeout: Duration::from_secs(cfg.drain_timeout_seconds),
                    metrics: Arc::clone(&metrics),
                });
                let tcp_svc = TcpFrontdoorService::bind(cfg.role, shared)?;
                metrics.register_pending_listener();
                server.add_service(tcp_svc);
            }
        }
    }

    if let (Some(store), Some(cert_path), Some(key_path)) = (
        cert_store,
        cfg.upstream_cert_path.clone(),
        cfg.upstream_key_path.clone(),
    ) {
        server.add_service(background_service(
            "upstream-cert-reload",
            CertReloadService {
                store,
                cert_path,
                key_path,
                interval: Duration::from_millis(cfg.upstream_cert_reload_ms),
                metrics,
            },
        ));
    }

    Ok(server)
}

/// Start the `gamja-edge` Pingora server (and optional `:9090` probe server) and block until
/// graceful shutdown on SIGTERM/SIGINT.
pub fn serve(cfg: EdgeConfig) -> Result<()> {
    serve_with_shutdown(cfg, None)
}

/// Same as [`serve`], with an optional programmatic shutdown trigger for lifecycle testing.
pub fn serve_with_shutdown(cfg: EdgeConfig, shutdown_trigger: Option<Arc<Notify>>) -> Result<()> {
    cfg.validate()?;
    install_rustls_ring_provider();

    let cert_store = if cfg.upstream_tls {
        match (
            &cfg.upstream_cert_path,
            &cfg.upstream_key_path,
            &cfg.upstream_ca_path,
        ) {
            (Some(c), Some(k), Some(ca)) => {
                Some(Arc::new(UpstreamCertStore::from_pem_files(c, k, ca)?))
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "upstream_tls=true requires upstream_cert_path, upstream_key_path, and upstream_ca_path"
                        .into(),
                ));
            }
        }
    } else {
        None
    };

    let cert_gen = cert_store.as_ref().map_or(0, |s| s.generation());
    // Start not-ready; `BoundProxyService` publishes ready only once its own bound
    // serving socket is registered and accepting connections.
    let metrics = EdgeMetrics::new(false, cert_gen);
    let server = build_proxy_server(&cfg, cert_store, Arc::clone(&metrics))?;

    let probe_rt = if let Some(metrics_bind) = cfg.metrics_bind {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| Error::backend_message(format!("probe runtime: {e}")))?;
        let m = Arc::clone(&metrics);
        let handle = rt.block_on(start_probe_server(metrics_bind, m))?;
        let probe_addr = handle.addr();
        model::log::info(
            "gamja-edge",
            "probe server listening",
            &[
                model::log::Field::display("addr", &probe_addr),
                model::log::Field::str("role", cfg.role.as_str()),
            ],
        );
        Some((rt, handle))
    } else {
        None
    };

    model::log::info(
        "gamja-edge",
        "proxy listening",
        &[
            model::log::Field::display("bind", &cfg.bind),
            model::log::Field::str("role", cfg.role.as_str()),
            model::log::Field::bool("upstream_tls", cfg.upstream_tls),
        ],
    );

    server.run(RunArgs {
        shutdown_signal: Box::new(GracefulShutdownWatch {
            metrics: Arc::clone(&metrics),
            trigger: shutdown_trigger,
        }),
    });

    metrics.set_ready(false);
    if let Some((rt, handle)) = probe_rt {
        rt.block_on(handle.shutdown());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_requires_explicit_role_and_rejects_combined() {
        let missing = parse_cli(&[OsString::from("gamja-edge"), OsString::from("serve")]);
        assert!(missing.is_err());

        let combined = parse_cli(&[
            OsString::from("gamja-edge"),
            OsString::from("serve"),
            OsString::from("--role"),
            OsString::from("both"),
        ]);
        assert!(combined.is_err());

        let ok = parse_cli(&[
            OsString::from("gamja-edge"),
            OsString::from("check-config"),
            OsString::from("--role=control"),
        ]);
        assert!(matches!(
            ok,
            Ok(CliCommand::CheckConfig {
                role: EdgeRole::Control,
                config_path: None
            })
        ));
    }
}
