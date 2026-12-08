#![forbid(unsafe_code)]
//! `gamja-edge` — Pure-Rust Pingora + `rustls` edge proxy binary & unified routing SSOT.

pub mod config;
pub mod probes;
pub mod proxy;
pub mod router;
pub mod security;
pub mod tls;

use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;

use model::{Error, Result};
use pingora_core::listeners::tls::TlsSettings;
use pingora_core::server::configuration::ServerConf;
use pingora_core::server::{RunArgs, Server};
use pingora_proxy::http_proxy_service;

use crate::config::{DownstreamTlsMode, EdgeConfig};
use crate::probes::{EdgeMetrics, start_probe_server};
use crate::proxy::EdgeProxy;
use crate::router::EdgeRole;
use crate::tls::{UpstreamCertStore, ensure_downstream_tls_files, install_rustls_ring_provider};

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

/// Build a bootstrapped Pingora [`Server`] wired with [`EdgeProxy`] and the configured
/// downstream listener (TLS or plaintext h2c/http1.1).
pub fn build_proxy_server(
    cfg: &EdgeConfig,
    cert_store: Option<Arc<UpstreamCertStore>>,
    metrics: Arc<EdgeMetrics>,
) -> Result<Server> {
    install_rustls_ring_provider();
    let server_conf = ServerConf {
        threads: 2,
        grace_period_seconds: Some(cfg.drain_timeout_seconds),
        graceful_shutdown_timeout_seconds: Some(cfg.drain_timeout_seconds),
        ..Default::default()
    };

    let mut server = Server::new_with_opt_and_conf(None, server_conf);
    server.bootstrap();

    let proxy = EdgeProxy::new(cfg, cert_store, metrics);
    let mut service = http_proxy_service(&server.configuration, proxy);
    let bind_str = cfg.bind.to_string();

    match &cfg.downstream_tls {
        DownstreamTlsMode::Plaintext => {
            service.add_tcp(&bind_str);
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
            service.add_tls_with_settings(&bind_str, None, tls_settings);
        }
    }

    server.add_service(service);
    Ok(server)
}

/// Start the `gamja-edge` Pingora server (and optional `:9090` probe server) and block until
/// graceful shutdown on SIGTERM/SIGINT.
pub fn serve(cfg: EdgeConfig) -> Result<()> {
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
    let metrics = EdgeMetrics::new(true, cert_gen);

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

    let server = build_proxy_server(&cfg, cert_store, Arc::clone(&metrics))?;
    model::log::info(
        "gamja-edge",
        "proxy listening",
        &[
            model::log::Field::display("bind", &cfg.bind),
            model::log::Field::str("role", cfg.role.as_str()),
            model::log::Field::bool("upstream_tls", cfg.upstream_tls),
        ],
    );

    server.run(RunArgs::default());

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
