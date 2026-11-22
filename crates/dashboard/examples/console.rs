//! Isolated embedded console backed by a temporary image.
use dashboard::{
    Dashboard, Settings,
    model::Service,
    provider::{NativeProvider, Provider},
};
use model::{Error, Result};
use std::{net::SocketAddr, sync::Arc};
use volume::Limits;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut bind: SocketAddr = "127.0.0.1:9797".parse().unwrap();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--bind") => {
                bind = args
                    .next()
                    .and_then(|s| s.into_string().ok())
                    .ok_or(Error::InvalidArgument("--bind requires an address"))?
                    .parse()
                    .map_err(|_| Error::InvalidArgument("invalid bind address"))?
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: console [--bind 127.0.0.1:9797]",
                ));
            }
        }
    }
    if !bind.ip().is_loopback() || bind.port() == 0 {
        return Err(Error::InvalidArgument(
            "example requires a fixed loopback port",
        ));
    }
    let password = std::env::var("GAMJA_CONSOLE_PASSWORD").map_err(|_| {
        Error::InvalidArgument("set GAMJA_CONSOLE_PASSWORD for this isolated example")
    })?;
    let temporary = tempfile::tempdir()?;
    let path = temporary.path().join("console.image");
    let pool = Arc::new(pool::Pool::create_image(
        &path,
        256 * 1024 * 1024,
        Limits::default(),
    )?);
    let provider: Arc<dyn Provider> = Arc::new(NativeProvider::new(
        pool.raw_store(),
        vec![Service {
            name: "Console / IAM".into(),
            state: "ready".into(),
            endpoint: Some(bind.to_string()),
            detail: "Shared auth listener".into(),
        }],
    )?);
    let ui = Dashboard::new(provider, Settings::default()).await?;
    let mut config = auth::Config::new(&format!("http://{bind}"))?;
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password = Some(zeroize::Zeroizing::new(password));
    config.console = Some(ui);
    let raw = pool.raw_store();
    config.memory_reserve = Some(Arc::new(move |bytes| {
        Ok(Box::new(raw.reserve_memory(bytes)?) as Box<dyn Send>)
    }));
    let authority =
        auth::Authority::new(pool.protocol_records("console-example-auth")?, config).await?;
    let listener = authority.serve(bind).await?;
    eprintln!("Local: http://{}/console/", listener.local_addr());
    tokio::signal::ctrl_c().await?;
    listener.shutdown().await?;
    Ok(())
}
