//! Isolated embedded console preview backed by fixture telemetry and in-memory auth state.
use contracts::{StateCondition, StateMutation, StatePage, StateStore, StateValue};
use dashboard::{
    Dashboard, Settings,
    model::{Service, Snapshot},
    provider::{Provider, now_ms},
};
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
};

#[derive(Default)]
struct MemoryState(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for MemoryState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
            .map(Into::into))
    }
    fn save(&self, key: &str, value: &[u8]) -> Result<()> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(key.into(), value.into());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut keys: Vec<_> = state
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit + 1)
            .cloned()
            .collect();
        let next_cursor = if keys.len() > limit {
            keys.pop();
            keys.last().cloned()
        } else {
            None
        };
        Ok(StatePage { keys, next_cursor })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut state = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for c in changes {
            let existing = state.get(&c.key);
            let ok = match c.condition {
                StateCondition::Any => true,
                StateCondition::Missing => existing.is_none(),
                StateCondition::Revision(rev) => {
                    existing.is_some_and(|v| ChunkId::from_bytes(v) == rev)
                }
            };
            if !ok {
                return Err(Error::Conflict("CAS".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    state.insert(c.key.clone(), v.clone());
                }
                None => {
                    state.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}

struct PreviewProvider {
    bind: SocketAddr,
}

impl Provider for PreviewProvider {
    fn snapshot(&self) -> Result<Snapshot> {
        let mut snapshot: Snapshot = serde_json::from_str(include_str!("fixtures/overview.json"))
            .map_err(|e| Error::Backend(Box::new(e)))?;
        snapshot.captured_at_ms = now_ms();
        snapshot.services = vec![Service {
            name: "Console / IAM".into(),
            state: "listening".into(),
            endpoint: Some(self.bind.to_string()),
            detail: "Shared auth listener".into(),
        }];
        snapshot.validate()?;
        Ok(snapshot)
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let mut bind: SocketAddr = "127.0.0.1:9797"
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid default bind address"))?;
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
    let provider: Arc<dyn Provider> = Arc::new(PreviewProvider { bind });
    let ui = Dashboard::new(provider, Settings::default()).await?;
    let mut config = auth::Config::new(&format!("http://{bind}"))?;
    config.allow_insecure_loopback = true;
    config.bootstrap_admin_password = Some(zeroize::Zeroizing::new(password));
    config.console = Some(ui);
    let authority = auth::Authority::new(Arc::new(MemoryState::default()), config).await?;
    let listener = authority.serve(bind).await?;
    eprintln!("Local: http://{}/console/", listener.local_addr());
    tokio::signal::ctrl_c().await?;
    listener.shutdown().await?;
    Ok(())
}
