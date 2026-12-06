//! Console HTTP & local `BranchStore` backend helpers for `gamja branch`.

use crate::{ArgCursor, http_client::CliSessionClient, output::env_non_empty};
use contracts::{secret::REDACTED, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use pool::{OfflinePool, branch::BranchStore, projection::ProjectionStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use volume::Limits;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalDevicesConfig {
    #[serde(default)]
    devices: Vec<PathBuf>,
}

pub(crate) struct ConsoleEndpoint {
    pub client: CliSessionClient,
    pub prefix: &'static str,
}

impl fmt::Debug for ConsoleEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsoleEndpoint")
            .field("origin", &self.client.origin())
            .field("prefix", &self.prefix)
            .field("client", &self.client)
            .finish()
    }
}

impl ConsoleEndpoint {
    pub(crate) fn get(&self, suffix: &str) -> Result<Value> {
        let path = format!("{}{suffix}", self.prefix);
        let resp = self.client.get(&path)?;
        parse_console_http_reply(resp.status, &resp.body)
    }

    pub(crate) fn post<T: Serialize>(&self, suffix: &str, payload: &T) -> Result<Value> {
        let path = format!("{}{suffix}", self.prefix);
        let resp = self.client.post_json(&path, payload)?;
        parse_console_http_reply(resp.status, &resp.body)
    }
}

pub(crate) enum CliTarget<L> {
    Local(L),
    Console(ConsoleEndpoint),
}

pub(crate) struct BackendFlags {
    pub config_path: Option<PathBuf>,
    pub image_path: Option<PathBuf>,
    pub console_url: Option<String>,
    pub user_space: bool,
    pub username: Option<String>,
    pub password: Option<contracts::SecretString>,
    pub cookie: Option<String>,
    pub csrf: Option<String>,
    pub json_flag: bool,
}

impl fmt::Debug for BackendFlags {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackendFlags")
            .field("config_path", &self.config_path)
            .field("image_path", &self.image_path)
            .field("console_url", &self.console_url)
            .field("user_space", &self.user_space)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| REDACTED))
            .field("cookie", &self.cookie.as_ref().map(|_| REDACTED))
            .field("csrf", &self.csrf.as_ref().map(|_| REDACTED))
            .field("json_flag", &self.json_flag)
            .finish()
    }
}

impl BackendFlags {
    pub(crate) fn from_console(console_url: Option<String>) -> Self {
        Self {
            config_path: None,
            image_path: None,
            console_url,
            user_space: false,
            username: env_non_empty(model::env::CONSOLE_USER),
            password: env_non_empty(model::env::CONSOLE_PASSWORD).map(contracts::SecretString::new),
            cookie: env_non_empty(model::env::CONSOLE_COOKIE),
            csrf: env_non_empty(model::env::CONSOLE_CSRF),
            json_flag: false,
        }
    }

    pub(crate) fn consume_common(
        &mut self,
        flag: &str,
        cursor: &mut ArgCursor<'_>,
    ) -> Result<bool> {
        match flag {
            "--config" => {
                self.config_path = Some(cursor.next_path("--config requires a storage.toml path")?);
                Ok(true)
            }
            "--image" => {
                self.image_path = Some(cursor.next_path("--image requires a volume image path")?);
                Ok(true)
            }
            "--console" | "--console-url" => {
                self.console_url = Some(cursor.next_string("--console requires an http:// URL")?);
                Ok(true)
            }
            "--user-space" => {
                self.user_space = true;
                Ok(true)
            }
            "--username" => {
                self.username = Some(cursor.next_string("--username requires a user")?);
                Ok(true)
            }
            "--password" => {
                self.password = Some(contracts::SecretString::new(
                    cursor.next_string("--password requires a password")?,
                ));
                Ok(true)
            }
            "--cookie" => {
                self.cookie = Some(cursor.next_string("--cookie requires a cookie header")?);
                Ok(true)
            }
            "--csrf" => {
                self.csrf = Some(cursor.next_string("--csrf requires a CSRF token")?);
                Ok(true)
            }
            "--json" => {
                self.json_flag = true;
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    fn open_local_pool(&self) -> Result<Option<Arc<OfflinePool>>> {
        let paths = if let Some(img) = &self.image_path {
            vec![img.clone()]
        } else if let Some(cfg_path) = &self.config_path {
            read_devices_from_toml(cfg_path)?
        } else {
            return Ok(None);
        };
        Ok(Some(Arc::new(OfflinePool::open(
            &paths,
            None,
            Limits::default(),
        )?)))
    }

    fn open_console(
        &self,
        prefix: &'static str,
        missing_err: &'static str,
    ) -> Result<ConsoleEndpoint> {
        let Some(console) = &self.console_url else {
            return Err(Error::InvalidArgument(missing_err.into()));
        };
        let client = CliSessionClient::builder(console)
            .cookie(self.cookie.clone())
            .csrf_token(self.csrf.clone())
            .username(self.username.clone())
            .password(self.password.clone())
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(ConsoleEndpoint { client, prefix })
    }

    fn open_target<L>(
        &self,
        prefix: &'static str,
        missing_err: &'static str,
        build_local: impl FnOnce(Arc<OfflinePool>) -> Result<L>,
    ) -> Result<CliTarget<L>> {
        if let Some(pool) = self.open_local_pool()? {
            return Ok(CliTarget::Local(build_local(pool)?));
        }
        Ok(CliTarget::Console(self.open_console(prefix, missing_err)?))
    }

    pub(crate) fn open_backend(&self) -> Result<CliTarget<BranchStore>> {
        let prefix = if self.user_space {
            "/console/api/user/branches"
        } else {
            "/console/api/admin/branches"
        };
        self.open_target(
            prefix,
            "branch command requires --console <url> (GAMJA_CONSOLE), --config <storage.toml>, or --image <pool.img>",
            |pool| Ok(BranchStore::new(pool.raw_store())),
        )
    }

    pub(crate) fn open_projection_backend(&self) -> Result<CliTarget<ProjectionStore>> {
        let prefix = if self.user_space {
            "/console/api/user/projections"
        } else {
            "/console/api/admin/projections"
        };
        self.open_target(
            prefix,
            "mount command requires --console <url> (GAMJA_CONSOLE), --config <storage.toml>, or --image <pool.img>",
            |pool| Ok(pool.projection_store()),
        )
    }

    pub(crate) fn open_rag_backend(&self) -> Result<CliTarget<Arc<OfflinePool>>> {
        let prefix = if self.user_space {
            "/console/api/user/autorag"
        } else {
            "/console/api/admin/autorag"
        };
        self.open_target(
            prefix,
            "rag command requires --console <url> (GAMJA_CONSOLE), --config <storage.toml>, or --image <pool.img>",
            Ok,
        )
    }

    pub(crate) fn open_shield_backend(&self) -> Result<CliTarget<Arc<OfflinePool>>> {
        self.open_target(
            "/console/api/admin/shield",
            "shield command requires --controller <url> --pki-dir <dir>, --console <url>, --config <storage.toml>, or --image <pool.img>",
            Ok,
        )
    }
}

fn parse_console_http_reply(status: u16, body: &[u8]) -> Result<Value> {
    match status {
        200..=299 => serde_json::from_slice(body)
            .map_err(|_| Error::Corruption("invalid console branch JSON reply".into())),
        401 | 403 => Err(Error::Unauthorized),
        404 => Err(Error::NotFound),
        409 => Err(Error::Conflict(
            String::from_utf8_lossy(body).into_owned().into(),
        )),
        400 => Err(Error::InvalidArgument(
            "console rejected invalid branch request".into(),
        )),
        _ => Err(Error::backend_message(format!(
            "console returned HTTP {status}: {}",
            String::from_utf8_lossy(body)
        ))),
    }
}

fn read_devices_from_toml(path: &Path) -> Result<Vec<PathBuf>> {
    let txt = model::fs::read_text(path, MAX_CONFIG_BYTES)?;
    let cfg: LocalDevicesConfig = toml::from_str(&txt)
        .map_err(|e| Error::invalid_input("invalid storage TOML configuration", e))?;
    if cfg.devices.is_empty() {
        return Err(Error::InvalidArgument(
            "storage configuration has no devices".into(),
        ));
    }
    let canonical = path.canonicalize()?;
    let base = canonical.parent().unwrap_or(Path::new("/"));
    Ok(cfg
        .devices
        .into_iter()
        .map(|d| if d.is_absolute() { d } else { base.join(d) })
        .collect())
}

pub(crate) fn encode_query_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write as _;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_devices_config_denies_unknown_fields_and_backend_flags_redacts_secrets() {
        let ok: LocalDevicesConfig = toml::from_str("devices = [\"pool.img\"]\n").unwrap();
        assert_eq!(ok.devices, vec![PathBuf::from("pool.img")]);
        assert!(toml::from_str::<LocalDevicesConfig>("devices = []\nunknown = 1\n").is_err());

        let flags = BackendFlags {
            config_path: None,
            image_path: None,
            console_url: Some("https://console.example.test".into()),
            user_space: false,
            username: Some("admin".into()),
            password: Some("hunter2-secret-pass".into()),
            cookie: Some("gamja_session=secret-cookie-val".into()),
            csrf: Some("csrf-secret-token-xyz".into()),
            json_flag: true,
        };
        let dbg = format!("{flags:?}");
        assert!(dbg.contains(REDACTED));
        assert!(!dbg.contains("hunter2-secret-pass"));
        assert!(!dbg.contains("secret-cookie-val"));
        assert!(!dbg.contains("csrf-secret-token-xyz"));

        let CliTarget::Console(ep) = flags.open_backend().unwrap() else {
            panic!("expected Console target");
        };
        assert_eq!(ep.client.origin(), "https://console.example.test");
        assert_eq!(ep.prefix, "/console/api/admin/branches");
        let ep_dbg = format!("{ep:?}");
        assert!(ep_dbg.contains(REDACTED));
        assert!(!ep_dbg.contains("secret-cookie-val"));
        assert!(!ep_dbg.contains("csrf-secret-token-xyz"));

        let mut user_flags = flags;
        user_flags.user_space = true;
        let CliTarget::Console(proj_ep) = user_flags.open_projection_backend().unwrap() else {
            panic!("expected Console projection target");
        };
        assert_eq!(proj_ep.prefix, "/console/api/user/projections");
        let CliTarget::Console(rag_ep) = user_flags.open_rag_backend().unwrap() else {
            panic!("expected Console rag target");
        };
        assert_eq!(rag_ep.prefix, "/console/api/user/autorag");
        let CliTarget::Console(shield_ep) = user_flags.open_shield_backend().unwrap() else {
            panic!("expected Console shield target");
        };
        assert_eq!(shield_ep.prefix, "/console/api/admin/shield");

        let empty = BackendFlags::from_console(None);
        assert!(matches!(
            empty.open_backend(),
            Err(Error::InvalidArgument(_))
        ));
    }
}
