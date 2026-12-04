//! Console HTTP & local `BranchStore` backend helpers for `gamja branch`.

use crate::{
    ArgCursor,
    http_client::{console_login, http_post_json, http_request, origin_of},
    output::env_non_empty,
};
use contracts::{secret::REDACTED, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use pool::{blob::NativeBlob, branch::BranchStore, projection::ProjectionStore};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    fmt,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use volume::{Limits, Store, device::Group};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalDevicesConfig {
    #[serde(default)]
    devices: Vec<PathBuf>,
}

pub(crate) enum BranchBackend {
    Local(BranchStore),
    Console {
        origin: String,
        prefix: &'static str,
        cookie: Option<String>,
        csrf: Option<String>,
    },
}

pub(crate) enum ProjectionBackend {
    Local(ProjectionStore),
    Console {
        origin: String,
        prefix: &'static str,
        cookie: Option<String>,
        csrf: Option<String>,
    },
}

pub(crate) enum RagBackend {
    Local(Arc<Store>),
    Console {
        origin: String,
        prefix: &'static str,
        cookie: Option<String>,
        csrf: Option<String>,
    },
}

pub(crate) enum ShieldBackend {
    Local(Arc<Store>),
    Console {
        origin: String,
        cookie: Option<String>,
        csrf: Option<String>,
    },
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

    pub(crate) fn open_backend(&self) -> Result<BranchBackend> {
        if let Some(img) = &self.image_path {
            let group = Group::open(std::slice::from_ref(img))?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            return Ok(BranchBackend::Local(BranchStore::new(store)));
        }
        if let Some(cfg_path) = &self.config_path {
            let devices = read_devices_from_toml(cfg_path)?;
            let group = Group::open(&devices)?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            return Ok(BranchBackend::Local(BranchStore::new(store)));
        }
        let Some(console) = &self.console_url else {
            return Err(Error::InvalidArgument(
                "branch command requires --console <url> (GAMJA_CONSOLE), --config <storage.toml>, or --image <pool.img>".into(),
            ));
        };
        let origin = origin_of(console)?;
        let mut cookie = self.cookie.clone();
        let mut csrf = self.csrf.clone();
        if cookie.is_none()
            && let (Some(u), Some(p)) = (
                self.username.as_deref(),
                self.password
                    .as_ref()
                    .map(contracts::SecretString::expose_secret),
            )
        {
            let sess = console_login(&origin, u, p, Duration::from_secs(10))?;
            cookie = sess.cookie;
            if csrf.is_none() {
                csrf = sess.csrf_token;
            }
        }
        let prefix = if self.user_space {
            "/console/api/user/branches"
        } else {
            "/console/api/admin/branches"
        };
        Ok(BranchBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        })
    }

    pub(crate) fn open_projection_backend(&self) -> Result<ProjectionBackend> {
        if let Some(img) = &self.image_path {
            let group = Group::open(std::slice::from_ref(img))?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            let blob = Arc::new(NativeBlob::initialize(Arc::clone(&store))?);
            return Ok(ProjectionBackend::Local(ProjectionStore::new(store, blob)));
        }
        if let Some(cfg_path) = &self.config_path {
            let devices = read_devices_from_toml(cfg_path)?;
            let group = Group::open(&devices)?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            let blob = Arc::new(NativeBlob::initialize(Arc::clone(&store))?);
            return Ok(ProjectionBackend::Local(ProjectionStore::new(store, blob)));
        }
        let Some(console) = &self.console_url else {
            return Err(Error::InvalidArgument(
                "mount command requires --console <url> (GAMJA_CONSOLE), --config <storage.toml>, or --image <pool.img>".into(),
            ));
        };
        let origin = origin_of(console)?;
        let mut cookie = self.cookie.clone();
        let mut csrf = self.csrf.clone();
        if cookie.is_none()
            && let (Some(u), Some(p)) = (
                self.username.as_deref(),
                self.password
                    .as_ref()
                    .map(contracts::SecretString::expose_secret),
            )
        {
            let sess = console_login(&origin, u, p, Duration::from_secs(10))?;
            cookie = sess.cookie;
            if csrf.is_none() {
                csrf = sess.csrf_token;
            }
        }
        let prefix = if self.user_space {
            "/console/api/user/projections"
        } else {
            "/console/api/admin/projections"
        };
        Ok(ProjectionBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        })
    }

    pub(crate) fn open_rag_backend(&self) -> Result<RagBackend> {
        if let Some(img) = &self.image_path {
            let group = Group::open(std::slice::from_ref(img))?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            return Ok(RagBackend::Local(store));
        }
        if let Some(cfg_path) = &self.config_path {
            let devices = read_devices_from_toml(cfg_path)?;
            let group = Group::open(&devices)?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            return Ok(RagBackend::Local(store));
        }
        let Some(console) = &self.console_url else {
            return Err(Error::InvalidArgument(
                "rag command requires --console <url> (GAMJA_CONSOLE), --config <storage.toml>, or --image <pool.img>".into(),
            ));
        };
        let origin = origin_of(console)?;
        let mut cookie = self.cookie.clone();
        let mut csrf = self.csrf.clone();
        if cookie.is_none()
            && let (Some(u), Some(p)) = (
                self.username.as_deref(),
                self.password
                    .as_ref()
                    .map(contracts::SecretString::expose_secret),
            )
        {
            let sess = console_login(&origin, u, p, Duration::from_secs(10))?;
            cookie = sess.cookie;
            if csrf.is_none() {
                csrf = sess.csrf_token;
            }
        }
        let prefix = if self.user_space {
            "/console/api/user/autorag"
        } else {
            "/console/api/admin/autorag"
        };
        Ok(RagBackend::Console {
            origin,
            prefix,
            cookie,
            csrf,
        })
    }

    pub(crate) fn open_shield_backend(&self) -> Result<ShieldBackend> {
        if let Some(img) = &self.image_path {
            let group = Group::open(std::slice::from_ref(img))?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            return Ok(ShieldBackend::Local(store));
        }
        if let Some(cfg_path) = &self.config_path {
            let devices = read_devices_from_toml(cfg_path)?;
            let group = Group::open(&devices)?;
            let store = Arc::new(Store::new(group, Limits::default())?);
            return Ok(ShieldBackend::Local(store));
        }
        let Some(console) = &self.console_url else {
            return Err(Error::InvalidArgument(
                "shield command requires --controller <url> --pki-dir <dir>, --console <url>, --config <storage.toml>, or --image <pool.img>".into(),
            ));
        };
        let origin = origin_of(console)?;
        let mut cookie = self.cookie.clone();
        let mut csrf = self.csrf.clone();
        if cookie.is_none()
            && let (Some(u), Some(p)) = (
                self.username.as_deref(),
                self.password
                    .as_ref()
                    .map(contracts::SecretString::expose_secret),
            )
        {
            let sess = console_login(&origin, u, p, Duration::from_secs(10))?;
            cookie = sess.cookie;
            if csrf.is_none() {
                csrf = sess.csrf_token;
            }
        }
        Ok(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        })
    }
}

pub(crate) fn console_get(
    origin: &str,
    path: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
) -> Result<Value> {
    let url = format!("{origin}{path}");
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(c) = cookie {
        headers.push(("Cookie", c));
    }
    if let Some(t) = csrf {
        headers.push(("X-CSRF-Token", t));
    }
    let resp = http_request("GET", &url, &headers, &[], Duration::from_secs(10))?;
    parse_console_http_reply(resp.status, &resp.body)
}

pub(crate) fn console_post<T: Serialize>(
    origin: &str,
    path: &str,
    cookie: Option<&str>,
    csrf: Option<&str>,
    payload: &T,
) -> Result<Value> {
    let url = format!("{origin}{path}");
    let mut headers: Vec<(&str, &str)> = vec![("Origin", origin)];
    if let Some(c) = cookie {
        headers.push(("Cookie", c));
    }
    if let Some(t) = csrf {
        headers.push(("X-CSRF-Token", t));
    }
    let resp = http_post_json(&url, &headers, payload, Duration::from_secs(10))?;
    parse_console_http_reply(resp.status, &resp.body)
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
    let mut raw = Vec::new();
    File::open(path)?
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_CONFIG_BYTES {
        return Err(Error::InvalidArgument(
            "storage configuration exceeds 256 KiB".into(),
        ));
    }
    let txt = std::str::from_utf8(&raw)
        .map_err(|e| Error::invalid_input("storage configuration must be UTF-8", e))?;
    let cfg: LocalDevicesConfig = toml::from_str(txt)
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
    }
}
