//! Remote Console HTTP backend helpers for `gamja branch`, `mount`, `rag`, and `shield`.

use crate::{ArgCursor, http_client::CliSessionClient, output::env_non_empty};
use contracts::secret::REDACTED;
use model::{Error, Result};
use serde::Serialize;
use serde_json::Value;
use std::{fmt, time::Duration};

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

pub(crate) struct BackendFlags {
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

    pub(crate) fn open_backend(&self) -> Result<ConsoleEndpoint> {
        let prefix = if self.user_space {
            "/console/api/user/branches"
        } else {
            "/console/api/admin/branches"
        };
        self.open_console(
            prefix,
            "branch command requires --console <url> (GAMJA_CONSOLE)",
        )
    }

    pub(crate) fn open_projection_backend(&self) -> Result<ConsoleEndpoint> {
        let prefix = if self.user_space {
            "/console/api/user/projections"
        } else {
            "/console/api/admin/projections"
        };
        self.open_console(
            prefix,
            "mount command requires --console <url> (GAMJA_CONSOLE)",
        )
    }

    pub(crate) fn open_rag_backend(&self) -> Result<ConsoleEndpoint> {
        let prefix = if self.user_space {
            "/console/api/user/autorag"
        } else {
            "/console/api/admin/autorag"
        };
        self.open_console(
            prefix,
            "rag command requires --console <url> (GAMJA_CONSOLE)",
        )
    }

    pub(crate) fn open_shield_backend(&self) -> Result<ConsoleEndpoint> {
        self.open_console(
            "/console/api/admin/shield",
            "shield command requires --controller <url> --pki-dir <dir> or --console <url>",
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_flags_redacts_secrets_and_opens_remote_console_endpoints() {
        let flags = BackendFlags {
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

        let ep = flags.open_backend().unwrap();
        assert_eq!(ep.client.origin(), "https://console.example.test");
        assert_eq!(ep.prefix, "/console/api/admin/branches");
        let ep_dbg = format!("{ep:?}");
        assert!(ep_dbg.contains(REDACTED));
        assert!(!ep_dbg.contains("secret-cookie-val"));
        assert!(!ep_dbg.contains("csrf-secret-token-xyz"));

        let mut user_flags = flags;
        user_flags.user_space = true;
        assert_eq!(
            user_flags.open_projection_backend().unwrap().prefix,
            "/console/api/user/projections"
        );
        assert_eq!(
            user_flags.open_rag_backend().unwrap().prefix,
            "/console/api/user/autorag"
        );
        assert_eq!(
            user_flags.open_shield_backend().unwrap().prefix,
            "/console/api/admin/shield"
        );

        let empty = BackendFlags::from_console(None);
        assert!(matches!(
            empty.open_backend(),
            Err(Error::InvalidArgument(_))
        ));
    }
}
