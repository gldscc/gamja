//! Short OIDC-derived credentials for DAV clients whose password fields truncate JWTs.
use crate::{Authority, records::Kind, session::Principal, user::Access};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
struct Issued {
    principal: Principal,
    expires: u64,
}
#[derive(Serialize)]
pub(crate) struct Credential {
    username: &'static str,
    password: String,
    expires_at: u64,
}
impl Authority {
    fn dav_credential_key(&self, password: &str) -> Result<String> {
        if password.len() != 48
            || !password.starts_with("dav1_")
            || !password[5..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(Error::Unauthorized);
        }
        let hash = self
            .signature("dav-credential", password.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        Ok(format!("auth/v1/davcredential/{hash}"))
    }
    pub(crate) async fn issue_dav_credential(
        &self,
        principal: Principal,
        until: u64,
    ) -> Result<Credential> {
        let access = self.principal_access(&principal).await?;
        self.check_write_allowed(&access.principal, Some(&access.upload_owner))?;
        let now = crate::now()?;
        let expires = until.min(now + self.config.credential_max_ttl.as_secs());
        if expires <= now {
            return Err(Error::Unauthorized);
        }
        let password = format!("dav1_{}", crate::random(32)?);
        let key = self.dav_credential_key(&password)?;
        self.create_counted(
            Kind::DavCredential,
            key,
            &Issued { principal, expires },
            self.config.max_credentials,
        )
        .await?;
        Ok(Credential {
            username: "oidc",
            password,
            expires_at: expires,
        })
    }
    pub(crate) async fn dav_credential_access(&self, password: &str) -> Result<Access> {
        let key = self.dav_credential_key(password)?;
        let (record, _) = self.json::<Issued>(key).await?.ok_or(Error::Unauthorized)?;
        if record.expires <= crate::now()? {
            return Err(Error::Unauthorized);
        }
        self.principal_access(&record.principal).await
    }
}
