//! Exactly one recovery administrator. No local user/group/role CRUD.
use crate::{Authority, records};
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use contracts::{StateCondition, StateMutation};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use zeroize::Zeroizing;

const KEY: &str = "auth/v1/admin";
const ARGON_MEMORY: u32 = 19 * 1024;
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Admin {
    pub hash: String,
    pub disabled: bool,
}

impl Authority {
    pub(crate) async fn admin_record(&self) -> Result<Option<Admin>> {
        Ok(self
            .json::<Admin>(KEY.into())
            .await?
            .map(|(admin, _)| admin))
    }
    pub(crate) async fn bootstrap_admin(&self, password: Zeroizing<String>) -> Result<()> {
        if self.load(KEY.into(), 4096).await?.is_some() {
            return Ok(());
        }
        let hash = self.password_hash(password, None).await?;
        let record = records::encode(&Admin {
            hash,
            disabled: false,
        })?;
        match self
            .apply(vec![StateMutation {
                key: KEY.into(),
                condition: StateCondition::Missing,
                value: Some(record),
            }])
            .await
        {
            Ok(()) | Err(Error::Conflict(_)) => Ok(()),
            Err(error) => Err(error),
        }
    }
    async fn password_hash(
        &self,
        password: Zeroizing<String>,
        stored: Option<String>,
    ) -> Result<String> {
        if password.len() > 1024 {
            return Err(Error::Unauthorized);
        }
        if stored.is_none() && password.len() < 12 {
            return Err(Error::InvalidArgument(
                "admin bootstrap password must contain12..=1024 bytes",
            ));
        }
        if let Some(hash) = &stored {
            guard(hash)?;
        }
        let permit = self
            .argon
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("password worker busy".into()))?;
        let reservation = if let Some(reserve) = &self.config.memory_reserve {
            Some(reserve(ARGON_MEMORY as usize * 1024 + 1024 * 1024)?)
        } else {
            None
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let _reservation = reservation;
            let params = Params::new(ARGON_MEMORY, 2, 1, Some(32))
                .map_err(|_| Error::Corruption("invalid password parameters".into()))?;
            let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
            if let Some(stored) = stored {
                let parsed = PasswordHash::new(&stored)
                    .map_err(|_| Error::Corruption("invalid administrator hash".into()))?;
                argon
                    .verify_password(password.as_bytes(), &parsed)
                    .map_err(|_| Error::Unauthorized)?;
                Ok(stored)
            } else {
                argon
                    .hash_password(password.as_bytes())
                    .map(|hash| hash.to_string())
                    .map_err(|_| Error::Corruption("administrator hashing failed".into()))
            }
        })
        .await
        .map_err(|_| Error::ResourceExhausted("password worker failed".into()))?
    }
    pub async fn local_login(
        &self,
        ip: IpAddr,
        username: &str,
        password: Zeroizing<String>,
    ) -> Result<crate::ConsoleSession> {
        let _permit = self.enter()?;
        self.attempts
            .lock()
            .map_err(|_| Error::ResourceExhausted("login limiter poisoned".into()))?
            .check(ip)?;
        let admin = self.admin_record().await?.ok_or(Error::Unauthorized)?;
        if username != "admin" || admin.disabled {
            return Err(Error::Unauthorized);
        }
        self.password_hash(password, Some(admin.hash)).await?;
        self.create_session(crate::session::Principal::LocalAdmin)
            .await
    }
    pub async fn set_admin_disabled(&self, cookie: &str, csrf: &str, disabled: bool) -> Result<()> {
        let _permit = self.enter()?;
        self.require_resource(cookie, Some(csrf), "rbac", "update", "local-admin")
            .await?;
        let (mut admin, raw) = self
            .json::<Admin>(KEY.into())
            .await?
            .ok_or(Error::Unauthorized)?;
        admin.disabled = disabled;
        self.apply(vec![StateMutation {
            key: KEY.into(),
            condition: StateCondition::Revision(ChunkId::from_bytes(&raw)),
            value: Some(records::encode(&admin)?),
        }])
        .await
    }
}
fn guard(hash: &str) -> Result<()> {
    if hash.len() > 512 {
        return Err(Error::Corruption("oversized administrator hash".into()));
    }
    let parsed = PasswordHash::new(hash)
        .map_err(|_| Error::Corruption("invalid administrator hash".into()))?;
    let params = Params::try_from(&parsed)
        .map_err(|_| Error::Corruption("invalid administrator hash parameters".into()))?;
    if parsed.algorithm.as_str() != "argon2id"
        || parsed.version != Some(19)
        || params.m_cost() != ARGON_MEMORY
        || params.t_cost() != 2
        || params.p_cost() != 1
        || params.output_len().unwrap_or(32) != 32
        || parsed.salt.as_ref().is_none_or(|salt| salt.len() != 16)
        || parsed.hash.as_ref().is_none_or(|hash| hash.len() != 32)
    {
        return Err(Error::Corruption(
            "unsafe or unknown administrator hash parameters".into(),
        ));
    }
    Ok(())
}
