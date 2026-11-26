use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityProvider {
    #[default]
    Oidc,
    Saml,
    Scim,
    Local,
}

impl IdentityProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Oidc => "oidc",
            Self::Saml => "saml",
            Self::Scim => "scim",
            Self::Local => "local",
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    #[serde(default)]
    pub provider: IdentityProvider,
    pub issuer: String,
    pub subject: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub claims: std::collections::BTreeMap<String, Vec<String>>,
}
impl Identity {
    pub fn validate(&self) -> Result<()> {
        if self.issuer.is_empty()
            || self.issuer.len() > 2048
            || self.subject.is_empty()
            || self.subject.len() > 256
            || self
                .email
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            || self
                .display_name
                .as_ref()
                .is_some_and(|v| v.is_empty() || v.len() > 256 || v.chars().any(char::is_control))
            || !valid_claims(&self.groups)
            || !valid_claims(&self.roles)
            || self.claims.len() > 8
            || self.claims.iter().any(|(name, values)| {
                name.len() > 128
                    || values.len() > 64
                    || values.iter().any(|s| s.is_empty() || s.len() > 256)
            })
        {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
    pub fn principal(&self, role: &str) -> String {
        let mut hash = Sha256::new();
        for part in [
            self.issuer.as_bytes(),
            self.subject.as_bytes(),
            role.as_bytes(),
        ] {
            hash.update((part.len() as u64).to_be_bytes());
            hash.update(part);
        }
        format!("oidc:{}", URL_SAFE_NO_PAD.encode(hash.finalize()))
    }
}
pub(crate) fn valid_claims(claims: &[String]) -> bool {
    claims.len() <= 64
        && claims
            .iter()
            .all(|value| !value.is_empty() && value.len() <= 128)
}
