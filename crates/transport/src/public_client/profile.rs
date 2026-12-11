//! Shared CLI context file and profile selection for public API credentials.
use contracts::{SecretString, events::mask_secret, validation::MAX_CONFIG_BYTES};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    path::{Path, PathBuf},
};

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextProfile {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controller: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
    // Runtime serialization is always redacted by SecretString. Only the
    // private on-disk schema below exposes credentials to the mode-0600 file.
    #[serde(default, skip_serializing)]
    pub secret_access_key: Option<SecretString>,
    #[serde(default, skip_serializing)]
    pub session_token: Option<SecretString>,
}

impl std::fmt::Debug for ContextProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.redacted().fmt(f)
    }
}

impl ContextProfile {
    pub fn redacted(&self) -> ContextProfileView {
        ContextProfileView {
            controller: self.controller.clone(),
            pki_dir: self.pki_dir.clone(),
            agent: self.agent.clone(),
            tls_dir: self.tls_dir.clone(),
            token_masked: self.token.as_deref().map(mask_secret),
            autopilot_url: self.autopilot_url.clone(),
            operator: self.operator.clone(),
            output: self.output.clone(),
            access_key_id: self.access_key_id.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ContextProfileView {
    pub controller: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pki_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_dir: Option<PathBuf>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token_masked: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub autopilot_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_key_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContextsFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_context: Option<String>,
    #[serde(default)]
    pub contexts: BTreeMap<String, ContextProfile>,
}

// The sole explicit secret exposure is the pre-existing private file
// persistence boundary. Credentials and public profile views do not serialize secrets.
#[derive(Serialize)]
struct DiskContexts<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    current_context: Option<&'a String>,
    contexts: BTreeMap<&'a str, DiskProfile<'a>>,
}

#[derive(Serialize)]
struct DiskProfile<'a> {
    #[serde(flatten)]
    profile: &'a ContextProfile,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    secret_access_key: &'a Option<SecretString>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "contracts::secret::serialize_option_exposed"
    )]
    session_token: &'a Option<SecretString>,
}

impl ContextsFile {
    pub fn load_default() -> Result<Self> {
        Self::load(&contexts_file_path())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = match model::fs::read_private_text(path, MAX_CONFIG_BYTES) {
            Ok(raw) => raw,
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Self::default());
            }
            Err(err) => return Err(err),
        };
        let raw = zeroize::Zeroizing::new(raw);
        toml::from_str(&raw).map_err(|_| {
            Error::InvalidArgument("invalid contexts.toml: malformed or invalid field".into())
        })
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let disk = DiskContexts {
            current_context: self.current_context.as_ref(),
            contexts: self
                .contexts
                .iter()
                .map(|(name, profile)| {
                    (
                        name.as_str(),
                        DiskProfile {
                            profile,
                            secret_access_key: &profile.secret_access_key,
                            session_token: &profile.session_token,
                        },
                    )
                })
                .collect(),
        };
        let encoded = zeroize::Zeroizing::new(
            toml::to_string_pretty(&disk)
                .map_err(|_| Error::InvalidArgument("cannot encode contexts.toml".into()))?,
        );
        model::fs::atomic_write(path, encoded.as_bytes(), Some(0o600))
    }

    fn lookup_named(&self, name: &str) -> Result<(String, ContextProfile)> {
        let prof = self.contexts.get(name).cloned().ok_or(Error::NotFound)?;
        Ok((name.to_owned(), prof))
    }

    pub fn resolve(&self, explicit_name: Option<&str>) -> Result<Option<(String, ContextProfile)>> {
        if let Some(name) = explicit_name {
            return self.lookup_named(name).map(Some);
        }
        if let Ok(env_name) = env::var(model::env::CONTEXT) {
            let trimmed = env_name.trim();
            if !trimmed.is_empty() {
                return self.lookup_named(trimmed).map(Some);
            }
        }
        if let Some(cur) = &self.current_context
            && let Some(prof) = self.contexts.get(cur)
        {
            return Ok(Some((cur.clone(), prof.clone())));
        }
        Ok(None)
    }

    pub fn to_redacted_toml(&self) -> Result<String> {
        let mut masked = Self {
            current_context: self.current_context.clone(),
            contexts: BTreeMap::new(),
        };
        for (name, prof) in &self.contexts {
            let mut copy = prof.clone();
            if let Some(tok) = &copy.token {
                copy.token = Some(mask_secret(tok));
            }
            masked.contexts.insert(name.clone(), copy);
        }
        toml::to_string_pretty(&masked).map_err(Error::backend)
    }
}

pub fn contexts_file_path() -> PathBuf {
    if let Ok(explicit) = env::var(model::env::CONTEXTS_FILE)
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit.trim());
    }
    if let Ok(xdg) = env::var("XDG_CONFIG_HOME")
        && !xdg.trim().is_empty()
    {
        return PathBuf::from(xdg.trim()).join("gamja/contexts.toml");
    }
    if let Ok(home) = env::var("HOME")
        && !home.trim().is_empty()
    {
        return PathBuf::from(home.trim()).join(".config/gamja/contexts.toml");
    }
    PathBuf::from(".config/gamja/contexts.toml")
}
