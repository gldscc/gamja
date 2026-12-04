//! Read-only Redfish ComputerSystem observations. No action endpoint is accessible here.
use super::{
    Worker,
    https::{Agent, agent, decode, secret},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use http::Uri;
use model::{Error, Result};
use serde::Deserialize;
use std::path::Path;
use zeroize::Zeroizing;

pub(super) struct Redfish(Agent);

#[derive(Deserialize)]
struct System {
    #[serde(rename = "UUID")]
    uuid: String,
    #[serde(rename = "PowerState")]
    state: String,
}

pub(super) fn validate_url(value: &str) -> Result<()> {
    let url: Uri = value
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid Redfish URL".into()))?;
    let system = url.path().strip_prefix("/redfish/v1/Systems/");
    if url.scheme_str() != Some("https")
        || !url
            .authority()
            .is_some_and(|authority| !authority.as_str().contains('@'))
        || url.query().is_some()
        || !system.is_some_and(|system| {
            !matches!(system, "" | "." | "..")
                && system
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        })
    {
        return Err(Error::InvalidArgument(
            "Redfish URL must name one HTTPS ComputerSystem resource".into(),
        ));
    }
    Ok(())
}

impl Redfish {
    pub fn new(ca: &Path) -> Result<Self> {
        Ok(Self(agent(ca)?))
    }

    pub fn is_off(&self, worker: &Worker) -> Result<bool> {
        let uri: Uri = worker
            .redfish_url
            .parse()
            .map_err(|_| Error::InvalidArgument("invalid Redfish URL".into()))?;
        let user = secret(&worker.username_file)?;
        let password = secret(&worker.password_file)?;
        let login = Zeroizing::new(format!("{}:{}", user.as_str(), password.as_str()));
        let authorization = Zeroizing::new(format!("Basic {}", STANDARD.encode(login.as_bytes())));
        let response = self.0.get(
            &uri,
            &[
                ("authorization", authorization.as_str()),
                ("accept", "application/json"),
                ("cache-control", "no-cache, no-store"),
            ],
            64 * 1024,
            "Redfish observation failed",
        )?;
        let system: System = decode(&response)?;
        if !system.uuid.eq_ignore_ascii_case(&worker.system_uuid) {
            return Err(Error::Conflict(
                "Redfish returned a different system UUID".into(),
            ));
        }
        Ok(system.state == "Off")
    }
}
