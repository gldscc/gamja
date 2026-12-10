#![forbid(unsafe_code)]
//! `GAMJA_AUTOPILOT_URL` target parsing shared by config validation (both binaries) and the
//! admin-only `AutopilotProxy`.

use model::{Error, Result};
use url::Url;

/// Parse an `https://` base URL without credentials, query, or fragment into its
/// `https://host:port` origin and trimmed base path.
pub(crate) fn parse_autopilot_url(raw: &str) -> Result<(String, String)> {
    let parsed = Url::parse(raw.trim())
        .map_err(|_| Error::InvalidArgument("invalid GAMJA_AUTOPILOT_URL".into()))?;
    if parsed.scheme() != "https"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL must be an https:// base URL without credentials, query, or fragment".into(),
        ));
    }
    let host = parsed
        .host_str()
        .filter(|h| !h.is_empty())
        .ok_or(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL missing host".into(),
        ))?;
    let port = parsed
        .port_or_known_default()
        .ok_or(Error::InvalidArgument(
            "GAMJA_AUTOPILOT_URL missing port".into(),
        ))?;
    let origin = format!("https://{host}:{port}");
    let base_path = parsed.path().trim_end_matches('/').to_owned();
    Ok((origin, base_path))
}
