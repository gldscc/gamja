//! Bootstrap settings and `BootstrapConfig` conversion for `gamja-gw-table`.

use model::Result;
use transport::BootstrapConfig;

/// Optional TOML bootstrap block (env `GAMJA_CONTROLLER` / `GAMJA_AGENT` takes precedence).
pub type BootstrapSettings = transport::BootstrapSettings;

pub(super) fn build_bootstrap_config(
    bootstrap: Option<&BootstrapSettings>,
) -> Result<BootstrapConfig> {
    BootstrapSettings::resolve(bootstrap, "gamja-gw-table")
}

pub(super) fn from_bootstrap_config(boot: BootstrapConfig) -> BootstrapSettings {
    BootstrapSettings::from(boot)
}
