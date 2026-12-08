//! Block cold-storage settings for the multi-stripe `MicroStoreBlockRouter` on `gamja-agent:7000`.

use model::{Error, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ColdSettings {
    pub frame_bytes: Option<usize>,
    #[serde(default)]
    pub adaptive: bool,
    #[serde(default = "cold_idle_seconds")]
    pub min_idle_seconds: u64,
}

const fn cold_idle_seconds() -> u64 {
    30
}

impl ColdSettings {
    pub fn resolve(&self) -> Result<pool::block::ColdConfig> {
        match (self.frame_bytes, self.adaptive) {
            (Some(bytes), false) => pool::block::ColdConfig::new(bytes, self.min_idle_seconds),
            (None, true) => pool::block::ColdConfig::adaptive(self.min_idle_seconds),
            _ => Err(Error::InvalidArgument(
                "Cold config needs frame_bytes or adaptive = true".into(),
            )),
        }
    }
}
