#![forbid(unsafe_code)]
//! Snapshot schedules and ILM lifecycle policies.

use crate::serde_defaults::default_true;
use model::{Error, Result};
use serde::{Deserialize, Serialize};

/// Automated dataset snapshot schedule and retention policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSchedule {
    pub schedule_id: String,
    pub dataset: String,
    pub interval_secs: u64,
    pub keep_last: usize,
    pub max_age_secs: u64,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_run_ms: Option<u64>,
}

impl SnapshotSchedule {
    pub fn validate(&self) -> Result<()> {
        if self.schedule_id.is_empty() || self.schedule_id.len() > 128 {
            return Err(Error::InvalidArgument(
                "invalid snapshot schedule_id".into(),
            ));
        }
        if self.dataset.is_empty() || self.dataset.len() > 256 {
            return Err(Error::InvalidArgument("invalid snapshot dataset".into()));
        }
        if self.interval_secs == 0 {
            return Err(Error::InvalidArgument(
                "snapshot interval_secs must be > 0".into(),
            ));
        }
        Ok(())
    }
}

/// Information Lifecycle Management transition or expiration action.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum IlmAction {
    TransitionCold { after_days: u32 },
    Expire { after_days: u32 },
}

/// Single prefix-scoped lifecycle rule within an [`IlmPolicy`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IlmRule {
    pub id: String,
    pub prefix: String,
    pub action: IlmAction,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl IlmRule {
    pub fn validate(&self) -> Result<()> {
        if self.id.is_empty() || self.id.len() > 128 {
            return Err(Error::InvalidArgument("invalid ILM rule id".into()));
        }
        if self.prefix.len() > 1024 {
            return Err(Error::InvalidArgument(
                "ILM rule prefix exceeds 1024 bytes".into(),
            ));
        }
        let days = match self.action {
            IlmAction::TransitionCold { after_days } | IlmAction::Expire { after_days } => {
                after_days
            }
        };
        if days == 0 {
            return Err(Error::InvalidArgument("ILM after_days must be >= 1".into()));
        }
        Ok(())
    }
}

/// Dataset-level Information Lifecycle Management policy.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IlmPolicy {
    pub policy_id: String,
    pub dataset: String,
    #[serde(default)]
    pub rules: Vec<IlmRule>,
    #[serde(default)]
    pub updated_at_ms: u64,
}

impl IlmPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.policy_id.is_empty() || self.policy_id.len() > 128 {
            return Err(Error::InvalidArgument("invalid ILM policy_id".into()));
        }
        if self.dataset.is_empty() || self.dataset.len() > 256 {
            return Err(Error::InvalidArgument("invalid ILM dataset".into()));
        }
        if self.rules.len() > 256 {
            return Err(Error::InvalidArgument(
                "ILM policy exceeds 256 rules".into(),
            ));
        }
        for rule in &self.rules {
            rule.validate()?;
        }
        Ok(())
    }
}
