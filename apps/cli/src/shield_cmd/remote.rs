//! Controller mTLS and Console HTTP execution for `gamja shield`.

use super::{
    parse::PolicyUpdates, present_policy, present_status, print_policy_table, print_status_table,
};
use crate::{
    branch::http::{BackendFlags, CliTarget, ConsoleEndpoint},
    output::OutputFormat,
    remote::ConnectionFlags,
};
use contracts::security_shield::{ShieldPolicy, ShieldStatusReply};
use model::{Error, Result};
use pool::OfflinePool;
use serde_json::json;
use std::sync::Arc;
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

pub(super) enum ShieldTarget<'a> {
    Remote(RemoteTarget<'a>),
    Local(Arc<OfflinePool>),
}

pub(super) enum RemoteTarget<'a> {
    Controller(&'a ConnectionFlags),
    Console(ConsoleEndpoint),
}

pub(super) fn resolve_target<'a>(
    conn: &'a ConnectionFlags,
    bf: &BackendFlags,
) -> Result<ShieldTarget<'a>> {
    if bf.image_path.is_none()
        && bf.config_path.is_none()
        && bf.console_url.is_none()
        && conn.has_controller()
    {
        return Ok(ShieldTarget::Remote(RemoteTarget::Controller(conn)));
    }
    match bf.open_shield_backend()? {
        CliTarget::Local(store) => Ok(ShieldTarget::Local(store)),
        CliTarget::Console(ep) => Ok(ShieldTarget::Remote(RemoteTarget::Console(ep))),
    }
}

pub(super) fn status(target: RemoteTarget<'_>, out_fmt: OutputFormat) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            present_status(out_fmt, &c.connect_controller()?.shield_status()?)
        }
        RemoteTarget::Console(ep) => {
            let val = ep.get("/status")?;
            if out_fmt == OutputFormat::Table
                && let Ok(reply) = serde_json::from_value::<ShieldStatusReply>(val.clone())
            {
                print_status_table(&reply);
                return Ok(());
            }
            out_fmt.present(&val)
        }
    }
}

pub(super) fn policy(
    target: RemoteTarget<'_>,
    updates: &PolicyUpdates,
    out_fmt: OutputFormat,
) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            let client = c.connect_controller()?;
            let mut policy = client.shield_status()?.policy;
            if updates.has_any() {
                updates.apply_to(&mut policy);
                policy.validate()?;
                policy = client.shield_update_policy(&policy)?;
            }
            present_policy(out_fmt, &policy)
        }
        RemoteTarget::Console(ep) => {
            let status_val = ep.get("/status")?;
            let policy_val = status_val
                .get("policy")
                .cloned()
                .ok_or(Error::Corruption("missing policy in shield status".into()))?;
            let mut policy: ShieldPolicy = serde_json::from_value(policy_val)
                .map_err(|_| Error::Corruption("corrupt shield policy JSON".into()))?;
            if updates.has_any() {
                updates.apply_to(&mut policy);
                policy.validate()?;
                let saved_val = ep.post("/policy", &policy)?;
                if out_fmt == OutputFormat::Table
                    && let Ok(saved) = serde_json::from_value::<ShieldPolicy>(saved_val.clone())
                {
                    print_policy_table(&saved);
                    return Ok(());
                }
                return out_fmt.present(&saved_val);
            }
            present_policy(out_fmt, &policy)
        }
    }
}

pub(super) fn worm_list(target: RemoteTarget<'_>, out_fmt: OutputFormat) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            let st = c.connect_controller()?.shield_status()?;
            out_fmt.present(&json!({ "active_worm_locks": st.active_worm_locks }))
        }
        RemoteTarget::Console(ep) => {
            let val = ep.get("/status")?;
            let locks = val
                .get("active_worm_locks")
                .cloned()
                .unwrap_or_else(|| json!([]));
            out_fmt.present(&json!({ "active_worm_locks": locks }))
        }
    }
}

pub(super) fn quarantine(
    target: RemoteTarget<'_>,
    req: &QuarantineRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            out_fmt.present(&c.connect_controller()?.shield_quarantine(req)?)
        }
        RemoteTarget::Console(ep) => out_fmt.present(&ep.post("/quarantine", req)?),
    }
}

pub(super) fn unquarantine(
    target: RemoteTarget<'_>,
    principal_id: &str,
    req: &UnquarantineRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            out_fmt.present(&c.connect_controller()?.shield_unquarantine(principal_id)?)
        }
        RemoteTarget::Console(ep) => out_fmt.present(&ep.post("/unquarantine", req)?),
    }
}

pub(super) fn worm_seal(
    target: RemoteTarget<'_>,
    req: &SealWormRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            out_fmt.present(&c.connect_controller()?.shield_seal_worm(req)?)
        }
        RemoteTarget::Console(ep) => out_fmt.present(&ep.post("/worm/seal", req)?),
    }
}

pub(super) fn worm_restore(
    target: RemoteTarget<'_>,
    req: &RestoreWormRequest,
    out_fmt: OutputFormat,
) -> Result<()> {
    match target {
        RemoteTarget::Controller(c) => {
            out_fmt.present(&c.connect_controller()?.shield_restore_worm(req)?)
        }
        RemoteTarget::Console(ep) => out_fmt.present(&ep.post("/worm/restore", req)?),
    }
}
