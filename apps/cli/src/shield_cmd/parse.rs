//! CLI flag parsing and policy update helpers for `gamja shield`.

use super::{SHIELD_USAGE, now_ms};
use crate::{ArgCursor, branch::http::BackendFlags, remote::ConnectionFlags};
use contracts::security_shield::{QuarantineTarget, ShieldPolicy, WormLockTarget};
use model::{Error, Result};
use std::ffi::OsString;
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

#[derive(Default)]
pub(super) struct PolicyUpdates {
    enabled: Option<bool>,
    compression_ratio_floor: Option<f64>,
    min_burst_ops: Option<u32>,
    min_burst_bytes: Option<u64>,
    window_secs: Option<u64>,
    auto_worm_freeze: Option<bool>,
    auto_quarantine_principal: Option<bool>,
    worm_retain_secs: Option<u64>,
    exempt_principals_replace: Option<String>,
    exempt_principals_add: Vec<String>,
    exempt_principals_remove: Vec<String>,
    exempt_buckets_replace: Option<String>,
    exempt_buckets_add: Vec<String>,
    exempt_buckets_remove: Vec<String>,
}

impl PolicyUpdates {
    pub(super) fn has_any(&self) -> bool {
        self.enabled.is_some()
            || self.compression_ratio_floor.is_some()
            || self.min_burst_ops.is_some()
            || self.min_burst_bytes.is_some()
            || self.window_secs.is_some()
            || self.auto_worm_freeze.is_some()
            || self.auto_quarantine_principal.is_some()
            || self.worm_retain_secs.is_some()
            || self.exempt_principals_replace.is_some()
            || !self.exempt_principals_add.is_empty()
            || !self.exempt_principals_remove.is_empty()
            || self.exempt_buckets_replace.is_some()
            || !self.exempt_buckets_add.is_empty()
            || !self.exempt_buckets_remove.is_empty()
    }

    pub(super) fn apply_to(&self, policy: &mut ShieldPolicy) {
        if let Some(v) = self.enabled {
            policy.enabled = v;
        }
        if let Some(v) = self.compression_ratio_floor {
            policy.compression_ratio_floor = v;
        }
        if let Some(v) = self.min_burst_ops {
            policy.min_burst_ops = v;
        }
        if let Some(v) = self.min_burst_bytes {
            policy.min_burst_bytes = v;
        }
        if let Some(v) = self.window_secs {
            policy.window_secs = v;
        }
        if let Some(v) = self.auto_worm_freeze {
            policy.auto_worm_freeze = v;
        }
        if let Some(v) = self.auto_quarantine_principal {
            policy.auto_quarantine_principal = v;
        }
        if let Some(v) = self.worm_retain_secs {
            policy.worm_retain_secs = v;
        }
        apply_list_updates(
            &mut policy.exempt_principals,
            self.exempt_principals_replace.as_deref(),
            &self.exempt_principals_add,
            &self.exempt_principals_remove,
        );
        apply_list_updates(
            &mut policy.exempt_buckets,
            self.exempt_buckets_replace.as_deref(),
            &self.exempt_buckets_add,
            &self.exempt_buckets_remove,
        );
    }
}

pub(super) fn parse_common_flags(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<BackendFlags> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if !bf.consume_common(flag, &mut cursor)? {
            return Err(Error::InvalidArgument(SHIELD_USAGE.into()));
        }
    }
    Ok(bf)
}

pub(super) fn parse_policy_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(BackendFlags, PolicyUpdates)> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut updates = PolicyUpdates::default();

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--enabled" => {
                let raw = cursor.next_str("--enabled requires true or false")?;
                updates.enabled = Some(parse_bool_flag(raw, "--enabled requires true or false")?);
            }
            "--ratio-floor" => {
                updates.compression_ratio_floor =
                    Some(cursor.next_num("--ratio-floor requires a float")?);
            }
            "--min-ops" => {
                updates.min_burst_ops = Some(cursor.next_num("--min-ops requires a u32")?);
            }
            "--min-bytes" => {
                updates.min_burst_bytes = Some(cursor.next_num("--min-bytes requires a u64")?);
            }
            "--window-secs" => {
                updates.window_secs = Some(cursor.next_num("--window-secs requires seconds")?);
            }
            "--auto-worm" => {
                let raw = cursor.next_str("--auto-worm requires true or false")?;
                updates.auto_worm_freeze =
                    Some(parse_bool_flag(raw, "--auto-worm requires true or false")?);
            }
            "--auto-quarantine" => {
                let raw = cursor.next_str("--auto-quarantine requires true or false")?;
                updates.auto_quarantine_principal = Some(parse_bool_flag(
                    raw,
                    "--auto-quarantine requires true or false",
                )?);
            }
            "--retain-secs" => {
                updates.worm_retain_secs = Some(cursor.next_num("--retain-secs requires seconds")?);
            }
            "--exempt-principals" => {
                updates.exempt_principals_replace = Some(
                    cursor.next_string("--exempt-principals requires a comma-separated list")?,
                );
            }
            "--add-exempt-principal" => {
                updates
                    .exempt_principals_add
                    .push(cursor.next_string("--add-exempt-principal requires a principal_id")?);
            }
            "--remove-exempt-principal" => {
                updates
                    .exempt_principals_remove
                    .push(cursor.next_string("--remove-exempt-principal requires a principal_id")?);
            }
            "--exempt-buckets" => {
                updates.exempt_buckets_replace =
                    Some(cursor.next_string("--exempt-buckets requires a comma-separated list")?);
            }
            "--add-exempt-bucket" => {
                updates
                    .exempt_buckets_add
                    .push(cursor.next_string("--add-exempt-bucket requires a bucket name")?);
            }
            "--remove-exempt-bucket" => {
                updates
                    .exempt_buckets_remove
                    .push(cursor.next_string("--remove-exempt-bucket requires a bucket name")?);
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
    }

    Ok((bf, updates))
}

pub(super) fn parse_quarantine_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(BackendFlags, QuarantineRequest)> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut principal_id: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut incident_id: Option<String> = None;
    let mut worm_lock_id: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--principal" => {
                principal_id = Some(cursor.next_string("--principal requires a principal_id")?)
            }
            "--reason" => reason = Some(cursor.next_string("--reason requires a reason")?),
            "--incident" => {
                incident_id = Some(cursor.next_string("--incident requires an incident_id")?)
            }
            "--worm-lock-id" => {
                worm_lock_id = Some(cursor.next_string("--worm-lock-id requires a lock_id")?)
            }
            other if !other.starts_with('-') && principal_id.is_none() => {
                principal_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
    }

    let req = QuarantineRequest {
        target: QuarantineTarget {
            principal_id: principal_id.ok_or(Error::InvalidArgument(
                "shield quarantine requires --principal <id>".into(),
            ))?,
            reason: reason.unwrap_or_else(|| "quarantined by gamja cli".to_owned()),
            worm_lock_id,
        },
        incident_id,
        quarantined_by: Some(conn.operator_actor()),
    };
    req.validate()?;
    Ok((bf, req))
}

pub(super) fn parse_unquarantine_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(BackendFlags, String, UnquarantineRequest)> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut principal_id: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--principal" => {
                principal_id = Some(cursor.next_string("--principal requires a principal_id")?)
            }
            other if !other.starts_with('-') && principal_id.is_none() => {
                principal_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
    }
    let principal_id = principal_id.ok_or(Error::InvalidArgument(
        "shield unquarantine requires <principal_id>".into(),
    ))?;
    let req = UnquarantineRequest {
        principal_id: principal_id.clone(),
    };
    req.validate()?;
    Ok((bf, principal_id, req))
}

pub(super) fn parse_worm_seal_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(BackendFlags, u64, SealWormRequest)> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut lock_id: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut snapshot_id: Option<String> = None;
    let mut generation: u64 = 1;
    let mut retain_secs: u64 = 86_400;
    let mut principal_id: Option<String> = None;
    let mut reason: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--lock-id" => lock_id = Some(cursor.next_string("--lock-id requires a lock_id")?),
            "--scope" => scope = Some(cursor.next_string("--scope requires a scope")?),
            "--snapshot-id" => {
                snapshot_id = Some(cursor.next_string("--snapshot-id requires an id")?)
            }
            "--generation" => generation = cursor.next_num("--generation requires a u64")?,
            "--retain-secs" => retain_secs = cursor.next_num("--retain-secs requires seconds")?,
            "--principal" => {
                principal_id = Some(cursor.next_string("--principal requires a principal_id")?)
            }
            "--reason" => reason = Some(cursor.next_string("--reason requires a reason")?),
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
    }

    let ts = now_ms();
    let req = SealWormRequest {
        lock_id,
        target: WormLockTarget {
            scope: scope.ok_or(Error::InvalidArgument(
                "shield worm-seal requires --scope <scope>".into(),
            ))?,
            snapshot_id: snapshot_id.unwrap_or_else(|| format!("worm-snap-{ts}")),
            branch_id: None,
            base_generation: generation,
            principal_id: principal_id.unwrap_or_else(|| conn.operator_actor()),
            reason: reason.unwrap_or_else(|| "operator-initiated WORM seal".to_owned()),
        },
        retain_secs,
        sealed_at_ms: None,
        retain_until_ms: None,
        sealed_by: Some(conn.operator_actor()),
    };
    req.validate()?;
    Ok((bf, ts, req))
}

pub(super) fn parse_worm_restore_args(
    conn: &ConnectionFlags,
    args: &[OsString],
) -> Result<(BackendFlags, RestoreWormRequest)> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut lock_id: Option<String> = None;
    let mut target_scope: Option<String> = None;
    let mut target_generation: Option<u64> = None;
    let mut reason: Option<String> = None;

    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if bf.consume_common(flag, &mut cursor)? {
            continue;
        }
        match flag {
            "--lock-id" => lock_id = Some(cursor.next_string("--lock-id requires a lock_id")?),
            "--scope" => target_scope = Some(cursor.next_string("--scope requires a scope")?),
            "--generation" => {
                target_generation = Some(cursor.next_num("--generation requires a u64")?)
            }
            "--reason" => reason = Some(cursor.next_string("--reason requires a reason")?),
            other if !other.starts_with('-') && lock_id.is_none() => {
                lock_id = Some(other.to_owned());
            }
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE.into())),
        }
    }
    let req = RestoreWormRequest {
        lock_id: lock_id.ok_or(Error::InvalidArgument(
            "shield worm-restore requires <lock_id>".into(),
        ))?,
        target_scope,
        target_generation,
        reason,
    };
    req.validate()?;
    Ok((bf, req))
}

fn parse_bool_flag(raw: &str, err: &'static str) -> Result<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Ok(true),
        "false" | "0" | "no" => Ok(false),
        _ => Err(Error::InvalidArgument(err.into())),
    }
}

fn parse_csv_list(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if !trimmed.is_empty() && !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_owned());
        }
    }
    out
}

fn apply_list_updates(
    list: &mut Vec<String>,
    replace: Option<&str>,
    add: &[String],
    remove: &[String],
) {
    if let Some(csv) = replace {
        *list = parse_csv_list(csv);
    }
    for item in add {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            list.push(item.clone());
        } else if !list.iter().any(|existing| existing == trimmed) {
            list.push(trimmed.to_owned());
        }
    }
    for item in remove {
        let trimmed = item.trim();
        list.retain(|existing| existing != trimmed);
    }
}
