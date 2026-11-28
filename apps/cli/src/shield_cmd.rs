//! Ransomware Shield & WORM Retention Lock CLI:
//! `gamja shield {status, quarantine, unquarantine, worm-list, worm-seal, worm-restore}`.

use crate::{
    ArgCursor,
    branch_http::{BackendFlags, ShieldBackend, console_get, console_post},
    output::OutputFormat,
    remote::ConnectionFlags,
    text,
};
use contracts::security_shield::{QuarantinedPrincipal, ShieldPolicy, ShieldStatusReply};
use model::{Error, Result};
use pool::backup::{SealWormSnapshotReq, WormLockStore};
use serde_json::json;
use std::{
    ffi::OsString,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest};
use volume::Store;

const QUARANTINE_PREFIX: &[u8] = b"\x82quarantine/";
const LOCAL_POLICY_KEY: &[u8] = b"\x82shield_policy";
const WRITE_WAIT: Duration = Duration::from_secs(2);

pub const SHIELD_USAGE: &str = "Usage:
  gamja shield status [--json]
  gamja shield quarantine --principal <id> --reason <text> [--incident <id>] [--worm-lock-id <id>] [--json]
  gamja shield unquarantine <principal_id> [--json]
  gamja shield worm-list [--json]
  gamja shield worm-seal --scope <scope> --snapshot-id <id> [--generation <n>] [--retain-secs <secs>] [--principal <id>] [--reason <text>] [--lock-id <id>] [--json]
  gamja shield worm-restore <lock_id> [--scope <scope>] [--generation <n>] [--reason <text>] [--json]

Target Flags (Controller mTLS, Console HTTP, or Local Offline Store):
  --controller <https://host:7443> --pki-dir <dir>   Connect directly to controller
  --console <http://host:8080>                       Use gamja-console HTTP API (or GAMJA_CONSOLE)
  --username <u> --password <p>                      Console admin credentials
  --cookie <val> --csrf <tok>                        Existing Console session cookie & CSRF token
  --config <storage.toml>                            Operate directly on local pool::WormLockStore devices
  --image <pool.img>                                 Operate directly on a single local volume image";

pub fn run(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut sub_os: Option<&OsString> = None;
    let mut rest: Vec<OsString> = Vec::with_capacity(args.len());
    let mut top_json = false;
    for arg in args {
        let s = text(arg)?;
        if sub_os.is_none() && (s == "--help" || s == "-h" || s == "help") {
            println!("{SHIELD_USAGE}");
            return Ok(());
        }
        if sub_os.is_none() && s == "--json" {
            top_json = true;
            continue;
        }
        if sub_os.is_none() && !s.starts_with('-') {
            sub_os = Some(arg);
        } else {
            rest.push(arg.clone());
        }
    }
    let Some(sub) = sub_os else {
        println!("{SHIELD_USAGE}");
        return Ok(());
    };
    let sub_str = text(sub)?;
    if rest.iter().any(|a| a == "--help" || a == "-h") {
        println!("{SHIELD_USAGE}");
        return Ok(());
    }
    let effective_fmt = if top_json { OutputFormat::Json } else { format };
    match sub_str {
        "status" => cmd_status(conn, &rest, effective_fmt),
        "quarantine" => cmd_quarantine(conn, &rest, effective_fmt),
        "unquarantine" => cmd_unquarantine(conn, &rest, effective_fmt),
        "worm-list" => cmd_worm_list(conn, &rest, effective_fmt),
        "worm-seal" => cmd_worm_seal(conn, &rest, effective_fmt),
        "worm-restore" => cmd_worm_restore(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(SHIELD_USAGE)),
    }
}

enum Target<'a> {
    Controller(&'a ConnectionFlags),
    Backend(ShieldBackend),
}

fn resolve_target<'a>(conn: &'a ConnectionFlags, bf: &BackendFlags) -> Result<Target<'a>> {
    if bf.image_path.is_none()
        && bf.config_path.is_none()
        && bf.console_url.is_none()
        && conn.has_controller()
    {
        return Ok(Target::Controller(conn));
    }
    Ok(Target::Backend(bf.open_shield_backend()?))
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn cmd_status(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if !bf.consume_common(flag, &mut cursor)? {
            return Err(Error::InvalidArgument(SHIELD_USAGE));
        }
    }
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match resolve_target(conn, &bf)? {
        Target::Controller(c) => out_fmt.present(&c.connect_controller()?.shield_status()?),
        Target::Backend(ShieldBackend::Local(store)) => out_fmt.present(&local_status(&store)?),
        Target::Backend(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        }) => {
            let val = console_get(
                &origin,
                "/console/api/admin/shield/status",
                cookie.as_deref(),
                csrf.as_deref(),
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_worm_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut bf = BackendFlags::from_console(conn.console_url.clone());
    let mut cursor = ArgCursor::new(args);
    while let Some(flag) = cursor.next_flag()? {
        if !bf.consume_common(flag, &mut cursor)? {
            return Err(Error::InvalidArgument(SHIELD_USAGE));
        }
    }
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match resolve_target(conn, &bf)? {
        Target::Controller(c) => {
            let st = c.connect_controller()?.shield_status()?;
            out_fmt.present(&json!({ "active_worm_locks": st.active_worm_locks }))
        }
        Target::Backend(ShieldBackend::Local(store)) => {
            let locks = WormLockStore::new(store).list_worm_locks()?;
            out_fmt.present(&json!({ "active_worm_locks": locks }))
        }
        Target::Backend(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        }) => {
            let val = console_get(
                &origin,
                "/console/api/admin/shield/status",
                cookie.as_deref(),
                csrf.as_deref(),
            )?;
            let locks = val
                .get("active_worm_locks")
                .cloned()
                .unwrap_or_else(|| json!([]));
            out_fmt.present(&json!({ "active_worm_locks": locks }))
        }
    }
}

fn cmd_quarantine(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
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
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE)),
        }
    }

    let req = QuarantineRequest {
        principal_id: principal_id.ok_or(Error::InvalidArgument(
            "shield quarantine requires --principal <id>",
        ))?,
        reason: reason.unwrap_or_else(|| "quarantined by gamja cli".to_owned()),
        incident_id,
        worm_lock_id,
        quarantined_by: Some(conn.operator_actor()),
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match resolve_target(conn, &bf)? {
        Target::Controller(c) => out_fmt.present(&c.connect_controller()?.shield_quarantine(&req)?),
        Target::Backend(ShieldBackend::Local(store)) => {
            let rec = local_quarantine(&store, &req)?;
            out_fmt.present(&rec)
        }
        Target::Backend(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        }) => {
            let val = console_post(
                &origin,
                "/console/api/admin/shield/quarantine",
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_unquarantine(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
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
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE)),
        }
    }
    let principal_id = principal_id.ok_or(Error::InvalidArgument(
        "shield unquarantine requires <principal_id>",
    ))?;
    let req = transport::UnquarantineRequest {
        principal_id: principal_id.clone(),
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match resolve_target(conn, &bf)? {
        Target::Controller(c) => {
            out_fmt.present(&c.connect_controller()?.shield_unquarantine(&principal_id)?)
        }
        Target::Backend(ShieldBackend::Local(store)) => {
            let removed = local_unquarantine(&store, &principal_id)?;
            out_fmt.present(&json!({ "unquarantined": true, "principal": removed }))
        }
        Target::Backend(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        }) => {
            let val = console_post(
                &origin,
                "/console/api/admin/shield/unquarantine",
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_worm_seal(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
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
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE)),
        }
    }

    let ts = now_ms();
    let req = SealWormRequest {
        lock_id,
        scope: scope.ok_or(Error::InvalidArgument(
            "shield worm-seal requires --scope <scope>",
        ))?,
        snapshot_id: snapshot_id.unwrap_or_else(|| format!("worm-snap-{ts}")),
        branch_id: None,
        base_generation: generation,
        retain_secs,
        sealed_at_ms: None,
        retain_until_ms: None,
        principal_id: principal_id.unwrap_or_else(|| conn.operator_actor()),
        reason: reason.unwrap_or_else(|| "operator-initiated WORM seal".to_owned()),
        sealed_by: Some(conn.operator_actor()),
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match resolve_target(conn, &bf)? {
        Target::Controller(c) => out_fmt.present(&c.connect_controller()?.shield_seal_worm(&req)?),
        Target::Backend(ShieldBackend::Local(store)) => {
            let worm = WormLockStore::new(store);
            let lid = req
                .lock_id
                .clone()
                .unwrap_or_else(|| format!("worm-{}-{}", req.base_generation, req.snapshot_id));
            let lock = worm.seal_worm_snapshot(&SealWormSnapshotReq {
                lock_id: lid,
                scope: req.scope,
                snapshot_id: req.snapshot_id,
                branch_id: req.branch_id,
                base_generation: req.base_generation,
                sealed_at_ms: ts,
                retain_secs: req.retain_secs,
                reason: req.reason,
                principal_id: req.principal_id,
                sealed_by: req.sealed_by.unwrap_or_else(|| conn.operator_actor()),
                objects: Vec::new(),
                pinned_receipts: Vec::new(),
            })?;
            out_fmt.present(&lock)
        }
        Target::Backend(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        }) => {
            let val = console_post(
                &origin,
                "/console/api/admin/shield/worm/seal",
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn cmd_worm_restore(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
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
            _ => return Err(Error::InvalidArgument(SHIELD_USAGE)),
        }
    }
    let req = RestoreWormRequest {
        lock_id: lock_id.ok_or(Error::InvalidArgument(
            "shield worm-restore requires <lock_id>",
        ))?,
        target_scope,
        target_generation,
        reason,
    };
    req.validate()?;
    let out_fmt = if bf.json_flag {
        OutputFormat::Json
    } else {
        format
    };
    match resolve_target(conn, &bf)? {
        Target::Controller(c) => {
            out_fmt.present(&c.connect_controller()?.shield_restore_worm(&req)?)
        }
        Target::Backend(ShieldBackend::Local(store)) => {
            let restored = WormLockStore::new(store).restore_from_worm_lock(&req.lock_id)?;
            out_fmt.present(&json!({
                "restored": true,
                "lock": restored.lock,
                "verified_objects": restored.verified_objects,
                "verified_bytes": restored.verified_bytes,
                "manifest_blake3_hex": restored.manifest_blake3_hex,
            }))
        }
        Target::Backend(ShieldBackend::Console {
            origin,
            cookie,
            csrf,
        }) => {
            let val = console_post(
                &origin,
                "/console/api/admin/shield/worm/restore",
                cookie.as_deref(),
                csrf.as_deref(),
                &req,
            )?;
            out_fmt.present(&val)
        }
    }
}

fn local_status(store: &std::sync::Arc<Store>) -> Result<ShieldStatusReply> {
    let policy = match store.get(LOCAL_POLICY_KEY)? {
        Some(raw) => serde_json::from_slice(&raw)
            .map_err(|_| Error::Corruption("corrupt local shield policy".into()))?,
        None => ShieldPolicy::default(),
    };
    let active_worm_locks = WormLockStore::new(std::sync::Arc::clone(store)).list_worm_locks()?;
    let snap = store.snapshot()?;
    let mut quarantined_principals = Vec::new();
    if snap.may_contain_prefix(QUARANTINE_PREFIX) {
        let mut cursor: Option<Vec<u8>> = None;
        loop {
            let page = snap.scan_prefix(QUARANTINE_PREFIX, cursor.as_deref(), 128)?;
            if page.entries.is_empty() {
                break;
            }
            for (_, v) in &page.entries {
                let rec: QuarantinedPrincipal = serde_json::from_slice(v)
                    .map_err(|_| Error::Corruption("corrupt local quarantine record".into()))?;
                quarantined_principals.push(rec);
            }
            match &page.next_cursor {
                Some(next) => cursor = Some(next.clone()),
                None => break,
            }
        }
    }
    Ok(ShieldStatusReply {
        policy,
        active_worm_locks,
        quarantined_principals,
        suspected_alerts_total: 0,
    })
}

fn local_quarantine(
    store: &std::sync::Arc<Store>,
    req: &QuarantineRequest,
) -> Result<QuarantinedPrincipal> {
    let ts = now_ms();
    let rec = QuarantinedPrincipal {
        principal_id: req.principal_id.clone(),
        reason: req.reason.clone(),
        incident_id: req
            .incident_id
            .clone()
            .unwrap_or_else(|| format!("inc-{ts}")),
        worm_lock_id: req.worm_lock_id.clone(),
        quarantined_at_ms: ts,
        quarantined_by: req
            .quarantined_by
            .clone()
            .unwrap_or_else(|| "gamja-cli".to_owned()),
    };
    rec.validate()?;
    let mut key = Vec::with_capacity(QUARANTINE_PREFIX.len() + rec.principal_id.len());
    key.extend_from_slice(QUARANTINE_PREFIX);
    key.extend_from_slice(rec.principal_id.as_bytes());
    let encoded = serde_json::to_vec(&rec).map_err(|e| Error::Backend(Box::new(e)))?;
    store.transaction_wait(WRITE_WAIT, |tx| tx.put(&key, &encoded))?;
    Ok(rec)
}

fn local_unquarantine(
    store: &std::sync::Arc<Store>,
    principal_id: &str,
) -> Result<QuarantinedPrincipal> {
    let mut key = Vec::with_capacity(QUARANTINE_PREFIX.len() + principal_id.len());
    key.extend_from_slice(QUARANTINE_PREFIX);
    key.extend_from_slice(principal_id.as_bytes());
    let Some(raw) = store.get(&key)? else {
        return Err(Error::NotFound);
    };
    let rec: QuarantinedPrincipal = serde_json::from_slice(&raw)
        .map_err(|_| Error::Corruption("corrupt local quarantine record".into()))?;
    store.transaction_wait(WRITE_WAIT, |tx| tx.delete(&key))?;
    Ok(rec)
}
