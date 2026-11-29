//! Ransomware Shield & WORM Retention Lock CLI:
//! `gamja shield {status, policy, quarantine, unquarantine, worm-list, worm-seal, worm-restore}`.

mod local;
mod parse;
mod remote;

use crate::{
    output::{OutputFormat, format_aligned_grid},
    remote::ConnectionFlags,
    text,
};
use contracts::security_shield::{ShieldPolicy, ShieldStatusReply};
use model::{Error, Result};
use std::{
    ffi::OsString,
    time::{SystemTime, UNIX_EPOCH},
};

use remote::{ShieldTarget, resolve_target};

pub const SHIELD_USAGE: &str = "Usage:
  gamja shield status [--json]
  gamja shield policy [--enabled <bool>] [--ratio-floor <f64>] [--min-ops <n>] [--min-bytes <n>] [--window-secs <n>] [--auto-worm <bool>] [--auto-quarantine <bool>] [--retain-secs <n>] [--exempt-principals <csv>] [--add-exempt-principal <id>] [--remove-exempt-principal <id>] [--exempt-buckets <csv>] [--add-exempt-bucket <name>] [--remove-exempt-bucket <name>] [--json]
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
        "policy" => cmd_policy(conn, &rest, effective_fmt),
        "quarantine" => cmd_quarantine(conn, &rest, effective_fmt),
        "unquarantine" => cmd_unquarantine(conn, &rest, effective_fmt),
        "worm-list" => cmd_worm_list(conn, &rest, effective_fmt),
        "worm-seal" => cmd_worm_seal(conn, &rest, effective_fmt),
        "worm-restore" => cmd_worm_restore(conn, &rest, effective_fmt),
        _ => Err(Error::InvalidArgument(SHIELD_USAGE)),
    }
}

pub(super) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn effective_output_format(json_flag: bool, format: OutputFormat) -> OutputFormat {
    if json_flag {
        OutputFormat::Json
    } else {
        format
    }
}

fn cmd_status(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let bf = parse::parse_common_flags(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::status(target, out_fmt),
        ShieldTarget::Local(store) => present_status(out_fmt, &local::local_status(&store)?),
    }
}

fn cmd_policy(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (bf, updates) = parse::parse_policy_args(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::policy(target, &updates, out_fmt),
        ShieldTarget::Local(store) => {
            let mut policy = local::local_policy(&store)?;
            if updates.has_any() {
                updates.apply_to(&mut policy);
                policy.validate()?;
                local::local_save_policy(&store, &policy)?;
            }
            present_policy(out_fmt, &policy)
        }
    }
}

fn cmd_worm_list(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let bf = parse::parse_common_flags(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::worm_list(target, out_fmt),
        ShieldTarget::Local(store) => local::local_worm_list(store, out_fmt),
    }
}

fn cmd_quarantine(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (bf, req) = parse::parse_quarantine_args(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::quarantine(target, &req, out_fmt),
        ShieldTarget::Local(store) => out_fmt.present(&local::local_quarantine(&store, &req)?),
    }
}

fn cmd_unquarantine(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (bf, principal_id, req) = parse::parse_unquarantine_args(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::unquarantine(target, &principal_id, &req, out_fmt),
        ShieldTarget::Local(store) => {
            local::local_unquarantine_present(&store, &principal_id, out_fmt)
        }
    }
}

fn cmd_worm_seal(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (bf, ts, req) = parse::parse_worm_seal_args(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::worm_seal(target, &req, out_fmt),
        ShieldTarget::Local(store) => {
            local::local_worm_seal(store, req, ts, conn.operator_actor(), out_fmt)
        }
    }
}

fn cmd_worm_restore(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let (bf, req) = parse::parse_worm_restore_args(conn, args)?;
    let out_fmt = effective_output_format(bf.json_flag, format);
    match resolve_target(conn, &bf)? {
        ShieldTarget::Remote(target) => remote::worm_restore(target, &req, out_fmt),
        ShieldTarget::Local(store) => local::local_worm_restore(store, &req.lock_id, out_fmt),
    }
}

fn format_exempt_list(items: &[String]) -> String {
    if items.is_empty() {
        "(none)".to_owned()
    } else {
        items.join(", ")
    }
}

fn policy_table_rows(policy: &ShieldPolicy) -> Vec<Vec<String>> {
    vec![
        vec!["enabled".to_owned(), policy.enabled.to_string()],
        vec![
            "compression_ratio_floor".to_owned(),
            policy.compression_ratio_floor.to_string(),
        ],
        vec!["min_burst_ops".to_owned(), policy.min_burst_ops.to_string()],
        vec![
            "min_burst_bytes".to_owned(),
            policy.min_burst_bytes.to_string(),
        ],
        vec!["window_secs".to_owned(), policy.window_secs.to_string()],
        vec![
            "auto_worm_freeze".to_owned(),
            policy.auto_worm_freeze.to_string(),
        ],
        vec![
            "auto_quarantine_principal".to_owned(),
            policy.auto_quarantine_principal.to_string(),
        ],
        vec![
            "worm_retain_secs".to_owned(),
            policy.worm_retain_secs.to_string(),
        ],
        vec![
            "exempt_principals".to_owned(),
            format_exempt_list(&policy.exempt_principals),
        ],
        vec![
            "exempt_buckets".to_owned(),
            format_exempt_list(&policy.exempt_buckets),
        ],
    ]
}

pub(super) fn present_policy(out_fmt: OutputFormat, policy: &ShieldPolicy) -> Result<()> {
    if out_fmt == OutputFormat::Table {
        print_policy_table(policy);
        Ok(())
    } else {
        out_fmt.present(policy)
    }
}

pub(super) fn print_policy_table(policy: &ShieldPolicy) {
    let rows = policy_table_rows(policy);
    println!(
        "{}",
        format_aligned_grid(&["FIELD".to_owned(), "VALUE".to_owned()], &rows)
    );
}

pub(super) fn present_status(out_fmt: OutputFormat, reply: &ShieldStatusReply) -> Result<()> {
    if out_fmt == OutputFormat::Table {
        print_status_table(reply);
        Ok(())
    } else {
        out_fmt.present(reply)
    }
}

pub(super) fn print_status_table(reply: &ShieldStatusReply) {
    let mut rows = vec![vec![
        "suspected_alerts_total".to_owned(),
        reply.suspected_alerts_total.to_string(),
    ]];
    rows.extend(policy_table_rows(&reply.policy));
    rows.push(vec![
        "active_worm_locks".to_owned(),
        reply.active_worm_locks.len().to_string(),
    ]);
    rows.push(vec![
        "quarantined_principals".to_owned(),
        reply.quarantined_principals.len().to_string(),
    ]);
    let mut out = format_aligned_grid(&["FIELD".to_owned(), "VALUE".to_owned()], &rows);
    if !reply.active_worm_locks.is_empty() {
        let lock_rows: Vec<Vec<String>> = reply
            .active_worm_locks
            .iter()
            .map(|l| {
                vec![
                    l.lock_id.clone(),
                    l.scope.clone(),
                    l.snapshot_id.clone(),
                    l.base_generation.to_string(),
                    l.principal_id.clone(),
                ]
            })
            .collect();
        out.push_str("\n\n[active_worm_locks]\n");
        out.push_str(&format_aligned_grid(
            &[
                "LOCK_ID".to_owned(),
                "SCOPE".to_owned(),
                "SNAPSHOT_ID".to_owned(),
                "GEN".to_owned(),
                "PRINCIPAL".to_owned(),
            ],
            &lock_rows,
        ));
    }
    if !reply.quarantined_principals.is_empty() {
        let quar_rows: Vec<Vec<String>> = reply
            .quarantined_principals
            .iter()
            .map(|q| {
                vec![
                    q.principal_id.clone(),
                    q.incident_id.clone(),
                    q.worm_lock_id.as_deref().unwrap_or("-").to_owned(),
                    q.reason.clone(),
                ]
            })
            .collect();
        out.push_str("\n\n[quarantined_principals]\n");
        out.push_str(&format_aligned_grid(
            &[
                "PRINCIPAL".to_owned(),
                "INCIDENT".to_owned(),
                "WORM_LOCK".to_owned(),
                "REASON".to_owned(),
            ],
            &quar_rows,
        ));
    }
    println!("{out}");
}
