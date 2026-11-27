//! Lifecycle & governance CLI commands: `backup`, `quota`, `ilm`, and `upgrade`.

use crate::{
    number,
    output::{OutputFormat, print_output},
    remote::ConnectionFlags,
    text,
};
use contracts::ops::{IlmAction, IlmPolicy, IlmRule, SnapshotSchedule, TenantQuota};
use model::{Error, Result};
use pool::{
    BackupObjectInput, IncrementalBackupEngine, PitrTarget, backup::DEFAULT_BACKUP_BLOCK_SIZE,
};
use serde_json::json;
use std::{
    ffi::OsString,
    fs,
    path::{Component, Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const BACKUP_USAGE: &str = "Usage:
  gamja backup run --backup-dir <dir> --snapshot-id <id> --input <dir> [--base <base-id>] [--dataset-id <n>] [--block-size <bytes>]
  gamja backup verify --backup-dir <dir> <snapshot-id>
  gamja backup restore --backup-dir <dir> (--snapshot-id <id> | --timestamp-ms <ms>) --out <target-dir>
  gamja backup schedule list
  gamja backup schedule set --id <id> --dataset <ds> --interval-secs <n> --keep-last <n> [--max-age-secs <n>] [--disabled]";

const QUOTA_USAGE: &str = "Usage:
  gamja quota list
  gamja quota set <tenant-id> --soft-bytes <n> --hard-bytes <n> [--max-iops <n>] [--max-bandwidth-bps <n>] [--warn-at-pct <pct>]";

const ILM_USAGE: &str = "Usage:
  gamja ilm list
  gamja ilm set <policy-id> --dataset <ds> (--rule <id>:<prefix>:cold=<days>|expire=<days> ... | --file <policy.json>)";

const UPGRADE_USAGE: &str = "Usage:
  gamja upgrade plan --target-version <ver>
  gamja upgrade verify --target-version <ver>";

pub fn run_backup(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    match args {
        [sub, rest @ ..] if sub == "run" => cmd_backup_run(rest, format),
        [sub, rest @ ..] if sub == "verify" => cmd_backup_verify(rest, format),
        [sub, rest @ ..] if sub == "restore" => cmd_backup_restore(rest, format),
        [sub, rest @ ..] if sub == "schedule" => cmd_backup_schedule(conn, rest, format),
        _ => Err(Error::InvalidArgument(BACKUP_USAGE)),
    }
}

fn cmd_backup_run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut snapshot_id: Option<String> = None;
    let mut base_id: Option<String> = None;
    let mut input_dir: Option<PathBuf> = None;
    let mut dataset_id: u64 = 1;
    let mut block_size: usize = DEFAULT_BACKUP_BLOCK_SIZE;

    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--backup-dir" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--backup-dir requires a path"))?;
                backup_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--snapshot-id" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--snapshot-id requires an id"))?;
                snapshot_id = Some(text(v)?.to_owned());
                i += 2;
            }
            "--base" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--base requires a snapshot id"))?;
                base_id = Some(text(v)?.to_owned());
                i += 2;
            }
            "--input" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--input requires a directory"))?;
                input_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--dataset-id" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--dataset-id requires a u64"))?;
                dataset_id = number(v)?;
                i += 2;
            }
            "--block-size" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--block-size requires bytes"))?;
                block_size = number(v)?;
                i += 2;
            }
            _ => return Err(Error::InvalidArgument(BACKUP_USAGE)),
        }
    }

    let backup_dir =
        backup_dir.ok_or(Error::InvalidArgument("backup run requires --backup-dir"))?;
    let snapshot_id =
        snapshot_id.ok_or(Error::InvalidArgument("backup run requires --snapshot-id"))?;
    let input_dir = input_dir.ok_or(Error::InvalidArgument("backup run requires --input"))?;
    let objects = collect_backup_objects(&input_dir, dataset_id)?;
    let engine = IncrementalBackupEngine::open(&backup_dir, block_size)?;
    let now_ms = unix_now_ms();
    let manifest = engine.create_backup(&snapshot_id, base_id.as_deref(), now_ms, &objects)?;
    print_output(format, &manifest)
}

fn cmd_backup_verify(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut snapshot_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--backup-dir" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--backup-dir requires a path"))?;
                backup_dir = Some(PathBuf::from(v));
                i += 2;
            }
            other if snapshot_id.is_none() => {
                snapshot_id = Some(other.to_owned());
                i += 1;
            }
            _ => return Err(Error::InvalidArgument(BACKUP_USAGE)),
        }
    }
    let backup_dir = backup_dir.ok_or(Error::InvalidArgument(
        "backup verify requires --backup-dir",
    ))?;
    let snapshot_id = snapshot_id.ok_or(Error::InvalidArgument(
        "backup verify requires <snapshot-id>",
    ))?;
    let engine = IncrementalBackupEngine::open(&backup_dir, DEFAULT_BACKUP_BLOCK_SIZE)?;
    let report = engine.verify_backup(&snapshot_id)?;
    print_output(
        format,
        &json!({
            "snapshot_id": report.snapshot_id,
            "valid": true,
            "verified_snapshots": report.verified_snapshots,
            "verified_chunks": report.verified_chunks,
            "verified_bytes": report.verified_bytes,
        }),
    )
}

fn cmd_backup_restore(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut backup_dir: Option<PathBuf> = None;
    let mut snapshot_id: Option<String> = None;
    let mut timestamp_ms: Option<u64> = None;
    let mut out_dir: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--backup-dir" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--backup-dir requires a path"))?;
                backup_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--snapshot-id" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--snapshot-id requires an id"))?;
                snapshot_id = Some(text(v)?.to_owned());
                i += 2;
            }
            "--timestamp-ms" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--timestamp-ms requires epoch ms"))?;
                timestamp_ms = Some(number(v)?);
                i += 2;
            }
            "--out" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--out requires a directory"))?;
                out_dir = Some(PathBuf::from(v));
                i += 2;
            }
            _ => return Err(Error::InvalidArgument(BACKUP_USAGE)),
        }
    }
    let backup_dir = backup_dir.ok_or(Error::InvalidArgument(
        "backup restore requires --backup-dir",
    ))?;
    let out_dir = out_dir.ok_or(Error::InvalidArgument("backup restore requires --out"))?;
    let target = match (snapshot_id, timestamp_ms) {
        (Some(id), None) => PitrTarget::SnapshotId(id),
        (None, Some(ts)) => PitrTarget::TimestampMs(ts),
        _ => {
            return Err(Error::InvalidArgument(
                "backup restore requires exactly one of --snapshot-id or --timestamp-ms",
            ));
        }
    };
    let engine = IncrementalBackupEngine::open(&backup_dir, DEFAULT_BACKUP_BLOCK_SIZE)?;
    let restored = engine.restore_pitr(target)?;
    fs::create_dir_all(&out_dir)?;
    let mut total_bytes = 0u64;
    for obj in &restored.objects {
        let rel = sanitize_relative_path(&obj.key)?;
        let dst = out_dir.join(rel);
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&dst, &obj.payload)?;
        total_bytes = total_bytes.saturating_add(obj.payload.len() as u64);
    }
    print_output(
        format,
        &json!({
            "snapshot_id": restored.snapshot_id,
            "created_at_ms": restored.created_at_ms,
            "restored_objects": restored.objects.len(),
            "restored_bytes": total_bytes,
            "out_dir": out_dir,
        }),
    )
}

fn cmd_backup_schedule(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => {
            let schedules = ctrl.list_snapshot_schedules()?;
            print_output(format, &schedules)
        }
        [sub, rest @ ..] if sub == "set" => {
            let mut schedule_id: Option<String> = None;
            let mut dataset: Option<String> = None;
            let mut interval_secs: u64 = 3600;
            let mut keep_last: usize = 7;
            let mut max_age_secs: u64 = 604_800;
            let mut enabled = true;
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--id" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--id requires schedule_id"))?;
                        schedule_id = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--dataset" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--dataset requires name"))?;
                        dataset = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--interval-secs" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--interval-secs requires seconds"))?;
                        interval_secs = number(v)?;
                        i += 2;
                    }
                    "--keep-last" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--keep-last requires count"))?;
                        keep_last = number(v)?;
                        i += 2;
                    }
                    "--max-age-secs" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--max-age-secs requires seconds"))?;
                        max_age_secs = number(v)?;
                        i += 2;
                    }
                    "--disabled" => {
                        enabled = false;
                        i += 1;
                    }
                    _ => return Err(Error::InvalidArgument(BACKUP_USAGE)),
                }
            }
            let sched = SnapshotSchedule {
                schedule_id: schedule_id
                    .ok_or(Error::InvalidArgument("schedule set requires --id"))?,
                dataset: dataset
                    .ok_or(Error::InvalidArgument("schedule set requires --dataset"))?,
                interval_secs,
                keep_last,
                max_age_secs,
                enabled,
                last_run_ms: None,
            };
            sched.validate()?;
            let saved = ctrl.upsert_snapshot_schedule(&sched)?;
            print_output(format, &saved)
        }
        _ => Err(Error::InvalidArgument(BACKUP_USAGE)),
    }
}

pub fn run_quota(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => {
            let quotas = ctrl.list_tenant_quotas()?;
            print_output(format, &quotas)
        }
        [sub, tenant_os, rest @ ..] if sub == "set" => {
            let tenant_id = text(tenant_os)?.to_owned();
            let mut soft_bytes: Option<u64> = None;
            let mut hard_bytes: Option<u64> = None;
            let mut max_iops: u64 = 10_000;
            let mut max_bandwidth_bps: u64 = 512 * 1024 * 1024;
            let mut warn_at_pct: u8 = 80;
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--soft-bytes" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--soft-bytes requires bytes"))?;
                        soft_bytes = Some(number(v)?);
                        i += 2;
                    }
                    "--hard-bytes" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--hard-bytes requires bytes"))?;
                        hard_bytes = Some(number(v)?);
                        i += 2;
                    }
                    "--max-iops" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--max-iops requires rate"))?;
                        max_iops = number(v)?;
                        i += 2;
                    }
                    "--max-bandwidth-bps" => {
                        let v = rest.get(i + 1).ok_or(Error::InvalidArgument(
                            "--max-bandwidth-bps requires bytes/sec",
                        ))?;
                        max_bandwidth_bps = number(v)?;
                        i += 2;
                    }
                    "--warn-at-pct" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--warn-at-pct requires 0..=100"))?;
                        warn_at_pct = number(v)?;
                        i += 2;
                    }
                    _ => return Err(Error::InvalidArgument(QUOTA_USAGE)),
                }
            }
            let hard =
                hard_bytes.ok_or(Error::InvalidArgument("quota set requires --hard-bytes"))?;
            let soft = soft_bytes.unwrap_or((hard / 100) * u64::from(warn_at_pct));
            let quota = TenantQuota {
                tenant_id,
                soft_bytes: soft,
                hard_bytes: hard,
                max_iops,
                max_bandwidth_bps,
                warn_at_pct,
            };
            quota.validate()?;
            let saved = ctrl.upsert_tenant_quota(&quota)?;
            print_output(format, &saved)
        }
        _ => Err(Error::InvalidArgument(QUOTA_USAGE)),
    }
}

pub fn run_ilm(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let ctrl = conn.connect_controller()?;
    match args {
        [sub] if sub == "list" => {
            let policies = ctrl.list_ilm_policies()?;
            print_output(format, &policies)
        }
        [sub, policy_os, rest @ ..] if sub == "set" => {
            let policy_id = text(policy_os)?.to_owned();
            let mut dataset: Option<String> = None;
            let mut rules: Vec<IlmRule> = Vec::new();
            let mut json_file: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                match text(&rest[i])? {
                    "--dataset" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--dataset requires name"))?;
                        dataset = Some(text(v)?.to_owned());
                        i += 2;
                    }
                    "--rule" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--rule requires spec"))?;
                        rules.push(parse_ilm_rule_spec(text(v)?)?);
                        i += 2;
                    }
                    "--file" => {
                        let v = rest
                            .get(i + 1)
                            .ok_or(Error::InvalidArgument("--file requires JSON path"))?;
                        json_file = Some(PathBuf::from(v));
                        i += 2;
                    }
                    _ => return Err(Error::InvalidArgument(ILM_USAGE)),
                }
            }
            let policy = if let Some(path) = json_file {
                let raw = fs::read(path)?;
                let mut loaded: IlmPolicy = serde_json::from_slice(&raw)
                    .map_err(|_| Error::InvalidArgument("invalid ILM policy JSON"))?;
                loaded.policy_id = policy_id;
                if let Some(ds) = dataset {
                    loaded.dataset = ds;
                }
                loaded
            } else {
                IlmPolicy {
                    policy_id,
                    dataset: dataset.ok_or(Error::InvalidArgument("ilm set requires --dataset"))?,
                    rules,
                    updated_at_ms: unix_now_ms(),
                }
            };
            policy.validate()?;
            let saved = ctrl.upsert_ilm_policy(&policy)?;
            print_output(format, &saved)
        }
        _ => Err(Error::InvalidArgument(ILM_USAGE)),
    }
}

pub fn run_upgrade(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub, flag, ver] = args else {
        return Err(Error::InvalidArgument(UPGRADE_USAGE));
    };
    if flag != "--target-version" {
        return Err(Error::InvalidArgument(UPGRADE_USAGE));
    }
    let target_version = text(ver)?;
    let ctrl = conn.connect_controller()?;
    match text(sub)? {
        "plan" => {
            let report = ctrl.upgrade_plan(target_version)?;
            print_output(format, &report)
        }
        "verify" => {
            let report = ctrl.upgrade_verify(target_version)?;
            print_output(format, &report)
        }
        _ => Err(Error::InvalidArgument(UPGRADE_USAGE)),
    }
}

fn parse_ilm_rule_spec(spec: &str) -> Result<IlmRule> {
    let parts: Vec<&str> = spec.splitn(3, ':').collect();
    if parts.len() != 3 {
        return Err(Error::InvalidArgument(
            "ILM --rule must be <id>:<prefix>:cold=<days>|expire=<days>",
        ));
    }
    let action = if let Some(days) = parts[2].strip_prefix("cold=") {
        IlmAction::TransitionCold {
            after_days: days
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid cold days"))?,
        }
    } else if let Some(days) = parts[2].strip_prefix("expire=") {
        IlmAction::Expire {
            after_days: days
                .parse()
                .map_err(|_| Error::InvalidArgument("invalid expire days"))?,
        }
    } else {
        return Err(Error::InvalidArgument(
            "ILM rule action must be cold=<days> or expire=<days>",
        ));
    };
    let rule = IlmRule {
        id: parts[0].to_owned(),
        prefix: parts[1].to_owned(),
        action,
        enabled: true,
    };
    rule.validate()?;
    Ok(rule)
}

fn collect_backup_objects(root: &Path, dataset_id: u64) -> Result<Vec<BackupObjectInput>> {
    if !root.is_dir() {
        return Err(Error::InvalidArgument(
            "backup --input must be an existing directory",
        ));
    }
    let mut files = Vec::new();
    visit_dir(root, root, dataset_id, &mut files)?;
    files.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(files)
}

fn visit_dir(
    root: &Path,
    cur: &Path,
    dataset_id: u64,
    out: &mut Vec<BackupObjectInput>,
) -> Result<()> {
    for entry in fs::read_dir(cur)? {
        let entry = entry?;
        let path = entry.path();
        let ty = entry.file_type()?;
        if ty.is_dir() {
            visit_dir(root, &path, dataset_id, out)?;
        } else if ty.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| Error::InvalidArgument("invalid backup input path"))?;
            let key = rel.to_string_lossy().replace('\\', "/");
            let payload = fs::read(&path)?;
            out.push(BackupObjectInput {
                dataset_id,
                key,
                generation: 1,
                payload,
            });
        }
    }
    Ok(())
}

fn sanitize_relative_path(key: &str) -> Result<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(key).components() {
        match comp {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            _ => {
                return Err(Error::InvalidArgument(
                    "restored object key contains unsafe path component",
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(Error::InvalidArgument("empty restored object key"));
    }
    Ok(clean)
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backup_run_verify_and_restore_roundtrip() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let src = dir.path().join("src");
        let backups = dir.path().join("backups");
        let restored = dir.path().join("restored");
        fs::create_dir_all(src.join("nested"))?;
        fs::write(src.join("a.txt"), b"hello-backup")?;
        fs::write(src.join("nested/b.bin"), vec![0x5Au8; 4096])?;

        cmd_backup_run(
            &[
                "--backup-dir".into(),
                backups.as_os_str().to_os_string(),
                "--snapshot-id".into(),
                "snap-1".into(),
                "--input".into(),
                src.as_os_str().to_os_string(),
                "--block-size".into(),
                "1024".into(),
            ],
            OutputFormat::Json,
        )?;
        cmd_backup_verify(
            &[
                "--backup-dir".into(),
                backups.as_os_str().to_os_string(),
                "snap-1".into(),
            ],
            OutputFormat::Json,
        )?;
        cmd_backup_restore(
            &[
                "--backup-dir".into(),
                backups.as_os_str().to_os_string(),
                "--snapshot-id".into(),
                "snap-1".into(),
                "--out".into(),
                restored.as_os_str().to_os_string(),
            ],
            OutputFormat::Json,
        )?;
        assert_eq!(fs::read(restored.join("a.txt"))?, b"hello-backup");
        assert_eq!(fs::read(restored.join("nested/b.bin"))?, vec![0x5Au8; 4096]);
        Ok(())
    }
}
