//! Local & cluster preflight, doctor diagnostics, secret redaction,
//! and pure-Rust 512-byte POSIX USTAR `.tar.zst` diagnostic bundle builder.

use crate::{
    context::ContextsFile,
    output::{OutputFormat, print_output},
    remote::ConnectionFlags,
    text,
};
use contracts::ops::{
    DoctorCheckItem, DoctorCheckStatus, DoctorReport, PreflightReport, RollupWindow,
    ZeroKnobLimits, compute_zero_knob_limits,
};
use model::{Error, Result};
use pool::{TELEMETRY_RING_CAPACITY_BYTES, TelemetryRingBuffer};
use serde::Serialize;
use std::{
    env,
    ffi::OsString,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const MAX_READ_CONFIG_BYTES: usize = 256 * 1024;
const USTAR_BLOCK: usize = 512;

#[derive(Clone, Debug, Serialize)]
pub struct HostInfo {
    pub os: String,
    pub arch: String,
    pub hostname: String,
    pub cpu_cores: usize,
    pub total_ram_bytes: u64,
    pub cgroup_ram_limit_bytes: Option<u64>,
    pub nvme_disks: usize,
    pub nofile_soft: Option<u64>,
    pub nofile_hard: Option<u64>,
}

pub fn run_preflight(
    conn: &ConnectionFlags,
    args: &[OsString],
    format: OutputFormat,
) -> Result<()> {
    let state_dir = parse_state_dir_flag(args)?;
    let report = build_preflight_report(conn, state_dir.as_deref())?;
    print_output(format, &report)
}

pub fn run_doctor(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let state_dir = parse_state_dir_flag(args)?;
    let report = build_doctor_report(conn, state_dir.as_deref())?;
    print_output(format, &report)
}

pub fn run_diag(conn: &ConnectionFlags, args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut out_path: Option<PathBuf> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut config_path: Option<PathBuf> = None;
    let mut ring_path: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match text(&args[i])? {
            "--out" | "-o" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--out requires <bundle.tar.zst>"))?;
                out_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--state-dir" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--state-dir requires a path"))?;
                state_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--config" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--config requires a file path"))?;
                config_path = Some(PathBuf::from(v));
                i += 2;
            }
            "--telemetry-ring" => {
                let v = args
                    .get(i + 1)
                    .ok_or(Error::InvalidArgument("--telemetry-ring requires a path"))?;
                ring_path = Some(PathBuf::from(v));
                i += 2;
            }
            _ => {
                return Err(Error::InvalidArgument(
                    "usage: gamja diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>] [--telemetry-ring <dir-or-file>]",
                ));
            }
        }
    }
    let out_path = out_path.ok_or(Error::InvalidArgument(
        "usage: gamja diag --out <bundle.tar.zst> [--state-dir <dir>] [--config <file>]",
    ))?;

    let summary = build_diag_bundle(
        conn,
        &out_path,
        state_dir.as_deref(),
        config_path.as_deref(),
        ring_path.as_deref(),
    )?;
    print_output(format, &summary)
}

fn parse_state_dir_flag(args: &[OsString]) -> Result<Option<PathBuf>> {
    match args {
        [] => Ok(None),
        [flag, dir] if flag == "--state-dir" => Ok(Some(PathBuf::from(dir))),
        _ => Err(Error::InvalidArgument(
            "expected optional [--state-dir <dir>]",
        )),
    }
}

pub fn collect_host_info() -> (HostInfo, ZeroKnobLimits) {
    let cpu_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let total_ram_bytes = detect_total_ram_bytes();
    let cgroup_ram_limit_bytes = detect_cgroup_ram_limit(total_ram_bytes);
    let nvme_disks = detect_nvme_disks();
    let (nofile_soft, nofile_hard) = detect_nofile_limits();
    let limits = compute_zero_knob_limits(
        total_ram_bytes,
        cpu_cores,
        nvme_disks,
        cgroup_ram_limit_bytes,
    );
    let info = HostInfo {
        os: env::consts::OS.to_owned(),
        arch: env::consts::ARCH.to_owned(),
        hostname: detect_hostname(),
        cpu_cores,
        total_ram_bytes,
        cgroup_ram_limit_bytes,
        nvme_disks,
        nofile_soft,
        nofile_hard,
    };
    (info, limits)
}

fn build_preflight_report(
    conn: &ConnectionFlags,
    state_dir: Option<&Path>,
) -> Result<PreflightReport> {
    let now_ms = unix_now_ms();
    let (host, limits) = collect_host_info();
    let mut checks = local_checks(&host, &limits, state_dir);

    if conn.has_controller() {
        match conn.connect_controller().and_then(|c| c.preflight_report()) {
            Ok(remote) => {
                for item in remote.checks {
                    checks.push(item);
                }
            }
            Err(err) => {
                checks.push(DoctorCheckItem {
                    id: "controller_preflight".into(),
                    category: "controller".into(),
                    status: DoctorCheckStatus::Fail,
                    summary: format!("controller preflight RPC failed: {err}"),
                    remediation: Some("Verify controller seeds and mTLS PKI directory".into()),
                });
            }
        }
    }

    let ready = !checks.iter().any(|c| c.status == DoctorCheckStatus::Fail);
    Ok(PreflightReport {
        generated_at_ms: now_ms,
        ready,
        checks,
        limits: Some(limits),
    })
}

fn build_doctor_report(conn: &ConnectionFlags, state_dir: Option<&Path>) -> Result<DoctorReport> {
    let now_ms = unix_now_ms();
    let (host, limits) = collect_host_info();
    let mut checks = local_checks(&host, &limits, state_dir);

    if conn.has_controller() {
        match conn.connect_controller().and_then(|c| c.doctor_report()) {
            Ok(remote) => checks.extend(remote.checks),
            Err(err) => checks.push(DoctorCheckItem {
                id: "controller_doctor".into(),
                category: "controller".into(),
                status: DoctorCheckStatus::Fail,
                summary: format!("controller doctor RPC failed: {err}"),
                remediation: Some("Verify controller leader reachability and PKI certs".into()),
            }),
        }
    } else if conn.has_agent() {
        match conn.connect_agent().and_then(|a| {
            use contracts::agent::AgentAdmin;
            a.status()
        }) {
            Ok(status) => checks.push(DoctorCheckItem {
                id: "agent_connectivity".into(),
                category: "agent".into(),
                status: DoctorCheckStatus::Pass,
                summary: format!(
                    "agent {} reachable (state={:?})",
                    status.node_id, status.node_state
                ),
                remediation: None,
            }),
            Err(err) => checks.push(DoctorCheckItem {
                id: "agent_connectivity".into(),
                category: "agent".into(),
                status: DoctorCheckStatus::Fail,
                summary: format!("agent RPC failed: {err}"),
                remediation: Some("Verify GAMJA_AGENT address and TLS/token".into()),
            }),
        }
    }

    Ok(DoctorReport::from_checks(now_ms, checks))
}

fn local_checks(
    host: &HostInfo,
    limits: &ZeroKnobLimits,
    state_dir: Option<&Path>,
) -> Vec<DoctorCheckItem> {
    let mut checks = Vec::new();
    let nofile_item = match host.nofile_soft {
        Some(soft) if soft >= limits.max_open_files => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Pass,
            summary: format!(
                "RLIMIT_NOFILE={soft} >= recommended {}",
                limits.max_open_files
            ),
            remediation: None,
        },
        Some(soft) if soft >= 1024 => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Warn,
            summary: format!(
                "RLIMIT_NOFILE={soft} is below zero-knob target {}",
                limits.max_open_files
            ),
            remediation: Some(format!("Raise ulimit -n to >= {}", limits.max_open_files)),
        },
        Some(soft) => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Fail,
            summary: format!("RLIMIT_NOFILE={soft} is critically low (<1024)"),
            remediation: Some("Increase LimitNOFILE in systemd or container runtime".into()),
        },
        None => DoctorCheckItem {
            id: "local_nofile".into(),
            category: "os".into(),
            status: DoctorCheckStatus::Warn,
            summary: "unable to determine RLIMIT_NOFILE".into(),
            remediation: None,
        },
    };
    checks.push(nofile_item);

    let ram_status = if limits.effective_ram_bytes >= 512 * 1024 * 1024 {
        DoctorCheckStatus::Pass
    } else if limits.effective_ram_bytes > 0 {
        DoctorCheckStatus::Warn
    } else {
        DoctorCheckStatus::Fail
    };
    checks.push(DoctorCheckItem {
        id: "local_memory_cgroup".into(),
        category: "resources".into(),
        status: ram_status,
        summary: format!(
            "effective_ram={} MiB (cgroup={:?}), page_cache={} MiB, write_buf={} MiB",
            limits.effective_ram_bytes / (1024 * 1024),
            host.cgroup_ram_limit_bytes.map(|b| b / (1024 * 1024)),
            limits.page_cache_bytes / (1024 * 1024),
            limits.write_buffer_bytes / (1024 * 1024),
        ),
        remediation: None,
    });

    let check_dir = state_dir.map(PathBuf::from).unwrap_or_else(env::temp_dir);
    let writable = fs::create_dir_all(&check_dir).is_ok() && {
        let probe = check_dir.join(format!(".gamja-preflight-{}", std::process::id()));
        let ok = File::create(&probe).is_ok();
        let _ = fs::remove_file(&probe);
        ok
    };
    checks.push(DoctorCheckItem {
        id: "local_disk_writable".into(),
        category: "storage".into(),
        status: if writable {
            DoctorCheckStatus::Pass
        } else {
            DoctorCheckStatus::Fail
        },
        summary: format!(
            "directory {} writable={writable}, nvme_disks={}",
            check_dir.display(),
            host.nvme_disks
        ),
        remediation: if writable {
            None
        } else {
            Some("Check directory permissions and mount state".into())
        },
    });

    checks.push(DoctorCheckItem {
        id: "zero_knob_compute".into(),
        category: "tuning".into(),
        status: DoctorCheckStatus::Pass,
        summary: format!(
            "cores={}, workers={}, io_queues={}, scrub_iops_limit={}",
            host.cpu_cores, limits.worker_threads, limits.io_queues, limits.scrub_iops_limit
        ),
        remediation: None,
    });
    checks
}

#[derive(Serialize)]
struct DiagBundleReport {
    bundle_path: PathBuf,
    compressed_bytes: u64,
    entries: Vec<String>,
    redacted: bool,
}

fn build_diag_bundle(
    conn: &ConnectionFlags,
    out_path: &Path,
    state_dir: Option<&Path>,
    config_path: Option<&Path>,
    ring_path: Option<&Path>,
) -> Result<DiagBundleReport> {
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }

    let (host, limits) = collect_host_info();
    let preflight = build_preflight_report(conn, state_dir)?;
    let doctor = build_doctor_report(conn, state_dir)?;
    let contexts_toml = ContextsFile::load_default()?.to_redacted_toml()?;
    let telemetry_summary = collect_telemetry_ring_summary(state_dir, ring_path);
    let cluster_diag = collect_cluster_diag(conn);

    let mut entries_to_pack: Vec<(String, Vec<u8>)> = Vec::new();
    push_redacted_json(&mut entries_to_pack, "host-info.json", &host)?;
    push_redacted_json(&mut entries_to_pack, "zero-knob-limits.json", &limits)?;
    push_redacted_json(&mut entries_to_pack, "preflight.json", &preflight)?;
    push_redacted_json(&mut entries_to_pack, "doctor.json", &doctor)?;
    push_redacted_json(
        &mut entries_to_pack,
        "telemetry-ring.json",
        &telemetry_summary,
    )?;
    push_redacted_json(&mut entries_to_pack, "cluster-diag.json", &cluster_diag)?;
    entries_to_pack.push((
        "gamja-diag/contexts-redacted.toml".to_owned(),
        redact_secrets_text(&contexts_toml).into_bytes(),
    ));

    if let Some(cfg_path) = config_path {
        let mut raw = Vec::new();
        let mut f = File::open(cfg_path)?;
        std::io::Read::by_ref(&mut f)
            .take((MAX_READ_CONFIG_BYTES + 1) as u64)
            .read_to_end(&mut raw)?;
        if raw.len() > MAX_READ_CONFIG_BYTES {
            return Err(Error::InvalidArgument("diag --config exceeds 256 KiB"));
        }
        let text_cfg = String::from_utf8_lossy(&raw);
        entries_to_pack.push((
            "gamja-diag/config-redacted.toml".to_owned(),
            redact_secrets_text(&text_cfg).into_bytes(),
        ));
    }

    let mtime = unix_now_ms() / 1000;
    let file = File::create(out_path)?;
    let mut zstd_enc = zstd::stream::write::Encoder::new(file, 3)?;
    let mut entry_names = Vec::with_capacity(entries_to_pack.len());
    for (name, bytes) in &entries_to_pack {
        write_ustar_entry(&mut zstd_enc, name, bytes, mtime)?;
        entry_names.push(name.clone());
    }
    // POSIX USTAR end-of-archive marker: two 512-byte zero blocks.
    zstd_enc.write_all(&[0u8; USTAR_BLOCK * 2])?;
    let file = zstd_enc.finish()?;
    file.sync_data()?;
    let compressed_bytes = fs::metadata(out_path)?.len();

    Ok(DiagBundleReport {
        bundle_path: out_path.to_path_buf(),
        compressed_bytes,
        entries: entry_names,
        redacted: true,
    })
}

fn push_redacted_json<T: Serialize>(
    entries: &mut Vec<(String, Vec<u8>)>,
    name: &str,
    val: &T,
) -> Result<()> {
    let raw = serde_json::to_string_pretty(val).map_err(|e| Error::Backend(Box::new(e)))?;
    let scrubbed = redact_secrets_text(&raw);
    entries.push((format!("gamja-diag/{name}"), scrubbed.into_bytes()));
    Ok(())
}

fn collect_telemetry_ring_summary(
    state_dir: Option<&Path>,
    ring_path: Option<&Path>,
) -> serde_json::Value {
    let resolved_dir = match (ring_path, state_dir) {
        (Some(p), _) => {
            if p.file_name().is_some_and(|n| n == "telemetry.ring") {
                p.parent().map(Path::to_path_buf)
            } else {
                Some(p.to_path_buf())
            }
        }
        (None, Some(dir)) => Some(dir.to_path_buf()),
        (None, None) => None,
    };
    let Some(dir) = resolved_dir else {
        return serde_json::json!({
            "status": "not_configured",
            "default_capacity_bytes": TELEMETRY_RING_CAPACITY_BYTES,
        });
    };
    let ring_file = dir.join("telemetry.ring");
    if !ring_file.is_file() {
        return serde_json::json!({
            "status": "not_present",
            "path": ring_file,
        });
    }
    match TelemetryRingBuffer::open(&dir) {
        Ok(ring) => {
            let stats = ring.recovery_stats();
            let recent: Vec<serde_json::Value> = ring
                .read_recent(32)
                .unwrap_or_default()
                .into_iter()
                .map(|r| {
                    let text_payload = String::from_utf8_lossy(&r.payload);
                    serde_json::json!({
                        "seq": r.seq,
                        "timestamp_ms": r.timestamp_ms,
                        "payload": redact_secrets_text(&text_payload),
                    })
                })
                .collect();
            serde_json::json!({
                "status": "ok",
                "path": ring.path(),
                "capacity_bytes": ring.capacity_bytes(),
                "next_seq": ring.next_seq().unwrap_or(0),
                "recovered_records": stats.recovered_records,
                "corrupted_tails_skipped": stats.corrupted_tails_skipped,
                "recent_records": recent,
            })
        }
        Err(err) => serde_json::json!({
            "status": "error",
            "path": ring_file,
            "error": err.to_string(),
        }),
    }
}

fn collect_cluster_diag(conn: &ConnectionFlags) -> serde_json::Value {
    if !conn.has_controller() {
        if conn.has_agent() {
            return match conn.connect_agent().and_then(|a| {
                use contracts::agent::AgentAdmin;
                a.status()
            }) {
                Ok(status) => serde_json::json!({
                    "mode": "direct_agent",
                    "agent": status,
                }),
                Err(err) => serde_json::json!({
                    "mode": "direct_agent",
                    "error": err.to_string(),
                }),
            };
        }
        return serde_json::json!({"mode": "local_only"});
    }
    let Ok(ctrl) = conn.connect_controller() else {
        return serde_json::json!({"mode": "controller_connect_failed"});
    };
    serde_json::json!({
        "mode": "controller",
        "cluster_snapshot": ctrl.cluster_snapshot().ok(),
        "telemetry_1m": ctrl.cluster_telemetry(RollupWindow::OneMin).ok(),
        "erasure_status": ctrl.get_erasure_status().ok(),
        "hooks": ctrl.list_hooks().ok(),
        "outbox_events": ctrl.list_outbox_events(0, 64).ok(),
        "quotas": ctrl.list_tenant_quotas().ok(),
        "ilm_policies": ctrl.list_ilm_policies().ok(),
    })
}

/// Write one 512-byte POSIX USTAR header + data + 512-byte padding.
pub fn write_ustar_entry<W: Write>(
    writer: &mut W,
    path: &str,
    data: &[u8],
    mtime_secs: u64,
) -> Result<()> {
    let mut header = [0u8; USTAR_BLOCK];
    let name_bytes = path.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() > 99 {
        return Err(Error::InvalidArgument(
            "USTAR archive entry name must be 1..=99 bytes",
        ));
    }
    header[..name_bytes.len()].copy_from_slice(name_bytes);
    write_octal_field(&mut header[100..108], 0o644, 7);
    write_octal_field(&mut header[108..116], 0, 7);
    write_octal_field(&mut header[116..124], 0, 7);
    write_octal_field(&mut header[124..136], data.len() as u64, 11);
    write_octal_field(&mut header[136..148], mtime_secs, 11);
    header[148..156].fill(b' ');
    header[156] = b'0';
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");
    header[265..270].copy_from_slice(b"gamja");
    header[297..302].copy_from_slice(b"gamja");

    let checksum: u32 = header.iter().map(|&b| u32::from(b)).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    writer.write_all(&header)?;
    writer.write_all(data)?;
    let rem = data.len() % USTAR_BLOCK;
    if rem != 0 {
        let pad = [0u8; USTAR_BLOCK];
        writer.write_all(&pad[..USTAR_BLOCK - rem])?;
    }
    Ok(())
}

fn write_octal_field(dst: &mut [u8], value: u64, digits: usize) {
    let formatted = format!("{value:0width$o}", width = digits);
    let src = formatted.as_bytes();
    let take = src.len().min(digits);
    dst[..take].copy_from_slice(&src[src.len() - take..]);
    if dst.len() > digits {
        dst[digits] = 0;
    }
}

/// Redact PEM private keys, bearer tokens, API keys, URL userinfo, and secret KV pairs.
pub fn redact_secrets_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut in_pem_key = false;
    for line in input.split_inclusive('\n') {
        let trimmed = line.trim();
        if trimmed.starts_with("-----BEGIN ") && trimmed.contains("PRIVATE KEY") {
            in_pem_key = true;
            out.push_str("[REDACTED:PEM_PRIVATE_KEY]\n");
            continue;
        }
        if in_pem_key {
            if trimmed.starts_with("-----END ") {
                in_pem_key = false;
            }
            continue;
        }
        out.push_str(&redact_line(line));
    }
    out
}

fn redact_line(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    for key in [
        "token",
        "secret",
        "password",
        "api_key",
        "apikey",
        "access_key",
        "private_key",
        "authorization",
    ] {
        if let Some(sep_idx) = find_kv_separator(line, &lower, key) {
            let prefix = &line[..=sep_idx];
            let suffix = if line.ends_with('\n') { "\n" } else { "" };
            let trimmed_val = line[sep_idx + 1..].trim();
            if trimmed_val.starts_with('"') || trimmed_val.ends_with("\",") {
                let comma = if trimmed_val.ends_with(',') { "," } else { "" };
                return format!("{prefix} \"[REDACTED]\"{comma}{suffix}");
            }
            return format!("{prefix} [REDACTED]{suffix}");
        }
    }
    redact_url_userinfo(line)
}

fn find_kv_separator(line: &str, lower: &str, key: &str) -> Option<usize> {
    let pos = lower.find(key)?;
    let before_ok = pos == 0 || !lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
    if !before_ok {
        return None;
    }
    let after = &line[pos + key.len()..];
    let after_trimmed = after.trim_start_matches(['"', '\'', ' ']);
    if !after_trimmed.starts_with('=') && !after_trimmed.starts_with(':') {
        return None;
    }
    let rel_sep = after.find(['=', ':'])?;
    Some(pos + key.len() + rel_sep)
}

fn redact_url_userinfo(line: &str) -> String {
    let mut cur = line.to_owned();
    for scheme in ["https://", "http://"] {
        if let Some(s_idx) = cur.find(scheme) {
            let rest = &cur[s_idx + scheme.len()..];
            let authority_end = rest.find(['/', ' ', '"', '\'']).unwrap_or(rest.len());
            let authority = &rest[..authority_end];
            if let Some(at_idx) = authority.find('@') {
                let replaced = format!(
                    "{}{}[REDACTED]@{}",
                    &cur[..s_idx],
                    scheme,
                    &rest[at_idx + 1..]
                );
                cur = replaced;
            }
        }
    }
    cur
}

fn detect_total_ram_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    if let Ok(meminfo) = fs::read_to_string("/proc/meminfo") {
        for line in meminfo.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                let kb: u64 = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                if kb > 0 {
                    return kb.saturating_mul(1024);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    if let Ok(out) = Command::new("sysctl").args(["-n", "hw.memsize"]).output()
        && out.status.success()
        && let Ok(bytes) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
    {
        return bytes;
    }
    8 * 1024 * 1024 * 1024
}

fn detect_cgroup_ram_limit(total_ram: u64) -> Option<u64> {
    for path in [
        "/sys/fs/cgroup/memory.max",
        "/sys/fs/cgroup/memory/memory.limit_in_bytes",
    ] {
        if let Ok(raw) = fs::read_to_string(path) {
            let t = raw.trim();
            if t == "max" {
                continue;
            }
            if let Ok(v) = t.parse::<u64>()
                && v > 0
                && v < total_ram.saturating_mul(2)
            {
                return Some(v);
            }
        }
    }
    None
}

fn detect_nvme_disks() -> usize {
    #[cfg(target_os = "linux")]
    if let Ok(rd) = fs::read_dir("/sys/block") {
        let count = rd
            .flatten()
            .filter(|e| {
                let n = e.file_name();
                let s = n.to_string_lossy();
                s.starts_with("nvme") || e.path().join("device").exists()
            })
            .count();
        if count > 0 {
            return count;
        }
    }
    1
}

fn detect_nofile_limits() -> (Option<u64>, Option<u64>) {
    #[cfg(target_os = "linux")]
    if let Ok(raw) = fs::read_to_string("/proc/self/limits") {
        for line in raw.lines() {
            if line.starts_with("Max open files") {
                let nums: Vec<u64> = line
                    .split_whitespace()
                    .filter_map(|w| w.parse::<u64>().ok())
                    .collect();
                if nums.len() >= 2 {
                    return (Some(nums[0]), Some(nums[1]));
                }
            }
        }
    }
    if let Ok(out) = Command::new("sh").args(["-c", "ulimit -n"]).output()
        && out.status.success()
        && let Ok(soft) = String::from_utf8_lossy(&out.stdout).trim().parse::<u64>()
    {
        return (Some(soft), Some(soft));
    }
    (None, None)
}

fn detect_hostname() -> String {
    env::var("HOSTNAME")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".to_owned())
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
    fn redacts_secrets_and_builds_valid_ustar_zst_bundle() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let cfg = dir.path().join("agent.toml");
        fs::write(
            &cfg,
            "token = \"super-secret-abc\"\nurl = \"https://admin:hunter2@ctrl.local:7443\"\n-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBg==\n-----END PRIVATE KEY-----\n",
        )?;

        let out_bundle = dir.path().join("bundle.tar.zst");
        let summary = build_diag_bundle(
            &ConnectionFlags::default(),
            &out_bundle,
            Some(dir.path()),
            Some(&cfg),
            None,
        )?;
        assert!(summary.redacted);
        assert!(out_bundle.is_file());

        let compressed = File::open(&out_bundle)?;
        let mut dec = zstd::stream::read::Decoder::new(compressed)?;
        let mut tar_bytes = Vec::new();
        dec.read_to_end(&mut tar_bytes)?;
        assert!(tar_bytes.len().is_multiple_of(512));
        assert_eq!(&tar_bytes[257..263], b"ustar\0");

        let tar_text = String::from_utf8_lossy(&tar_bytes);
        assert!(!tar_text.contains("super-secret-abc"));
        assert!(!tar_text.contains("hunter2"));
        assert!(!tar_text.contains("MIIEvQIBADANBg=="));
        assert!(tar_text.contains("[REDACTED]"));
        Ok(())
    }
}
