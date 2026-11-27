use super::{build_doctor_report, build_preflight_report, collect_host_info, unix_now_ms};
use crate::{context::ContextsFile, remote::ConnectionFlags};
use contracts::ops::RollupWindow;
use model::{Error, Result};
use pool::{TELEMETRY_RING_CAPACITY_BYTES, TelemetryRingBuffer};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

const MAX_READ_CONFIG_BYTES: usize = 256 * 1024;
const USTAR_BLOCK: usize = 512;

#[derive(Serialize)]
pub(super) struct DiagBundleReport {
    pub bundle_path: PathBuf,
    pub compressed_bytes: u64,
    pub entries: Vec<String>,
    pub redacted: bool,
}

pub(super) fn build_diag_bundle(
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
