//! Direct-mode static mTLS certificate tree validation, ownership tracking, and crash-safe
//! single-CA reconciliation.

use super::{
    pki_check::{PkiVerification, verify_pki_identity},
    spec::ServiceSpec,
    state::{ENV_FILE_MODE, EnvFile, SECRETS_DIR_NAME, ensure_private_dir},
};
use contracts::{
    controller::PeerRole,
    validation::{MAX_CONFIG_BYTES, MAX_PEM_BYTES},
};
use model::{Error, Result, crypto::ct_eq_32};
use pki::{
    CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, cert_pem_sha256_pin, generate_keypair_and_pop,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    net::{IpAddr, Ipv4Addr},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(crate) const DIRECT_TLS_DIR_NAME: &str = "direct-tls";
pub(crate) const DIRECT_CA_SEED_FILE_NAME: &str = "direct-ca-seed.json";
/// Mode `0444` so non-root containers (`10001:10001`) can read bind-mounted direct-tls certs.
const DIRECT_TLS_FILE_MODE: u32 = 0o444;

/// Output of direct-mode TLS reconciliation, including the exact set of relative file paths
/// inside `<state-dir>` that bootstrap generated (so `--purge` never deletes user-managed files).
#[derive(Debug)]
pub(crate) struct ReconciledDirectTls {
    pub tls_dir: PathBuf,
    pub owned_files: BTreeSet<String>,
}

/// Persisted CA signing material for `--profile direct` stored outside `secrets/direct-tls/`
/// (`0600`) so newly enabled `--with` services can be issued under the exact same CA without
/// exposing the CA key to bind-mounted workload containers.
#[derive(Serialize, Deserialize)]
struct DirectCaSeed {
    cluster_id: String,
    cert_pem: String,
    key_pkcs8_hex: String,
    next_serial: u64,
}

impl DirectCaSeed {
    fn load(path: &Path) -> Result<Option<Self>> {
        let raw = match model::fs::read_text(path, MAX_CONFIG_BYTES) {
            Ok(raw) => Zeroizing::new(raw),
            Err(Error::Io(err)) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let parsed: Self = serde_json::from_str(&raw)
            .map_err(|e| Error::invalid_input("invalid direct-ca-seed.json", e))?;
        Ok(Some(parsed))
    }

    fn save(&self, path: &Path) -> Result<()> {
        let encoded = Zeroizing::new(serde_json::to_string_pretty(self).map_err(Error::backend)?);
        model::fs::atomic_write(path, encoded.as_bytes(), Some(ENV_FILE_MODE))
    }

    fn authority(&self) -> Result<CaAuthority> {
        let key_der = Zeroizing::new(
            model::hex::decode_vec(&self.key_pkcs8_hex)
                .map_err(|_| Error::InvalidArgument("corrupt direct CA key hex".into()))?,
        );
        // Verify the persisted CA private key cryptographically matches `cert_pem` before
        // signing any leaf certificate.
        pki::tls::verify_cert_matches_pkcs8_key(self.cert_pem.as_bytes(), &key_der).map_err(
            |_| {
                Error::Conflict(
                    "direct-ca-seed.json CA private key does not match its certificate; refusing to issue invalid leaves"
                        .into(),
                )
            },
        )?;
        CaAuthority::from_parts(self.cluster_id.clone(), &self.cert_pem, &key_der)
    }
}

pub(crate) fn reconcile_direct_tls_material(
    state_dir: &Path,
    compose_dir: &Path,
    env_file: &EnvFile,
    workloads: &[ServiceSpec],
    effective_node_ids: &BTreeMap<String, String>,
) -> Result<ReconciledDirectTls> {
    reconcile_direct_tls_with_hook(
        state_dir,
        compose_dir,
        env_file,
        workloads,
        effective_node_ids,
        &mut |_| Ok(()),
    )
}

pub(crate) fn reconcile_direct_tls_with_hook(
    state_dir: &Path,
    compose_dir: &Path,
    env_file: &EnvFile,
    workloads: &[ServiceSpec],
    effective_node_ids: &BTreeMap<String, String>,
    after_service_leaf: &mut dyn FnMut(&str) -> Result<()>,
) -> Result<ReconciledDirectTls> {
    let secrets_dir = state_dir.join(SECRETS_DIR_NAME);
    let managed_root = secrets_dir.join(DIRECT_TLS_DIR_NAME);
    let agent_node_id = effective_node_ids
        .get("gamja-agent")
        .map(String::as_str)
        .unwrap_or("gamja-agent-1");

    // If the user configured a custom external `GAMJA_DIRECT_TLS_DIR`, validate its complete
    // certificate tree read-only under a single CA without mutating or claiming ownership of any
    // user-managed files.
    if let Some(configured) = env_file
        .get("GAMJA_DIRECT_TLS_DIR")
        .filter(|v| !v.is_empty() && v != "./secrets/direct-tls")
    {
        let configured_path = {
            let p = PathBuf::from(&configured);
            if p.is_absolute() {
                p
            } else {
                compose_dir.join(p)
            }
        };
        let norm_configured = configured_path
            .canonicalize()
            .unwrap_or_else(|_| configured_path.clone());
        let norm_managed = managed_root
            .canonicalize()
            .unwrap_or_else(|_| managed_root.clone());
        if norm_configured != norm_managed {
            validate_external_direct_tls_tree(
                &configured_path,
                workloads,
                agent_node_id,
                effective_node_ids,
            )?;
            return Ok(ReconciledDirectTls {
                tls_dir: configured_path,
                owned_files: BTreeSet::new(),
            });
        }
    }

    let mut owned_files = BTreeSet::new();
    let ca_seed_path = secrets_dir.join(DIRECT_CA_SEED_FILE_NAME);
    let managed_exists = fs::symlink_metadata(&managed_root).is_ok();
    let seed_exists = fs::symlink_metadata(&ca_seed_path).is_ok();

    if !managed_exists && !seed_exists {
        reject_symlink_path(&secrets_dir, "secrets directory")?;
        ensure_private_dir(state_dir)?;
        ensure_private_dir(&secrets_dir)?;
        fs::create_dir_all(&managed_root)?;
        let now = model::time::now_secs();
        let (ca_mat, ca_auth) = CaAuthority::generate("gamja-direct-local", now)?;

        let non_root_workloads: Vec<&ServiceSpec> = workloads
            .iter()
            .filter(|svc| !svc.direct_uses_root_tls)
            .collect();
        let start_serial: u64 = 2;
        let total_leaves = 1u64 + non_root_workloads.len() as u64;
        let seed = DirectCaSeed {
            cluster_id: ca_mat.cluster_id,
            cert_pem: ca_mat.cert_pem.clone(),
            key_pkcs8_hex: model::hex::encode(&ca_mat.key_pkcs8_der),
            next_serial: start_serial + total_leaves,
        };
        // Persist serial reservation BEFORE publishing any leaf certificate so a crash mid-issue
        // can never reuse an already-published serial number.
        seed.save(&ca_seed_path)?;
        owned_files.insert(format!("{SECRETS_DIR_NAME}/{DIRECT_CA_SEED_FILE_NAME}"));

        // Root directory holds the gamja-agent leaf (shared by gamja-gw-nfs in compose.direct.yaml).
        write_direct_agent_root_leaf(
            &managed_root,
            &ca_auth,
            &seed.cert_pem,
            start_serial,
            agent_node_id,
            now,
        )?;
        record_leaf_owned_files(&mut owned_files, None);

        for (idx, svc) in non_root_workloads.iter().enumerate() {
            let serial = start_serial + 1 + idx as u64;
            let node_id = effective_node_ids
                .get(svc.service)
                .map(String::as_str)
                .unwrap_or(svc.node_id);
            write_direct_service_leaf(
                &managed_root,
                &ca_auth,
                &seed.cert_pem,
                serial,
                svc,
                node_id,
                now,
            )?;
            record_leaf_owned_files(&mut owned_files, Some(svc.service));
            after_service_leaf(svc.service)?;
        }

        return Ok(ReconciledDirectTls {
            tls_dir: managed_root,
            owned_files,
        });
    }

    // Existing direct-tls tree: validate root identity and every existing service directory
    // before mutating anything. Only genuinely absent service directories (newly added `--with`
    // services) are minted under the persisted CA.
    let root_ca_pin = validate_direct_leaf_dir(
        &managed_root,
        "direct-tls root (gamja-agent)",
        None,
        PeerRole::Agent,
        agent_node_id,
    )?;

    let mut missing_services: Vec<(&ServiceSpec, &str)> = Vec::new();
    for svc in workloads {
        if svc.direct_uses_root_tls {
            continue;
        }
        let node_id = effective_node_ids
            .get(svc.service)
            .map(String::as_str)
            .unwrap_or(svc.node_id);
        let svc_dir = managed_root.join(svc.service);
        if svc_dir.exists() {
            validate_direct_leaf_dir(&svc_dir, svc.service, Some(&root_ca_pin), svc.role, node_id)?;
        } else {
            missing_services.push((svc, node_id));
        }
    }

    if !missing_services.is_empty() {
        reject_symlink_path(&secrets_dir, "secrets directory")?;
        reject_symlink_path(&managed_root, "direct-tls directory")?;
        let mut seed = DirectCaSeed::load(&ca_seed_path)?.ok_or_else(|| {
            Error::InvalidArgument(
                format!(
                    "direct-mode TLS directory `{}` is missing certificates for [{}] and has no `{}` CA seed to sign them under the existing CA; run `gamja down --volumes --purge` to reinitialize",
                    managed_root.display(),
                    missing_services
                        .iter()
                        .map(|(s, _)| s.service)
                        .collect::<Vec<_>>()
                        .join(", "),
                    DIRECT_CA_SEED_FILE_NAME,
                )
                .into(),
            )
        })?;
        let seed_pin = cert_pem_sha256_pin(seed.cert_pem.as_bytes()).map_err(|_| {
            Error::InvalidArgument("direct-ca-seed.json contains invalid CA certificate PEM".into())
        })?;
        if !ct_eq_32(&seed_pin, &root_ca_pin) {
            return Err(Error::Conflict(
                "direct-ca-seed.json CA does not match secrets/direct-tls/ca.crt; refusing to issue mismatched certificates"
                    .into(),
            ));
        }
        let ca_auth = seed.authority()?;
        let start_serial = seed.next_serial;
        let count = missing_services.len() as u64;
        seed.next_serial = start_serial.checked_add(count).ok_or_else(|| {
            Error::ResourceExhausted("direct CA certificate serial space exhausted".into())
        })?;
        // Persist the incremented `next_serial` BEFORE writing any leaf triplet so an interruption
        // after leaf 1 is published can never cause a subsequent run to reuse leaf 1's serial.
        seed.save(&ca_seed_path)?;

        let now = model::time::now_secs();
        for (idx, (svc, node_id)) in missing_services.into_iter().enumerate() {
            let serial = start_serial + idx as u64;
            write_direct_service_leaf(
                &managed_root,
                &ca_auth,
                &seed.cert_pem,
                serial,
                svc,
                node_id,
                now,
            )?;
            record_leaf_owned_files(&mut owned_files, Some(svc.service));
            after_service_leaf(svc.service)?;
        }
    }

    Ok(ReconciledDirectTls {
        tls_dir: managed_root,
        owned_files,
    })
}

fn reject_symlink_path(path: &Path, label: &str) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(Error::Conflict(
            format!(
                "refusing to write bootstrap TLS material through symlinked {label} `{}`",
                path.display()
            )
            .into(),
        ));
    }
    Ok(())
}

fn record_leaf_owned_files(owned: &mut BTreeSet<String>, service: Option<&str>) {
    for file in ["ca.crt", "tls.crt", "tls.key"] {
        let rel = match service {
            Some(svc) => format!("{SECRETS_DIR_NAME}/{DIRECT_TLS_DIR_NAME}/{svc}/{file}"),
            None => format!("{SECRETS_DIR_NAME}/{DIRECT_TLS_DIR_NAME}/{file}"),
        };
        owned.insert(rel);
    }
}

fn validate_external_direct_tls_tree(
    tls_root: &Path,
    workloads: &[ServiceSpec],
    agent_node_id: &str,
    effective_node_ids: &BTreeMap<String, String>,
) -> Result<()> {
    let root_ca_pin = validate_direct_leaf_dir(
        tls_root,
        "direct-tls root (gamja-agent)",
        None,
        PeerRole::Agent,
        agent_node_id,
    )?;
    for svc in workloads {
        if svc.direct_uses_root_tls {
            continue;
        }
        let node_id = effective_node_ids
            .get(svc.service)
            .map(String::as_str)
            .unwrap_or(svc.node_id);
        validate_direct_leaf_dir(
            &tls_root.join(svc.service),
            svc.service,
            Some(&root_ca_pin),
            svc.role,
            node_id,
        )?;
    }
    Ok(())
}

fn validate_direct_leaf_dir(
    dir: &Path,
    label: &str,
    expected_ca_pin: Option<&[u8; 32]>,
    expected_role: PeerRole,
    expected_node_id: &str,
) -> Result<[u8; 32]> {
    let ca_path = dir.join("ca.crt");
    let cert_path = dir.join("tls.crt");
    let key_path = dir.join("tls.key");
    for path in [&ca_path, &cert_path, &key_path] {
        if !path.is_file() {
            return Err(Error::InvalidArgument(
                format!(
                    "incomplete direct-mode TLS tree for `{label}`: missing `{}`",
                    path.display()
                )
                .into(),
            ));
        }
    }
    let ca_pem = model::fs::read_bounded(&ca_path, MAX_PEM_BYTES)?;
    let cert_pem = model::fs::read_bounded(&cert_path, MAX_PEM_BYTES)?;
    let key_pem = Zeroizing::new(model::fs::read_bounded(&key_path, MAX_PEM_BYTES)?);
    let ca_pin = cert_pem_sha256_pin(&ca_pem).map_err(|_| {
        Error::InvalidArgument(
            format!(
                "invalid CA certificate PEM for direct-mode `{label}` at `{}`",
                ca_path.display()
            )
            .into(),
        )
    })?;
    let target_pin = expected_ca_pin.unwrap_or(&ca_pin);
    match verify_pki_identity(
        &ca_pem,
        &cert_pem,
        &key_pem,
        target_pin,
        expected_role,
        expected_node_id,
    ) {
        PkiVerification::Valid => Ok(ca_pin),
        PkiVerification::Unusable(reason) | PkiVerification::Mismatched(reason) => {
            Err(Error::InvalidArgument(
                format!(
                    "invalid direct-mode TLS material for `{label}` in `{}`: {reason}",
                    dir.display()
                )
                .into(),
            ))
        }
    }
}

fn write_direct_agent_root_leaf(
    tls_root: &Path,
    ca_auth: &CaAuthority,
    ca_pem: &str,
    serial: u64,
    agent_node_id: &str,
    now: u64,
) -> Result<()> {
    let agent_ips = vec![
        IpAddr::V4(Ipv4Addr::new(172, 30, 95, 10)),
        IpAddr::V4(Ipv4Addr::LOCALHOST),
    ];
    let mut agent_dns = vec!["gamja-agent".to_owned(), "localhost".to_owned()];
    if !agent_dns.iter().any(|d| d == agent_node_id) {
        agent_dns.push(agent_node_id.to_owned());
    }
    if !agent_dns.iter().any(|d| d == "gamja-agent-1") {
        agent_dns.push("gamja-agent-1".to_owned());
    }
    write_direct_leaf(
        tls_root,
        ca_auth,
        ca_pem,
        &DirectLeafParams {
            serial,
            role: PeerRole::Agent,
            node_id: agent_node_id,
            dns_names: &agent_dns,
            ip_addrs: &agent_ips,
            now,
        },
    )
}

fn write_direct_service_leaf(
    tls_root: &Path,
    ca_auth: &CaAuthority,
    ca_pem: &str,
    serial: u64,
    svc: &ServiceSpec,
    node_id: &str,
    now: u64,
) -> Result<()> {
    let svc_dir = tls_root.join(svc.service);
    fs::create_dir_all(&svc_dir)?;
    let dns = vec![svc.service.to_owned(), "localhost".to_owned()];
    write_direct_leaf(
        &svc_dir,
        ca_auth,
        ca_pem,
        &DirectLeafParams {
            serial,
            role: svc.role,
            node_id,
            dns_names: &dns,
            ip_addrs: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            now,
        },
    )
}

struct DirectLeafParams<'a> {
    serial: u64,
    role: PeerRole,
    node_id: &'a str,
    dns_names: &'a [String],
    ip_addrs: &'a [IpAddr],
    now: u64,
}

fn write_direct_leaf(
    dir: &Path,
    ca: &CaAuthority,
    ca_pem: &str,
    params: &DirectLeafParams<'_>,
) -> Result<()> {
    let kp = generate_keypair_and_pop(|pk| pk.to_vec())?;
    let leaf = ca.sign_leaf(&LeafCertSpec {
        serial: params.serial,
        role: params.role,
        node_id: params.node_id,
        dns_names: params.dns_names,
        ip_addrs: params.ip_addrs,
        pubkey_sec1: &kp.pubkey_sec1,
        ttl_secs: LEAF_CERT_TTL_SECS,
        now_unix_secs: params.now,
    })?;
    model::fs::atomic_write(
        &dir.join("ca.crt"),
        ca_pem.as_bytes(),
        Some(DIRECT_TLS_FILE_MODE),
    )?;
    model::fs::atomic_write(
        &dir.join("tls.crt"),
        leaf.cert_pem.as_bytes(),
        Some(DIRECT_TLS_FILE_MODE),
    )?;
    model::fs::atomic_write(
        &dir.join("tls.key"),
        kp.key_pem.as_bytes(),
        Some(DIRECT_TLS_FILE_MODE),
    )?;
    Ok(())
}
