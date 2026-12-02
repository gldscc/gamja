use crate::control::read_file;
use model::{
    Error, Result,
    fs::{ensure_private_dir_durable, write_file_atomic_durable},
};
use pki::{cert_not_after_unix_secs, parse_cert_chain};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Loaded or enrolled mTLS PKI material held in memory and persisted on disk.
#[derive(Clone)]
pub struct PkiMaterial {
    pub pki_dir: PathBuf,
    pub ca_pem: Vec<u8>,
    pub cert_pem: Vec<u8>,
    pub key_pem: Zeroizing<Vec<u8>>,
    pub expires_at_secs: u64,
}

impl std::fmt::Debug for PkiMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PkiMaterial")
            .field("pki_dir", &self.pki_dir)
            .field("expires_at_secs", &self.expires_at_secs)
            .finish_non_exhaustive()
    }
}

/// Atomically persist `ca.crt`, `tls.crt`, and `tls.key` (`0600` on Unix) into `pki_dir`.
pub fn write_pki_files_atomic(
    pki_dir: &Path,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<()> {
    ensure_private_dir_durable(pki_dir, "pki directory path is not a directory")?;
    write_file_atomic_durable(&pki_dir.join("ca.crt"), ca_pem, Some(0o644))?;
    write_file_atomic_durable(&pki_dir.join("tls.crt"), cert_pem, Some(0o644))?;
    write_file_atomic_durable(&pki_dir.join("tls.key"), key_pem, Some(0o600))?;
    Ok(())
}

pub(super) fn load_existing_pki(pki_dir: &Path) -> Result<Option<PkiMaterial>> {
    let ca_path = pki_dir.join("ca.crt");
    let cert_path = pki_dir.join("tls.crt");
    let key_path = pki_dir.join("tls.key");
    if !ca_path.is_file() || !cert_path.is_file() || !key_path.is_file() {
        return Ok(None);
    }
    let ca_pem = read_file(&ca_path, 128 * 1024)?.to_vec();
    let cert_pem = read_file(&cert_path, 128 * 1024)?.to_vec();
    let key_pem = read_file(&key_path, 128 * 1024)?;
    let certs = parse_cert_chain(&cert_pem)
        .map_err(|e| Error::invalid_input("persisted tls.crt is invalid PEM", e))?;
    let expires_at_secs = cert_not_after_unix_secs(certs[0].as_ref())?;
    Ok(Some(PkiMaterial {
        pki_dir: pki_dir.to_path_buf(),
        ca_pem,
        cert_pem,
        key_pem,
        expires_at_secs,
    }))
}
