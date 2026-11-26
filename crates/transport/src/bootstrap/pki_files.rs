use crate::{control::read_file, pki::cert_not_after_unix_secs};
use model::{Error, Result};
use rustls::pki_types::pem::PemObject;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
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
    fs::create_dir_all(pki_dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(pki_dir, fs::Permissions::from_mode(0o700));
    }
    write_atomic_file(&pki_dir.join("ca.crt"), ca_pem, 0o644)?;
    write_atomic_file(&pki_dir.join("tls.crt"), cert_pem, 0o644)?;
    write_atomic_file(&pki_dir.join("tls.key"), key_pem, 0o600)?;
    if let Ok(dir) = fs::File::open(pki_dir) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn write_atomic_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    let mut rand = [0u8; 8];
    let _ = getrandom::fill(&mut rand);
    let suffix = crate::pki::encode_hex(&rand);
    let tmp = path.with_extension(format!("tmp.{suffix}"));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(mode);
    }
    let mut file = opts.open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(mode))?;
    }
    fs::rename(&tmp, path)?;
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
    let cert = rustls::pki_types::CertificateDer::from_pem_slice(&cert_pem)
        .map_err(|_| Error::InvalidArgument("persisted tls.crt is invalid PEM"))?;
    let expires_at_secs = cert_not_after_unix_secs(cert.as_ref())?;
    Ok(Some(PkiMaterial {
        pki_dir: pki_dir.to_path_buf(),
        ca_pem,
        cert_pem,
        key_pem,
        expires_at_secs,
    }))
}
