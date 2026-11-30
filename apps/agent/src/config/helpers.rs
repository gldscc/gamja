use contracts::replication::ReplicaId;
use model::{ChunkId, Error, Result};
use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

pub(super) const MAX_CONFIG_BYTES: usize = 256 * 1024;
const MAX_TOKEN_BYTES: usize = 1026;
const MAX_PEM_BYTES: usize = 128 * 1024;
pub(super) const MIN_CATCHUP_BYTES: u64 = 64 * 1024;
pub(super) const MAX_CATCHUP_BYTES: u64 = 16 * 1024 * 1024 * 1024;
pub(super) const MIN_RPC_TIMEOUT_MS: u64 = 100;
pub(super) const MAX_RPC_TIMEOUT_MS: u64 = 120_000;
pub(super) const DEFAULT_RPC_TIMEOUT_MS: u64 = 5_000;
pub(super) const DEFAULT_PEER_CAPACITY_BYTES: u64 = 100 * 1024 * 1024 * 1024;
const MAX_BACKING_DEVICES: usize = 64;

pub(super) const fn default_true() -> bool {
    true
}

pub fn parse_hex16(raw: &str) -> Result<[u8; 16]> {
    let out = model::hex::decode_array_exact::<16>(
        raw,
        "16-byte identity must be 32 hexadecimal characters",
    )?;
    if out == [0u8; 16] {
        return Err(Error::InvalidArgument("16-byte identity must be nonzero"));
    }
    Ok(out)
}

pub use model::hex::encode as encode_hex;

pub fn derive_replica_id(pool_id: [u8; 16], node_id: &str) -> ReplicaId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"gamja/agent/replica-id/v1");
    hasher.update(&pool_id);
    hasher.update(node_id.as_bytes());
    let mut out = [0u8; 16];
    out.copy_from_slice(&hasher.finalize().as_bytes()[..16]);
    if out == [0u8; 16] {
        out[15] = 1;
    }
    ReplicaId(out)
}

pub(super) fn synthetic_peer_pool_id(replica: ReplicaId) -> String {
    let mut input = [0u8; 39];
    input[..23].copy_from_slice(b"gamja/repl/peer-pool/v1");
    input[23..].copy_from_slice(&replica.0);
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&ChunkId::from_bytes(&input).0[..16]);
    if bytes == [0u8; 16] {
        bytes[15] = 1;
    }
    encode_hex(&bytes)
}

pub(super) fn read_token_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.len() > MAX_TOKEN_BYTES {
        return Err(Error::InvalidArgument("RPC token file exceeds bound"));
    }
    let text = std::str::from_utf8(&raw)
        .map_err(|_| Error::InvalidArgument("RPC token file must be UTF-8"))?;
    let trimmed = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    Ok(Zeroizing::new(trimmed.to_owned()))
}

pub(super) fn read_pem_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(Vec::new());
    File::open(path)?
        .take((MAX_PEM_BYTES + 1) as u64)
        .read_to_end(&mut raw)?;
    if raw.is_empty() || raw.len() > MAX_PEM_BYTES {
        return Err(Error::InvalidArgument("invalid TLS PEM credential size"));
    }
    Ok(raw)
}

pub(super) fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

pub(super) fn normalize_path(path: &Path) -> PathBuf {
    path.canonicalize().unwrap_or_else(|_| path.to_path_buf())
}

pub(super) fn paths_overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

pub(super) fn valid_path(path: &Path) -> bool {
    !path.as_os_str().is_empty() && path.as_os_str().len() <= 4096
}

pub(super) fn valid_domain_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

pub(super) fn validate_backing_devices(devices: &[String]) -> Result<()> {
    if devices.len() > MAX_BACKING_DEVICES {
        return Err(Error::InvalidArgument(
            "replication backing_devices exceeds bound",
        ));
    }
    let mut seen = BTreeSet::new();
    for dev in devices {
        if !valid_domain_id(dev) || !seen.insert(dev.as_str()) {
            return Err(Error::InvalidArgument(
                "invalid or duplicate backing device identifier",
            ));
        }
    }
    Ok(())
}

pub(super) fn non_empty(get: &impl Fn(&str) -> Option<String>, key: &str) -> Option<String> {
    get(key)
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

pub(super) fn parse_bool(raw: &str) -> Result<bool> {
    match raw.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(Error::InvalidArgument("invalid boolean env value")),
    }
}

#[cfg(test)]
mod tests {
    use super::parse_hex16;
    use model::Error;

    #[test]
    fn parse_hex16_validates_length_hex_and_nonzero() {
        assert_eq!(
            parse_hex16("00112233445566778899aabbccddeeff").unwrap(),
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert_eq!(
            parse_hex16("00112233445566778899AABBCCDDEEFF").unwrap(),
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert!(matches!(
            parse_hex16("00000000000000000000000000000000"),
            Err(Error::InvalidArgument("16-byte identity must be nonzero"))
        ));
        assert!(matches!(
            parse_hex16("0011"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_hex16("00112233445566778899aabbccddeefg"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            parse_hex16(" 0112233445566778899aabbccddeeff"),
            Err(Error::InvalidArgument(_))
        ));
    }
}
