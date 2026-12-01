#![forbid(unsafe_code)]
//! File-extension, ransom-note, magic-header, and entropy-ratio signature checks.

pub(super) const PPM_SCALE: u128 = 1_000_000;

/// Maximum payload prefix length examined by [`estimate_compressed_bytes`].
pub const SHIELD_COMPRESS_SAMPLE_BYTES: usize = 4096;

/// Known pre-compressed or inherently high-entropy file extensions excluded from false-positive bursts.
pub const PRECOMPRESSED_EXTENSIONS: &[&str] = &[
    "jpg",
    "jpeg",
    "png",
    "webp",
    "gif",
    "mp4",
    "mov",
    "mkv",
    "mp3",
    "aac",
    "flac",
    "gz",
    "zst",
    "zip",
    "7z",
    "xz",
    "br",
    "lz4",
    "parquet",
    "safetensors",
    "orc",
    "wasm",
];

const RANSOMWARE_EXTENSIONS: &[&str] =
    &["locked", "encrypted", "crypt", "crypted", "enc", "ransom"];

const RANSOM_NOTE_MARKERS: &[&str] = &[
    "README_DECRYPT",
    "HOW_TO_RESTORE",
    "DECRYPT_INSTRUCTIONS",
    "RECOVER_FILES",
    "RESTORE_FILES",
    "YOUR_FILES_ARE_ENCRYPTED",
];

/// Return `true` when `key` carries a known ransomware double-extension suffix
/// (`.locked`, `.encrypted`, `.crypt`, `.crypted`, `.enc`, `.ransom`, ASCII case-insensitive).
pub fn is_ransomware_extension(key: &str) -> bool {
    let file_name = key.rsplit(['/', '\\']).next().unwrap_or(key);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    !ext.is_empty()
        && ext.len() <= 16
        && RANSOMWARE_EXTENSIONS
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
}

/// Return `true` when `key`'s filename matches a known ransomware note signature
/// (zero-alloc ASCII case-insensitive).
pub fn is_ransom_note_key(key: &str) -> bool {
    let file_name = key.rsplit(['/', '\\']).next().unwrap_or(key);
    RANSOM_NOTE_MARKERS
        .iter()
        .any(|marker| contains_ascii_ignore_case(file_name, marker))
}

fn contains_ascii_ignore_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    if n.is_empty() {
        return true;
    }
    h.windows(n.len()).any(|w| w.eq_ignore_ascii_case(n))
}

/// Return `true` when `key`'s final extension or `magic` header identifies a known pre-compressed
/// or inherently high-entropy media/archive/columnar/model format.
pub fn is_precompressed_format(key: &str, magic: &[u8]) -> bool {
    if has_precompressed_magic(magic) {
        return true;
    }
    let file_name = key.rsplit(['/', '\\']).next().unwrap_or(key);
    let Some((_, ext)) = file_name.rsplit_once('.') else {
        return false;
    };
    if ext.is_empty() || ext.len() > 16 {
        return false;
    }
    PRECOMPRESSED_EXTENSIONS
        .iter()
        .any(|known| ext.eq_ignore_ascii_case(known))
}

fn has_precompressed_magic(magic: &[u8]) -> bool {
    magic.starts_with(b"\x89PNG")
        || magic.starts_with(b"\xff\xd8\xff")
        || magic.starts_with(b"\x1f\x8b")
        || magic.starts_with(b"\x28\xb5\x2f\xfd")
        || magic.starts_with(b"PK\x03\x04")
        || magic.starts_with(b"PAR1")
        || magic.starts_with(b"ftyp")
        || magic.get(4..8) == Some(b"ftyp".as_slice())
        || magic.starts_with(b"7z\xbc\xaf")
        || magic.starts_with(b"GIF87a")
        || magic.starts_with(b"GIF89a")
        || magic.starts_with(b"\0asm")
        || magic.starts_with(b"\xfd7zXZ")
        || magic.starts_with(b"\x04\x22\x4d\x18")
        || magic.starts_with(b"fLaC")
        || magic.starts_with(b"ORC")
        || (magic.starts_with(b"RIFF") && magic.get(8..12) == Some(b"WEBP".as_slice()))
}

pub(super) fn ratio_to_ppm(ratio: f64) -> u64 {
    let scaled = (ratio * PPM_SCALE as f64).round();
    if !scaled.is_finite() || scaled <= 0.0 {
        0
    } else if scaled >= PPM_SCALE as f64 {
        PPM_SCALE as u64
    } else {
        scaled as u64
    }
}

/// Estimate compressed output size from a bounded payload prefix using zero heap allocations.
///
/// Uses a fast 4-byte repeat filter followed by Shannon byte entropy over at most
/// [`SHIELD_COMPRESS_SAMPLE_BYTES`] bytes to distinguish incompressible/encrypted payloads
/// from normal compressible data without invoking a compressor.
pub fn estimate_compressed_bytes(raw_bytes: u64, sample: &[u8]) -> u64 {
    if raw_bytes == 0 {
        return 0;
    }
    let len = sample.len().min(SHIELD_COMPRESS_SAMPLE_BYTES);
    if len < 32 {
        return raw_bytes / 2;
    }
    let slice = &sample[..len];
    let mut words = [0u64; 256];
    let mut repeats = 0u32;
    for word in slice.as_chunks::<4>().0 {
        let val = u32::from_le_bytes(*word);
        let slot = ((val.wrapping_mul(0x9e37_79b9)) >> 24) as usize;
        let entry = u64::from(val) + 1;
        if words[slot] == entry {
            repeats += 1;
            if repeats >= 2 {
                return (raw_bytes.saturating_mul(65)) / 100;
            }
        } else {
            words[slot] = entry;
        }
    }

    let mut counts = [0u16; 256];
    for &b in slice {
        counts[usize::from(b)] = counts[usize::from(b)].saturating_add(1);
    }
    let n = len as f64;
    let mut entropy = 0.0f64;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / n;
            entropy -= p * p.log2();
        }
    }
    let max_bits = (len.min(256) as f64).log2();
    let threshold = (0.90 * max_bits).min(7.2);
    if entropy >= threshold {
        raw_bytes
    } else {
        (raw_bytes.saturating_mul(65)) / 100
    }
}
