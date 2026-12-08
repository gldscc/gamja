use crate::server::StagedBody;
use base64::Engine;
use contracts::headers::amz;
use s3s::S3Result;
use std::collections::BTreeMap;
pub(crate) fn reject_unsupported_headers(headers: &http::HeaderMap) -> S3Result<()> {
    for (name, value) in headers {
        let name = name.as_str();
        if matches!(
            name,
            "cache-control" | "content-disposition" | "content-language" | "expires"
        ) || name.contains("expected-bucket-owner")
        {
            return Err(s3s::s3_error!(
                NotImplemented,
                "Requested object metadata feature is not supported"
            ));
        }
        if matches!(name, amz::CHECKSUM_ALGORITHM | amz::SDK_CHECKSUM_ALGORITHM)
            && !matches!(
                value.to_str().ok(),
                Some("CRC32" | "CRC32C" | "CRC64NVME" | "MD5" | "SHA256")
            )
        {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if name == amz::CHECKSUM_TYPE && value != "FULL_OBJECT" {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if (name.starts_with("x-amz-server-side-encryption")
            && !crate::kms::is_allowed_sse_header(name, value))
            || name.starts_with("x-amz-object-lock")
            || name.starts_with("x-amz-grant-")
            || name == "x-amz-tagging"
            || name == "x-amz-website-redirect-location"
            || name == "x-amz-acl" && value != "private"
            || name == "x-amz-storage-class" && value != "STANDARD"
            || name.starts_with("x-amz-checksum-")
                && !matches!(
                    name,
                    amz::CHECKSUM_CRC32
                        | amz::CHECKSUM_CRC32C
                        | amz::CHECKSUM_CRC64NVME
                        | amz::CHECKSUM_MD5
                        | amz::CHECKSUM_SHA256
                        | amz::CHECKSUM_ALGORITHM
                        | amz::CHECKSUM_TYPE
                        | amz::CHECKSUM_MODE
                )
        {
            return Err(s3s::s3_error!(
                NotImplemented,
                "Requested object feature is not supported"
            ));
        }
    }
    Ok(())
}

/// Algorithms enabled for selective full-object checksum computation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ChecksumSelection {
    pub(crate) crc32: bool,
    pub(crate) crc32c: bool,
    pub(crate) crc64nvme: bool,
    pub(crate) md5: bool,
    pub(crate) sha256: bool,
}

impl ChecksumSelection {
    /// Returns `true` when no checksum algorithm is requested.
    pub(crate) fn is_empty(self) -> bool {
        !(self.crc32 || self.crc32c || self.crc64nvme || self.md5 || self.sha256)
    }

    /// Enables the named S3 checksum algorithm (`CRC32`, `CRC32C`, `CRC64NVME`, `MD5`, `SHA256`).
    pub(crate) fn include_algorithm(&mut self, algorithm: &str) {
        if algorithm.eq_ignore_ascii_case("CRC32") {
            self.crc32 = true;
        } else if algorithm.eq_ignore_ascii_case("CRC32C") {
            self.crc32c = true;
        } else if algorithm.eq_ignore_ascii_case("CRC64NVME") {
            self.crc64nvme = true;
        } else if algorithm.eq_ignore_ascii_case("MD5") {
            self.md5 = true;
        } else if algorithm.eq_ignore_ascii_case("SHA256") {
            self.sha256 = true;
        }
    }
}

/// Streams `input` once and computes only the checksum algorithms enabled in `selection`.
///
/// Returns immediately without reading any bytes when `selection.is_empty()`.
pub(crate) fn full_checksums_for(
    input: &mut dyn std::io::Read,
    selection: ChecksumSelection,
) -> S3Result<BTreeMap<String, String>> {
    if selection.is_empty() {
        return Ok(BTreeMap::new());
    }
    use s3s::crypto::Checksum as _;
    let mut hasher = s3s::checksum::ChecksumHasher {
        crc32: selection.crc32.then(s3s::crypto::Crc32::new),
        crc32c: selection.crc32c.then(s3s::crypto::Crc32c::new),
        crc64nvme: selection.crc64nvme.then(s3s::crypto::Crc64Nvme::new),
        md5: selection.md5.then(s3s::crypto::Md5::new),
        sha256: selection.sha256.then(s3s::crypto::Sha256::new),
        ..Default::default()
    };
    let mut buffer = [0u8; 64 * 1024];
    loop {
        let size = input
            .read(&mut buffer)
            .map_err(|_| s3s::s3_error!(InvalidPart))?;
        if size == 0 {
            break;
        }
        hasher.update(&buffer[..size]);
    }
    let result = hasher.finalize();
    Ok([
        ("crc32", result.checksum_crc32),
        ("crc32c", result.checksum_crc32c),
        ("crc64nvme", result.checksum_crc64nvme),
        ("md5", result.checksum_md5),
        ("sha256", result.checksum_sha256),
    ]
    .into_iter()
    .filter_map(|(key, value)| value.map(|value| (key.to_owned(), value)))
    .collect())
}

pub(crate) fn validate_metadata(metadata: &BTreeMap<String, String>) -> S3Result<()> {
    contracts::object_meta::validate_user_metadata_keys(metadata)
        .map_err(|err| s3s::s3_error!(InvalidArgument, "{err}"))?;
    let size = metadata
        .iter()
        .try_fold(0usize, |size, (key, value)| {
            size.checked_add(key.len())?.checked_add(value.len())
        })
        .ok_or_else(|| s3s::s3_error!(MetadataTooLarge))?;
    if size > 2048 || metadata.len() > 64 {
        return Err(s3s::s3_error!(MetadataTooLarge));
    }
    Ok(())
}

pub(crate) fn validate_body(
    staged: &StagedBody,
    headers: &http::HeaderMap,
    trailers: Option<s3s::TrailingHeaders>,
) -> S3Result<()> {
    fn verify(staged: &StagedBody, headers: &http::HeaderMap) -> S3Result<()> {
        for (header, expected) in [
            (
                "content-md5",
                base64::engine::general_purpose::STANDARD.encode(staged.md5),
            ),
            (
                amz::CHECKSUM_MD5,
                base64::engine::general_purpose::STANDARD.encode(staged.md5),
            ),
            (
                amz::CHECKSUM_SHA256,
                base64::engine::general_purpose::STANDARD.encode(staged.sha256),
            ),
            (
                amz::CHECKSUM_CRC32,
                base64::engine::general_purpose::STANDARD.encode(staged.crc32.to_be_bytes()),
            ),
        ] {
            if let Some(value) = headers.get(header)
                && value.as_bytes() != expected.as_bytes()
            {
                return Err(s3s::s3_error!(BadDigest));
            }
        }
        for (header, expected) in [
            (amz::CHECKSUM_CRC32C, staged.crc32c.as_deref()),
            (amz::CHECKSUM_CRC64NVME, staged.crc64nvme.as_deref()),
        ] {
            if let Some(value) = headers.get(header)
                && expected.is_none_or(|expected| value.as_bytes() != expected.as_bytes())
            {
                return Err(s3s::s3_error!(BadDigest));
            }
        }
        if let Some(hash) = headers
            .get(amz::CONTENT_SHA256)
            .and_then(|value| value.to_str().ok())
            && hash.len() == 64
            && !hash.eq_ignore_ascii_case(&model::hex::encode(&staged.sha256))
        {
            return Err(s3s::s3_error!(BadDigest));
        }
        Ok(())
    }
    verify(staged, headers)?;
    if let Some(trailers) = trailers.and_then(|trailers| trailers.take()) {
        reject_unsupported_headers(&trailers)?;
        verify(staged, &trailers)?;
    }
    Ok(())
}

/// Reject `x-amz-copy-source` bucket/key components containing `\x1e` (branch envelope
/// separator), NUL, or ASCII control characters before routing or authorization.
pub(crate) fn validate_copy_source(bucket: &str, key: &str) -> S3Result<()> {
    let has_forbidden = |s: &str| {
        s.bytes()
            .any(|b| b == b'\x1e' || b == 0 || b.is_ascii_control())
    };
    if bucket.is_empty() || key.is_empty() || has_forbidden(bucket) || has_forbidden(key) {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "copy source must not contain control separator"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use md5::{Digest as _, Md5};
    use sha2::Sha256;

    struct CountingReader<'a> {
        data: &'a [u8],
        pos: usize,
        read_calls: usize,
        bytes_read: usize,
    }

    impl<'a> CountingReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self {
                data,
                pos: 0,
                read_calls: 0,
                bytes_read: 0,
            }
        }
    }

    impl std::io::Read for CountingReader<'_> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read_calls += 1;
            let remaining = &self.data[self.pos..];
            let count = remaining.len().min(buf.len());
            buf[..count].copy_from_slice(&remaining[..count]);
            self.pos += count;
            self.bytes_read += count;
            Ok(count)
        }
    }

    fn expected_digest(algorithm: &str, data: &[u8]) -> String {
        use s3s::crypto::Checksum as _;
        match algorithm {
            "crc32" => base64::engine::general_purpose::STANDARD
                .encode(crc32fast::hash(data).to_be_bytes()),
            "crc32c" => {
                let mut h = s3s::checksum::ChecksumHasher {
                    crc32c: Some(s3s::crypto::Crc32c::new()),
                    ..Default::default()
                };
                h.update(data);
                h.finalize().checksum_crc32c.unwrap()
            }
            "crc64nvme" => {
                let mut h = s3s::checksum::ChecksumHasher {
                    crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
                    ..Default::default()
                };
                h.update(data);
                h.finalize().checksum_crc64nvme.unwrap()
            }
            "md5" => base64::engine::general_purpose::STANDARD.encode(Md5::digest(data)),
            "sha256" => base64::engine::general_purpose::STANDARD.encode(Sha256::digest(data)),
            other => panic!("unexpected algorithm: {other}"),
        }
    }

    #[test]
    fn empty_selection_reads_zero_bytes_and_returns_empty_map() {
        let payload = b"must-not-be-read-when-selection-is-empty";
        let mut reader = CountingReader::new(payload);
        let selection = ChecksumSelection::default();
        assert!(selection.is_empty());

        let checksums = full_checksums_for(&mut reader, selection).unwrap();
        assert!(checksums.is_empty());
        assert_eq!(reader.read_calls, 0);
        assert_eq!(reader.bytes_read, 0);
    }

    #[test]
    fn single_algorithm_selection_returns_only_requested_key() {
        let payload = b"selective-checksum-payload-across-all-five-algorithms";
        for (name, key) in [
            ("CRC32", "crc32"),
            ("CRC32C", "crc32c"),
            ("CRC64NVME", "crc64nvme"),
            ("MD5", "md5"),
            ("SHA256", "sha256"),
        ] {
            let mut selection = ChecksumSelection::default();
            selection.include_algorithm(name);
            assert!(!selection.is_empty());

            let mut reader = CountingReader::new(payload);
            let checksums = full_checksums_for(&mut reader, selection).unwrap();
            assert_eq!(reader.bytes_read, payload.len());
            assert_eq!(checksums.len(), 1, "expected exactly 1 key for {name}");
            assert_eq!(
                checksums.get(key).map(String::as_str),
                Some(expected_digest(key, payload).as_str()),
                "digest mismatch for {name}"
            );
        }
    }

    #[test]
    fn multi_algorithm_selection_computes_only_requested_subset() {
        let payload = vec![0x5a; 100 * 1024];
        let mut selection = ChecksumSelection::default();
        selection.include_algorithm("crc32");
        selection.include_algorithm("SHA256");
        selection.include_algorithm("UNKNOWN");

        let mut reader = CountingReader::new(&payload);
        let checksums = full_checksums_for(&mut reader, selection).unwrap();
        assert_eq!(reader.bytes_read, payload.len());
        assert_eq!(
            checksums.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["crc32", "sha256"]
        );
        assert_eq!(
            checksums.get("crc32").map(String::as_str),
            Some(expected_digest("crc32", &payload).as_str())
        );
        assert_eq!(
            checksums.get("sha256").map(String::as_str),
            Some(expected_digest("sha256", &payload).as_str())
        );
    }
}
