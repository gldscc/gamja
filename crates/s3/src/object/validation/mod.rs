use crate::server::StagedBody;
use base64::Engine;
use s3s::{
    S3Result,
    dto::{ETag, ETagCondition},
};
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
        if matches!(
            name,
            "x-amz-checksum-algorithm" | "x-amz-sdk-checksum-algorithm"
        ) && !matches!(
            value.to_str().ok(),
            Some("CRC32" | "CRC32C" | "CRC64NVME" | "MD5" | "SHA256")
        ) {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if name == "x-amz-checksum-type" && value != "FULL_OBJECT" {
            return Err(s3s::s3_error!(NotImplemented));
        }
        if name.starts_with("x-amz-server-side-encryption")
            || name.starts_with("x-amz-object-lock")
            || name.starts_with("x-amz-grant-")
            || name == "x-amz-tagging"
            || name == "x-amz-website-redirect-location"
            || name == "x-amz-acl" && value != "private"
            || name == "x-amz-storage-class" && value != "STANDARD"
            || name.starts_with("x-amz-checksum-")
                && !matches!(
                    name,
                    "x-amz-checksum-crc32"
                        | "x-amz-checksum-crc32c"
                        | "x-amz-checksum-crc64nvme"
                        | "x-amz-checksum-md5"
                        | "x-amz-checksum-sha256"
                        | "x-amz-checksum-algorithm"
                        | "x-amz-checksum-type"
                        | "x-amz-checksum-mode"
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

pub(crate) fn full_checksums(input: &mut dyn std::io::Read) -> S3Result<BTreeMap<String, String>> {
    use s3s::crypto::Checksum as _;
    let mut hasher = s3s::checksum::ChecksumHasher {
        crc32: Some(s3s::crypto::Crc32::new()),
        crc32c: Some(s3s::crypto::Crc32c::new()),
        crc64nvme: Some(s3s::crypto::Crc64Nvme::new()),
        md5: Some(s3s::crypto::Md5::new()),
        sha256: Some(s3s::crypto::Sha256::new()),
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
                "x-amz-checksum-md5",
                base64::engine::general_purpose::STANDARD.encode(staged.md5),
            ),
            (
                "x-amz-checksum-sha256",
                base64::engine::general_purpose::STANDARD.encode(staged.sha256),
            ),
            (
                "x-amz-checksum-crc32",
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
            ("x-amz-checksum-crc32c", staged.crc32c.as_deref()),
            ("x-amz-checksum-crc64nvme", staged.crc64nvme.as_deref()),
        ] {
            if let Some(value) = headers.get(header)
                && expected.is_none_or(|expected| value.as_bytes() != expected.as_bytes())
            {
                return Err(s3s::s3_error!(BadDigest));
            }
        }
        if let Some(hash) = headers
            .get("x-amz-content-sha256")
            .and_then(|value| value.to_str().ok())
            && hash.len() == 64
            && !hash.eq_ignore_ascii_case(&hex::encode(staged.sha256))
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

pub(crate) fn condition_matches(condition: &ETagCondition, etag: &ETag) -> bool {
    match condition {
        ETagCondition::Any => true,
        ETagCondition::ETag(expected) => expected.strong_cmp(etag),
    }
}
