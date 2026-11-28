//! Shared `GAMJA_S3_META\0` object application-metadata wire codec.

use model::{Error, ObjectInfo, Result, validate_application_metadata};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt::Write as _,
    time::{SystemTime, UNIX_EPOCH},
};

/// Wire prefix identifying JSON-encoded S3/WebDAV object application metadata.
pub const S3_METADATA_MAGIC: &[u8] = b"GAMJA_S3_META\0";

/// Supported version tag inside [`ObjectMeta`].
pub const S3_METADATA_VERSION: u8 = 1;

/// Canonical object metadata payload stored in `application_metadata` after [`S3_METADATA_MAGIC`].
///
/// Fields are declared in lexicographical order and maps use [`BTreeMap`] so canonical JSON
/// serialization preserves stable key ordering and fingerprints across process restarts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    #[serde(default)]
    pub checksums: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_encoding: Option<String>,
    pub content_type: String,
    pub etag: String,
    pub metadata: BTreeMap<String, String>,
    pub modified: u64,
    pub version: u8,
}

/// Optional branch & point-in-time selector for object metadata and S3/WebDAV requests.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectBranchTarget {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub as_of_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta: Option<ObjectMeta>,
}

/// Encode `metadata` into its canonical `GAMJA_S3_META\0` wire representation.
pub fn encode(metadata: &ObjectMeta) -> Result<Vec<u8>> {
    if metadata.version != S3_METADATA_VERSION {
        return Err(Error::InvalidArgument(
            "unsupported object metadata version",
        ));
    }
    let mut bytes = S3_METADATA_MAGIC.to_vec();
    // Serialize through Value so key order stays canonical across process restarts.
    let value = serde_json::to_value(metadata).map_err(|error| Error::Backend(Box::new(error)))?;
    serde_json::to_writer(&mut bytes, &value).map_err(|error| Error::Backend(Box::new(error)))?;
    validate_application_metadata(&bytes)?;
    Ok(bytes)
}

/// Decode a `GAMJA_S3_META\0` payload, returning `Ok(None)` when `bytes` lacks the magic prefix.
pub fn decode(bytes: &[u8]) -> Result<Option<ObjectMeta>> {
    validate_application_metadata(bytes)?;
    let Some(payload) = bytes.strip_prefix(S3_METADATA_MAGIC) else {
        return Ok(None);
    };
    let meta: ObjectMeta =
        serde_json::from_slice(payload).map_err(|error| Error::Backend(Box::new(error)))?;
    if meta.version != S3_METADATA_VERSION {
        return Err(Error::InvalidArgument(
            "unsupported object metadata version",
        ));
    }
    Ok(Some(meta))
}

/// Decode [`ObjectInfo::application_metadata`] or synthesize default metadata for untagged objects.
pub fn decode_object(object: &ObjectInfo) -> Result<ObjectMeta> {
    if let Some(mut meta) = decode(&object.application_metadata)? {
        if let Some(modified) = object.modified_unix_seconds {
            meta.modified = modified;
        }
        return Ok(meta);
    }
    Ok(ObjectMeta {
        checksums: BTreeMap::new(),
        content_encoding: None,
        content_type: "application/octet-stream".to_owned(),
        etag: format!("v1-{}", object.version),
        metadata: BTreeMap::new(),
        modified: object.modified_unix_seconds.unwrap_or(0),
        version: S3_METADATA_VERSION,
    })
}

/// Encode canonical `GAMJA_S3_META\0` upload metadata with an opaque generated ETag.
pub fn encode_upload_metadata(content_type: &str) -> Result<Vec<u8>> {
    if content_type.is_empty()
        || content_type.len() > 1024
        || !content_type.is_ascii()
        || !content_type.contains('/')
        || content_type.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid content type"));
    }
    let mut tag = [0u8; 16];
    getrandom::fill(&mut tag).map_err(|error| Error::Backend(Box::new(error)))?;
    let mut hex = String::with_capacity(32);
    for byte in tag {
        let _ = write!(hex, "{byte:02x}");
    }
    let modified = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let meta = ObjectMeta {
        checksums: BTreeMap::new(),
        content_encoding: None,
        content_type: content_type.to_owned(),
        etag: format!("v1-web-{hex}"),
        metadata: BTreeMap::new(),
        modified,
        version: S3_METADATA_VERSION,
    };
    encode(&meta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::{DatasetId, FileReference, MAX_APPLICATION_METADATA_BYTES};

    #[test]
    fn s3_metadata_encode_decode_roundtrip_preserves_canonical_json() {
        let meta = ObjectMeta {
            checksums: BTreeMap::from([
                ("sha256".to_owned(), "deadbeef".to_owned()),
                ("crc32".to_owned(), "cafebabe".to_owned()),
            ]),
            content_encoding: Some("gzip".to_owned()),
            content_type: "text/plain".to_owned(),
            etag: "etag-123".to_owned(),
            metadata: BTreeMap::from([
                ("z-key".to_owned(), "z-val".to_owned()),
                ("a-key".to_owned(), "a-val".to_owned()),
            ]),
            modified: 1_700_000_000,
            version: S3_METADATA_VERSION,
        };

        let encoded = encode(&meta).unwrap();
        let payload = encoded.strip_prefix(S3_METADATA_MAGIC).unwrap();
        assert_eq!(
            std::str::from_utf8(payload).unwrap(),
            r#"{"checksums":{"crc32":"cafebabe","sha256":"deadbeef"},"content_encoding":"gzip","content_type":"text/plain","etag":"etag-123","metadata":{"a-key":"a-val","z-key":"z-val"},"modified":1700000000,"version":1}"#
        );

        let decoded = decode(&encoded).unwrap().expect("expected object metadata");
        assert_eq!(decoded, meta);

        let mut object = ObjectInfo::from_file(
            DatasetId(1),
            "sample.txt".to_owned(),
            FileReference {
                export_id: [7; 16],
                inode: 42,
                generation: 1,
                change: 9,
            },
            128,
            None,
            encoded.clone(),
            Some(1_700_000_999),
        )
        .unwrap();
        let from_object = decode_object(&object).unwrap();
        assert_eq!(from_object.modified, 1_700_000_999);
        assert_eq!(from_object.etag, "etag-123");
        assert_eq!(from_object.content_encoding.as_deref(), Some("gzip"));

        object.modified_unix_seconds = None;
        assert_eq!(decode_object(&object).unwrap(), meta);
    }

    #[test]
    fn webdav_upload_metadata_roundtrips_through_s3_decoder() {
        let encoded = encode_upload_metadata("application/pdf").unwrap();
        let payload = encoded
            .strip_prefix(S3_METADATA_MAGIC)
            .expect("upload metadata must carry GAMJA_S3_META magic");
        let payload_str = std::str::from_utf8(payload).unwrap();
        assert!(!payload_str.contains("content_encoding"));

        let decoded = decode(&encoded).unwrap().expect("expected object metadata");
        assert_eq!(decoded.version, S3_METADATA_VERSION);
        assert_eq!(decoded.content_type, "application/pdf");
        assert_eq!(decoded.content_encoding, None);
        assert!(decoded.metadata.is_empty());
        assert!(decoded.checksums.is_empty());
        assert!(decoded.etag.starts_with("v1-web-"));
        assert_eq!(decoded.etag.len(), "v1-web-".len() + 32);
        assert_eq!(encode(&decoded).unwrap(), encoded);

        let object = ObjectInfo::from_file(
            DatasetId(2),
            "doc.pdf".to_owned(),
            FileReference {
                export_id: [3; 16],
                inode: 11,
                generation: 2,
                change: 4,
            },
            256,
            None,
            encoded,
            Some(1_750_000_000),
        )
        .unwrap();
        let object_meta = decode_object(&object).unwrap();
        assert_eq!(object_meta.content_type, "application/pdf");
        assert_eq!(object_meta.etag, decoded.etag);
        assert_eq!(object_meta.modified, 1_750_000_000);
    }

    #[test]
    fn decode_handles_untagged_and_invalid_metadata() {
        assert_eq!(decode(b"raw-non-s3-meta").unwrap(), None);

        let untagged = ObjectInfo::from_file(
            DatasetId(3),
            "plain.bin".to_owned(),
            FileReference {
                export_id: [9; 16],
                inode: 5,
                generation: 1,
                change: 1,
            },
            64,
            None,
            b"legacy".to_vec(),
            Some(1234),
        )
        .unwrap();
        let fallback = decode_object(&untagged).unwrap();
        assert_eq!(fallback.version, S3_METADATA_VERSION);
        assert_eq!(fallback.etag, format!("v1-{}", untagged.version));
        assert_eq!(fallback.content_type, "application/octet-stream");
        assert_eq!(fallback.modified, 1234);

        for invalid_ct in ["", "plain", "text/plain\n", "text/\x7fplain"] {
            assert!(
                encode_upload_metadata(invalid_ct).is_err(),
                "{invalid_ct:?}"
            );
        }

        let mut bad_version = ObjectMeta {
            checksums: BTreeMap::new(),
            content_encoding: None,
            content_type: "application/octet-stream".to_owned(),
            etag: "e".to_owned(),
            metadata: BTreeMap::new(),
            modified: 0,
            version: S3_METADATA_VERSION + 1,
        };
        assert!(encode(&bad_version).is_err());

        bad_version.version = S3_METADATA_VERSION;
        let mut oversized = S3_METADATA_MAGIC.to_vec();
        oversized.extend(std::iter::repeat_n(b'a', MAX_APPLICATION_METADATA_BYTES));
        assert!(decode(&oversized).is_err());

        bad_version.etag = "x".repeat(MAX_APPLICATION_METADATA_BYTES);
        assert!(encode(&bad_version).is_err());
    }
}
