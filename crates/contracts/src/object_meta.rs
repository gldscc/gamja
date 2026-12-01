//! Shared `GAMJA_S3_META\0` object application-metadata wire codec.

use model::{Error, ObjectInfo, Result, validate_application_metadata};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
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
    let hex = model::hex::encode(&tag);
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

    fn mk_obj(id: u64, key: &str, meta: Vec<u8>, mtime: Option<u64>) -> ObjectInfo {
        ObjectInfo::from_file(
            DatasetId(id),
            key.to_owned(),
            FileReference {
                export_id: [id as u8; 16],
                inode: id,
                generation: 1,
                change: 1,
            },
            128,
            None,
            meta,
            mtime,
        )
        .unwrap()
    }

    #[test]
    fn s3_and_webdav_metadata_roundtrip_and_invalid_bounds() {
        let meta = ObjectMeta {
            checksums: BTreeMap::from([
                ("sha256".into(), "deadbeef".into()),
                ("crc32".into(), "cafebabe".into()),
            ]),
            content_encoding: Some("gzip".into()),
            content_type: "text/plain".into(),
            etag: "etag-123".into(),
            metadata: BTreeMap::from([
                ("z-key".into(), "z-val".into()),
                ("a-key".into(), "a-val".into()),
            ]),
            modified: 1_700_000_000,
            version: S3_METADATA_VERSION,
        };
        let enc = encode(&meta).unwrap();
        assert_eq!(
            std::str::from_utf8(enc.strip_prefix(S3_METADATA_MAGIC).unwrap()).unwrap(),
            r#"{"checksums":{"crc32":"cafebabe","sha256":"deadbeef"},"content_encoding":"gzip","content_type":"text/plain","etag":"etag-123","metadata":{"a-key":"a-val","z-key":"z-val"},"modified":1700000000,"version":1}"#
        );
        assert_eq!(decode(&enc).unwrap().unwrap(), meta);

        let mut obj = mk_obj(1, "sample.txt", enc, Some(1_700_000_999));
        let from_obj = decode_object(&obj).unwrap();
        assert_eq!(
            (
                from_obj.modified,
                from_obj.etag.as_str(),
                from_obj.content_encoding.as_deref()
            ),
            (1_700_000_999, "etag-123", Some("gzip"))
        );
        obj.modified_unix_seconds = None;
        assert_eq!(decode_object(&obj).unwrap(), meta);

        let up = encode_upload_metadata("application/pdf").unwrap();
        assert!(
            !std::str::from_utf8(up.strip_prefix(S3_METADATA_MAGIC).unwrap())
                .unwrap()
                .contains("content_encoding")
        );
        let dec = decode(&up).unwrap().unwrap();
        assert!(
            dec.content_type == "application/pdf"
                && dec.etag.starts_with("v1-web-")
                && dec.etag.len() == 39
                && encode(&dec).unwrap() == up
        );
        assert_eq!(
            decode_object(&mk_obj(2, "doc.pdf", up, Some(1_750_000_000)))
                .unwrap()
                .etag,
            dec.etag
        );

        assert_eq!(decode(b"raw-non-s3-meta").unwrap(), None);
        let untagged = mk_obj(3, "plain.bin", b"legacy".to_vec(), Some(1234));
        let fb = decode_object(&untagged).unwrap();
        assert_eq!(
            (fb.version, fb.etag, fb.content_type.as_str(), fb.modified),
            (
                S3_METADATA_VERSION,
                format!("v1-{}", untagged.version),
                "application/octet-stream",
                1234
            )
        );

        for bad_ct in ["", "plain", "text/plain\n", "text/\x7fplain"] {
            assert!(encode_upload_metadata(bad_ct).is_err());
        }
        let mut bad = ObjectMeta {
            checksums: BTreeMap::new(),
            content_encoding: None,
            content_type: "application/octet-stream".into(),
            etag: "e".into(),
            metadata: BTreeMap::new(),
            modified: 0,
            version: S3_METADATA_VERSION + 1,
        };
        assert!(encode(&bad).is_err());
        bad.version = S3_METADATA_VERSION;
        bad.etag = "x".repeat(MAX_APPLICATION_METADATA_BYTES);
        assert!(encode(&bad).is_err());
        let mut over = S3_METADATA_MAGIC.to_vec();
        over.extend(std::iter::repeat_n(b'a', MAX_APPLICATION_METADATA_BYTES));
        assert!(decode(&over).is_err());
    }
}
