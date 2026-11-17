//! Gateway-facing objects. Opaque versions are identity tokens, not content checksums.

use std::fmt;

use crate::{ChunkId, CommittedObject, DatasetId, Error, PreparedReceipt, Result};

pub const MAX_APPLICATION_METADATA_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ObjectVersion(pub [u8; 32]);

impl fmt::Display for ObjectVersion {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectCondition {
    Any,
    Missing,
    Version(ObjectVersion),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileReference {
    pub export_id: [u8; 16],
    pub inode: u64,
    pub generation: u64,
    pub change: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectReference {
    Blob(PreparedReceipt),
    File(FileReference),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectInfo {
    pub dataset_id: DatasetId,
    pub key: String,
    /// Native revision counter. CAS must use `version`, since inode replacement can reset this.
    pub generation: u64,
    pub size: u64,
    pub version: ObjectVersion,
    pub content_hash: Option<ChunkId>,
    pub reference: ObjectReference,
    /// Bounded application attributes atomically associated with this exact object version.
    pub application_metadata: Vec<u8>,
    pub modified_unix_seconds: Option<u64>,
}

impl ObjectInfo {
    pub fn from_blob(object: CommittedObject, application_metadata: Vec<u8>) -> Result<Self> {
        validate_metadata(&application_metadata)?;
        if object.dataset_id != object.receipt.dataset_id
            || object.key.is_empty()
            || object.key.len() > 4096
            || object.generation == 0
        {
            return Err(Error::Corruption(
                "invalid committed object identity".to_owned(),
            ));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/object-version/blob/v1\0");
        hash.update(&object.dataset_id.0.to_be_bytes());
        hash.update(&object.receipt.operation_id.0.to_be_bytes());
        hash.update(&object.generation.to_be_bytes());
        hash.update(&object.receipt.content_hash.0);
        hash.update(&object.receipt.logical_bytes.to_be_bytes());
        Ok(Self {
            dataset_id: object.dataset_id,
            key: object.key,
            generation: object.generation,
            size: object.receipt.logical_bytes,
            version: ObjectVersion(*hash.finalize().as_bytes()),
            content_hash: Some(object.receipt.content_hash),
            reference: ObjectReference::Blob(object.receipt),
            application_metadata,
            modified_unix_seconds: None,
        })
    }

    pub fn from_file(
        dataset_id: DatasetId,
        key: String,
        reference: FileReference,
        size: u64,
        content_hash: Option<ChunkId>,
        application_metadata: Vec<u8>,
        modified_unix_seconds: Option<u64>,
    ) -> Result<Self> {
        validate_metadata(&application_metadata)?;
        if key.is_empty() || key.len() > 4096 {
            return Err(Error::InvalidArgument(
                "object key must contain 1..=4096 UTF-8 bytes",
            ));
        }
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/object-version/file/v1\0");
        hash.update(&dataset_id.0.to_be_bytes());
        hash.update(&reference.export_id);
        hash.update(&reference.inode.to_be_bytes());
        hash.update(&reference.generation.to_be_bytes());
        hash.update(&reference.change.to_be_bytes());
        hash.update(&size.to_be_bytes());
        Ok(Self {
            dataset_id,
            key,
            generation: reference.change,
            size,
            version: ObjectVersion(*hash.finalize().as_bytes()),
            content_hash,
            reference: ObjectReference::File(reference),
            application_metadata,
            modified_unix_seconds,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectPage {
    pub objects: Vec<ObjectInfo>,
    pub next_cursor: Option<String>,
}

pub fn validate_application_metadata(bytes: &[u8]) -> Result<()> {
    validate_metadata(bytes)
}

fn validate_metadata(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_APPLICATION_METADATA_BYTES {
        return Err(Error::InvalidArgument(
            "object application metadata exceeds 16 KiB",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn file_versions_include_inode_identity_without_claiming_content_hash() {
        let first = ObjectInfo::from_file(
            DatasetId(1),
            "key".to_owned(),
            FileReference {
                export_id: [1; 16],
                inode: 2,
                generation: 1,
                change: 3,
            },
            10,
            None,
            vec![],
            None,
        )
        .unwrap();
        let second = ObjectInfo::from_file(
            DatasetId(1),
            "key".to_owned(),
            FileReference {
                export_id: [1; 16],
                inode: 3,
                generation: 1,
                change: 3,
            },
            10,
            None,
            vec![],
            None,
        )
        .unwrap();
        assert_ne!(first.version, second.version);
        assert_eq!(first.content_hash, None);
        assert!(
            ObjectInfo::from_file(
                DatasetId(1),
                "key".to_owned(),
                FileReference {
                    export_id: [1; 16],
                    inode: 2,
                    generation: 1,
                    change: 3
                },
                10,
                None,
                vec![0; MAX_APPLICATION_METADATA_BYTES + 1],
                None
            )
            .is_err()
        );
    }
}
