//! Durable receiver idempotency identities. A result record retains metadata, not object body liveness.
use crate::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicationRequest {
    pub dataset_id: DatasetId,
    pub key: String,
    pub request_id: ChunkId,
    /// Caller-defined digest of immutable input identity, independent of the current target.
    pub signature: ChunkId,
    pub condition: ObjectCondition,
    pub application_metadata: Vec<u8>,
}
impl PublicationRequest {
    pub fn validate(&self) -> Result<()> {
        if self.key.is_empty() || self.key.len() > 4096 {
            return Err(Error::InvalidArgument("invalid publication key".into()));
        }
        validate_meta(&self.application_metadata)
    }
    pub fn fingerprint(&self) -> Result<ChunkId> {
        self.validate()?;
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/object-publication/request/v1\0");
        hash.update(&self.dataset_id.0.to_be_bytes());
        hash.update(
            &crate::binary::checked_u32_len(self.key.len(), "publication key")?.to_be_bytes(),
        );
        hash.update(self.key.as_bytes());
        hash.update(&self.request_id.0);
        hash.update(&self.signature.0);
        match self.condition {
            ObjectCondition::Any => {
                hash.update(&[0]);
            }
            ObjectCondition::Missing => {
                hash.update(&[1]);
            }
            ObjectCondition::Version(version) => {
                hash.update(&[2]);
                hash.update(&version.0);
            }
        }
        hash.update(
            &crate::binary::checked_u32_len(
                self.application_metadata.len(),
                "publication application metadata",
            )?
            .to_be_bytes(),
        );
        hash.update(&self.application_metadata);
        Ok(ChunkId(*hash.finalize().as_bytes()))
    }
}

/// Bounded versioned result encoding for receiver ledgers; it is not a root for body GC.
pub fn encode_publication_result(object: &ObjectInfo) -> Result<Vec<u8>> {
    validate_meta(&object.application_metadata)?;
    if object.key.is_empty() || object.key.len() > 4096 {
        return Err(Error::InvalidArgument(
            "invalid publication result key".into(),
        ));
    }
    if matches!(&object.reference, ObjectReference::Blob(_))
        && object.modified_unix_seconds.is_some()
    {
        return Err(Error::InvalidArgument(
            "blob publication result cannot carry a modification timestamp".into(),
        ));
    }
    let mut bytes = Vec::with_capacity(256 + object.key.len() + object.application_metadata.len());
    bytes.push(1);
    bytes.extend(object.dataset_id.0.to_be_bytes());
    bytes.extend(
        crate::binary::checked_u16_len(object.key.len(), "publication result key")?.to_be_bytes(),
    );
    bytes.extend(object.key.as_bytes());
    bytes.extend(object.generation.to_be_bytes());
    bytes.extend(object.size.to_be_bytes());
    bytes.extend(object.version.0);
    match object.content_hash {
        None => bytes.push(0),
        Some(hash) => {
            bytes.push(1);
            bytes.extend(hash.0);
        }
    }
    match &object.reference {
        ObjectReference::Blob(receipt) => {
            bytes.push(0);
            bytes.extend(receipt.dataset_id.0.to_be_bytes());
            bytes.extend(receipt.operation_id.0.to_be_bytes());
            bytes.extend(receipt.content_hash.0);
            bytes.extend(receipt.logical_bytes.to_be_bytes());
        }
        ObjectReference::File(file) => {
            bytes.push(1);
            bytes.extend(file.export_id);
            bytes.extend(file.inode.to_be_bytes());
            bytes.extend(file.generation.to_be_bytes());
            bytes.extend(file.change.to_be_bytes());
        }
    }
    match object.modified_unix_seconds {
        None => bytes.push(0),
        Some(seconds) => {
            bytes.push(1);
            bytes.extend(seconds.to_be_bytes());
        }
    }
    bytes.extend(
        crate::binary::checked_u32_len(
            object.application_metadata.len(),
            "publication result metadata",
        )?
        .to_be_bytes(),
    );
    bytes.extend(&object.application_metadata);
    Ok(bytes)
}
pub const MAX_RESULT_BYTES: usize = 256 + 4096 + MAX_META_BYTES;
pub fn decode_publication_result(bytes: &[u8]) -> Result<ObjectInfo> {
    fn corrupt() -> Error {
        Error::Corruption("invalid publication result".into())
    }
    if bytes.len() > MAX_RESULT_BYTES {
        return Err(corrupt());
    }
    let mut cursor = crate::binary::ByteCursor::new(bytes);
    if cursor.read_u8()? != 1 {
        return Err(corrupt());
    }
    let dataset_id = DatasetId(cursor.read_u64_be()?);
    let length = cursor.read_u16_be()? as usize;
    if length == 0 || length > 4096 {
        return Err(corrupt());
    }
    let key = cursor.read_str(length)?.to_owned();
    let generation = cursor.read_u64_be()?;
    let size = cursor.read_u64_be()?;
    let version = ObjectVersion(cursor.read_bytes()?);
    let content_hash = match cursor.read_u8()? {
        0 => None,
        1 => Some(ChunkId(cursor.read_bytes()?)),
        _ => return Err(corrupt()),
    };
    let reference = match cursor.read_u8()? {
        0 => ObjectReference::Blob(PreparedReceipt {
            dataset_id: DatasetId(cursor.read_u64_be()?),
            operation_id: OperationId(cursor.read_u128_be()?),
            content_hash: ChunkId(cursor.read_bytes()?),
            logical_bytes: cursor.read_u64_be()?,
        }),
        1 => ObjectReference::File(FileReference {
            export_id: cursor.read_bytes()?,
            inode: cursor.read_u64_be()?,
            generation: cursor.read_u64_be()?,
            change: cursor.read_u64_be()?,
        }),
        _ => return Err(corrupt()),
    };
    let modified = match cursor.read_u8()? {
        0 => None,
        1 if matches!(&reference, ObjectReference::File(_)) => Some(cursor.read_u64_be()?),
        _ => return Err(corrupt()),
    };
    let length = cursor.read_u32_be()? as usize;
    if length > MAX_META_BYTES {
        return Err(corrupt());
    }
    let metadata = cursor.read_slice(length)?.to_vec();
    cursor.finish()?;
    let object = match reference {
        ObjectReference::Blob(receipt) => ObjectInfo::from_blob(
            CommittedObject {
                dataset_id,
                key,
                generation,
                receipt,
            },
            metadata,
        )?,
        ObjectReference::File(file) => ObjectInfo::from_file(
            dataset_id,
            key,
            file,
            size,
            content_hash,
            metadata,
            modified,
        )?,
    };
    if object.version != version
        || object.size != size
        || object.content_hash != content_hash
        || object.generation != generation
    {
        return Err(corrupt());
    }
    Ok(object)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob_result() -> ObjectInfo {
        ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: DatasetId(7),
                key: "dir/key".into(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: DatasetId(7),
                    operation_id: OperationId(2),
                    content_hash: ChunkId::from_bytes(b"body"),
                    logical_bytes: 4,
                },
            },
            b"attrs".to_vec(),
        )
        .unwrap()
    }

    #[test]
    fn encode_rejects_blob_modification_timestamp() {
        let mut object = blob_result();
        object.modified_unix_seconds = Some(0);
        assert!(matches!(
            encode_publication_result(&object),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn decode_rejects_blob_modification_timestamp() {
        let object = blob_result();
        let mut encoded = encode_publication_result(&object).unwrap();
        assert_eq!(decode_publication_result(&encoded).unwrap(), object);

        // Insert a timestamp before the metadata length, preserving the rest of the record.
        let marker = encoded.len() - object.application_metadata.len() - size_of::<u32>() - 1;
        assert_eq!(encoded[marker], 0);
        encoded[marker] = 1;
        encoded.splice(marker + 1..marker + 1, 123_u64.to_be_bytes());
        assert!(matches!(
            decode_publication_result(&encoded),
            Err(Error::Corruption(_))
        ));
    }

    #[test]
    fn bounded_result_codec_and_request_identity() {
        let object = ObjectInfo::from_file(
            DatasetId(7),
            "dir/key".into(),
            FileReference {
                export_id: [2; 16],
                inode: 5,
                generation: 1,
                change: 3,
            },
            12,
            Some(ChunkId::from_bytes(b"body")),
            b"attrs".to_vec(),
            Some(123),
        )
        .unwrap();
        let encoded = encode_publication_result(&object).unwrap();
        assert_eq!(decode_publication_result(&encoded).unwrap(), object);
        for length in 0..encoded.len() {
            assert!(decode_publication_result(&encoded[..length]).is_err());
        }
        let mut corrupted = encoded.clone();
        corrupted[0] = 2;
        assert!(decode_publication_result(&corrupted).is_err());
        assert!(decode_publication_result(&vec![0; MAX_RESULT_BYTES + 1]).is_err());
        let original = PublicationRequest {
            dataset_id: DatasetId(7),
            key: "dir/key".into(),
            request_id: ChunkId([1; 32]),
            signature: ChunkId([2; 32]),
            condition: ObjectCondition::Missing,
            application_metadata: b"attrs".to_vec(),
        };
        for field in 0..6 {
            let mut changed = original.clone();
            match field {
                0 => changed.dataset_id = DatasetId(8),
                1 => changed.key.push('x'),
                2 => changed.request_id = ChunkId([3; 32]),
                3 => changed.signature = ChunkId([4; 32]),
                4 => changed.condition = ObjectCondition::Any,
                _ => changed.application_metadata.push(1),
            };
            assert_ne!(
                original.fingerprint().unwrap(),
                changed.fingerprint().unwrap()
            );
        }
    }
}
