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
            return Err(Error::InvalidArgument("invalid publication key"));
        }
        validate_application_metadata(&self.application_metadata)
    }
    pub fn fingerprint(&self) -> Result<ChunkId> {
        self.validate()?;
        let mut hash = blake3::Hasher::new();
        hash.update(b"gamja/object-publication/request/v1\0");
        hash.update(&self.dataset_id.0.to_be_bytes());
        hash.update(&(self.key.len() as u32).to_be_bytes());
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
        hash.update(&(self.application_metadata.len() as u32).to_be_bytes());
        hash.update(&self.application_metadata);
        Ok(ChunkId(*hash.finalize().as_bytes()))
    }
}

/// Bounded versioned result encoding for receiver ledgers; it is not a root for body GC.
pub fn encode_publication_result(object: &ObjectInfo) -> Result<Vec<u8>> {
    validate_application_metadata(&object.application_metadata)?;
    if object.key.is_empty() || object.key.len() > 4096 {
        return Err(Error::InvalidArgument("invalid publication result key"));
    }
    let mut bytes = Vec::with_capacity(256 + object.key.len() + object.application_metadata.len());
    bytes.push(1);
    bytes.extend(object.dataset_id.0.to_be_bytes());
    bytes.extend((object.key.len() as u16).to_be_bytes());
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
    bytes.extend((object.application_metadata.len() as u32).to_be_bytes());
    bytes.extend(&object.application_metadata);
    Ok(bytes)
}
pub const MAX_PUBLICATION_RESULT_BYTES: usize = 256 + 4096 + MAX_APPLICATION_METADATA_BYTES;
pub fn decode_publication_result(mut bytes: &[u8]) -> Result<ObjectInfo> {
    fn corrupt() -> Error {
        Error::Corruption("invalid publication result".into())
    }
    fn take<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N]> {
        if bytes.len() < N {
            return Err(corrupt());
        }
        let (head, rest) = bytes.split_at(N);
        *bytes = rest;
        Ok(head.try_into().unwrap())
    }
    if bytes.len() > MAX_PUBLICATION_RESULT_BYTES || take::<1>(&mut bytes)? != [1] {
        return Err(corrupt());
    }
    let dataset_id = DatasetId(u64::from_be_bytes(take(&mut bytes)?));
    let length = u16::from_be_bytes(take(&mut bytes)?) as usize;
    if length == 0 || length > 4096 || bytes.len() < length {
        return Err(corrupt());
    }
    let key = std::str::from_utf8(&bytes[..length])
        .map_err(|_| corrupt())?
        .to_owned();
    bytes = &bytes[length..];
    let generation = u64::from_be_bytes(take(&mut bytes)?);
    let size = u64::from_be_bytes(take(&mut bytes)?);
    let version = ObjectVersion(take(&mut bytes)?);
    let content_hash = match take::<1>(&mut bytes)?[0] {
        0 => None,
        1 => Some(ChunkId(take(&mut bytes)?)),
        _ => return Err(corrupt()),
    };
    let reference = match take::<1>(&mut bytes)?[0] {
        0 => ObjectReference::Blob(PreparedReceipt {
            dataset_id: DatasetId(u64::from_be_bytes(take(&mut bytes)?)),
            operation_id: OperationId(u128::from_be_bytes(take(&mut bytes)?)),
            content_hash: ChunkId(take(&mut bytes)?),
            logical_bytes: u64::from_be_bytes(take(&mut bytes)?),
        }),
        1 => ObjectReference::File(FileReference {
            export_id: take(&mut bytes)?,
            inode: u64::from_be_bytes(take(&mut bytes)?),
            generation: u64::from_be_bytes(take(&mut bytes)?),
            change: u64::from_be_bytes(take(&mut bytes)?),
        }),
        _ => return Err(corrupt()),
    };
    let modified = match take::<1>(&mut bytes)?[0] {
        0 => None,
        1 => Some(u64::from_be_bytes(take(&mut bytes)?)),
        _ => return Err(corrupt()),
    };
    let length = u32::from_be_bytes(take(&mut bytes)?) as usize;
    if length > MAX_APPLICATION_METADATA_BYTES || bytes.len() != length {
        return Err(corrupt());
    }
    let mut object = match reference {
        ObjectReference::Blob(receipt) => ObjectInfo::from_blob(
            CommittedObject {
                dataset_id,
                key,
                generation,
                receipt,
            },
            bytes.to_vec(),
        )?,
        ObjectReference::File(file) => ObjectInfo::from_file(
            dataset_id,
            key,
            file,
            size,
            content_hash,
            bytes.to_vec(),
            modified,
        )?,
    };
    object.modified_unix_seconds = modified;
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
        assert!(decode_publication_result(&vec![0; MAX_PUBLICATION_RESULT_BYTES + 1]).is_err());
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
