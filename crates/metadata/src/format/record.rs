use super::*;
#[derive(Debug)]
pub(crate) struct OperationRecord {
    pub(crate) request: UploadRequest,
    pub(crate) outcome: Outcome,
    pub(crate) application_metadata: Vec<u8>,
}

#[derive(Debug)]
pub(crate) enum Outcome {
    Pending,
    Committed {
        generation: u64,
        receipt: PreparedReceipt,
    },
    Aborted,
}

impl OperationRecord {
    const HEADER_BYTES: usize = 1 + 1 + 8 + 16 + 8 + 2 + 4;
    const COMMITTED_BYTES: usize = 8 + 32 + 8;

    pub(crate) fn committed_len(key_bytes: usize, metadata_bytes: usize) -> usize {
        Self::HEADER_BYTES + Self::COMMITTED_BYTES + key_bytes + metadata_bytes
    }
    pub(crate) fn pending(request: UploadRequest) -> Self {
        Self {
            request,
            outcome: Outcome::Pending,
            application_metadata: Vec::new(),
        }
    }

    pub(crate) fn check_request(&self, request: &UploadRequest) -> Result<()> {
        if &self.request != request {
            return Err(Error::conflict(
                "operation ID was used with a different request",
            ));
        }
        Ok(())
    }

    pub(crate) fn committed_object(&self) -> Result<CommittedObject> {
        let Outcome::Committed {
            generation,
            receipt,
        } = &self.outcome
        else {
            return Err(Error::corruption(
                "namespace refers to an uncommitted operation",
            ));
        };
        Ok(CommittedObject {
            dataset_id: self.request.dataset_id,
            key: self.request.key.clone(),
            generation: *generation,
            receipt: receipt.clone(),
        })
    }

    pub(crate) fn decision(&self) -> Result<OperationDecision> {
        Ok(match &self.outcome {
            Outcome::Pending => OperationDecision::Pending(self.request.clone()),
            Outcome::Committed { .. } => OperationDecision::Committed(self.committed_object()?),
            Outcome::Aborted => OperationDecision::Aborted(self.request.clone()),
        })
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        self.request.validate()?;
        let key_len = model::binary::checked_u16_len(self.request.key.len(), "metadata key")?;
        let meta_len = model::binary::checked_u32_len(
            self.application_metadata.len(),
            "metadata application_metadata",
        )?;
        let key_bytes = self.request.key.len();
        let metadata_bytes = self.application_metadata.len();
        let length = if matches!(self.outcome, Outcome::Committed { .. }) {
            Self::committed_len(key_bytes, metadata_bytes)
        } else {
            Self::HEADER_BYTES + key_bytes + metadata_bytes
        };
        let mut bytes = Vec::with_capacity(length);
        bytes.push(RECORD_VERSION);
        bytes.push(match self.outcome {
            Outcome::Pending => 0,
            Outcome::Committed { .. } => 1,
            Outcome::Aborted => 2,
        });
        bytes.extend_from_slice(&self.request.dataset_id.0.to_be_bytes());
        bytes.extend_from_slice(&self.request.operation_id.0.to_be_bytes());
        bytes.extend_from_slice(&self.request.expected_generation.to_be_bytes());
        bytes.extend_from_slice(&key_len.to_be_bytes());
        bytes.extend_from_slice(self.request.key.as_bytes());
        if let Outcome::Committed {
            generation,
            receipt,
        } = &self.outcome
        {
            bytes.extend_from_slice(&generation.to_be_bytes());
            bytes.extend_from_slice(&receipt.content_hash.0);
            bytes.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
        }
        bytes.extend_from_slice(&meta_len.to_be_bytes());
        bytes.extend_from_slice(&self.application_metadata);
        Ok(bytes)
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Error::corruption("metadata record exceeds size limit"));
        }
        let mut decoder = Decoder(bytes);
        let version = decoder.take::<1>()?[0];
        if version != RECORD_VERSION {
            return Err(Error::corruption("unsupported metadata record version"));
        }
        let state = decoder.take::<1>()?[0];
        let dataset_id = DatasetId(u64::from_be_bytes(decoder.take()?));
        let operation_id = OperationId(u128::from_be_bytes(decoder.take()?));
        let expected_generation = u64::from_be_bytes(decoder.take()?);
        let key_len = u16::from_be_bytes(decoder.take()?) as usize;
        if !is_valid_object_key_len(key_len) {
            return Err(Error::corruption("invalid metadata key length"));
        }
        let key = std::str::from_utf8(decoder.bytes(key_len)?)
            .map_err(|_| Error::corruption("invalid UTF-8 metadata key"))?
            .to_owned();
        let request = UploadRequest {
            dataset_id,
            operation_id,
            key,
            expected_generation,
        };
        let outcome = match state {
            0 => Outcome::Pending,
            1 => {
                let generation = u64::from_be_bytes(decoder.take()?);
                if expected_generation.checked_add(1) != Some(generation) {
                    return Err(Error::corruption("invalid committed generation"));
                }
                let content_hash = ChunkId(decoder.take()?);
                let logical_bytes = u64::from_be_bytes(decoder.take()?);
                Outcome::Committed {
                    generation,
                    receipt: PreparedReceipt {
                        dataset_id,
                        operation_id,
                        content_hash,
                        logical_bytes,
                    },
                }
            }
            2 => Outcome::Aborted,
            _ => return Err(Error::corruption("unknown metadata decision state")),
        };
        let application_metadata = {
            let len = u32::from_be_bytes(decoder.take()?) as usize;
            if len > MAX_META_BYTES {
                return Err(Error::corruption("oversized application metadata"));
            }
            decoder.bytes(len)?.to_vec()
        };
        if !decoder.0.is_empty() {
            return Err(Error::corruption("trailing metadata record bytes"));
        }
        Ok(Self {
            request,
            outcome,
            application_metadata,
        })
    }
}

#[cfg(test)]
mod object_key_boundaries {
    use super::*;
    use contracts::validation;

    fn request(key: String) -> UploadRequest {
        UploadRequest {
            dataset_id: DatasetId(1),
            operation_id: OperationId(2),
            key,
            expected_generation: 0,
        }
    }

    #[test]
    fn maximum_utf8_key_round_trips_at_the_record_size_limit() {
        let request = request("é".repeat(MAX_OBJECT_KEY_BYTES / "é".len()));
        assert_eq!(request.key.len(), MAX_OBJECT_KEY_BYTES);
        validation::validate_object_key(&request.key).unwrap();
        let record = OperationRecord {
            request,
            outcome: Outcome::Committed {
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: DatasetId(1),
                    operation_id: OperationId(2),
                    content_hash: ChunkId([3; 32]),
                    logical_bytes: 4,
                },
            },
            application_metadata: vec![0; MAX_META_BYTES],
        };
        let encoded = record.encode().unwrap();
        assert_eq!(encoded.len(), MAX_RECORD_BYTES);
        let decoded = OperationRecord::decode(&encoded).unwrap();
        assert_eq!(decoded.request, record.request);
        assert_eq!(decoded.encode().unwrap(), encoded);
        ObjectInfo::from_blob(
            decoded.committed_object().unwrap(),
            decoded.application_metadata,
        )
        .unwrap();
    }

    #[test]
    fn empty_and_over_limit_keys_are_rejected_at_both_codec_boundaries() {
        let oversized = format!("{}x", "é".repeat(MAX_OBJECT_KEY_BYTES / "é".len()));
        assert_eq!(oversized.len(), MAX_OBJECT_KEY_BYTES + 1);
        for key in [String::new(), oversized] {
            assert!(matches!(
                validation::validate_object_key(&key),
                Err(Error::InvalidArgument(_))
            ));
            let record = OperationRecord::pending(request(key));
            assert!(matches!(record.encode(), Err(Error::InvalidArgument(_))));
            assert!(matches!(
                object_key(record.request.dataset_id, &record.request.key),
                Err(Error::InvalidArgument(_))
            ));

            // Build a pending record independently of the encoder so malformed key lengths reach
            // the decoder's field-level guard without tripping the overall record size bound.
            let mut bytes = vec![RECORD_VERSION, 0];
            bytes.extend_from_slice(&record.request.dataset_id.0.to_be_bytes());
            bytes.extend_from_slice(&record.request.operation_id.0.to_be_bytes());
            bytes.extend_from_slice(&record.request.expected_generation.to_be_bytes());
            let key_len = u16::try_from(record.request.key.len()).unwrap();
            bytes.extend_from_slice(&key_len.to_be_bytes());
            bytes.extend_from_slice(record.request.key.as_bytes());
            bytes.extend_from_slice(&0u32.to_be_bytes());
            assert!(matches!(
                OperationRecord::decode(&bytes),
                Err(Error::Corruption(message)) if message == "invalid metadata key length"
            ));
        }
    }
}
