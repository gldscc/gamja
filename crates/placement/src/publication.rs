use model::{
    ChunkId, Error, Result,
    binary::{
        BinaryReader, BinaryWriter, Decode, Encode, Endian, Magic, decode_sealed_frame,
        encode_sealed_frame,
    },
};

const OWNER_WITNESS_VERSION: u16 = 1;
const OWNER_WITNESS_LABEL: &str = "owner publication witness";
const OWNER_WITNESS_BODY_LEN: usize = 16 + 16 + 8 + 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedOwner {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PublishedOwnerRecord {
    owner: PublishedOwner,
    route_hash: [u8; 32],
}

impl PublishedOwner {
    pub fn new(source: [u8; 16], epoch: u64, destination: [u8; 16]) -> Result<Self> {
        if source == [0; 16] || destination == [0; 16] || epoch == 0 {
            return Err(Error::InvalidArgument("invalid owner publication".into()));
        }
        Ok(Self {
            source,
            destination,
            epoch: epoch
                .checked_add(1)
                .ok_or(Error::InvalidArgument("owner epoch exhausted".into()))?,
        })
    }

    fn validate(self) -> Result<()> {
        if self.source == [0; 16] || self.destination == [0; 16] || self.epoch <= 1 {
            return Err(Error::InvalidArgument("invalid owner publication".into()));
        }
        Ok(())
    }

    pub fn encode(&self, route: &[u8]) -> Result<Vec<u8>> {
        let record = PublishedOwnerRecord {
            owner: *self,
            route_hash: ChunkId::from_bytes(route).0,
        };
        encode_sealed_frame(
            Magic::PlacementOwnerWitness.as_bytes(),
            OWNER_WITNESS_VERSION,
            Endian::Big,
            OWNER_WITNESS_BODY_LEN,
            &record,
        )
    }

    pub fn decode(route: &[u8], record: &[u8]) -> Result<Self> {
        let decoded: PublishedOwnerRecord = decode_sealed_frame(
            record,
            Magic::PlacementOwnerWitness.as_bytes(),
            OWNER_WITNESS_VERSION,
            Endian::Big,
            OWNER_WITNESS_LABEL,
        )?;
        if decoded.route_hash != ChunkId::from_bytes(route).0 {
            return Err(Error::Corruption(
                "owner publication differs from its durable route".into(),
            ));
        }
        Ok(decoded.owner)
    }
}

impl Encode for PublishedOwnerRecord {
    fn encode(&self, writer: &mut BinaryWriter) -> Result<()> {
        self.owner.validate()?;
        writer.write_bytes(&self.owner.source);
        writer.write_bytes(&self.owner.destination);
        writer.write_u64(self.owner.epoch, Endian::Big);
        writer.write_bytes(&self.route_hash);
        Ok(())
    }
}

impl Decode for PublishedOwnerRecord {
    fn decode(reader: &mut BinaryReader<'_>) -> Result<Self> {
        let source = reader.read_bytes::<16>()?;
        let destination = reader.read_bytes::<16>()?;
        let epoch = reader.read_u64(Endian::Big)?;
        let route_hash = reader.read_bytes::<32>()?;
        let owner = PublishedOwner {
            source,
            destination,
            epoch,
        };
        if owner.validate().is_err() {
            return Err(Error::Corruption(
                "corrupt owner publication witness: invalid owner fields".into(),
            ));
        }
        Ok(Self { owner, route_hash })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use model::binary::{assert_sealed_codec_contract, seal_versioned_frame};

    const ROUTE: &[u8] = br#"{"pool":"pool-2","endpoint":"127.0.0.1:9602","epoch":2}"#;

    fn sample_owner() -> PublishedOwner {
        PublishedOwner::new([0x11; 16], 1, [0x22; 16]).expect("valid sample owner")
    }

    #[test]
    fn sealed_codec_contract_proves_roundtrip_truncation_corruption_and_trailing_bytes() {
        let owner = sample_owner();
        assert_sealed_codec_contract(
            &owner,
            Magic::PlacementOwnerWitness,
            |value| value.encode(ROUTE),
            |bytes| PublishedOwner::decode(ROUTE, bytes),
        );
    }

    #[test]
    fn decode_rejects_route_mismatch_and_legacy_unframed_layout() {
        let owner = sample_owner();
        let encoded = owner.encode(ROUTE).expect("encode witness");

        let other_route = br#"{"pool":"pool-3","endpoint":"127.0.0.1:9603","epoch":2}"#;
        let err = PublishedOwner::decode(other_route, &encoded)
            .expect_err("different route must fail closed");
        assert!(matches!(err, Error::Corruption(_)));

        // Legacy 73-byte unframed layout: version(u8=1) || source(16) || destination(16) || epoch(u64 BE) || route_hash(32)
        let mut legacy = [0u8; 73];
        legacy[0] = 1;
        legacy[1..17].copy_from_slice(&owner.source);
        legacy[17..33].copy_from_slice(&owner.destination);
        legacy[33..41].copy_from_slice(&owner.epoch.to_be_bytes());
        legacy[41..].copy_from_slice(&ChunkId::from_bytes(ROUTE).0);
        let err = PublishedOwner::decode(ROUTE, &legacy)
            .expect_err("legacy unframed layout must fail closed");
        assert!(matches!(err, Error::Corruption(_)));
    }

    #[test]
    fn rejects_invalid_fields_and_unsupported_sealed_versions() {
        assert!(matches!(
            PublishedOwner::new([0; 16], 1, [0x22; 16]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            PublishedOwner::new([0x11; 16], 1, [0; 16]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            PublishedOwner::new([0x11; 16], 0, [0x22; 16]),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            PublishedOwner::new([0x11; 16], u64::MAX, [0x22; 16]),
            Err(Error::InvalidArgument(_))
        ));

        let invalid_owners = [
            PublishedOwner {
                source: [0; 16],
                destination: [0x22; 16],
                epoch: 2,
            },
            PublishedOwner {
                source: [0x11; 16],
                destination: [0; 16],
                epoch: 2,
            },
            PublishedOwner {
                source: [0x11; 16],
                destination: [0x22; 16],
                epoch: 0,
            },
            PublishedOwner {
                source: [0x11; 16],
                destination: [0x22; 16],
                epoch: 1,
            },
        ];
        for invalid in invalid_owners {
            assert!(matches!(
                invalid.encode(ROUTE),
                Err(Error::InvalidArgument(_))
            ));

            // Even if a sealed frame carries invalid owner fields with a valid checksum, decode fails closed.
            let forged = seal_versioned_frame(
                Magic::PlacementOwnerWitness.as_bytes(),
                OWNER_WITNESS_VERSION,
                Endian::Big,
                OWNER_WITNESS_BODY_LEN,
                |writer| {
                    writer.write_bytes(&invalid.source);
                    writer.write_bytes(&invalid.destination);
                    writer.write_u64(invalid.epoch, Endian::Big);
                    writer.write_bytes(&ChunkId::from_bytes(ROUTE).0);
                    Ok(())
                },
            )
            .expect("seal forged frame");
            let err = PublishedOwner::decode(ROUTE, &forged)
                .expect_err("forged invalid owner fields must fail closed");
            assert!(matches!(err, Error::Corruption(_)));
        }

        // Unsupported version inside an otherwise validly sealed frame fails closed.
        let owner = sample_owner();
        let bad_version = seal_versioned_frame(
            Magic::PlacementOwnerWitness.as_bytes(),
            OWNER_WITNESS_VERSION + 1,
            Endian::Big,
            OWNER_WITNESS_BODY_LEN,
            |writer| {
                writer.write_bytes(&owner.source);
                writer.write_bytes(&owner.destination);
                writer.write_u64(owner.epoch, Endian::Big);
                writer.write_bytes(&ChunkId::from_bytes(ROUTE).0);
                Ok(())
            },
        )
        .expect("seal unsupported version frame");
        let err = PublishedOwner::decode(ROUTE, &bad_version)
            .expect_err("unsupported version must fail closed");
        assert!(matches!(err, Error::Corruption(_)));
    }
}
