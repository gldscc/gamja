use model::{ChunkId, Error, Result, binary::ByteCursor};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishedOwner {
    pub source: [u8; 16],
    pub destination: [u8; 16],
    pub epoch: u64,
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

    pub fn encode(self, route: &[u8]) -> [u8; 73] {
        let mut record = [0; 73];
        record[0] = 1;
        record[1..17].copy_from_slice(&self.source);
        record[17..33].copy_from_slice(&self.destination);
        record[33..41].copy_from_slice(&self.epoch.to_be_bytes());
        record[41..].copy_from_slice(&ChunkId::from_bytes(route).0);
        record
    }

    pub fn decode(route: &[u8], record: &[u8]) -> Result<Self> {
        let invalid =
            || Error::Corruption("owner publication differs from its durable route".into());
        if record.len() != 73 {
            return Err(invalid());
        }
        let mut cursor = ByteCursor::new(record);
        let version = cursor.read_u8().map_err(|_| invalid())?;
        let source = cursor.read_bytes::<16>().map_err(|_| invalid())?;
        let destination = cursor.read_bytes::<16>().map_err(|_| invalid())?;
        let epoch = cursor.read_u64_be().map_err(|_| invalid())?;
        let route_hash = cursor.read_bytes::<32>().map_err(|_| invalid())?;
        cursor.finish().map_err(|_| invalid())?;
        if version != 1
            || route_hash != ChunkId::from_bytes(route).0
            || source == [0; 16]
            || destination == [0; 16]
            || epoch <= 1
        {
            return Err(invalid());
        }
        Ok(Self {
            source,
            destination,
            epoch,
        })
    }
}
