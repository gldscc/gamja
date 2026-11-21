use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder, block};
use contracts::block::{Access, BlockOwner, SECTOR_BYTES};
use model::{Error, Result};
use std::io::{Cursor, Read};

/// Blocking direct client for one block owner. The transfer cap is cached at connection setup.
#[derive(Clone)]
pub struct BlockClient {
    connection: Connection,
    maximum: usize,
}

impl BlockClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::connect(Connection::peer(config, None)?)
    }

    pub fn with_tls(
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::connect(Connection::peer(config, Some(tls))?)
    }

    fn connect(connection: Connection) -> Result<Self> {
        let maximum = connection.message("/v1/block", Encoder::request(block::LIMIT), |d| {
            Ok(d.u32()? as usize)
        })?;
        let limit = connection
            .config
            .max_stream_bytes
            .min(block::WIRE_LIMIT as u64) as usize;
        let maximum = maximum.min(limit) / SECTOR_BYTES * SECTOR_BYTES;
        if maximum == 0 {
            return Err(Error::InvalidArgument(
                "block RPC needs at least one sector per transfer",
            ));
        }
        Ok(Self {
            connection,
            maximum,
        })
    }

    fn io_request(
        &self,
        command: u8,
        access: Access,
        offset: u64,
        length: usize,
    ) -> Result<Encoder> {
        block::bounds(offset, length, self.maximum)?;
        let mut e = Encoder::request(command);
        block::encode(&mut e, access);
        e.u64(offset);
        e.u32(length as u32);
        Ok(e)
    }

    fn send_write(&self, command: u8, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        let header = self
            .io_request(command, access, offset, input.len())?
            .finish()?;
        let length = header.len() + input.len();
        let mut request = Cursor::new(header).chain(input);
        let response = self.connection.post_body(
            "/v1/block",
            ureq::SendBody::from_reader(&mut request),
            Some(length),
        )?;
        self.connection.decode(response, |_| Ok(()))
    }
}

impl BlockOwner for BlockClient {
    fn max_io_bytes(&self) -> usize {
        self.maximum
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        let e = self.io_request(block::READ, access, offset, output.len())?;
        let response = self.connection.post("/v1/block/read", e.finish()?)?;
        if !response.status().is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption("invalid block error reply".into()))
            });
        }
        wire::stream::decode(
            &mut response.into_body().into_reader(),
            output.len() as u64,
            &mut Cursor::new(output),
        )
    }

    fn write(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.send_write(block::WRITE, access, offset, input)
    }

    fn write_and_flush(&self, access: Access, offset: u64, input: &[u8]) -> Result<()> {
        self.send_write(block::WRITE_AND_FLUSH, access, offset, input)
    }

    fn discard(&self, access: Access, offset: u64, bytes: usize) -> Result<()> {
        let e = self.io_request(block::DISCARD, access, offset, bytes)?;
        self.connection.message("/v1/block", e, |_| Ok(()))
    }

    fn flush(&self, access: Access) -> Result<()> {
        let mut e = Encoder::request(block::FLUSH);
        block::encode(&mut e, access);
        self.connection.message("/v1/block", e, |_| Ok(()))
    }
}

/// Dedicated mTLS principal used by the provisioner, separate from data-path credentials.
pub struct BlockAdminClient {
    connection: Connection,
    shard: contracts::routing::ShardId,
    pool: [u8; 16],
}

impl BlockAdminClient {
    pub fn with_tls(
        config: ClientConfig,
        shard: contracts::routing::ShardId,
        pool: [u8; 16],
        ca: &[u8],
        certificate: &[u8],
        key: &[u8],
    ) -> Result<Self> {
        let tls = crate::tls::client(ca, certificate, key)?;
        Ok(Self {
            connection: Connection::peer(config, Some(tls))?,
            shard,
            pool,
        })
    }

    fn apply(
        &self,
        command: u8,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
        payload: impl FnOnce(&mut Encoder),
    ) -> Result<()> {
        let mut encoder = Encoder::request(command);
        encoder.fixed(&volume.0);
        encoder.u32(self.shard.0);
        encoder.u64(epoch.0);
        encoder.fixed(&self.pool);
        payload(&mut encoder);
        self.connection
            .message("/v1/block/admin", encoder, |_| Ok(()))
    }
}

impl contracts::block::BlockAdmin for BlockAdminClient {
    fn shard(&self) -> contracts::routing::ShardId {
        self.shard
    }
    fn pool_id(&self) -> [u8; 16] {
        self.pool
    }

    fn create(
        &self,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
        bytes: u64,
    ) -> Result<()> {
        self.apply(block::CREATE, volume, epoch, |encoder| encoder.u64(bytes))
    }
    fn grant(
        &self,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
        attachment: contracts::block::Attachment,
    ) -> Result<()> {
        self.apply(block::GRANT, volume, epoch, |encoder| {
            encoder.u64(attachment.generation);
            encoder.fixed(&attachment.writer);
        })
    }
    fn revoke(
        &self,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
        attachment: contracts::block::Attachment,
    ) -> Result<()> {
        self.apply(block::REVOKE, volume, epoch, |encoder| {
            encoder.u64(attachment.generation);
            encoder.fixed(&attachment.writer);
        })
    }
    fn verify_relocation(
        &self,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
        proof: contracts::block::Relocation,
    ) -> Result<()> {
        self.apply(block::VERIFY_RELOCATION, volume, epoch, |encoder| {
            encoder.fixed(&proof.source_pool);
            encoder.u64(proof.bytes);
            encoder.u64(proof.writer_generation);
        })
    }

    fn delete(
        &self,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
    ) -> Result<()> {
        self.apply(block::DELETE, volume, epoch, |_| {})
    }
}
