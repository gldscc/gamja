use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder, block};
use contracts::block::{
    Access, BlockImport, BlockOwner, MAX_RELOCATION_SECTORS, RelocationChange, RelocationImport,
    RelocationRow, RelocationTicket, SECTOR_BYTES,
};
use model::io::trace;
use model::{Error, Result};
use std::io::{self, Chain, Cursor, Read};
use ureq::http::Uri;

/// Blocking direct client for one block owner. The transfer cap is cached at connection setup.
#[derive(Clone)]
pub struct BlockClient {
    connection: Connection,
    command_uri: Uri,
    read_uri: Uri,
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
        let command_uri = connection.endpoint("/v1/block")?;
        let read_uri = connection.endpoint("/v1/block/read")?;
        let request = Encoder::request(block::LIMIT).finish()?;
        let response = connection.post_at(command_uri.clone(), request, None)?;
        let maximum = connection.decode(response, |d| Ok(d.u32()? as usize))?;
        let limit = connection.max_stream_bytes.min(block::WIRE_LIMIT as u64) as usize;
        let maximum = maximum.min(limit) / SECTOR_BYTES * SECTOR_BYTES;
        if maximum == 0 {
            return Err(Error::InvalidArgument(
                "block RPC needs at least one sector per transfer",
            ));
        }
        Ok(Self {
            connection,
            command_uri,
            read_uri,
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
        let response = self.post_traced(
            &self.command_uri,
            access,
            ureq::SendBody::from_reader(&mut request),
            Some(length),
        )?;
        self.connection.decode(response, |_| Ok(()))
    }

    fn post_traced(
        &self,
        endpoint: &Uri,
        access: Access,
        body: impl ureq::AsSendBody,
        length: Option<usize>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let response = self.connection.post_at(endpoint.clone(), body, length)?;
        if trace::enabled()
            && let Some(request) = trace::current()
            && let Some(id) = response
                .headers()
                .get(trace::RESPONSE_ID_HEADER)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse().ok())
        {
            request.record_owner_reply(access.shard.0, id);
        }
        Ok(response)
    }
}

impl BlockOwner for BlockClient {
    fn max_io_bytes(&self) -> usize {
        self.maximum
    }

    fn read(&self, access: Access, offset: u64, output: &mut [u8]) -> Result<()> {
        let e = self.io_request(block::READ, access, offset, output.len())?;
        let response = self.post_traced(&self.read_uri, access, e.finish()?, None)?;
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
        let response = self.post_traced(&self.command_uri, access, e.finish()?, None)?;
        self.connection.decode(response, |_| Ok(()))
    }

    fn flush(&self, access: Access) -> Result<()> {
        let mut e = Encoder::request(block::FLUSH);
        block::encode(&mut e, access);
        let response = self.post_traced(&self.command_uri, access, e.finish()?, None)?;
        self.connection.decode(response, |_| Ok(()))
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
        let mut encoder = self.admin_request(command, volume, epoch);
        payload(&mut encoder);
        self.connection
            .message("/v1/block/admin", encoder, |_| Ok(()))
    }

    fn admin_request(
        &self,
        command: u8,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
    ) -> Encoder {
        let mut encoder = Encoder::request(command);
        encoder.fixed(&volume.0);
        encoder.u32(self.shard.0);
        encoder.u64(epoch.0);
        encoder.fixed(&self.pool);
        encoder
    }

    fn import_request(&self, command: u8, import: RelocationImport) -> Encoder {
        let mut encoder = self.admin_request(command, import.volume, import.epoch);
        block::encode_import(&mut encoder, import);
        encoder
    }

    fn import_progress(
        &self,
        command: u8,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
    ) -> Result<()> {
        let mut encoder = self.import_request(command, import);
        encoder.u64(revision);
        encoder.u64(sequence);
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
    fn import(&self) -> Option<&dyn BlockImport> {
        Some(self)
    }
    fn relocate(
        &self,
        request: contracts::block::RelocationRequest,
        action: contracts::block::RelocationAction,
    ) -> Result<contracts::block::RelocationState> {
        if request.source.shard != self.shard {
            return Err(Error::InvalidArgument(
                "Block relocation shard differs from client",
            ));
        }
        let mut encoder = self.admin_request(
            block::RELOCATE,
            request.source.volume,
            request.source.owner_epoch,
        );
        block::encode_action(&mut encoder, action);
        encoder.fixed(&request.id);
        encoder.fixed(&request.target_pool);
        encoder.u64(request.source.attachment.generation);
        encoder.fixed(&request.source.attachment.writer);
        self.connection
            .message(block::RELOCATE_PATH, encoder, block::decode_state)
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

    fn activate_relocation(
        &self,
        volume: contracts::block::VolumeId,
        epoch: contracts::routing::OwnerEpoch,
        proof: contracts::block::Relocation,
        attachment: contracts::block::Attachment,
    ) -> Result<()> {
        if proof.writer_generation != attachment.generation {
            return Err(Error::InvalidArgument(
                "Block relocation attachment differs from proof",
            ));
        }
        self.apply(block::ACTIVATE_RELOCATION, volume, epoch, |encoder| {
            encoder.fixed(&proof.source_pool);
            encoder.u64(proof.bytes);
            encoder.u64(proof.writer_generation);
            encoder.fixed(&attachment.writer);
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

impl BlockImport for BlockAdminClient {
    fn begin_import(&self, import: RelocationImport, resume: bool) -> Result<RelocationTicket> {
        let mut encoder = self.import_request(block::BEGIN_IMPORT, import);
        encoder.u8(u8::from(resume));
        self.connection.message("/v1/block/admin", encoder, |d| {
            let revision = d.u64()?;
            let batch_sectors = d.u8()? as usize;
            let empty = block::flag(d)?;
            if revision == 0 || !(1..=MAX_RELOCATION_SECTORS).contains(&batch_sectors) {
                return Err(Error::Corruption("invalid Block import ticket".into()));
            }
            Ok(RelocationTicket {
                revision,
                batch_sectors,
                empty,
            })
        })
    }

    fn import_rows(
        &self,
        import: RelocationImport,
        revision: u64,
        after: Option<u64>,
    ) -> Result<Vec<RelocationRow>> {
        let mut encoder = self.import_request(block::IMPORT_ROWS, import);
        encoder.u64(revision);
        encoder.u8(u8::from(after.is_some()));
        if let Some(after) = after {
            encoder.u64(after);
        }
        self.connection.message("/v1/block/admin", encoder, |d| {
            let count = d.u8()? as usize;
            if count > MAX_RELOCATION_SECTORS {
                return Err(Error::Corruption("Block import row limit exceeded".into()));
            }
            (0..count)
                .map(|_| {
                    Ok(RelocationRow {
                        index: d.u64()?,
                        digest: d.take(32)?.try_into().unwrap(),
                    })
                })
                .collect()
        })
    }

    fn import_batch(
        &self,
        import: RelocationImport,
        revision: u64,
        sequence: u64,
        changes: &[RelocationChange<'_>],
    ) -> Result<()> {
        if changes.is_empty() || changes.len() > MAX_RELOCATION_SECTORS {
            return Err(Error::InvalidArgument("invalid Block import batch size"));
        }
        let mut encoder = self.import_request(block::IMPORT_BATCH, import);
        encoder.u64(revision);
        encoder.u64(sequence);
        encoder.u8(changes.len() as u8);
        let header = encoder.finish()?;
        let length = header.len()
            + changes
                .iter()
                .map(|change| {
                    9 + if change.data.is_some() {
                        SECTOR_BYTES
                    } else {
                        0
                    }
                })
                .sum::<usize>();
        let mut body = Cursor::new(header).chain(ImportBody {
            remaining: changes.iter(),
            current: None,
        });
        let result = self.connection.post_at(
            self.connection.endpoint("/v1/block/admin")?,
            ureq::SendBody::from_reader(&mut body),
            Some(length),
        )?;
        self.connection.decode(result, |_| Ok(()))
    }

    fn check_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.import_progress(block::CHECK_IMPORT, import, revision, sequence)
    }

    fn publish_import(&self, import: RelocationImport, revision: u64, sequence: u64) -> Result<()> {
        self.import_progress(block::PUBLISH_IMPORT, import, revision, sequence)
    }
}

type ImportFrame<'a> = Chain<Cursor<[u8; 9]>, &'a [u8]>;

struct ImportBody<'a> {
    remaining: std::slice::Iter<'a, RelocationChange<'a>>,
    current: Option<ImportFrame<'a>>,
}

impl Read for ImportBody<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }
        loop {
            if let Some(frame) = &mut self.current {
                let read = frame.read(output)?;
                if read != 0 {
                    return Ok(read);
                }
            }
            let Some(change) = self.remaining.next() else {
                return Ok(0);
            };
            let mut header = [0; 9];
            header[..8].copy_from_slice(&change.index.to_le_bytes());
            header[8] = u8::from(change.data.is_some());
            let data = change.data.map_or(&[][..], <[u8; SECTOR_BYTES]>::as_slice);
            self.current = Some(Cursor::new(header).chain(data));
        }
    }
}
