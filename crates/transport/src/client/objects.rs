use super::{ClientConfig, Connection};
use crate::wire::{self, Encoder};
use contracts::{ObjectPublication, ObjectService};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use std::{
    io::{Read, Write},
    num::NonZeroU64,
};

#[derive(Clone)]
pub struct ObjectClient {
    connection: Connection,
}

enum UploadInput<'a> {
    Stream(&'a mut dyn Read),
    Bytes(&'a [u8]),
}

impl ObjectClient {
    pub fn with_config(config: ClientConfig, epoch: u64) -> Result<Self> {
        Self::connect(config, wire::object_owner_epoch(epoch)?, None)
    }

    pub fn with_tls(
        config: ClientConfig,
        epoch: u64,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        let epoch = wire::object_owner_epoch(epoch)?;
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Self::connect(config, epoch, Some(tls))
    }

    fn connect(
        config: ClientConfig,
        epoch: NonZeroU64,
        tls: Option<ureq::tls::TlsConfig>,
    ) -> Result<Self> {
        let mut connection = Connection::peer(config, tls)?;
        connection.object_owner_epoch = Some(epoch.get().into());
        Ok(Self { connection })
    }

    /// Probe the durable activation proof without dispatching a storage operation.
    pub fn activation_digest(&self) -> Result<Option<[u8; 32]>> {
        let response = self
            .connection
            .post(wire::OBJECT_ACTIVATION_PATH, &[][..])?;
        let limit = if response.status().is_success() {
            wire::MAX_OBJECT_ACTIVATION_REPLY
        } else {
            wire::MAX_ERROR_REPLY
        };
        self.connection
            .decode_with_limit(response, limit, |reply| match reply.u8()? {
                0 => Ok(None),
                1 => Ok(Some(reply.take(32)?.try_into().unwrap())),
                _ => Err(Error::Corruption(
                    "invalid object activation digest tag".into(),
                )),
            })
    }

    fn upload(
        &self,
        request: Encoder,
        dataset: DatasetId,
        key: &str,
        input: UploadInput<'_>,
    ) -> Result<ObjectInfo> {
        let header = request.finish()?;
        if header.len() > wire::MAX_OBJECT_WRITE_HEADER {
            return Err(Error::InvalidArgument("oversized object RPC header"));
        }
        let mut prefix = Vec::with_capacity(4 + header.len());
        prefix.extend_from_slice(&(header.len() as u32).to_le_bytes());
        prefix.extend_from_slice(&header);
        let (response, length, digest) = match input {
            UploadInput::Stream(reader) => {
                self.connection.upload("/v1/objects/write", prefix, reader)
            }
            UploadInput::Bytes(bytes) => {
                self.connection
                    .upload_bytes("/v1/objects/write", prefix, bytes)
            }
        }?;
        let object = verify(
            self.connection
                .decode(response, |d| d.publication_result())?,
            dataset,
            key,
        )?;
        if object.size != length || object.content_hash.is_some_and(|hash| hash.0 != digest) {
            return Err(Error::Corruption(
                "remote object receipt does not match uploaded stream".into(),
            ));
        }
        Ok(object)
    }
}

fn request(command: u8, dataset: DatasetId, key: &str) -> Result<Encoder> {
    let mut e = Encoder::request(command);
    e.dataset(dataset);
    e.string(key)?;
    Ok(e)
}

fn put_request(
    dataset: DatasetId,
    key: &str,
    condition: ObjectCondition,
    metadata: &[u8],
) -> Result<Encoder> {
    let mut request = request(wire::WRITE_OBJECT, dataset, key)?;
    request.condition(condition);
    request.metadata(metadata)?;
    Ok(request)
}

fn verify(object: ObjectInfo, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
    if object.dataset_id != dataset || object.key != key {
        return Err(Error::Corruption("remote object identity differs".into()));
    }
    Ok(object)
}

impl ObjectService for ObjectClient {
    fn open_whole_read(
        &self,
        dataset: DatasetId,
        key: &str,
    ) -> Option<Result<contracts::shard::ReadReply>> {
        Some((|| {
            let request = request(wire::READ_WHOLE_OBJECT, dataset, key)?.finish()?;
            let response = self.connection.post("/v1/objects/read", request)?;
            if !response.status().is_success() {
                return self
                    .connection
                    .decode_with_limit(response, wire::MAX_ERROR_REPLY, |_| {
                        Err(Error::Corruption(
                            "unexpected successful error response".into(),
                        ))
                    });
            }
            let mut reader = response.into_body().into_reader();
            let object = verify(wire::stream::read_object_prefix(&mut reader)?, dataset, key)?;
            if object.size > self.connection.config.max_stream_bytes {
                return Err(Error::InvalidArgument("object exceeds RPC stream limit"));
            }
            let body = Box::new(WholeRead {
                reader,
                length: object.size,
            });
            Ok(contracts::shard::ReadReply { object, body })
        })())
    }
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let object =
            self.connection
                .message("/v1/objects", request(wire::HEAD, dataset, key)?, |d| {
                    d.publication_result()
                })?;
        verify(object, dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.upload(
            put_request(dataset, key, condition, metadata)?,
            dataset,
            key,
            UploadInput::Stream(input),
        )
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.upload(
            put_request(dataset, key, condition, metadata)?,
            dataset,
            key,
            UploadInput::Bytes(input),
        )
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        if length > self.connection.config.max_stream_bytes
            || offset
                .checked_add(length)
                .is_none_or(|end| end > object.size)
        {
            return Err(Error::InvalidArgument("invalid RPC object range"));
        }
        let mut e = request(wire::RANGE, object.dataset_id, &object.key)?;
        e.fixed(&object.version.0);
        e.u64(offset);
        e.u64(length);
        let response = self.connection.post("/v1/objects/read", e.finish()?)?;
        if !response.status().is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful error response".into(),
                ))
            });
        }
        wire::stream::decode(&mut response.into_body().into_reader(), length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let mut e = request(wire::DELETE, dataset, key)?;
        e.condition(condition);
        self.connection.message("/v1/objects", e, |_| Ok(()))
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        if !(1..=contracts::MAX_OBJECT_BATCH).contains(&limit) {
            return Err(Error::InvalidArgument("invalid object list limit"));
        }
        let mut e = request(wire::LIST, dataset, prefix)?;
        e.optional_string(after)?;
        e.u16(limit as u16);
        self.connection.message("/v1/objects", e, |d| {
            let n = usize::from(d.u16()?);
            if n > limit.min(wire::MAX_WIRE_OBJECT_BATCH) {
                return Err(Error::Corruption(
                    "remote object batch exceeds limit".into(),
                ));
            }
            let mut objects = Vec::with_capacity(n);
            let mut boundary = after;
            for _ in 0..n {
                let object = d.publication_result()?;
                if object.dataset_id != dataset
                    || !object.key.starts_with(prefix)
                    || boundary.is_some_and(|key| object.key.as_str() <= key)
                {
                    return Err(Error::Corruption(
                        "remote object page is outside its ordered range".into(),
                    ));
                }
                objects.push(object);
                boundary = objects.last().map(|object| object.key.as_str());
            }
            let next_cursor = d.optional_string()?;
            if next_cursor
                .as_deref()
                .is_some_and(|next| objects.last().is_none_or(|last| last.key != next))
            {
                return Err(Error::Corruption(
                    "remote object page cursor is invalid".into(),
                ));
            }
            Ok(ObjectPage {
                objects,
                next_cursor,
            })
        })
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut e = request(wire::RENAME, dataset, source)?;
        e.string(destination)?;
        self.connection.message("/v1/objects", e, |_| Ok(()))
    }
}

struct WholeRead {
    reader: ureq::BodyReader<'static>,
    length: u64,
}
impl WholeRead {
    fn check_range(&self, offset: u64, length: u64) -> Result<()> {
        if offset != 0 || length != self.length {
            return Err(Error::InvalidArgument(
                "whole RPC read requires complete range",
            ));
        }
        Ok(())
    }
}
impl contracts::shard::ReadBody for WholeRead {
    fn copy(mut self: Box<Self>, offset: u64, length: u64, output: &mut dyn Write) -> Result<()> {
        self.check_range(offset, length)?;
        wire::stream::decode(&mut self.reader, length, output)
    }
    fn supports_frames(&self) -> bool {
        self.length != 0
    }
    fn frames(
        mut self: Box<Self>,
        offset: u64,
        length: u64,
        sink: &mut dyn contracts::frames::FrameSink,
    ) -> Result<()> {
        self.check_range(offset, length)?;
        wire::stream::decode_frames(&mut self.reader, length, sink)
    }
}

impl ObjectPublication for ObjectClient {
    fn lookup_publication(&self, request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        let mut e = Encoder::request(wire::LOOKUP_PUBLICATION);
        e.publication_request(request)?;
        self.connection
            .message("/v1/objects", e, |d| match d.u8()? {
                0 => Ok(None),
                1 => verify(d.publication_result()?, request.dataset_id, &request.key).map(Some),
                _ => Err(Error::Corruption(
                    "invalid durable publication status".into(),
                )),
            })
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        let mut e = Encoder::request(wire::WRITE_OBJECT_ONCE);
        e.publication_request(request)?;
        self.upload(
            e,
            request.dataset_id,
            &request.key,
            UploadInput::Stream(input),
        )
    }
}
