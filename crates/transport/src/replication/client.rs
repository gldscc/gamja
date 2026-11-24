//! Persistent TCP/mTLS client implementing both `QuorumReplica` and `ShardStore`.

use super::wire as repl_wire;
use crate::{
    client::{ClientConfig, Connection},
    wire::{self, Encoder},
};
use contracts::replication::{
    FetchLogReply, FetchLogRequest, MAX_SEGMENT_BYTES, QuorumReplica, ReadFenceReply,
    ReadFenceRequest, ReplicaId, ReplicateReply, ReplicatedBatch, ShardKey, ShardMeta, ShardStore,
};
use model::{ChunkId, Error, Result};
use std::io::{Read, Write};

/// Persistent, authenticated peer client implementing both Tier 1 [`QuorumReplica`]
/// and Tier 2 [`ShardStore`] over loopback or direct mTLS.
#[derive(Clone)]
pub struct ReplicationClient {
    replica: ReplicaId,
    connection: Connection,
}

impl ReplicationClient {
    /// Connect to a loopback-only plaintext replication peer (rejects non-loopback).
    pub fn with_config(replica: ReplicaId, config: ClientConfig) -> Result<Self> {
        replica.validate()?;
        Ok(Self {
            replica,
            connection: Connection::replication_peer(config, None)?,
        })
    }

    /// Connect to a replication peer authenticated with mutual TLS and Bearer token.
    pub fn with_tls(
        replica: ReplicaId,
        config: ClientConfig,
        server_ca_pem: &[u8],
        client_certificate_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        replica.validate()?;
        let tls = crate::tls::client(server_ca_pem, client_certificate_pem, client_key_pem)?;
        Ok(Self {
            replica,
            connection: Connection::replication_peer(config, Some(tls))?,
        })
    }
}

impl QuorumReplica for ReplicationClient {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn replicate_batch(&self, batch: &ReplicatedBatch) -> Result<ReplicateReply> {
        batch.validate()?;
        if batch.total_payload_bytes() as u64 > self.connection.max_stream_bytes() {
            return Err(Error::ResourceExhausted(
                "replicated batch exceeds RPC client stream limit".into(),
            ));
        }
        let (mut reader, content_length) = repl_wire::BatchRequestReader::new(batch)?;
        let response = self.connection.post_body(
            repl_wire::PATH_QUORUM_REPLICATE,
            ureq::SendBody::from_reader(&mut reader),
            Some(content_length),
        )?;
        self.connection
            .decode(response, repl_wire::decode_replicate_reply)
    }

    fn read_fence(&self, request: ReadFenceRequest) -> Result<ReadFenceReply> {
        let encoder = repl_wire::encode_read_fence_request(request)?;
        self.connection.message(
            repl_wire::PATH_QUORUM_FENCE,
            encoder,
            repl_wire::decode_read_fence_reply,
        )
    }

    fn fetch_log(&self, request: FetchLogRequest) -> Result<FetchLogReply> {
        let encoder = repl_wire::encode_fetch_log_request(request)?;
        let response = self
            .connection
            .post(repl_wire::PATH_QUORUM_FETCH, encoder.finish()?)?;
        if !response.status().is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful FetchLog error response".into(),
                ))
            });
        }
        let mut raw = Vec::new();
        wire::stream::decode_bounded(
            &mut response.into_body().into_reader(),
            repl_wire::MAX_FETCH_LOG_WIRE_BYTES,
            |chunk| {
                raw.extend_from_slice(chunk);
                Ok(())
            },
        )?;
        repl_wire::read_fetch_log_reply(&raw)
    }
}

impl ShardStore for ReplicationClient {
    fn replica_id(&self) -> ReplicaId {
        self.replica
    }

    fn put_shard(&self, meta: ShardMeta, input: &mut dyn Read) -> Result<()> {
        meta.validate()?;
        if meta.len > self.connection.max_stream_bytes() {
            return Err(Error::ResourceExhausted(
                "PutShard payload exceeds RPC client stream limit".into(),
            ));
        }
        let prefix = repl_wire::encode_put_shard_prefix(meta)?;
        let (response, sent, digest) =
            self.connection
                .upload(repl_wire::PATH_SHARD_PUT, prefix, input)?;
        self.connection.decode(response, |_| Ok(()))?;
        if sent != meta.len || digest != *meta.digest.as_bytes() {
            return Err(Error::Corruption(
                "uploaded shard bytes disagree with ShardMeta length or BLAKE3 digest".into(),
            ));
        }
        Ok(())
    }

    fn get_shard(&self, key: ShardKey, output: &mut dyn Write) -> Result<ShardMeta> {
        key.validate()?;
        let mut encoder = Encoder::request(repl_wire::CMD_GET_SHARD);
        repl_wire::encode_shard_key(&mut encoder, key)?;
        let response = self
            .connection
            .post(repl_wire::PATH_SHARD_GET, encoder.finish()?)?;
        if !response.status().is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful GetShard error response".into(),
                ))
            });
        }
        let max_bytes = repl_wire::SHARD_META_BYTES as u64
            + self.connection.max_stream_bytes().min(MAX_SEGMENT_BYTES);
        let mut meta_buf = [0u8; repl_wire::SHARD_META_BYTES];
        let mut meta_pos = 0usize;
        let mut meta: Option<ShardMeta> = None;
        let mut received_payload = 0u64;
        let mut hasher = blake3::Hasher::new();

        wire::stream::decode_bounded(
            &mut response.into_body().into_reader(),
            max_bytes,
            |mut chunk| {
                if meta_pos < repl_wire::SHARD_META_BYTES {
                    let take = (repl_wire::SHARD_META_BYTES - meta_pos).min(chunk.len());
                    meta_buf[meta_pos..meta_pos + take].copy_from_slice(&chunk[..take]);
                    meta_pos += take;
                    chunk = &chunk[take..];
                    if meta_pos == repl_wire::SHARD_META_BYTES {
                        let parsed = repl_wire::decode_shard_meta_bytes(&meta_buf)?;
                        if parsed.key != key {
                            return Err(Error::Corruption(
                                "remote GetShard returned metadata for another key".into(),
                            ));
                        }
                        if parsed.len > self.connection.max_stream_bytes() {
                            return Err(Error::ResourceExhausted(
                                "remote shard exceeds RPC client stream limit".into(),
                            ));
                        }
                        meta = Some(parsed);
                    }
                }
                if !chunk.is_empty() {
                    let parsed = meta
                        .as_ref()
                        .expect("ShardMeta decoded before payload bytes");
                    let next = received_payload
                        .checked_add(chunk.len() as u64)
                        .ok_or_else(|| {
                            Error::Corruption("GetShard payload length overflow".into())
                        })?;
                    if next > parsed.len {
                        return Err(Error::Corruption(
                            "remote GetShard payload exceeded ShardMeta length".into(),
                        ));
                    }
                    hasher.update(chunk);
                    output.write_all(chunk)?;
                    received_payload = next;
                }
                Ok(())
            },
        )?;

        let meta =
            meta.ok_or_else(|| Error::Corruption("remote GetShard ended before ShardMeta".into()))?;
        if received_payload != meta.len {
            return Err(Error::Corruption(
                "remote GetShard ended before ShardMeta length".into(),
            ));
        }
        let actual = ChunkId(*hasher.finalize().as_bytes());
        if actual != meta.digest.as_chunk_id() {
            return Err(Error::Corruption(
                "remote GetShard failed BLAKE3 integrity verification".into(),
            ));
        }
        Ok(meta)
    }

    fn get_shard_range(
        &self,
        key: ShardKey,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<ShardMeta> {
        key.validate()?;
        if length > self.connection.max_stream_bytes() {
            return Err(Error::ResourceExhausted(
                "GetShardRange exceeds RPC client stream limit".into(),
            ));
        }
        if offset.checked_add(length).is_none() {
            return Err(Error::InvalidArgument(
                "GetShardRange offset+length overflow",
            ));
        }
        let mut encoder = Encoder::request(repl_wire::CMD_GET_SHARD_RANGE);
        repl_wire::encode_shard_key(&mut encoder, key)?;
        encoder.u64(offset);
        encoder.u64(length);
        let response = self
            .connection
            .post(repl_wire::PATH_SHARD_GET_RANGE, encoder.finish()?)?;
        if !response.status().is_success() {
            return self.connection.decode(response, |_| {
                Err(Error::Corruption(
                    "unexpected successful GetShardRange error response".into(),
                ))
            });
        }
        let expected_total = repl_wire::SHARD_META_BYTES as u64 + length;
        let mut meta_buf = [0u8; repl_wire::SHARD_META_BYTES];
        let mut meta_pos = 0usize;
        let mut meta: Option<ShardMeta> = None;
        let mut received_payload = 0u64;

        wire::stream::decode_bounded(
            &mut response.into_body().into_reader(),
            expected_total,
            |mut chunk| {
                if meta_pos < repl_wire::SHARD_META_BYTES {
                    let take = (repl_wire::SHARD_META_BYTES - meta_pos).min(chunk.len());
                    meta_buf[meta_pos..meta_pos + take].copy_from_slice(&chunk[..take]);
                    meta_pos += take;
                    chunk = &chunk[take..];
                    if meta_pos == repl_wire::SHARD_META_BYTES {
                        let parsed = repl_wire::decode_shard_meta_bytes(&meta_buf)?;
                        if parsed.key != key
                            || offset
                                .checked_add(length)
                                .is_none_or(|end| end > parsed.len)
                        {
                            return Err(Error::Corruption(
                                "remote GetShardRange returned inconsistent ShardMeta".into(),
                            ));
                        }
                        meta = Some(parsed);
                    }
                }
                if !chunk.is_empty() {
                    let next = received_payload
                        .checked_add(chunk.len() as u64)
                        .ok_or_else(|| {
                            Error::Corruption("GetShardRange payload length overflow".into())
                        })?;
                    if next > length {
                        return Err(Error::Corruption(
                            "remote GetShardRange exceeded requested length".into(),
                        ));
                    }
                    output.write_all(chunk)?;
                    received_payload = next;
                }
                Ok(())
            },
        )?;

        let meta = meta.ok_or_else(|| {
            Error::Corruption("remote GetShardRange ended before ShardMeta".into())
        })?;
        if received_payload != length {
            return Err(Error::Corruption(
                "remote GetShardRange ended at wrong length".into(),
            ));
        }
        Ok(meta)
    }

    fn head_shard(&self, key: ShardKey, verify_checksum: bool) -> Result<ShardMeta> {
        key.validate()?;
        let mut encoder = Encoder::request(repl_wire::CMD_HEAD_SHARD);
        repl_wire::encode_shard_key(&mut encoder, key)?;
        encoder.u8(u8::from(verify_checksum));
        let meta = self.connection.message(
            repl_wire::PATH_SHARD_HEAD,
            encoder,
            repl_wire::decode_shard_meta,
        )?;
        if meta.key != key {
            return Err(Error::Corruption(
                "remote HeadShard returned metadata for another key".into(),
            ));
        }
        Ok(meta)
    }

    fn delete_shard(&self, key: ShardKey) -> Result<()> {
        key.validate()?;
        let mut encoder = Encoder::request(repl_wire::CMD_DELETE_SHARD);
        repl_wire::encode_shard_key(&mut encoder, key)?;
        self.connection
            .message(repl_wire::PATH_SHARD_DELETE, encoder, |_| Ok(()))
    }
}
