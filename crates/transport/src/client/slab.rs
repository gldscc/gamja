//! Direct `1-hop` keep-alive RPC client for immutable `SlabFabric` shard reads and appends.

use super::{ClientConfig, Connection};
use contracts::{replication::ReplicaId, slab::SlabId};
use model::{
    Error, Result,
    binary::{BinaryReader, BinaryWriter, Endian},
};
use pki::ClientTlsConfig;

pub(crate) const PATH_SLAB_APPEND_STRIPE: &str = "/v1/slab/append_stripe";
pub(crate) const PATH_SLAB_READ_RANGE: &str = "/v1/slab/read_range";
pub(crate) const PATH_SLAB_DELETE_SHARD: &str = "/v1/slab/delete_shard";
pub(crate) const PATH_SLAB_DESCRIBE_SLAB: &str = "/v1/slab/describe_slab";
const MAX_HEADER_BYTES: usize = 4096;
const MAX_INLINE_STRIPE_BYTES: usize = 960 * 1024;
const MAX_DESCRIBE_REPLY_BYTES: usize = 2 * 1024 * 1024;

/// Keep-alive RPC client targeting a single owning shard peer for `1-hop` slab operations.
#[derive(Clone)]
pub struct SlabClient {
    connection: Connection,
}

impl SlabClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        self.connection.shares_transport(&other.connection)
    }

    /// Fused 1-RPC shard stripe append (atomically writing `segment_header` on first stripe
    /// and self-describing `stripe_header` before `data`).
    pub fn append_shard_stripe(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        segment_header: &[u8],
        stripe_header: &[u8],
        data: &[u8],
    ) -> Result<u64> {
        if segment_header.len() > MAX_HEADER_BYTES || stripe_header.len() > MAX_HEADER_BYTES {
            return Err(Error::InvalidArgument(
                "slab segment/stripe header exceeds 4 KiB RPC bound".into(),
            ));
        }
        if data.len() > MAX_INLINE_STRIPE_BYTES {
            return Err(Error::InvalidArgument(
                "slab stripe append exceeds single RPC frame limit".into(),
            ));
        }
        let mut w = BinaryWriter::with_capacity(
            35 + segment_header.len() + stripe_header.len() + data.len(),
        );
        w.write_bytes(&replica.0);
        w.write_u64_be(slab_id.0);
        w.write_u8(shard_index);
        w.write_bytes_u16(
            segment_header,
            MAX_HEADER_BYTES,
            "slab_segment_header",
            Endian::Big,
        )?;
        w.write_bytes_u16(
            stripe_header,
            MAX_HEADER_BYTES,
            "slab_stripe_header",
            Endian::Big,
        )?;
        w.write_bytes_u32(
            data,
            MAX_INLINE_STRIPE_BYTES,
            "slab_stripe_data",
            Endian::Big,
        )?;
        let reply = self
            .connection
            .raw_binary(PATH_SLAB_APPEND_STRIPE, w.into_bytes(), 16)?;
        let mut r = BinaryReader::new(&reply, "slab_append_reply");
        let offset = r.read_u64_be()?;
        r.finish()?;
        Ok(offset)
    }

    pub fn read_shard_range(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
        offset: u64,
        len: usize,
    ) -> Result<Vec<u8>> {
        let len_u32 = u32::try_from(len)
            .map_err(|_| Error::InvalidArgument("slab read length exceeds u32".into()))?;
        let mut w = BinaryWriter::with_capacity(37);
        w.write_bytes(&replica.0);
        w.write_u64_be(slab_id.0);
        w.write_u8(shard_index);
        w.write_u64_be(offset);
        w.write_u32_be(len_u32);
        let reply = self
            .connection
            .raw_binary(PATH_SLAB_READ_RANGE, w.into_bytes(), len)?;
        if reply.len() != len {
            return Err(Error::Corruption(
                "slab peer read_range returned short payload".into(),
            ));
        }
        Ok(reply)
    }

    pub fn delete_slab_shard(
        &self,
        replica: ReplicaId,
        slab_id: SlabId,
        shard_index: u8,
    ) -> Result<()> {
        let mut w = BinaryWriter::with_capacity(25);
        w.write_bytes(&replica.0);
        w.write_u64_be(slab_id.0);
        w.write_u8(shard_index);
        let _ = self
            .connection
            .raw_binary(PATH_SLAB_DELETE_SHARD, w.into_bytes(), 16)?;
        Ok(())
    }

    /// Cold `SlabDirectory` discovery: read encoded `SlabDescribePayload` for `(replica, slab_id)`.
    pub fn describe_slab(&self, replica: ReplicaId, slab_id: SlabId) -> Result<Vec<u8>> {
        let mut w = BinaryWriter::with_capacity(24);
        w.write_bytes(&replica.0);
        w.write_u64_be(slab_id.0);
        self.connection.raw_binary(
            PATH_SLAB_DESCRIBE_SLAB,
            w.into_bytes(),
            MAX_DESCRIBE_REPLY_BYTES,
        )
    }
}
