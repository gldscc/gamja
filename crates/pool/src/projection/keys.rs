#![forbid(unsafe_code)]
//! Keyspace prefixes and compact binary codecs for `\x82proj/` and `\x82proj_inode/`.

use contracts::unified_view::{
    ProjectedChunkSpan, ProjectedInode, ProjectedInodeKind, ProjectionId, ProjectionRef,
};
use model::{Error, Result};

/// Projection catalog metadata key prefix: `\x82proj/<projection_id>`.
pub const PROJ_PREFIX: &[u8] = b"\x82proj/";

/// Projection virtual POSIX inode & dentry prefix: `\x82proj_inode/<projection_id>\0...`.
pub const PROJ_INODE_PREFIX: &[u8] = b"\x82proj_inode/";

const INODE_MAGIC: &[u8; 5] = b"PRJI1";
const KIND_DIR: u8 = 0;
const KIND_FILE: u8 = 1;

/// `\x82proj/<projection_id>`
pub fn proj_meta_key(id: &ProjectionId) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_PREFIX.len() + id.as_bytes().len());
    key.extend_from_slice(PROJ_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key
}

/// `\x82proj_inode/<projection_id>\0`
pub fn proj_inode_prefix(id: &ProjectionId) -> Vec<u8> {
    let mut prefix = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 1);
    prefix.extend_from_slice(PROJ_INODE_PREFIX);
    prefix.extend_from_slice(id.as_bytes());
    prefix.push(0);
    prefix
}

/// `\x82proj_inode/<projection_id>\0i<inode_u64_be>`
pub fn proj_inode_key(id: &ProjectionId, inode: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 10);
    key.extend_from_slice(PROJ_INODE_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key.push(0);
    key.push(b'i');
    key.extend_from_slice(&inode.to_be_bytes());
    key
}

/// `\x82proj_inode/<projection_id>\0d<parent_inode_u64_be>\0`
pub fn proj_dentry_prefix(id: &ProjectionId, parent_inode: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 11);
    key.extend_from_slice(PROJ_INODE_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key.push(0);
    key.push(b'd');
    key.extend_from_slice(&parent_inode.to_be_bytes());
    key.push(0);
    key
}

/// `\x82proj_inode/<projection_id>\0d<parent_inode_u64_be>\0<name>`
pub fn proj_dentry_key(id: &ProjectionId, parent_inode: u64, name: &str) -> Result<Vec<u8>> {
    let prefix = proj_dentry_prefix(id, parent_inode);
    let total = prefix
        .len()
        .checked_add(name.len())
        .filter(|&len| len <= volume::tree::MAX_KEY_BYTES)
        .ok_or(Error::InvalidArgument(
            "projected dentry key exceeds tree key limit",
        ))?;
    let mut key = Vec::with_capacity(total);
    key.extend_from_slice(&prefix);
    key.extend_from_slice(name.as_bytes());
    Ok(key)
}

/// `\x82proj_inode/<projection_id>\0n`
pub fn proj_next_inode_key(id: &ProjectionId) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 2);
    key.extend_from_slice(PROJ_INODE_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key.push(0);
    key.push(b'n');
    key
}

/// `\x82proj_inode/<projection_id>\0r<inode_u64_be>\0`
pub fn proj_overlay_receipt_prefix(id: &ProjectionId, inode: u64) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 11);
    key.extend_from_slice(PROJ_INODE_PREFIX);
    key.extend_from_slice(id.as_bytes());
    key.push(0);
    key.push(b'r');
    key.extend_from_slice(&inode.to_be_bytes());
    key.push(0);
    key
}

/// `\x82proj_inode/<projection_id>\0r<inode_u64_be>\0<operation_id_u128_be>`
pub fn proj_overlay_receipt_key(id: &ProjectionId, inode: u64, op_id: u128) -> Vec<u8> {
    let mut key = Vec::with_capacity(PROJ_INODE_PREFIX.len() + id.as_bytes().len() + 27);
    key.extend_from_slice(&proj_overlay_receipt_prefix(id, inode));
    key.extend_from_slice(&op_id.to_be_bytes());
    key
}

/// Returns `true` if `key` encodes a `\x82proj_inode/<id>\0i<inode_u64_be>` record.
pub fn is_inode_record_key(key: &[u8]) -> bool {
    let Some(rest) = key.strip_prefix(PROJ_INODE_PREFIX) else {
        return false;
    };
    let Some(sep) = rest.iter().position(|&b| b == 0) else {
        return false;
    };
    let suffix = &rest[sep + 1..];
    suffix.len() == 9 && suffix[0] == b'i'
}

/// Decode `<name>` from a `\x82proj_inode/<id>\0d<parent_be>\0<name>` key.
pub fn decode_dentry_name<'a>(key: &'a [u8], prefix: &[u8]) -> Result<&'a str> {
    let raw = key
        .strip_prefix(prefix)
        .ok_or_else(|| Error::Corruption("invalid projected dentry key prefix".into()))?;
    std::str::from_utf8(raw).map_err(|_| Error::Corruption("non-UTF8 projected dentry name".into()))
}

pub fn encode_projection_ref(record: &ProjectionRef) -> Result<Vec<u8>> {
    let encoded = serde_json::to_vec(record).map_err(|e| Error::Backend(Box::new(e)))?;
    if encoded.len() > volume::tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "projection catalog record exceeds value limit",
        ));
    }
    Ok(encoded)
}

pub fn decode_projection_ref(bytes: &[u8]) -> Result<ProjectionRef> {
    serde_json::from_slice(bytes)
        .map_err(|e| Error::Corruption(format!("invalid projection catalog record: {e}")))
}

pub fn encode_inode(inode: &ProjectedInode) -> Result<Vec<u8>> {
    let name_bytes = inode.name.as_bytes();
    let path_bytes = inode.full_path.as_bytes();
    let name_len = u16::try_from(name_bytes.len())
        .map_err(|_| Error::InvalidArgument("projected inode name exceeds u16"))?;
    let path_len = u32::try_from(path_bytes.len())
        .map_err(|_| Error::InvalidArgument("projected inode full_path exceeds u32"))?;
    let span_count = u32::try_from(inode.spans.len())
        .map_err(|_| Error::InvalidArgument("projected inode span count exceeds u32"))?;

    let mut out =
        Vec::with_capacity(64 + name_bytes.len() + path_bytes.len() + inode.spans.len() * 114);
    out.extend_from_slice(INODE_MAGIC);
    out.extend_from_slice(&inode.inode.to_be_bytes());
    out.extend_from_slice(&inode.parent_inode.to_be_bytes());
    out.push(match inode.kind {
        ProjectedInodeKind::Directory => KIND_DIR,
        ProjectedInodeKind::File => KIND_FILE,
    });
    out.extend_from_slice(&inode.mode.to_be_bytes());
    out.extend_from_slice(&inode.size_bytes.to_be_bytes());
    out.extend_from_slice(&inode.mtime_secs.to_be_bytes());
    out.extend_from_slice(&name_len.to_be_bytes());
    out.extend_from_slice(name_bytes);
    out.extend_from_slice(&path_len.to_be_bytes());
    out.extend_from_slice(path_bytes);
    out.extend_from_slice(&span_count.to_be_bytes());
    for span in &inode.spans {
        let rcpt_len = u16::try_from(span.receipt_bytes.len())
            .map_err(|_| Error::InvalidArgument("projected span receipt_bytes exceeds u16"))?;
        out.extend_from_slice(&span.logical_offset.to_be_bytes());
        out.extend_from_slice(&span.length.to_be_bytes());
        out.extend_from_slice(&span.chunk_id);
        out.extend_from_slice(&rcpt_len.to_be_bytes());
        out.extend_from_slice(&span.receipt_bytes);
    }
    if out.len() > volume::tree::MAX_VALUE_BYTES {
        return Err(Error::InvalidArgument(
            "encoded projected inode exceeds volume value limit",
        ));
    }
    Ok(out)
}

pub fn decode_inode(bytes: &[u8]) -> Result<ProjectedInode> {
    let mut cursor = model::binary::ByteCursor::new(bytes);
    if cursor.read_slice(5)? != INODE_MAGIC {
        return Err(Error::Corruption("invalid projected inode magic".into()));
    }
    let inode = cursor.read_u64_be()?;
    let parent_inode = cursor.read_u64_be()?;
    let kind = match cursor.read_u8()? {
        KIND_DIR => ProjectedInodeKind::Directory,
        KIND_FILE => ProjectedInodeKind::File,
        _ => return Err(Error::Corruption("unknown projected inode kind".into())),
    };
    let mode = cursor.read_u32_be()?;
    let size_bytes = cursor.read_u64_be()?;
    let mtime_secs = cursor.read_u64_be()?;
    let name_len = usize::from(cursor.read_u16_be()?);
    let name = cursor.read_str(name_len)?.to_owned();
    let path_len = cursor.read_u32_be()? as usize;
    let full_path = cursor.read_str(path_len)?.to_owned();
    let span_count = cursor.read_u32_be()? as usize;
    let mut spans = Vec::with_capacity(span_count.min(1024));
    for _ in 0..span_count {
        let logical_offset = cursor.read_u64_be()?;
        let length = cursor.read_u64_be()?;
        let chunk_id = cursor.read_bytes::<32>()?;
        let rcpt_len = usize::from(cursor.read_u16_be()?);
        let receipt_bytes = cursor.read_slice(rcpt_len)?.to_vec();
        spans.push(ProjectedChunkSpan {
            logical_offset,
            length,
            chunk_id,
            receipt_bytes,
        });
    }
    cursor.finish()?;
    Ok(ProjectedInode {
        inode,
        parent_inode,
        name,
        full_path,
        kind,
        size_bytes,
        mode,
        mtime_secs,
        spans,
    })
}
