use crate::model::*;
use ::model::{ChunkId, DatasetId, OperationId, PreparedReceipt};
use kv::TableDefinition;

pub(crate) const TREE_OWNERS: TableDefinition<u64, u64> = TableDefinition::new("tree_owners");
pub(crate) const TREE_STAGES: TableDefinition<u64, u64> = TableDefinition::new("tree_stages");
pub(crate) const RETIRED_TREES: TableDefinition<u64, u64> = TableDefinition::new("retired_trees");
pub(crate) const SYSTEM: TableDefinition<&str, u64> = TableDefinition::new("system");
pub(crate) const NODES: TableDefinition<u64, &[u8]> = TableDefinition::new("nodes");
pub(crate) const ENTRIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("entries");
pub(crate) const COOKIES: TableDefinition<&[u8], &[u8]> = TableDefinition::new("cookies");
pub(crate) const STAGES: TableDefinition<u64, &[u8]> = TableDefinition::new("stages");
pub(crate) const PROPERTIES: TableDefinition<u64, &[u8]> = TableDefinition::new("file_properties");
pub(crate) const OBJECT_META: TableDefinition<u64, &[u8]> = TableDefinition::new("object_metadata");
pub(crate) const BLOCKS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("blocks");
pub(crate) const PREPARING: TableDefinition<&[u8], &[u8]> = TableDefinition::new("preparing");
pub(crate) const TRUNCATES: TableDefinition<u64, u64> = TableDefinition::new("truncates");
pub(crate) const DECISIONS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("decisions");
pub const BLOCK_BYTES: usize = 64 * 1024;
pub(crate) const MAX_IO: usize = 1024 * 1024;
pub(crate) const MAX_NODE_BYTES: usize = 4300;
pub(crate) const RECEIPT_BYTES: usize = 64;

pub(crate) fn backend(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    let e: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
    Error::Storage(match e.downcast::<::model::Error>() {
        Ok(e) => *e,
        Err(e) => ::model::Error::Backend(e),
    })
}
pub(crate) fn corrupt(message: &str) -> Error {
    Error::Storage(::model::Error::Corruption(message.into()))
}
pub(crate) fn uncertain(e: impl std::error::Error + Send + Sync + 'static) -> Error {
    let e: Box<dyn std::error::Error + Send + Sync> = Box::new(e);
    Error::Storage(match e.downcast::<::model::Error>() {
        Ok(e) => *e,
        Err(e) => ::model::Error::OutcomeUnknown(e.to_string()),
    })
}

pub(crate) fn name_key(parent: u64, name: &str) -> Result<Vec<u8>> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\0')
    {
        return Err(Error::Invalid);
    }
    let mut key = parent.to_be_bytes().to_vec();
    key.extend_from_slice(name.as_bytes());
    Ok(key)
}
pub(crate) fn block_key(inode: u64, block: u64) -> [u8; 16] {
    let mut key = [0; 16];
    key[..8].copy_from_slice(&inode.to_be_bytes());
    key[8..].copy_from_slice(&block.to_be_bytes());
    key
}
pub(crate) fn operation_key(dataset: DatasetId, operation: OperationId) -> [u8; 24] {
    let mut key = [0; 24];
    key[..8].copy_from_slice(&dataset.0.to_be_bytes());
    key[8..].copy_from_slice(&operation.0.to_be_bytes());
    key
}
pub(crate) fn encode_receipt(r: &PreparedReceipt) -> [u8; RECEIPT_BYTES] {
    let mut b = [0; RECEIPT_BYTES];
    b[..8].copy_from_slice(&r.dataset_id.0.to_be_bytes());
    b[8..24].copy_from_slice(&r.operation_id.0.to_be_bytes());
    b[24..56].copy_from_slice(&r.content_hash.0);
    b[56..].copy_from_slice(&r.logical_bytes.to_be_bytes());
    b
}
pub(crate) fn decode_receipt(b: &[u8]) -> Result<PreparedReceipt> {
    if b.len() != RECEIPT_BYTES {
        return Err(corrupt("invalid block receipt"));
    }
    Ok(PreparedReceipt {
        dataset_id: DatasetId(u64::from_be_bytes(b[..8].try_into().unwrap())),
        operation_id: OperationId(u128::from_be_bytes(b[8..24].try_into().unwrap())),
        content_hash: ChunkId(b[24..56].try_into().unwrap()),
        logical_bytes: u64::from_be_bytes(b[56..].try_into().unwrap()),
    })
}

pub(crate) fn overlay_length(receipt: &PreparedReceipt, dataset: DatasetId) -> Result<usize> {
    if receipt.dataset_id != dataset || receipt.logical_bytes > BLOCK_BYTES as u64 {
        return Err(corrupt("invalid filesystem block"));
    }
    Ok(receipt.logical_bytes as usize)
}

pub(crate) fn validate_base_receipt(receipt: &PreparedReceipt, dataset: DatasetId) -> Result<()> {
    if receipt.dataset_id != dataset {
        return Err(corrupt(
            "filesystem base receipt belongs to another dataset",
        ));
    }
    Ok(())
}

pub(crate) fn encode_node(n: &Node) -> Vec<u8> {
    let a = &n.attrs;
    let mut b = Vec::with_capacity(160 + n.target.len());
    b.push(3);
    for v in [a.inode, a.generation, a.size, a.change, n.parent] {
        b.extend(v.to_be_bytes());
    }
    b.push(match a.kind {
        Kind::File => 0,
        Kind::Directory => 1,
        Kind::Symlink => 2,
    });
    for v in [a.mode, a.uid, a.gid, a.nlink] {
        b.extend(v.to_be_bytes());
    }
    for t in [a.atime, a.mtime, a.ctime] {
        b.extend(t.seconds.to_be_bytes());
        b.extend(t.nanos.to_be_bytes());
    }
    b.push(u8::from(a.exclusive_verifier.is_some()));
    b.extend(a.exclusive_verifier.unwrap_or_default());
    b.extend(n.data_change.to_be_bytes());
    b.push(u8::from(n.base.is_some()));
    if let Some(base) = &n.base {
        b.extend(encode_receipt(base));
        b.extend(n.base_visible.to_be_bytes());
    }
    b.extend((n.target.len() as u32).to_be_bytes());
    b.extend(n.target.as_bytes());
    b
}

pub(crate) fn decode_node(mut b: &[u8]) -> Result<Node> {
    if b.len() > MAX_NODE_BYTES {
        return Err(corrupt("oversized inode"));
    }
    fn take<const N: usize>(b: &mut &[u8]) -> Result<[u8; N]> {
        if b.len() < N {
            return Err(corrupt("truncated inode"));
        }
        let (v, r) = b.split_at(N);
        *b = r;
        Ok(v.try_into().unwrap())
    }
    let version = take::<1>(&mut b)?[0];
    if version != 1 && version != 2 && version != 3 {
        return Err(corrupt("unknown inode format"));
    }
    let inode = u64::from_be_bytes(take(&mut b)?);
    let generation = u64::from_be_bytes(take(&mut b)?);
    let size = u64::from_be_bytes(take(&mut b)?);
    let change = u64::from_be_bytes(take(&mut b)?);
    let parent = u64::from_be_bytes(take(&mut b)?);
    let kind = match take::<1>(&mut b)?[0] {
        0 => Kind::File,
        1 => Kind::Directory,
        2 => Kind::Symlink,
        _ => return Err(corrupt("invalid inode kind")),
    };
    let mode = u32::from_be_bytes(take(&mut b)?);
    let uid = u32::from_be_bytes(take(&mut b)?);
    let gid = u32::from_be_bytes(take(&mut b)?);
    let nlink = u32::from_be_bytes(take(&mut b)?);
    fn time(b: &mut &[u8]) -> Result<Time> {
        let seconds = i64::from_be_bytes(take(b)?);
        let nanos = u32::from_be_bytes(take(b)?);
        if nanos >= 1_000_000_000 {
            return Err(corrupt("invalid inode time"));
        }
        Ok(Time { seconds, nanos })
    }
    let atime = time(&mut b)?;
    let mtime = time(&mut b)?;
    let ctime = time(&mut b)?;
    let present = take::<1>(&mut b)?[0];
    let verifier = take(&mut b)?;
    if present > 1 {
        return Err(corrupt("invalid verifier flag"));
    }
    let exclusive_verifier = if present == 1 { Some(verifier) } else { None };
    let data_change = if version >= 2 {
        u64::from_be_bytes(take(&mut b)?)
    } else {
        change
    };
    let (base, base_visible) = if version >= 3 {
        match take::<1>(&mut b)?[0] {
            0 => (None, 0),
            1 => {
                let base = decode_receipt(&take::<64>(&mut b)?)?;
                let visible = u64::from_be_bytes(take(&mut b)?);
                if kind != Kind::File || visible > base.logical_bytes {
                    return Err(corrupt("invalid base extent"));
                }
                (Some(base), visible)
            }
            _ => return Err(corrupt("invalid base flag")),
        }
    } else {
        (None, 0)
    };
    let len = u32::from_be_bytes(take(&mut b)?) as usize;
    if len > 4096 || len != b.len() || inode == 0 || generation == 0 {
        return Err(corrupt("invalid inode length or ID"));
    }
    let target = std::str::from_utf8(b)
        .map_err(|_| corrupt("invalid symlink encoding"))?
        .to_owned();
    Ok(Node {
        data_change,
        base,
        base_visible,
        attrs: Attributes {
            inode,
            generation,
            kind,
            size,
            mode,
            uid,
            gid,
            nlink,
            change,
            atime,
            mtime,
            ctime,
            exclusive_verifier,
        },
        parent,
        target,
    })
}
