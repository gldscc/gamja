//! Visible logical-byte accounting for namespace subtrees.
//!
//! The durable per-dataset counter equals the sum of `size` over distinct regular-file inodes
//! reachable from the live root. Private copy stages and retired trees are unreachable, so the
//! counter changes only when a subtree becomes visible (staged root swap) or invisible (tree
//! replacement), inside that same namespace transaction. Background reaping never accounts.
use crate::{directory::common::*, format::*, model::*};
use contracts::files::FileKind;
use kv::{ReadTransaction, WriteTransaction};
use std::collections::BTreeMap;

const PAGE: usize = 64;
/// Upper bound on hard links that a replacement detaches eagerly in its own transaction.
const MAX_SHARED_LINKS: usize = 64;

type Row = (Vec<u8>, u64, u64);

/// A multi-link file inside a replaced subtree that stays visible through outside links.
struct SharedFile {
    node: Node,
    links: Vec<(u64, String, u64)>,
}

struct Usage {
    exclusive_bytes: u64,
    shared: Vec<SharedFile>,
}

fn decode_row(key: &[u8], value: &[u8]) -> Result<Row> {
    if value.len() != 16 || key.len() < 8 {
        return Err(corrupt("invalid directory entry"));
    }
    let mut cursor = ::model::binary::ByteCursor::new(value);
    Ok((key.to_vec(), cursor.read_u64_be()?, cursor.read_u64_be()?))
}

fn page_bounds(dir: u64, after: Option<&[u8]>) -> (std::ops::Bound<Vec<u8>>, [u8; 8]) {
    let prefix = dir.to_be_bytes();
    let lower = after.map_or(std::ops::Bound::Included(prefix.to_vec()), |key| {
        std::ops::Bound::Excluded(key.to_vec())
    });
    (lower, prefix)
}

fn entry_name(key: &[u8]) -> Result<String> {
    std::str::from_utf8(&key[8..])
        .map(str::to_owned)
        .map_err(|_| corrupt("invalid directory entry name"))
}

/// Walk `root` and sum visible file bytes. With `track_links`, multi-link files whose links are
/// not all inside the subtree are returned as `shared` instead of being counted as exclusive.
fn walk(
    root: u64,
    mut page: impl FnMut(u64, Option<&[u8]>) -> Result<Vec<Row>>,
    mut load: impl FnMut(u64) -> Result<Node>,
    track_links: bool,
) -> Result<Usage> {
    let mut dirs = vec![root];
    let mut multi: BTreeMap<u64, SharedFile> = BTreeMap::new();
    let mut tracked_links = 0usize;
    let mut exclusive_bytes = 0u64;
    while let Some(dir) = dirs.pop() {
        let mut after: Option<Vec<u8>> = None;
        loop {
            let rows = page(dir, after.as_deref())?;
            let full = rows.len() == PAGE;
            after = rows.last().map(|row| row.0.clone());
            for (key, inode, cookie) in rows {
                let node = load(inode)?;
                match node.attrs.kind {
                    FileKind::Directory => dirs.push(inode),
                    FileKind::File if node.attrs.nlink <= 1 => {
                        exclusive_bytes = exclusive_bytes.saturating_add(node.attrs.size);
                    }
                    FileKind::File => {
                        let file = multi.entry(inode).or_insert_with(|| SharedFile {
                            node,
                            links: Vec::new(),
                        });
                        if track_links {
                            tracked_links += 1;
                            if tracked_links > MAX_SHARED_LINKS {
                                return Err(Error::Resource);
                            }
                            file.links.push((dir, entry_name(&key)?, cookie));
                        }
                    }
                    _ => {}
                }
            }
            if !full {
                break;
            }
        }
    }
    let mut shared = Vec::new();
    for (_, file) in multi {
        if !track_links || file.links.len() >= file.node.attrs.nlink as usize {
            exclusive_bytes = exclusive_bytes.saturating_add(file.node.attrs.size);
        } else {
            shared.push(file);
        }
    }
    Ok(Usage {
        exclusive_bytes,
        shared,
    })
}

fn walk_in(tx: &WriteTransaction, root: u64, track_links: bool) -> Result<Usage> {
    walk(
        root,
        |dir, after| {
            let (lower, prefix) = page_bounds(dir, after);
            let table = tx.open_table(ENTRIES).map_err(backend)?;
            let mut rows = Vec::with_capacity(PAGE);
            for row in table
                .range::<&[u8]>((
                    lower.as_ref().map(Vec::as_slice),
                    std::ops::Bound::Unbounded,
                ))
                .map_err(backend)?
                .take(PAGE)
            {
                let (key, value) = row.map_err(backend)?;
                if !key.value().starts_with(&prefix) {
                    break;
                }
                rows.push(decode_row(key.value(), value.value())?);
            }
            Ok(rows)
        },
        |inode| node_in(tx, inode),
        track_links,
    )
}

/// Visible bytes of a private staged tree that becomes reachable when its root is published.
pub(crate) fn staged_tree_bytes_in(tx: &WriteTransaction, root: u64) -> Result<u64> {
    Ok(walk_in(tx, root, false)?.exclusive_bytes)
}

/// Make a replaced subtree invisible inside the replacing transaction and return the bytes that
/// left the live namespace. Hard links that keep a file reachable from outside the subtree are
/// detached now, so the retired tree only holds exclusive files and reaping never accounts.
pub(crate) fn retire_visible_tree_in(tx: &WriteTransaction, root: u64) -> Result<u64> {
    let usage = walk_in(tx, root, true)?;
    for mut file in usage.shared {
        for (parent, name, cookie) in &file.links {
            erase_entry(tx, *parent, name, *cookie)?;
        }
        let detached = u32::try_from(file.links.len()).map_err(|_| Error::Resource)?;
        file.node.attrs.nlink = file
            .node
            .attrs
            .nlink
            .checked_sub(detached)
            .ok_or_else(|| corrupt("retired link underflow"))?;
        file.node.touch(false)?;
        save_node(tx, &file.node)?;
    }
    Ok(usage.exclusive_bytes)
}

/// Logical bytes of every distinct regular file reachable from the live root at `tx`.
pub fn snapshot_visible_file_bytes(tx: &ReadTransaction) -> ::model::Result<u64> {
    let usage = walk(
        contracts::files::ROOT_INODE,
        |dir, after| {
            let (lower, prefix) = page_bounds(dir, after);
            let table = tx.open_table(ENTRIES).map_err(backend)?;
            let mut rows = Vec::with_capacity(PAGE);
            for row in table
                .range::<&[u8]>((
                    lower.as_ref().map(Vec::as_slice),
                    std::ops::Bound::Unbounded,
                ))
                .map_err(backend)?
                .take(PAGE)
            {
                let (key, value) = row.map_err(backend)?;
                if !key.value().starts_with(&prefix) {
                    break;
                }
                rows.push(decode_row(key.value(), value.value())?);
            }
            Ok(rows)
        },
        |inode| {
            let table = tx.open_table(NODES).map_err(backend)?;
            let node = decode_node(
                table
                    .get(inode)
                    .map_err(backend)?
                    .ok_or(Error::Stale)?
                    .value(),
            )?;
            if node.attrs.inode != inode {
                return Err(corrupt("inode identity mismatch"));
            }
            Ok(node)
        },
        false,
    );
    usage
        .map(|usage| usage.exclusive_bytes)
        .map_err(|error| match error {
            Error::Storage(error) => error,
            _ => ::model::Error::corruption("invalid filesystem snapshot record"),
        })
}
