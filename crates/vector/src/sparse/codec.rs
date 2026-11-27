//! Compact deterministic binary codec for sparse posting blocks, posting lists, and
//! Block-Max WAND indexes using [`model::binary`] with zero panics and BLAKE3 integrity.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};

use model::binary::ByteCursor;

use super::{
    bm25::{BLOCK_SIZE, Bm25Params, PostingBlock, PostingList},
    wand::BlockMaxWandIndex,
};
use crate::{Error, Result};

/// Magic bytes for a serialized sparse [`PostingBlock`] (`GJSBLK01`).
pub const SPARSE_BLOCK_MAGIC: [u8; 8] = *b"GJSBLK01";

/// Magic bytes for a serialized sparse [`PostingList`] (`GJSLST01`).
pub const SPARSE_LIST_MAGIC: [u8; 8] = *b"GJSLST01";

/// Magic bytes for a serialized [`BlockMaxWandIndex`] (`GJSIDX01`).
pub const SPARSE_INDEX_MAGIC: [u8; 8] = *b"GJSIDX01";

const FORMAT_VERSION: u32 = 1;
const BLAKE3_LEN: usize = 32;

fn verify_magic_and_trailer<'a>(
    bytes: &'a [u8],
    expected_magic: &[u8; 8],
) -> Result<ByteCursor<'a>> {
    if bytes.len() < 8 + 4 + BLAKE3_LEN {
        return Err(Error::Corruption("truncated sparse codec payload".into()));
    }
    let split = bytes.len() - BLAKE3_LEN;
    let (payload, trailer) = bytes.split_at(split);
    if blake3::hash(payload).as_bytes() != trailer {
        return Err(Error::Corruption(
            "sparse codec BLAKE3 checksum mismatch".into(),
        ));
    }
    let mut cur = ByteCursor::new(payload);
    let magic = cur.read_bytes::<8>()?;
    if &magic != expected_magic {
        return Err(Error::Corruption(
            "invalid sparse codec magic header".into(),
        ));
    }
    let version = cur.read_u32_le()?;
    if version != FORMAT_VERSION {
        return Err(Error::Corruption(format!(
            "unsupported sparse codec version {version}"
        )));
    }
    Ok(cur)
}

fn append_trailer(out: &mut Vec<u8>) {
    let hash = blake3::hash(out);
    out.extend_from_slice(hash.as_bytes());
}

fn write_block_body(block: &PostingBlock, out: &mut Vec<u8>) -> Result<()> {
    if block.doc_ids.len() != block.weights.len() {
        return Err(Error::InvalidArgument(
            "posting block doc_ids and weights length mismatch",
        ));
    }
    if block.doc_ids.is_empty() || block.doc_ids.len() > BLOCK_SIZE {
        return Err(Error::InvalidArgument(
            "posting block length must be in 1..=BLOCK_SIZE",
        ));
    }
    let count = u16::try_from(block.doc_ids.len())
        .map_err(|_| Error::InvalidArgument("posting block count exceeds u16::MAX"))?;

    out.extend_from_slice(&block.max_doc_id.to_le_bytes());
    out.extend_from_slice(&block.block_max_score.to_le_bytes());
    out.extend_from_slice(&block.built_avg_dl.to_le_bytes());
    out.extend_from_slice(&block.max_tf.to_le_bytes());
    out.extend_from_slice(&block.min_doc_len.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());

    let mut prev = 0u64;
    for (idx, (&doc_id, &w)) in block.doc_ids.iter().zip(block.weights.iter()).enumerate() {
        if idx > 0 && doc_id <= prev {
            return Err(Error::InvalidArgument(
                "posting block doc_ids must be strictly ascending",
            ));
        }
        if !w.is_finite() || w <= 0.0 {
            return Err(Error::InvalidArgument(
                "posting block weight must be finite and positive",
            ));
        }
        prev = doc_id;
        out.extend_from_slice(&doc_id.to_le_bytes());
        out.extend_from_slice(&w.to_le_bytes());
    }
    Ok(())
}

fn read_block_body(cur: &mut ByteCursor<'_>) -> Result<PostingBlock> {
    let max_doc_id = cur.read_u64_le()?;
    let block_max_score = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let built_avg_dl = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let max_tf = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let min_doc_len = cur.read_u32_le()?;
    let count = cur.read_u16_le()? as usize;

    if count == 0 || count > BLOCK_SIZE {
        return Err(Error::Corruption(format!(
            "invalid sparse posting block count {count}"
        )));
    }
    if !block_max_score.is_finite() || !built_avg_dl.is_finite() || !max_tf.is_finite() {
        return Err(Error::Corruption(
            "non-finite metadata in sparse posting block".into(),
        ));
    }

    let mut doc_ids = Vec::with_capacity(count);
    let mut weights = Vec::with_capacity(count);
    let mut prev = 0u64;
    for idx in 0..count {
        let doc_id = cur.read_u64_le()?;
        let w = f32::from_le_bytes(cur.read_bytes::<4>()?);
        if idx > 0 && doc_id <= prev {
            return Err(Error::Corruption(
                "sparse posting block doc_ids are not strictly ascending".into(),
            ));
        }
        if !w.is_finite() || w <= 0.0 {
            return Err(Error::Corruption(
                "sparse posting block contains non-positive or non-finite weight".into(),
            ));
        }
        prev = doc_id;
        doc_ids.push(doc_id);
        weights.push(w);
    }
    if prev != max_doc_id {
        return Err(Error::Corruption(
            "sparse posting block max_doc_id mismatch".into(),
        ));
    }

    Ok(PostingBlock {
        max_doc_id,
        block_max_score,
        built_avg_dl,
        max_tf,
        min_doc_len,
        doc_ids,
        weights,
    })
}

/// Encodes a single 128-doc [`PostingBlock`] into deterministic `GJSBLK01` bytes with BLAKE3 trailer.
pub fn encode_posting_block(block: &PostingBlock) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(12 + 26 + block.doc_ids.len() * 12 + BLAKE3_LEN);
    out.extend_from_slice(&SPARSE_BLOCK_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    write_block_body(block, &mut out)?;
    append_trailer(&mut out);
    Ok(out)
}

/// Decodes and verifies a `GJSBLK01` sparse [`PostingBlock`].
pub fn decode_posting_block(bytes: &[u8]) -> Result<PostingBlock> {
    let mut cur = verify_magic_and_trailer(bytes, &SPARSE_BLOCK_MAGIC)?;
    let block = read_block_body(&mut cur)?;
    cur.finish()?;
    Ok(block)
}

/// Encodes a term's [`PostingList`] into deterministic `GJSLST01` bytes suitable for 1-hop extent storage.
pub fn encode_posting_list(term_id: u32, list: &PostingList) -> Result<Vec<u8>> {
    let block_count = u32::try_from(list.blocks.len())
        .map_err(|_| Error::InvalidArgument("posting list block count exceeds u32::MAX"))?;
    let mut out = Vec::with_capacity(12 + 16 + list.blocks.len() * 64 + BLAKE3_LEN);
    out.extend_from_slice(&SPARSE_LIST_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&term_id.to_le_bytes());
    out.extend_from_slice(&list.doc_freq.to_le_bytes());
    out.extend_from_slice(&block_count.to_le_bytes());
    for block in &list.blocks {
        write_block_body(block, &mut out)?;
    }
    append_trailer(&mut out);
    Ok(out)
}

/// Decodes and verifies a `GJSLST01` sparse [`PostingList`].
pub fn decode_posting_list(bytes: &[u8]) -> Result<(u32, PostingList)> {
    let mut cur = verify_magic_and_trailer(bytes, &SPARSE_LIST_MAGIC)?;
    let term_id = cur.read_u32_le()?;
    let doc_freq = cur.read_u64_le()?;
    let block_count = cur.read_u32_le()? as usize;
    let mut blocks = Vec::with_capacity(block_count.min(1024));
    let mut actual_postings = 0u64;
    let mut prev_max_doc: Option<u64> = None;

    for _ in 0..block_count {
        let blk = read_block_body(&mut cur)?;
        let first_doc = blk.doc_ids[0];
        if let Some(prev) = prev_max_doc
            && first_doc <= prev
        {
            return Err(Error::Corruption(
                "sparse posting list blocks are not strictly ordered".into(),
            ));
        }
        prev_max_doc = Some(blk.max_doc_id);
        actual_postings = actual_postings.saturating_add(blk.doc_ids.len() as u64);
        blocks.push(blk);
    }
    if actual_postings != doc_freq {
        return Err(Error::Corruption(
            "sparse posting list doc_freq does not match posting count".into(),
        ));
    }
    cur.finish()?;
    Ok((term_id, PostingList { blocks, doc_freq }))
}

/// Encodes an entire [`BlockMaxWandIndex`] into deterministic `GJSIDX01` bytes.
pub fn encode_wand_index(index: &BlockMaxWandIndex) -> Result<Vec<u8>> {
    index.params.validate()?;
    let doc_count = u32::try_from(index.doc_lens.len())
        .map_err(|_| Error::InvalidArgument("index doc count exceeds u32::MAX"))?;
    let term_count = u32::try_from(index.lists.len())
        .map_err(|_| Error::InvalidArgument("index term count exceeds u32::MAX"))?;

    let mut out = Vec::with_capacity(64 + index.doc_lens.len() * 12 + BLAKE3_LEN);
    out.extend_from_slice(&SPARSE_INDEX_MAGIC);
    out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&index.params.k1.to_le_bytes());
    out.extend_from_slice(&index.params.b.to_le_bytes());
    out.extend_from_slice(&index.total_doc_len.to_le_bytes());
    out.extend_from_slice(&doc_count.to_le_bytes());
    out.extend_from_slice(&term_count.to_le_bytes());

    let mut sorted_docs: Vec<(u64, u32)> =
        index.doc_lens.iter().map(|(&id, &dl)| (id, dl)).collect();
    sorted_docs.sort_unstable_by_key(|&(id, _)| id);
    for (doc_id, dl) in sorted_docs {
        out.extend_from_slice(&doc_id.to_le_bytes());
        out.extend_from_slice(&dl.to_le_bytes());
    }

    for (&term_id, list) in &index.lists {
        let block_count = u32::try_from(list.blocks.len())
            .map_err(|_| Error::InvalidArgument("posting list block count exceeds u32::MAX"))?;
        out.extend_from_slice(&term_id.to_le_bytes());
        out.extend_from_slice(&list.doc_freq.to_le_bytes());
        out.extend_from_slice(&block_count.to_le_bytes());
        for block in &list.blocks {
            write_block_body(block, &mut out)?;
        }
    }

    append_trailer(&mut out);
    Ok(out)
}

/// Decodes and verifies a `GJSIDX01` [`BlockMaxWandIndex`].
pub fn decode_wand_index(bytes: &[u8]) -> Result<BlockMaxWandIndex> {
    let mut cur = verify_magic_and_trailer(bytes, &SPARSE_INDEX_MAGIC)?;
    let k1 = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let b = f32::from_le_bytes(cur.read_bytes::<4>()?);
    let params = Bm25Params { k1, b };
    params
        .validate()
        .map_err(|e| Error::Corruption(format!("invalid BM25 params in index: {e}")))?;

    let total_doc_len = cur.read_u64_le()?;
    let doc_count = cur.read_u32_le()? as usize;
    let term_count = cur.read_u32_le()? as usize;

    let mut doc_lens = HashMap::with_capacity(doc_count.min(4096));
    let mut sum_dl = 0u64;
    for _ in 0..doc_count {
        let doc_id = cur.read_u64_le()?;
        let dl = cur.read_u32_le()?;
        if doc_lens.insert(doc_id, dl).is_some() {
            return Err(Error::Corruption(format!(
                "duplicate doc_id {doc_id} in sparse index header"
            )));
        }
        sum_dl = sum_dl.saturating_add(dl as u64);
    }
    if sum_dl != total_doc_len {
        return Err(Error::Corruption(
            "sparse index total_doc_len mismatch".into(),
        ));
    }

    let mut lists = BTreeMap::new();
    let mut doc_terms: HashMap<u64, Vec<u32>> = HashMap::with_capacity(doc_lens.len());
    for _ in 0..term_count {
        let term_id = cur.read_u32_le()?;
        let doc_freq = cur.read_u64_le()?;
        let block_count = cur.read_u32_le()? as usize;
        let mut blocks = Vec::with_capacity(block_count.min(1024));
        let mut actual_postings = 0u64;
        let mut prev_max_doc: Option<u64> = None;
        for _ in 0..block_count {
            let blk = read_block_body(&mut cur)?;
            if let Some(prev) = prev_max_doc
                && blk.doc_ids[0] <= prev
            {
                return Err(Error::Corruption(
                    "sparse index posting list blocks out of order".into(),
                ));
            }
            prev_max_doc = Some(blk.max_doc_id);
            for &doc_id in &blk.doc_ids {
                doc_terms.entry(doc_id).or_default().push(term_id);
            }
            actual_postings = actual_postings.saturating_add(blk.doc_ids.len() as u64);
            blocks.push(blk);
        }
        if actual_postings != doc_freq {
            return Err(Error::Corruption(
                "sparse index posting list doc_freq mismatch".into(),
            ));
        }
        if lists
            .insert(term_id, PostingList { blocks, doc_freq })
            .is_some()
        {
            return Err(Error::Corruption(format!(
                "duplicate term_id {term_id} in sparse index"
            )));
        }
    }
    cur.finish()?;

    Ok(BlockMaxWandIndex {
        params,
        lists,
        doc_lens,
        doc_terms,
        total_doc_len,
    })
}
