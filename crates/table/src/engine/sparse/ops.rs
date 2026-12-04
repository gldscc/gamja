//! Sparse `PostingList` block mutation and Block-Max WAND query execution re-exports.

use model::{Error, Result};
use std::collections::BTreeMap;
use vector::sparse::{BLOCK_SIZE, Bm25Params, PostingBlock, PostingList, bm25_tf};

pub use vector::sparse::{SparseScoreMode, WandSearchScratch, wand_search_lists_with_scratch};

fn new_block() -> PostingBlock {
    PostingBlock {
        max_doc_id: 0,
        block_max_score: 0.0,
        built_avg_dl: 0.0,
        max_tf: 0.0,
        min_doc_len: u32::MAX,
        doc_ids: Vec::new(),
        weights: Vec::new(),
    }
}

fn refresh_block_exact<F: FnMut(u64) -> Result<u32>>(
    blk: &mut PostingBlock,
    avg_dl: f32,
    params: Bm25Params,
    lookup_dl: &mut F,
) -> Result<()> {
    if blk.doc_ids.is_empty() {
        *blk = new_block();
        return Ok(());
    }
    blk.max_doc_id = blk.doc_ids[blk.doc_ids.len() - 1];
    let mut max_tf = 0.0f32;
    let mut min_dl = u32::MAX;
    let mut max_bm25 = 0.0f32;
    for (&doc_id, &w) in blk.doc_ids.iter().zip(blk.weights.iter()) {
        max_tf = max_tf.max(w);
        let dl = lookup_dl(doc_id)?;
        min_dl = min_dl.min(dl);
        max_bm25 = max_bm25.max(bm25_tf(w, dl as f32, avg_dl, params));
    }
    blk.max_tf = max_tf;
    blk.min_doc_len = min_dl;
    blk.built_avg_dl = avg_dl;
    blk.block_max_score = max_bm25;
    Ok(())
}

/// Inserts or updates `(doc_id, weight)` inside `list`, keeping 128-doc block invariants intact.
pub fn posting_list_upsert<F: FnMut(u64) -> Result<u32>>(
    list: &mut PostingList,
    doc_id: u64,
    weight: f32,
    doc_len: u32,
    avg_dl: f32,
    params: Bm25Params,
    lookup_dl: &mut F,
) -> Result<()> {
    if !weight.is_finite() || weight <= 0.0 {
        return Err(Error::InvalidArgument(
            "sparse posting weight must be finite and positive".into(),
        ));
    }
    let dl = doc_len.max(1);
    if list.blocks.is_empty() {
        let mut blk = new_block();
        blk.doc_ids.push(doc_id);
        blk.weights.push(weight);
        blk.max_doc_id = doc_id;
        blk.max_tf = weight;
        blk.min_doc_len = dl;
        blk.built_avg_dl = avg_dl;
        blk.block_max_score = bm25_tf(weight, dl as f32, avg_dl, params);
        list.blocks.push(blk);
        list.doc_freq = 1;
        return Ok(());
    }

    let last_idx = list.blocks.len() - 1;
    if doc_id > list.blocks[last_idx].max_doc_id {
        if list.blocks[last_idx].len() < BLOCK_SIZE {
            let blk = &mut list.blocks[last_idx];
            blk.doc_ids.push(doc_id);
            blk.weights.push(weight);
            blk.max_doc_id = doc_id;
            blk.max_tf = blk.max_tf.max(weight);
            blk.min_doc_len = blk.min_doc_len.min(dl);
            blk.built_avg_dl = avg_dl;
            blk.block_max_score = bm25_tf(blk.max_tf, blk.min_doc_len as f32, avg_dl, params);
        } else {
            let mut blk = new_block();
            blk.doc_ids.push(doc_id);
            blk.weights.push(weight);
            blk.max_doc_id = doc_id;
            blk.max_tf = weight;
            blk.min_doc_len = dl;
            blk.built_avg_dl = avg_dl;
            blk.block_max_score = bm25_tf(weight, dl as f32, avg_dl, params);
            list.blocks.push(blk);
        }
        list.doc_freq = list.doc_freq.saturating_add(1);
        return Ok(());
    }

    let b_idx = list
        .blocks
        .partition_point(|b| b.max_doc_id < doc_id)
        .min(last_idx);
    let blk = &mut list.blocks[b_idx];
    match blk.doc_ids.binary_search(&doc_id) {
        Ok(pos) => {
            blk.weights[pos] = weight;
            refresh_block_exact(blk, avg_dl, params, lookup_dl)?;
        }
        Err(pos) => {
            blk.doc_ids.insert(pos, doc_id);
            blk.weights.insert(pos, weight);
            list.doc_freq = list.doc_freq.saturating_add(1);
            if blk.len() > BLOCK_SIZE {
                let mid = blk.len() / 2;
                let right_ids = blk.doc_ids.split_off(mid);
                let right_ws = blk.weights.split_off(mid);
                refresh_block_exact(blk, avg_dl, params, lookup_dl)?;

                let mut right = new_block();
                right.doc_ids = right_ids;
                right.weights = right_ws;
                refresh_block_exact(&mut right, avg_dl, params, lookup_dl)?;
                list.blocks.insert(b_idx + 1, right);
            } else {
                blk.max_doc_id = blk.doc_ids[blk.doc_ids.len() - 1];
                blk.max_tf = blk.max_tf.max(weight);
                blk.min_doc_len = blk.min_doc_len.min(dl);
                blk.built_avg_dl = avg_dl;
                blk.block_max_score = bm25_tf(blk.max_tf, blk.min_doc_len as f32, avg_dl, params);
            }
        }
    }
    Ok(())
}

/// Removes `doc_id` from `list`, returning `true` if `doc_id` was present.
pub fn posting_list_remove<F: FnMut(u64) -> Result<u32>>(
    list: &mut PostingList,
    doc_id: u64,
    avg_dl: f32,
    params: Bm25Params,
    lookup_dl: &mut F,
) -> Result<bool> {
    let b_idx = list.blocks.partition_point(|b| b.max_doc_id < doc_id);
    if b_idx >= list.blocks.len() {
        return Ok(false);
    }
    let Ok(pos) = list.blocks[b_idx].doc_ids.binary_search(&doc_id) else {
        return Ok(false);
    };
    list.blocks[b_idx].doc_ids.remove(pos);
    list.blocks[b_idx].weights.remove(pos);
    list.doc_freq = list.doc_freq.saturating_sub(1);
    if list.blocks[b_idx].is_empty() {
        list.blocks.remove(b_idx);
    } else {
        refresh_block_exact(&mut list.blocks[b_idx], avg_dl, params, lookup_dl)?;
    }
    Ok(true)
}

/// Executes Block-Max WAND over loaded per-term `PostingList`s (hot or Cold Tier 2).
pub fn wand_search_lists<F: FnMut(u64) -> bool>(
    query_lists: &[(f32, &PostingList)],
    mode: SparseScoreMode<'_>,
    top_k: usize,
    filter: F,
) -> Vec<(u64, f32)> {
    let mut scratch = WandSearchScratch::new();
    wand_search_lists_with_scratch(query_lists, mode, top_k, filter, &mut scratch)
}

/// Merges duplicate query term weights into strictly positive ascending `(term_id, weight)` pairs.
pub fn merge_query_weights(raw: impl IntoIterator<Item = (u32, f32)>) -> Result<Vec<(u32, f32)>> {
    let mut merged: BTreeMap<u32, f32> = BTreeMap::new();
    for (tid, w) in raw {
        if !w.is_finite() || w < 0.0 {
            return Err(Error::InvalidArgument(
                "sparse query weight must be finite and non-negative".into(),
            ));
        }
        if w > 0.0 {
            *merged.entry(tid).or_insert(0.0) += w;
        }
    }
    Ok(merged.into_iter().collect())
}
