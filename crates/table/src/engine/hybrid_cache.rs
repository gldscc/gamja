//! Snapshot-version-checked in-memory caches for Payload, Sparse, and Multi-Vector indexes.

use crate::{
    engine::{
        TableEngine,
        codec::corrupt,
        hybrid_codec::{
            ColdSparseManifest, SparseDocRecord, SparseIndexMeta, decode_mv_doc_tokens,
            decode_payload_doc, decode_sparse_bucket, to_bm25_params, to_mv_compression,
        },
        sparse_tiering::load_cold_sparse_manifest_snap,
        store_io::scan_snapshot_prefix,
        write_tx::load_extent_snap,
    },
    keys,
};
use contracts::table::{
    MultiVectorIndexSpec, SparseIndexSpec, SparseMetric, TableId, TableKey, TableSchema,
};
use model::Result;
use parking_lot::RwLock;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};
use vector::{Bm25Params, MultiVectorIndex, PayloadIndex, PayloadValue, sparse::PostingList};
use volume::Snapshot;

pub(crate) struct CachedPayloadIndex {
    pub version: u64,
    pub index: PayloadIndex,
    pub doc_to_key: HashMap<u32, TableKey>,
    pub key_to_doc: HashMap<Vec<u8>, u32>,
}

type HotSparseBuckets = RwLock<HashMap<u32, Arc<BTreeMap<u32, Arc<PostingList>>>>>;

pub(crate) struct CachedSparseIndex {
    pub version: u64,
    pub metric: SparseMetric,
    pub params: Bm25Params,
    pub total_doc_len: u64,
    pub doc_count: u64,
    pub doc_lens: HashMap<u64, u32>,
    pub cold_manifest: Option<Arc<ColdSparseManifest>>,
    hot_buckets: HotSparseBuckets,
}

impl CachedSparseIndex {
    pub fn avg_doc_len(&self) -> f32 {
        if self.doc_count == 0 {
            return 1.0;
        }
        (self.total_doc_len as f64 / self.doc_count as f64).max(1.0) as f32
    }

    pub fn get_or_load_posting_list(
        &self,
        engine: &TableEngine,
        snap: &Snapshot,
        table_id: TableId,
        sidx_id: u32,
        term_id: u32,
    ) -> Result<Option<Arc<PostingList>>> {
        let bucket_id = keys::sparse_bucket_id(term_id);
        if let Some(bucket) = self.hot_buckets.read().get(&bucket_id) {
            return Ok(bucket.get(&term_id).cloned());
        }

        let ext_key = keys::sparse_extent_key(table_id, sidx_id, bucket_id)?;
        if snap.get(&ext_key)?.is_some() {
            let (_ext, bytes) = load_extent_snap(snap, &ext_key)?;
            let decoded = decode_sparse_bucket(&bytes)?;
            let wrapped: BTreeMap<u32, Arc<PostingList>> = decoded
                .into_iter()
                .map(|(tid, list)| (tid, Arc::new(list)))
                .collect();
            let arc = Arc::new(wrapped);
            let mut map = self.hot_buckets.write();
            let entry = map.entry(bucket_id).or_insert_with(|| Arc::clone(&arc));
            return Ok(entry.get(&term_id).cloned());
        }

        if let Some(cm) = &self.cold_manifest
            && cm.buckets.contains_key(&bucket_id)
        {
            let cached_bucket = engine.load_cold_sparse_bucket(table_id, sidx_id, cm, bucket_id)?;
            return Ok(cached_bucket.get(&term_id).map(|l| Arc::new(l.clone())));
        }

        Ok(None)
    }
}

pub(crate) struct CachedMultiVectorIndex {
    pub version: u64,
    pub index: MultiVectorIndex,
}

pub(crate) type PayloadIndexCache = Arc<RwLock<BTreeMap<TableId, Arc<CachedPayloadIndex>>>>;
pub(crate) type SparseIndexCache = Arc<RwLock<BTreeMap<(TableId, u32), Arc<CachedSparseIndex>>>>;
pub(crate) type MultiVectorIndexCache =
    Arc<RwLock<BTreeMap<(TableId, u32), Arc<CachedMultiVectorIndex>>>>;

impl TableEngine {
    pub(crate) fn get_or_open_payload_index(
        &self,
        snap: &Snapshot,
        schema: &TableSchema,
    ) -> Result<Arc<CachedPayloadIndex>> {
        let ver_key = keys::payload_ver_key(schema.id)?;
        let disk_ver = match snap.get(&ver_key)? {
            Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw)?,
            Some(_) => return Err(corrupt("invalid payload_ver length")),
            None => 0,
        };
        if let Some(cached) = self.payload_indexes.read().get(&schema.id)
            && cached.version == disk_ver
        {
            return Ok(Arc::clone(cached));
        }

        let mut index = PayloadIndex::new();
        for spec in &schema.payload_indexes {
            let ftype = match spec.field_type {
                contracts::table::PayloadFieldType::Keyword => vector::PayloadFieldType::Keyword,
                contracts::table::PayloadFieldType::Numeric => vector::PayloadFieldType::Numeric,
                contracts::table::PayloadFieldType::Bool => vector::PayloadFieldType::Bool,
                contracts::table::PayloadFieldType::TagSet => vector::PayloadFieldType::TagSet,
            };
            index.define_field(&spec.attribute, ftype)?;
        }

        let mut doc_to_key = HashMap::new();
        let mut key_to_doc = HashMap::new();
        let dkey_prefix = keys::doc_key_prefix(schema.id)?;
        scan_snapshot_prefix(snap, &dkey_prefix, None, true, |k, v| {
            let doc_id = keys::decode_doc_key_id(schema.id, k)?;
            let table_key = keys::decode_composite_table_key(v)?;
            doc_to_key.insert(doc_id, table_key);
            key_to_doc.insert(v.to_vec(), doc_id);
            Ok(true)
        })?;

        let pdoc_prefix = keys::payload_doc_prefix(schema.id)?;
        scan_snapshot_prefix(snap, &pdoc_prefix, None, true, |k, v| {
            let doc_id = keys::decode_payload_doc_id(schema.id, k)?;
            let attrs = decode_payload_doc(v)?;
            let refs: Vec<(&str, PayloadValue)> = attrs
                .iter()
                .map(|(name, val)| (name.as_str(), val.clone()))
                .collect();
            index.upsert_doc(doc_id, &refs)?;
            Ok(true)
        })?;

        let opened = Arc::new(CachedPayloadIndex {
            version: disk_ver,
            index,
            doc_to_key,
            key_to_doc,
        });
        let mut guard = self.payload_indexes.write();
        if let Some(existing) = guard.get(&schema.id)
            && existing.version == disk_ver
        {
            return Ok(Arc::clone(existing));
        }
        guard.insert(schema.id, Arc::clone(&opened));
        Ok(opened)
    }

    pub(crate) fn get_or_open_sparse_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &SparseIndexSpec,
    ) -> Result<Arc<CachedSparseIndex>> {
        let sidx_id = keys::deterministic_index_id(&spec.name);
        let meta_key = keys::sparse_meta_key(table_id, sidx_id)?;
        let meta = match snap.get(&meta_key)? {
            Some(raw) => SparseIndexMeta::decode(&raw)?,
            None => SparseIndexMeta::default(),
        };
        if let Some(cached) = self.sparse_indexes.read().get(&(table_id, sidx_id))
            && cached.version == meta.version
        {
            return Ok(Arc::clone(cached));
        }

        let params = to_bm25_params(spec.metric)?;
        let cold_manifest = load_cold_sparse_manifest_snap(snap, table_id, sidx_id)?.map(Arc::new);
        let mut doc_lens = HashMap::with_capacity(meta.doc_count.min(4096) as usize);
        let sdoc_prefix = keys::sparse_doc_prefix(table_id, sidx_id)?;
        scan_snapshot_prefix(snap, &sdoc_prefix, None, true, |k, v| {
            let doc_id = keys::decode_sparse_doc_id(table_id, sidx_id, k)?;
            let rec = SparseDocRecord::decode(v)?;
            doc_lens.insert(u64::from(doc_id), rec.doc_len.max(1));
            Ok(true)
        })?;

        let opened = Arc::new(CachedSparseIndex {
            version: meta.version,
            metric: spec.metric,
            params,
            total_doc_len: meta.total_doc_len,
            doc_count: meta.doc_count,
            doc_lens,
            cold_manifest,
            hot_buckets: RwLock::new(HashMap::new()),
        });
        let mut guard = self.sparse_indexes.write();
        if let Some(existing) = guard.get(&(table_id, sidx_id))
            && existing.version == meta.version
        {
            return Ok(Arc::clone(existing));
        }
        guard.insert((table_id, sidx_id), Arc::clone(&opened));
        Ok(opened)
    }

    pub(crate) fn get_or_open_multivec_index(
        &self,
        snap: &Snapshot,
        table_id: TableId,
        spec: &MultiVectorIndexSpec,
    ) -> Result<Arc<CachedMultiVectorIndex>> {
        let mv_id = keys::deterministic_index_id(&spec.name);
        let ver_key = keys::mv_ver_key(table_id, mv_id)?;
        let disk_ver = match snap.get(&ver_key)? {
            Some(raw) if raw.len() == 8 => model::binary::read_u64_be(&raw)?,
            Some(_) => return Err(corrupt("invalid mv_ver length")),
            None => 0,
        };
        if let Some(cached) = self.multivec_indexes.read().get(&(table_id, mv_id))
            && cached.version == disk_ver
        {
            return Ok(Arc::clone(cached));
        }

        let metric = crate::engine::codec::to_vector_metric(spec.metric);
        let compression = to_mv_compression(spec.compression);
        let mut index =
            MultiVectorIndex::with_metric(spec.dimensions as usize, compression, metric)?;
        let prefix = keys::mv_extent_index_prefix(table_id, mv_id)?;
        scan_snapshot_prefix(snap, &prefix, None, true, |k, _v| {
            let doc_id = keys::decode_mv_extent_doc_id(table_id, mv_id, k)?;
            let (_ext, bytes) = load_extent_snap(snap, k)?;
            let tokens = decode_mv_doc_tokens(&bytes)?;
            index.upsert_doc_vecs(u64::from(doc_id), &tokens)?;
            Ok(true)
        })?;

        let opened = Arc::new(CachedMultiVectorIndex {
            version: disk_ver,
            index,
        });
        let mut guard = self.multivec_indexes.write();
        if let Some(existing) = guard.get(&(table_id, mv_id))
            && existing.version == disk_ver
        {
            return Ok(Arc::clone(existing));
        }
        guard.insert((table_id, mv_id), Arc::clone(&opened));
        Ok(opened)
    }
}

pub(crate) fn resolve_doc_key_from_snap(
    snap: &Snapshot,
    table_id: TableId,
    doc_id: u32,
) -> Result<Option<TableKey>> {
    let k = keys::doc_key_by_id(table_id, doc_id)?;
    let Some(raw) = snap.get(&k)? else {
        return Ok(None);
    };
    keys::decode_composite_table_key(&raw).map(Some)
}

pub(crate) fn resolve_doc_id_from_snap(
    snap: &Snapshot,
    table_id: TableId,
    key: &TableKey,
) -> Result<Option<u32>> {
    let comp = key.encode_composite_key()?;
    let k = keys::doc_map_key(table_id, &comp)?;
    let Some(raw) = snap.get(&k)? else {
        return Ok(None);
    };
    if raw.len() != 4 {
        return Err(corrupt("invalid doc_map length"));
    }
    Ok(Some(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])))
}
