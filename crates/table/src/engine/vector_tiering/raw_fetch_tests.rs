use super::{ColdListExtent, ColdVectorManifest};
use crate::{
    engine::{TableEngine, vector_search::LoadedSearchList},
    test_support::temp_store,
};
use bytes::Bytes;
use contracts::slab::{Codec, CompactReport, ContentId, ExtentPtr, SlabId, SlabPort};
use model::{Error, Result, cdc::Sketch};
use parking_lot::Mutex;
use std::{collections::HashMap, io::Read, sync::Arc};
use vector::{
    DistanceMetric, QuantizerKind, RawEncoding,
    spfresh::{PostingList, PostingListId, SpfreshConfig},
};

const DIM: usize = 2;
const CHUNKS_PER_LIST: usize = 64;
const CHUNK_VECS: usize = 2;

#[derive(Default)]
struct ReadSlab {
    chunks: HashMap<ExtentPtr, Bytes>,
    batches: Mutex<Vec<Vec<ExtentPtr>>>,
}

impl ReadSlab {
    fn add_chunk(&mut self, raw: Vec<u8>) -> ExtentPtr {
        let ptr = ExtentPtr {
            content_id: ContentId::from_bytes(&raw),
            slab_id: SlabId(1),
            raw_len: raw.len() as u32,
            stored_len: raw.len() as u32,
            codec: Codec::Raw,
            ..ExtentPtr::ZERO_EXTENT
        };
        self.chunks.insert(ptr, Bytes::from(raw));
        ptr
    }
}

impl SlabPort for ReadSlab {
    fn put(&self, _: &[u8]) -> Result<ExtentPtr> {
        panic!("unexpected slab write")
    }
    fn put_batch(&self, _: &[(&[u8], Sketch)]) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected slab write")
    }
    fn put_stream(&self, _: &mut dyn Read) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected slab write")
    }
    fn put_aligned(&self, _: &[u8], _: usize) -> Result<Vec<ExtentPtr>> {
        panic!("unexpected slab write")
    }
    fn pin(&self, _: &ExtentPtr) -> Result<ExtentPtr> {
        panic!("unexpected slab pin")
    }
    fn get(&self, _: &ExtentPtr) -> Result<Bytes> {
        panic!("cold raw fetch should use batch reads")
    }
    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.batches.lock().push(ptrs.to_vec());
        ptrs.iter()
            .map(|ptr| self.chunks.get(ptr).cloned().ok_or(Error::NotFound))
            .collect()
    }
    fn release(&self, _: &ExtentPtr) -> Result<()> {
        panic!("unexpected slab release")
    }
    fn compact(&self) -> Result<CompactReport> {
        panic!("unexpected slab compaction")
    }
}

struct Fixture {
    slab: Arc<ReadSlab>,
    manifest: ColdVectorManifest,
    meta: HashMap<PostingListId, LoadedSearchList>,
}

fn raw_vector(list_id: PostingListId, slot: usize) -> [f32; DIM] {
    [list_id as f32, slot as f32 + 0.5]
}

fn fixture(encoding: RawEncoding) -> Fixture {
    let mut slab = ReadSlab::default();
    let mut manifest = ColdVectorManifest {
        manifest_epoch: 1,
        lists: Default::default(),
    };
    let mut meta = HashMap::new();
    let mut config = SpfreshConfig::new(DIM, DistanceMetric::Cosine, QuantizerKind::RaBitQ4);
    config.raw_encoding = encoding;
    for list_id in [1, 2] {
        let raw_ptrs = (0..CHUNKS_PER_LIST)
            .map(|chunk| {
                // The last chunk contains only one vector, exercising its partial boundary.
                let first = chunk * CHUNK_VECS;
                let end = (first + CHUNK_VECS).min(CHUNKS_PER_LIST * CHUNK_VECS - 1);
                let values: Vec<_> = (first..end)
                    .flat_map(|slot| raw_vector(list_id, slot))
                    .collect();
                let raw = match encoding {
                    RawEncoding::Float32 => values.iter().flat_map(|v| v.to_le_bytes()).collect(),
                    RawEncoding::Float16 => {
                        let mut raw = vec![0; values.len() * 2];
                        vector::f16::encode_f16_le(&values, &mut raw);
                        raw
                    }
                };
                slab.add_chunk(raw)
            })
            .collect();
        manifest.lists.insert(
            list_id,
            ColdListExtent {
                posting_ptr: ExtentPtr::ZERO_EXTENT,
                raw_chunk_vecs: CHUNK_VECS as u32,
                raw_ptrs,
            },
        );
        meta.insert(
            list_id,
            LoadedSearchList {
                list: Arc::new(PostingList::new(&config, list_id, 1, vec![0.0; DIM])),
                raw_stored: None,
                hot_raw_vecs: None,
                is_cold: true,
                cold_raw_chunks: HashMap::new(),
            },
        );
    }
    Fixture {
        slab: Arc::new(slab),
        manifest,
        meta,
    }
}

#[test]
fn cold_raw_dedup_preserves_batch_and_output_order_for_sorted_and_unsorted_targets() -> Result<()> {
    // 128 distinct chunks, then non-adjacent repeated requests to the same chunks
    // (including different slots within a chunk and the identical last slot).
    let requests: Vec<_> = (0..CHUNKS_PER_LIST)
        .rev()
        .flat_map(|chunk| [(2, chunk * CHUNK_VECS), (1, chunk * CHUNK_VECS)])
        .chain((0..CHUNKS_PER_LIST).flat_map(|chunk| {
            let slot = chunk * CHUNK_VECS;
            let second = (slot + 1).min(CHUNKS_PER_LIST * CHUNK_VECS - 2);
            [(1, slot), (2, second)]
        }))
        .collect();
    let expected: Vec<_> = requests
        .iter()
        .flat_map(|&(list_id, slot)| raw_vector(list_id, slot))
        .collect();
    let (_dir, store) = temp_store("cold-raw-fetch.img", 32 << 20)?;

    for encoding in [RawEncoding::Float32, RawEncoding::Float16] {
        for sorted in [false, true] {
            let Fixture {
                slab,
                manifest,
                mut meta,
            } = fixture(encoding);
            let engine = TableEngine::new(Arc::clone(&store), slab.clone());
            let mut targets: Vec<_> = requests
                .iter()
                .enumerate()
                .map(|(out_idx, &(list_id, slot))| (out_idx, list_id, slot))
                .collect();
            // Simulate the actual rerank caller, which sorts by list and slot
            // but keeps each original output index.
            if sorted {
                targets.sort_unstable_by_key(|&(_, list_id, slot)| (list_id, slot));
            }
            let mut chunks: Vec<_> = (0..CHUNKS_PER_LIST)
                .rev()
                .flat_map(|chunk| [(2, chunk), (1, chunk)])
                .collect();
            if sorted {
                chunks.sort_unstable();
            }
            let batch: Vec<_> = chunks
                .iter()
                .map(|&(id, chunk)| manifest.lists[&id].raw_ptrs[chunk])
                .collect();

            let mut out = vec![-1.0; expected.len()];
            engine
                .fetch_cold_raw_vectors(&manifest, encoding, DIM, &mut meta, &targets, &mut out)?;
            assert_eq!(out, expected);
            assert_eq!(slab.batches.lock().as_slice(), std::slice::from_ref(&batch));
            assert_eq!(meta[&1].cold_raw_chunks.len(), CHUNKS_PER_LIST);
            assert_eq!(meta[&2].cold_raw_chunks.len(), CHUNKS_PER_LIST);

            // A partially loaded request fetches only missing chunks, in the
            // same first-seen order, and never reads already cached chunks.
            for entry in meta.values_mut() {
                entry.cold_raw_chunks.retain(|sub_idx, _| sub_idx % 2 == 0);
            }
            let missing: Vec<_> = chunks
                .iter()
                .filter(|(_, chunk)| chunk % 2 != 0)
                .map(|&(id, chunk)| manifest.lists[&id].raw_ptrs[chunk])
                .collect();
            out.fill(-1.0);
            engine
                .fetch_cold_raw_vectors(&manifest, encoding, DIM, &mut meta, &targets, &mut out)?;
            assert_eq!(out, expected);
            assert_eq!(
                slab.batches.lock().as_slice(),
                &[batch.clone(), missing.clone()]
            );

            // All chunks cached, and empty targets: no batch reads or output changes.
            out.fill(-1.0);
            engine
                .fetch_cold_raw_vectors(&manifest, encoding, DIM, &mut meta, &targets, &mut out)?;
            assert_eq!(out, expected);
            engine.fetch_cold_raw_vectors(&manifest, encoding, DIM, &mut meta, &[], &mut out)?;
            assert_eq!(out, expected);
            assert_eq!(slab.batches.lock().as_slice(), &[batch, missing]);
        }
    }
    Ok(())
}

#[test]
fn cold_raw_fetch_rejects_missing_chunks_and_invalid_partial_slots() -> Result<()> {
    let Fixture {
        slab,
        mut manifest,
        mut meta,
    } = fixture(RawEncoding::Float32);
    let (_dir, store) = temp_store("cold-raw-errors.img", 32 << 20)?;
    let engine = TableEngine::new(store, slab.clone());
    let mut out = [-1.0; 2 * DIM];
    let missing_slot = CHUNKS_PER_LIST * CHUNK_VECS;
    let targets = [(0, 1, 0), (1, 1, missing_slot)];
    let err = engine
        .fetch_cold_raw_vectors(
            &manifest,
            RawEncoding::Float32,
            DIM,
            &mut meta,
            &targets,
            &mut out,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));
    assert!(slab.batches.lock().is_empty());
    assert!(meta.values().all(|entry| entry.cold_raw_chunks.is_empty()));
    assert_eq!(out, [-1.0; 2 * DIM]);

    // The manifest points to a chunk which the slab cannot return: even a
    // preceding successful lookup must not publish a partial batch.
    let first_ptr = manifest.lists[&1].raw_ptrs[0];
    let original = manifest.lists[&1].raw_ptrs[1];
    let missing_ptr = ExtentPtr::zero(8);
    manifest.lists.get_mut(&1).unwrap().raw_ptrs[1] = missing_ptr;
    let targets = [(0, 1, 0), (1, 1, CHUNK_VECS)];
    let err = engine
        .fetch_cold_raw_vectors(
            &manifest,
            RawEncoding::Float32,
            DIM,
            &mut meta,
            &targets,
            &mut out,
        )
        .unwrap_err();
    assert!(matches!(err, Error::NotFound));
    assert_eq!(
        slab.batches.lock().as_slice(),
        &[vec![first_ptr, missing_ptr]]
    );
    assert!(meta.values().all(|entry| entry.cold_raw_chunks.is_empty()));
    assert_eq!(out, [-1.0; 2 * DIM]);

    // A retry with a valid manifest reads both chunks and publishes the correct vectors.
    manifest.lists.get_mut(&1).unwrap().raw_ptrs[1] = original;
    engine.fetch_cold_raw_vectors(
        &manifest,
        RawEncoding::Float32,
        DIM,
        &mut meta,
        &targets,
        &mut out,
    )?;
    assert_eq!(
        out.as_slice(),
        [raw_vector(1, 0), raw_vector(1, CHUNK_VECS)].as_flattened()
    );
    assert_eq!(slab.batches.lock()[1], vec![first_ptr, original]);
    out.fill(-1.0);

    // Last chunk exists but only contains its first vector.
    let err = engine
        .fetch_cold_raw_vectors(
            &manifest,
            RawEncoding::Float32,
            DIM,
            &mut meta,
            &[(0, 2, missing_slot - 1)],
            &mut out,
        )
        .unwrap_err();
    assert!(matches!(err, Error::Corruption(_)));
    assert_eq!(out, [-1.0; 2 * DIM]);
    assert_eq!(
        slab.batches.lock()[2],
        vec![manifest.lists[&2].raw_ptrs[CHUNKS_PER_LIST - 1]]
    );
    Ok(())
}
