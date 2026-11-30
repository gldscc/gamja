//! FastCDC deduplicated CAS chunk store and `O(log chunks)` range streaming.

mod publish;
mod range;
mod reader;
mod schema;

pub(crate) use publish::{delete_blob, mount_blob, publish_upload};
pub(crate) use range::{head_blob, load_blob, load_blob_from_ports, stream_range};
pub(crate) use schema::{CdcChunkSpan, chunk_object_key};

#[cfg(test)]
mod tests {
    use super::{
        super::chunker,
        publish::persist_blob_record,
        reader::{PART_STREAM_WINDOW_BYTES, PartReader},
        schema::{blob_meta_key, chunk_use_key, overflow_manifest_key},
        *,
    };
    use crate::{Config, Gateway, manifest, storage, wire};
    use contracts::ObjectService;
    use model::{DatasetId, ObjectCondition, ObjectInfo};
    use sha2::{Digest, Sha256};
    use std::{
        io::{Read, Write},
        sync::{Arc, Barrier, Mutex},
    };

    struct Allow;

    #[async_trait::async_trait]
    impl crate::Authorizer for Allow {
        async fn authorize(
            &self,
            _: std::net::IpAddr,
            _: &http::HeaderMap,
            _: Option<&str>,
            _: crate::Action,
        ) -> model::Result<Option<String>> {
            Ok(Some("test".into()))
        }

        fn challenge(&self, _: Option<&str>, _: crate::Action) -> String {
            "Basic realm=\"test\"".into()
        }
    }

    struct WindowSpyObjects {
        inner: Arc<dyn ObjectService>,
        part_ranges: Mutex<Vec<(u64, u64)>>,
    }

    impl WindowSpyObjects {
        fn new(inner: Arc<dyn ObjectService>) -> Self {
            Self {
                inner,
                part_ranges: Mutex::new(Vec::new()),
            }
        }
    }

    impl ObjectService for WindowSpyObjects {
        fn cloning(&self) -> Option<&dyn contracts::ObjectCloning> {
            self.inner.cloning()
        }

        fn head_object(&self, dataset: DatasetId, key: &str) -> model::Result<ObjectInfo> {
            self.inner.head_object(dataset, key)
        }

        fn put_object(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &mut dyn Read,
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> model::Result<ObjectInfo> {
            self.inner
                .put_object(dataset, key, input, condition, metadata)
        }

        fn put_object_bytes(
            &self,
            dataset: DatasetId,
            key: &str,
            input: &[u8],
            condition: ObjectCondition,
            metadata: &[u8],
        ) -> model::Result<ObjectInfo> {
            self.inner
                .put_object_bytes(dataset, key, input, condition, metadata)
        }

        fn get_range(
            &self,
            object: &ObjectInfo,
            offset: u64,
            length: u64,
            output: &mut dyn Write,
        ) -> model::Result<()> {
            if object.key.starts_with("parts/") {
                self.part_ranges.lock().unwrap().push((offset, length));
            }
            self.inner.get_range(object, offset, length, output)
        }

        fn delete_object(
            &self,
            dataset: DatasetId,
            key: &str,
            condition: ObjectCondition,
        ) -> model::Result<()> {
            self.inner.delete_object(dataset, key, condition)
        }

        fn list_objects(
            &self,
            dataset: DatasetId,
            prefix: &str,
            after: Option<&str>,
            limit: usize,
        ) -> model::Result<model::ObjectPage> {
            self.inner.list_objects(dataset, prefix, after, limit)
        }

        fn rename_object(
            &self,
            dataset: DatasetId,
            source: &str,
            destination: &str,
        ) -> model::Result<()> {
            self.inner.rename_object(dataset, source, destination)
        }
    }

    fn fill_pseudo_random(len: usize, mut seed: u64) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for byte in &mut out {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *byte = seed as u8;
        }
        out
    }

    #[test]
    fn mount_blob_concurrent_100_chunks_no_deadlock() {
        let dir = tempfile::tempdir().unwrap();
        let pool = pool::Pool::create_image(
            dir.path().join("pool"),
            128 << 20,
            volume::Limits::default(),
        )
        .unwrap();
        let dataset = DatasetId(7);
        let gateway = Gateway::new(
            pool.tenant_protocol_objects("cdc-mount").unwrap(),
            pool.protocol_records("cdc-mount").unwrap(),
            Config::new(dataset, dir.path().join("spool")),
            Arc::new(Allow),
        )
        .unwrap();

        let all_chunks: Vec<String> = (0u32..128)
            .map(|i| hex::encode(Sha256::digest(i.to_le_bytes())))
            .collect();
        let build_spans = |slice: &[String]| -> Vec<CdcChunkSpan> {
            slice
                .iter()
                .enumerate()
                .map(|(i, chunk_sha256)| CdcChunkSpan {
                    offset: (i as u64) * 64,
                    length: 64,
                    chunk_sha256: chunk_sha256.clone(),
                })
                .collect()
        };

        let digest_a = format!("sha256:{}", "a".repeat(64));
        let digest_b = format!("sha256:{}", "b".repeat(64));
        let spans_a = build_spans(&all_chunks[..120]);
        let spans_b = build_spans(&all_chunks[8..]);
        persist_blob_record(&gateway.state, "src-repo", &digest_a, 120 * 64, spans_a).unwrap();
        persist_blob_record(&gateway.state, "src-repo", &digest_b, 120 * 64, spans_b).unwrap();

        const THREADS: usize = 8;
        const ROUNDS: usize = 5;
        let barrier = Barrier::new(THREADS);
        std::thread::scope(|scope| {
            for tid in 0..THREADS {
                let state = &gateway.state;
                let barrier = &barrier;
                let digest_a = &digest_a;
                let digest_b = &digest_b;
                scope.spawn(move || {
                    barrier.wait();
                    for round in 0..ROUNDS {
                        let digest = if (tid + round).is_multiple_of(2) {
                            digest_a
                        } else {
                            digest_b
                        };
                        let to_repo = format!("dst-repo-{tid}-{round}");
                        assert!(mount_blob(state, "src-repo", &to_repo, digest).unwrap());
                    }
                });
            }
        });

        assert_eq!(
            head_blob(&gateway.state, "dst-repo-0-0", &digest_a).unwrap(),
            Some(120 * 64)
        );
        let (_, mounted_spans) = load_blob(&gateway.state, "dst-repo-1-0", &digest_b)
            .unwrap()
            .unwrap();
        assert_eq!(mounted_spans.len(), 120);
    }

    #[test]
    fn part_reader_streams_multi_window_part_with_fastcdc_parity() {
        let dir = tempfile::tempdir().unwrap();
        let pool =
            pool::Pool::create_image(dir.path().join("pool"), 64 << 20, volume::Limits::default())
                .unwrap();
        let dataset = DatasetId(7);
        let spy = Arc::new(WindowSpyObjects::new(
            pool.tenant_protocol_objects("cdc-stream").unwrap(),
        ));
        let gateway = Gateway::new(
            spy.clone(),
            pool.protocol_records("cdc-stream").unwrap(),
            Config::new(dataset, dir.path().join("spool")),
            Arc::new(Allow),
        )
        .unwrap();

        let part0 = fill_pseudo_random(2 * 1024 * 1024 + 512 * 1024 + 137, 0x9e37_79b9_7f4a_7c15);
        let part1: Vec<u8> = Vec::new();
        let part2 = fill_pseudo_random(17_321, 0x243f_6a88_85a3_08d3);

        let mut full_payload = Vec::with_capacity(part0.len() + part2.len());
        full_payload.extend_from_slice(&part0);
        full_payload.extend_from_slice(&part2);
        let expected_digest = format!("sha256:{}", hex::encode(Sha256::digest(&full_payload)));

        let upload_id = "upload-stream-test";
        let parts_data: [&[u8]; 3] = [&part0, &part1, &part2];
        let mut state_mutations = Vec::new();
        for (idx, bytes) in parts_data.iter().enumerate() {
            let obj_key = format!("parts/{upload_id}/{idx:08}");
            spy.put_object_bytes(dataset, &obj_key, bytes, ObjectCondition::Any, &[])
                .unwrap();
            let part_ref = serde_json::to_vec(&serde_json::json!({
                "key": obj_key,
                "bytes": bytes.len() as u64,
            }))
            .unwrap();
            state_mutations.push(storage::any(
                format!("part/{upload_id}/{idx:08}"),
                Some(part_ref),
            ));
        }
        gateway.state.records.apply(&state_mutations).unwrap();

        let upload = crate::upload::Upload {
            id: upload_id.into(),
            repo: "stream-repo".into(),
            owner: "test".into(),
            bytes: full_payload.len() as u64,
            parts: 3,
            phase: "open".into(),
            expires: u64::MAX,
            digest: None,
            cleanup: 0,
        };

        let mut reader = PartReader::new(&gateway.state, &upload);
        let mut streamed = Vec::new();
        reader.read_to_end(&mut streamed).unwrap();
        assert_eq!(streamed, full_payload);
        assert_eq!(reader.total_bytes, full_payload.len() as u64);
        assert!(reader.current_data.capacity() <= PART_STREAM_WINDOW_BYTES as usize);
        assert_eq!(
            format!("sha256:{}", hex::encode(reader.full_hash.finalize())),
            expected_digest
        );

        let recorded_ranges = spy.part_ranges.lock().unwrap().clone();
        assert_eq!(
            recorded_ranges,
            vec![
                (0, PART_STREAM_WINDOW_BYTES),
                (PART_STREAM_WINDOW_BYTES, PART_STREAM_WINDOW_BYTES),
                (2 * PART_STREAM_WINDOW_BYTES, 512 * 1024 + 137),
                (0, 17_321),
            ]
        );
        assert!(
            recorded_ranges
                .iter()
                .all(|(_, len)| *len <= PART_STREAM_WINDOW_BYTES)
        );

        let collect_chunks = |input: &mut dyn Read| -> Vec<(usize, [u8; 32])> {
            let mut out = Vec::new();
            chunker::stream_chunks(input, |chunk| {
                out.push((chunk.len(), Sha256::digest(chunk).into()));
                Ok(())
            })
            .unwrap();
            out
        };
        let mut parity_reader = PartReader::new(&gateway.state, &upload);
        let streamed_chunks = collect_chunks(&mut parity_reader);
        let mut cursor = std::io::Cursor::new(&full_payload);
        let baseline_chunks = collect_chunks(&mut cursor);
        assert_eq!(streamed_chunks, baseline_chunks);

        let published =
            publish_upload(&gateway.state, &upload, "stream-repo", &expected_digest).unwrap();
        assert_eq!(published, Some(full_payload.len() as u64));
        let (total_bytes, spans) = load_blob(&gateway.state, "stream-repo", &expected_digest)
            .unwrap()
            .unwrap();
        assert_eq!(total_bytes, full_payload.len() as u64);
        let mut restored = Vec::new();
        stream_range(
            gateway.state.objects.as_ref(),
            dataset,
            &spans,
            total_bytes,
            0,
            total_bytes,
            &mut restored,
        )
        .unwrap();
        assert_eq!(restored, full_payload);
    }

    #[test]
    fn digest_hex_handles_canonical_short_and_malformed_inputs() {
        assert_eq!(wire::digest_hex("sha256:abc"), "abc");
        assert_eq!(wire::digest_hex("sha256:"), "");
        assert_eq!(wire::digest_hex("sha256"), "sha256");
        assert_eq!(wire::digest_hex(""), "");
        assert_eq!(wire::digest_hex("deadbeef"), "deadbeef");
        assert_eq!(wire::digest_hex("sha512:deadbeef"), "sha512:deadbeef");

        for sample in ["sha256:abc", "sha256", "", "deadbeef"] {
            let _ = chunk_use_key("chunk0", "repo", sample);
            let _ = blob_meta_key("repo", sample);
            let _ = overflow_manifest_key("repo", sample);
            let _ = manifest::mkey("repo", sample);
            let _ = manifest::fprefix("repo", sample);
            let _ = wire::blob_key("repo", sample);
            let _ = wire::manifest_key("repo", sample);
        }
    }
}
