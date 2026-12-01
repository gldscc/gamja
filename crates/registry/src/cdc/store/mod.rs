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
    use crate::{Config, Gateway, PersistentState, manifest, storage, wire};
    use model::{DatasetId, ObjectCondition};
    use sha2::{Digest, Sha256};
    use std::{
        io::Read,
        sync::{Arc, Barrier},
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

    #[test]
    fn mount_blob_concurrent_part_reader_parity_and_digest_hex() {
        let dir = tempfile::tempdir().unwrap();
        let img = dir.path().join("pool");
        let p = pool::Pool::create_image(img, 128 << 20, volume::Limits::default()).unwrap();
        let ds = DatasetId(7);
        let objs = p.tenant_protocol_objects("cdc-unit").unwrap();
        let recs = p.protocol_records("cdc-unit").unwrap();
        let cfg = Config::stateless(ds);
        let gw = Gateway::with_persistent_state(
            PersistentState::new(objs.clone(), recs),
            cfg,
            Arc::new(Allow),
        )
        .unwrap();

        // 1. Concurrent 120-chunk mount_blob without deadlock.
        let chunks: Vec<_> = (0u32..128)
            .map(|i| hex::encode(Sha256::digest(i.to_le_bytes())))
            .collect();
        let spans = |sl: &[String]| {
            sl.iter()
                .enumerate()
                .map(|(i, h)| CdcChunkSpan {
                    offset: (i as u64) * 64,
                    length: 64,
                    chunk_sha256: h.clone(),
                })
                .collect()
        };
        let (da, db) = (
            format!("sha256:{}", "a".repeat(64)),
            format!("sha256:{}", "b".repeat(64)),
        );
        persist_blob_record(&gw.state, "src", &da, 120 * 64, spans(&chunks[..120])).unwrap();
        persist_blob_record(&gw.state, "src", &db, 120 * 64, spans(&chunks[8..])).unwrap();
        let bar = Barrier::new(8);
        std::thread::scope(|s| {
            for tid in 0..8 {
                let (st, bar, da, db) = (&gw.state, &bar, &da, &db);
                s.spawn(move || {
                    bar.wait();
                    for r in 0..5 {
                        let d = if (tid + r) % 2 == 0 { da } else { db };
                        assert!(mount_blob(st, "src", &format!("dst-{tid}-{r}"), d).unwrap());
                    }
                });
            }
        });
        assert_eq!(
            head_blob(&gw.state, "dst-0-0", &da).unwrap(),
            Some(120 * 64)
        );
        assert_eq!(
            load_blob(&gw.state, "dst-1-0", &db)
                .unwrap()
                .unwrap()
                .1
                .len(),
            120
        );

        // 2. Multi-window PartReader stays bounded and matches cursor FastCDC chunks.
        let mut s = 0x9e37_79b9_7f4a_7c15u64;
        let full: Vec<u8> = (0..(2 * 1024 * 1024 + 137))
            .map(|_| {
                s ^= s << 13;
                s ^= s >> 7;
                s ^= s << 17;
                s as u8
            })
            .collect();
        let uid = "upload-stream";
        let mut muts = Vec::new();
        for (i, b) in [&full[..2 * 1024 * 1024], &[][..], &full[2 * 1024 * 1024..]]
            .iter()
            .enumerate()
        {
            let key = format!("parts/{uid}/{i:08}");
            objs.put_object_bytes(ds, &key, b, ObjectCondition::Any, &[])
                .unwrap();
            let v = serde_json::to_vec(&serde_json::json!({"key": key, "bytes": b.len() as u64}))
                .unwrap();
            muts.push(storage::any(format!("part/{uid}/{i:08}"), Some(v)));
        }
        gw.state.records.apply(&muts).unwrap();
        let up = crate::upload::Upload {
            id: uid.into(),
            repo: "r".into(),
            owner: "t".into(),
            bytes: full.len() as u64,
            parts: 3,
            phase: "open".into(),
            expires: u64::MAX,
            digest: None,
            cleanup: 0,
        };
        let mut reader = PartReader::new(&gw.state, &up);
        let mut streamed = Vec::new();
        reader.read_to_end(&mut streamed).unwrap();
        assert!(
            streamed == full && reader.current_data.capacity() <= PART_STREAM_WINDOW_BYTES as usize
        );

        let collect = |r: &mut dyn Read| -> Vec<(usize, [u8; 32])> {
            let mut out = Vec::new();
            chunker::stream_chunks(r, |c| {
                out.push((c.len(), Sha256::digest(c).into()));
                Ok(())
            })
            .unwrap();
            out
        };
        assert_eq!(
            collect(&mut PartReader::new(&gw.state, &up)),
            collect(&mut std::io::Cursor::new(&full))
        );

        // 3. digest_hex and key helpers tolerate malformed/short inputs.
        for (raw, want) in [
            ("sha256:abc", "abc"),
            ("sha256:", ""),
            ("sha256", "sha256"),
            ("", ""),
            ("deadbeef", "deadbeef"),
        ] {
            assert_eq!(wire::digest_hex(raw), want);
            let _ = (
                chunk_use_key("c0", "r", raw),
                blob_meta_key("r", raw),
                overflow_manifest_key("r", raw),
                manifest::mkey("r", raw),
                manifest::fprefix("r", raw),
                wire::blob_key("r", raw),
                wire::manifest_key("r", raw),
            );
        }
    }
}
