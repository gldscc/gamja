use super::*;

impl<M: NamespacePort, B: BlobPort> FileSystem<M, B> {
    /// Optionally publish two disjoint full blocks in one durable native transaction.
    /// None means unsupported before effects: callers may use the original single-write path.
    pub fn write_pair(
        &self,
        inode: u64,
        first_offset: u64,
        first: &[u8],
        second_offset: u64,
        second: &[u8],
    ) -> Result<Option<[usize; 2]>> {
        if self.adapters.approval.is_some() {
            return Ok(None);
        }
        let writes = [(first_offset, first), (second_offset, second)];
        let Some(end) = self.atomic_batch_end(&writes) else {
            return Ok(None);
        };
        self.publish_atomic_batch(inode, &writes, end)?;
        Ok(Some([BLOCK_BYTES; 2]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::files::{FileKind, FileSetAttributes};
    use model::{DatasetId, OperationId};
    use std::{sync::mpsc, thread, time::Duration};

    #[derive(Default)]
    struct Encoder {
        gate: Option<(mpsc::Sender<()>, Arc<std::sync::Barrier>)>,
    }
    struct Plan(DatasetId, Vec<model::ChunkId>);
    const PUBLISHER: kv::TableDefinition<u64, u64> = kv::TableDefinition::new("pair-publisher");
    impl AtomicBlockWriter for Encoder {
        fn prepare_encode(
            &self,
            d: DatasetId,
            b: &[&[u8]],
        ) -> Result<Option<Box<dyn AtomicBlockPlan>>> {
            self.encode(d, b).map(Some)
        }
        fn max_batch_blocks(&self) -> usize {
            4
        }
        fn encode(&self, d: DatasetId, blocks: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
            if let Some((tx, gate)) = &self.gate {
                tx.send(()).unwrap();
                gate.wait();
            }
            Ok(Box::new(Plan(
                d,
                blocks
                    .iter()
                    .map(|b| model::ChunkId::from_bytes(b))
                    .collect(),
            )))
        }
        fn prepare_stream(
            &self,
            _: DatasetId,
            _: OperationId,
            _: &mut dyn std::io::Read,
        ) -> Result<contracts::PreparedBlob> {
            Err(Error::Invalid)
        }
    }
    impl AtomicBlockPlan for Plan {
        fn publish(&self, tx: &kv::WriteTransaction<'_>) -> Result<Vec<PreparedReceipt>> {
            tx.open_table(PUBLISHER)
                .map_err(backend)?
                .insert(1, 1)
                .map_err(backend)?;
            Ok(self
                .1
                .iter()
                .enumerate()
                .map(|(i, &content_hash)| PreparedReceipt {
                    dataset_id: self.0,
                    operation_id: OperationId(i as u128 + 1),
                    content_hash,
                    logical_bytes: BLOCK_BYTES as u64,
                })
                .collect())
        }
    }

    type Files = FileSystem<metadata::MetadataStore, crate::tests::blob::TestBlob>;
    fn fixture(root: &std::path::Path) -> (Files, Arc<volume::Store>) {
        let grp = volume::device::Group::create_image(root.join("pair.img"), 64 << 20).unwrap();
        let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
        let meta = Arc::new(
            metadata::MetadataStore::initialize(
                kv::Database::raw(store.clone(), b"metadata").unwrap(),
            )
            .unwrap(),
        );
        let blob = Arc::new(crate::tests::blob::TestBlob::new(root));
        let files = FileSystem::initialize(
            kv::Database::raw(store.clone(), b"pair-overflow").unwrap(),
            DatasetId(3),
            meta,
            blob,
        )
        .unwrap()
        .with_atomic_writer(Arc::new(Encoder::default()))
        .unwrap();
        (files, store)
    }

    #[test]
    fn atomic_batch_and_prepared_publish_enforce_overflow_concurrency_auth_and_stale_rechecks() {
        let dir = tempfile::tempdir().unwrap();
        let (files, store) = fixture(dir.path());
        let data = vec![5; BLOCK_BYTES];
        let mk = |f: &Files, n, k| f.create_node(1, n, k, &Default::default(), None).unwrap();

        // 1. Change counter overflow aborts 2-block and 4-block publisher mutations cleanly.
        let ov = mk(&files, "pair", FileKind::File);
        for count in [2, 4] {
            let change = u64::MAX - count as u64 + 1;
            let mut node = files.raw_node(ov).unwrap();
            node.attrs.change = change;
            let tx = files.database.begin_native_write().unwrap();
            tx.open_table(NODES)
                .unwrap()
                .insert(ov, encode_node(&node).unwrap().as_slice())
                .unwrap();
            tx.commit().unwrap();
            let before = store.generation().unwrap();
            let bufs: Vec<_> = (0..count).map(|i| vec![i as u8; BLOCK_BYTES]).collect();
            let ws: Vec<_> = bufs
                .iter()
                .enumerate()
                .map(|(i, b)| ((i * BLOCK_BYTES) as u64, b.as_slice()))
                .collect();
            assert!(matches!(files.write_batch(ov, &ws), Err(Error::Resource)));
            let r = files.database.begin_read().unwrap();
            let a = files.getattr(ov).unwrap();
            let blks = r.open_table(BLOCKS).unwrap().len().unwrap();
            assert_eq!(
                (
                    store.generation().unwrap(),
                    a.change,
                    a.size,
                    blks,
                    store.activity().transactions
                ),
                (before, change, 0, 0, 0)
            );
            assert!(r.open_table(PUBLISHER).is_err());
        }

        // 2. Prepared batches recheck export identity, generation, and private stages before publish.
        let writes = [(0, data.as_slice()), (BLOCK_BYTES as u64, data.as_slice())];
        let exp_i = mk(&files, "export-binding", FileKind::File);
        let prepared = files.prepare_batch(exp_i, &writes).unwrap().unwrap();
        let other = Files::initialize(
            kv::Database::raw(store.clone(), b"other-export").unwrap(),
            files.dataset,
            files.allocator.clone(),
            files.blob.clone(),
        )
        .unwrap();
        assert_ne!(other.export_id().unwrap(), files.export_id().unwrap());
        let g = store.generation().unwrap();
        assert!(matches!(
            other.publish_prepared(prepared),
            Err(Error::Invalid)
        ));
        assert_eq!(store.generation().unwrap(), g);

        for private_stage in [false, true] {
            let i = mk(
                &files,
                if private_stage {
                    "private"
                } else {
                    "generation"
                },
                FileKind::File,
            );
            let p = files.prepare_batch(i, &writes).unwrap().unwrap();
            let tx = files.database.begin_native_write().unwrap();
            if private_stage {
                tx.open_table(STAGES)
                    .unwrap()
                    .insert(i, &[1u8][..])
                    .unwrap();
            } else {
                let mut n = node_in(&tx, i).unwrap();
                n.attrs.generation += 1;
                tx.open_table(NODES)
                    .unwrap()
                    .insert(i, encode_node(&n).unwrap().as_slice())
                    .unwrap();
            }
            tx.commit().unwrap();
            let g = store.generation().unwrap();
            assert!(matches!(files.publish_prepared(p), Err(Error::Stale)));
            let r = files.database.begin_read().unwrap();
            assert!(
                store.generation().unwrap() == g
                    && r.open_table(PUBLISHER).is_err()
                    && r.open_table(BLOCKS).unwrap().len().unwrap() == 0
            );
        }

        // 3. Preparation allows concurrent chmod and checks authorization before publisher mutates.
        let prep_i = mk(&files, "prepare", FileKind::File);
        files
            .setattr(
                prep_i,
                &FileSetAttributes {
                    size: Some((6 * BLOCK_BYTES) as u64),
                    ..Default::default()
                },
            )
            .unwrap();
        let (send, recv) = mpsc::channel();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let gated = Arc::new(
            files
                .with_atomic_writer(Arc::new(Encoder {
                    gate: Some((send, gate.clone())),
                }))
                .unwrap(),
        );
        let f1 = gated.clone();
        let preparing = thread::spawn(move || {
            let b = vec![3; BLOCK_BYTES];
            f1.prepare_batch(prep_i, &[(0, &b), (BLOCK_BYTES as u64, &b)])
        });
        recv.recv_timeout(Duration::from_secs(2)).unwrap();
        let (ch_tx, ch_rx) = mpsc::channel();
        let f2 = gated.clone();
        let changing = thread::spawn(move || {
            ch_tx
                .send(f2.setattr(
                    prep_i,
                    &FileSetAttributes {
                        mode: Some(0),
                        size: Some(0),
                        ..Default::default()
                    },
                ))
                .unwrap()
        });
        let ch_res = ch_rx.recv_timeout(Duration::from_secs(2));
        gate.wait();
        changing.join().unwrap();
        ch_res.unwrap().unwrap();
        let prepared = preparing.join().unwrap().unwrap().unwrap();
        store.flush_delta_overlay().unwrap();
        let g = store.generation().unwrap();
        assert!(matches!(
            gated.publish_prepared_checked(prepared, |a| if a.mode & 0o200 == 0 {
                Err(Error::Permission)
            } else {
                Ok(())
            }),
            Err(Error::Permission)
        ));
        let r = gated.database.begin_read().unwrap();
        assert!(store.generation().unwrap() == g && gated.getattr(prep_i).unwrap().size == 0);
        assert!(
            r.open_table(BLOCKS).unwrap().len().unwrap() == 0 && r.open_table(PUBLISHER).is_err()
        );

        // 4. write_batch reloads node after concurrent namespace rename during encoding.
        let (parent, moved) = (
            mk(&gated, "directory", FileKind::Directory),
            mk(&gated, "before", FileKind::File),
        );
        let f3 = gated.clone();
        let worker = thread::spawn(move || {
            let b = vec![9; BLOCK_BYTES];
            f3.write_batch(
                moved,
                &[
                    (0, &b),
                    (BLOCK_BYTES as u64, &b),
                    ((2 * BLOCK_BYTES) as u64, &b),
                    ((3 * BLOCK_BYTES) as u64, &b),
                ],
            )
        });
        recv.recv_timeout(Duration::from_secs(2)).unwrap();
        let renamed = gated.rename(1, "before", parent, "after");
        gate.wait();
        renamed.unwrap();
        assert_eq!(worker.join().unwrap().unwrap(), Some(vec![BLOCK_BYTES; 4]));
        assert_eq!(
            (
                gated.raw_node(moved).unwrap().parent,
                gated.lookup(parent, "after").unwrap()
            ),
            (parent, moved)
        );
    }
}
