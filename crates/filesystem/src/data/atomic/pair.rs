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
        if self.approval.is_some() {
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
    use model::{DatasetId, OperationId};

    #[derive(Default)]
    struct Encoder {
        gate: Option<(std::sync::mpsc::Sender<()>, Arc<std::sync::Barrier>)>,
    }
    struct Plan(DatasetId, Vec<model::ChunkId>);
    const PUBLISHER: kv::TableDefinition<u64, u64> = kv::TableDefinition::new("pair-publisher");
    impl AtomicBlockWriter for Encoder {
        fn prepare_encode(
            &self,
            dataset: DatasetId,
            blocks: &[&[u8]],
        ) -> Result<Option<Box<dyn AtomicBlockPlan>>> {
            self.encode(dataset, blocks).map(Some)
        }
        fn max_batch_blocks(&self) -> usize {
            4
        }
        fn encode(&self, dataset: DatasetId, blocks: &[&[u8]]) -> Result<Box<dyn AtomicBlockPlan>> {
            if let Some((send, gate)) = &self.gate {
                send.send(()).unwrap();
                gate.wait();
            }
            Ok(Box::new(Plan(
                dataset,
                blocks
                    .iter()
                    .map(|bytes| model::ChunkId::from_bytes(bytes))
                    .collect(),
            )))
        }
        fn prepare_stream(
            &self,
            _: DatasetId,
            _: OperationId,
            _: &mut dyn std::io::Read,
        ) -> Result<PreparedReceipt> {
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
                .map(|(index, hash)| PreparedReceipt {
                    dataset_id: self.0,
                    operation_id: OperationId(index as u128 + 1),
                    content_hash: *hash,
                    logical_bytes: BLOCK_BYTES as u64,
                })
                .collect())
        }
    }

    type Files = FileSystem<metadata::MetadataStore, crate::tests::blob::TestBlob>;
    fn fixture(root: &std::path::Path, encoder: Encoder) -> (Files, Arc<volume::Store>) {
        let store = Arc::new(
            volume::Store::new(
                volume::device::Group::create_image(root.join("pair.img"), 64 << 20).unwrap(),
                volume::Limits::default(),
            )
            .unwrap(),
        );
        let files = FileSystem::initialize(
            kv::Database::raw(store.clone(), b"pair-overflow").unwrap(),
            DatasetId(3),
            Arc::new(
                metadata::MetadataStore::initialize(
                    kv::Database::raw(store.clone(), b"metadata").unwrap(),
                )
                .unwrap(),
            ),
            Arc::new(crate::tests::blob::TestBlob::new(store.clone())),
        )
        .unwrap()
        .with_atomic_writer(Arc::new(encoder))
        .unwrap();
        (files, store)
    }
    #[test]
    fn atomic_batch_and_prepared_publish_enforce_overflow_concurrency_auth_and_stale_rechecks() {
        let dir = tempfile::tempdir().unwrap();
        let (files, store) = fixture(dir.path(), Encoder::default());
        let data = vec![5; BLOCK_BYTES];

        // 1. Change counter overflow aborts both 2-block and 4-block publisher mutations cleanly.
        let overflow_inode = files
            .create_node(1, "pair", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        for count in [2, 4] {
            let change = u64::MAX - count as u64 + 1;
            let mut node = files.raw_node(overflow_inode).unwrap();
            node.attrs.change = change;
            let tx = files.database.begin_write().unwrap();
            tx.open_table(NODES)
                .unwrap()
                .insert(overflow_inode, encode_node(&node).as_slice())
                .unwrap();
            tx.commit().unwrap();
            let before = store.generation().unwrap();
            let buffers: Vec<_> = (0..count).map(|i| vec![i as u8; BLOCK_BYTES]).collect();
            let writes: Vec<_> = buffers
                .iter()
                .enumerate()
                .map(|(i, b)| ((i * BLOCK_BYTES) as u64, b.as_slice()))
                .collect();
            assert!(matches!(
                files.write_batch(overflow_inode, &writes),
                Err(Error::Resource)
            ));
            assert_eq!(store.generation().unwrap(), before);
            assert_eq!(files.getattr(overflow_inode).unwrap().change, change);
            assert_eq!(files.getattr(overflow_inode).unwrap().size, 0);
            let read = files.database.begin_read().unwrap();
            assert_eq!(read.open_table(BLOCKS).unwrap().len().unwrap(), 0);
            assert!(read.open_table(PUBLISHER).is_err());
            assert_eq!(store.activity().transactions, 0);
        }

        // 2. Prepared batches recheck export identity, generation, and private stages before publish.
        let writes = [(0, data.as_slice()), (BLOCK_BYTES as u64, data.as_slice())];
        let export_inode = files
            .create_node(1, "export-binding", Kind::File, &Default::default(), None)
            .unwrap();
        let prepared = files.prepare_batch(export_inode, &writes).unwrap().unwrap();
        let other = Files::initialize(
            kv::Database::raw(store.clone(), b"other-export").unwrap(),
            files.dataset,
            files.allocator.clone(),
            files.blob.clone(),
        )
        .unwrap();
        assert_ne!(other.export_id().unwrap(), files.export_id().unwrap());
        let root = store.generation().unwrap();
        assert!(matches!(
            other.publish_prepared(prepared),
            Err(Error::Invalid)
        ));
        assert_eq!(store.generation().unwrap(), root);
        for private_stage in [false, true] {
            let inode = files
                .create_node(
                    1,
                    if private_stage {
                        "private"
                    } else {
                        "generation"
                    },
                    Kind::File,
                    &Default::default(),
                    None,
                )
                .unwrap();
            let prepared = files.prepare_batch(inode, &writes).unwrap().unwrap();
            let tx = files.database.begin_write().unwrap();
            if private_stage {
                tx.open_table(STAGES)
                    .unwrap()
                    .insert(inode, &[1u8][..])
                    .unwrap();
            } else {
                let mut node = node_in(&tx, inode).unwrap();
                node.attrs.generation += 1;
                tx.open_table(NODES)
                    .unwrap()
                    .insert(inode, encode_node(&node).as_slice())
                    .unwrap();
            }
            tx.commit().unwrap();
            let root = store.generation().unwrap();
            assert!(matches!(
                files.publish_prepared(prepared),
                Err(Error::Stale)
            ));
            assert_eq!(store.generation().unwrap(), root);
            let read = files.database.begin_read().unwrap();
            assert!(read.open_table(PUBLISHER).is_err());
            assert_eq!(read.open_table(BLOCKS).unwrap().len().unwrap(), 0);
        }

        // 3. Preparation allows concurrent chmod and checks authorization before publisher mutates.
        let prep_inode = files
            .create_node(1, "prepare", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        files
            .setattr(
                prep_inode,
                &SetAttributes {
                    size: Some((6 * BLOCK_BYTES) as u64),
                    ..Default::default()
                },
            )
            .unwrap();
        let (send, receive) = std::sync::mpsc::channel();
        let gate = Arc::new(std::sync::Barrier::new(2));
        let gated_files = Arc::new(
            files
                .with_atomic_writer(Arc::new(Encoder {
                    gate: Some((send, gate.clone())),
                }))
                .unwrap(),
        );
        let preparing = {
            let files = gated_files.clone();
            std::thread::spawn(move || {
                let block = vec![3; BLOCK_BYTES];
                files.prepare_batch(prep_inode, &[(0, &block), (BLOCK_BYTES as u64, &block)])
            })
        };
        receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let (changed, done) = std::sync::mpsc::channel();
        let changing = {
            let files = gated_files.clone();
            std::thread::spawn(move || {
                changed
                    .send(files.setattr(
                        prep_inode,
                        &SetAttributes {
                            mode: Some(0),
                            size: Some(0),
                            ..Default::default()
                        },
                    ))
                    .unwrap()
            })
        };
        let result = done.recv_timeout(std::time::Duration::from_secs(2));
        gate.wait();
        changing.join().unwrap();
        result.unwrap().unwrap();
        let prepared = preparing.join().unwrap().unwrap().unwrap();
        let before = store.generation().unwrap();
        assert!(matches!(
            gated_files.publish_prepared_checked(prepared, |attrs| if attrs.mode & 0o200 == 0 {
                Err(Error::Permission)
            } else {
                Ok(())
            }),
            Err(Error::Permission)
        ));
        assert_eq!(store.generation().unwrap(), before);
        assert_eq!(gated_files.getattr(prep_inode).unwrap().size, 0);
        let read = gated_files.database.begin_read().unwrap();
        assert_eq!(read.open_table(BLOCKS).unwrap().len().unwrap(), 0);
        assert!(
            read.open_table(PUBLISHER).is_err(),
            "authorize before publisher mutates anything"
        );

        // 4. write_batch reloads node after concurrent namespace rename during encoding.
        let parent = gated_files
            .create_node(
                1,
                "directory",
                Kind::Directory,
                &SetAttributes::default(),
                None,
            )
            .unwrap();
        let moved_inode = gated_files
            .create_node(1, "before", Kind::File, &SetAttributes::default(), None)
            .unwrap();
        let worker = {
            let files = gated_files.clone();
            std::thread::spawn(move || {
                let block = vec![9; BLOCK_BYTES];
                files.write_batch(
                    moved_inode,
                    &[
                        (0, &block),
                        (BLOCK_BYTES as u64, &block),
                        ((2 * BLOCK_BYTES) as u64, &block),
                        ((3 * BLOCK_BYTES) as u64, &block),
                    ],
                )
            })
        };
        receive
            .recv_timeout(std::time::Duration::from_secs(2))
            .unwrap();
        let renamed = gated_files.rename(1, "before", parent, "after");
        gate.wait();
        renamed.unwrap();
        assert_eq!(worker.join().unwrap().unwrap(), Some(vec![BLOCK_BYTES; 4]));
        assert_eq!(gated_files.raw_node(moved_inode).unwrap().parent, parent);
        assert_eq!(gated_files.lookup(parent, "after").unwrap(), moved_inode);
    }
}
