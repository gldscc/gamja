use super::*;
use crate::blob::format::ManifestId;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, OperationId};
use std::sync::Arc;
#[test]
fn cached_locator_still_checks_each_manifest_item_length() {
    // Verify direct NBS1 / shared NBS2 Stage and SharedManifest wire compatibility.
    let direct = Stage {
        kind: StageKind::Committed,
        epoch: 7,
        logical: 100,
        chunks: 5,
        hash: ChunkId([9; 32]),
        shared: None,
    };
    let direct_bytes = direct.encode();
    assert_eq!(
        (direct_bytes.len(), &direct_bytes[..4]),
        (61, b"NBS1".as_slice())
    );
    assert_eq!(
        Stage::decode(&direct_bytes)
            .unwrap()
            .manifest_id(OperationId(31)),
        ManifestId(31)
    );
    let shared = Stage {
        shared: Some(ManifestId(31)),
        ..direct.clone()
    };
    let shared_bytes = shared.encode();
    assert_eq!(
        (shared_bytes.len(), &shared_bytes[..4]),
        (77, b"NBS2".as_slice())
    );
    assert_eq!(
        Stage::decode(&shared_bytes)
            .unwrap()
            .manifest_id(OperationId(88)),
        ManifestId(31)
    );
    let header = SharedManifest::from_stage(&direct);
    assert_eq!(header.encode().len(), 49);
    assert_eq!(SharedManifest::decode(&header.encode()).unwrap(), header);
    header.check_stage(&shared).unwrap();
    assert!(
        header
            .check_stage(&Stage {
                chunks: 6,
                ..direct.clone()
            })
            .is_err()
    );
    let mut bad_stage = shared_bytes.to_vec();
    bad_stage[4] = 0;
    assert!(Stage::decode(&bad_stage).is_err());
    assert!(Stage::decode(&shared_bytes[..61]).is_err());
    assert!(Stage::decode(&direct_bytes[..60]).is_err());
    let mut bad_header = header.encode();
    bad_header[0] = 2;
    assert!(SharedManifest::decode(&bad_header).is_err());

    let directory = tempfile::tempdir().unwrap();
    let store = Arc::new(
        volume::Store::new(
            volume::device::Group::create_image(directory.path().join("cache"), 64 << 20).unwrap(),
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let blob = NativeBlob::initialize(store.clone()).unwrap();
    let dataset = DatasetId(7);
    let operation = OperationId(77);
    let body = vec![7; 8192];
    let original = blob.prepare(dataset, operation, &mut &body[..]).unwrap();
    let mut cursor = blob.manifest(&original).unwrap();
    let item = cursor.next_chunk().unwrap().unwrap();
    assert!(cursor.next_chunk().unwrap().is_none());
    drop(cursor);
    let mut stage = Stage::decode(
        &store
            .get(&keys::stage(dataset, operation))
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    stage.logical = 5 * body.len() as u64 - 1;
    stage.chunks = 5;
    stage.hash = ChunkId::from_bytes(&vec![7; stage.logical as usize]);
    let receipt = stage.receipt(dataset, operation).unwrap();
    let mut items = [format::Item {
        handle: item.handle,
        length: item.logical_bytes,
    }; 5];
    items[1].length -= 1;
    store
        .transaction(|tx| {
            tx.put(&keys::stage(dataset, operation), &stage.encode())?;
            tx.put(
                &keys::manifest(dataset, operation, 0),
                &Block::encode(&items)?,
            )
        })
        .unwrap();
    let generation = store.generation().unwrap();
    let mut tx = store.begin_write().unwrap();
    let result = blob.clone_receipt_in(&mut tx, &receipt);
    assert!(
        matches!(result,Err(Error::Corruption(ref message))if message.contains("locator length")),
        "second same-handle cache hit must not bypass length validation"
    );
    tx.abort().unwrap();
    assert_eq!(store.generation().unwrap(), generation);
    assert!(
        store
            .get(&keys::shared_manifest(dataset, operation.into()))
            .unwrap()
            .is_none()
    );
}
