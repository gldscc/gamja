use super::*;
use crate::{
    engine::{cold_runtime::test_slab_port_for_store, write_tx::StagedValue},
    keys,
    test_support::{temp_store, tkey},
};
use contracts::table::{CdcEventKind, PartitionId, TableId, TableStreamRecord};

#[test]
fn staged_rows_and_cdc_retain_only_descriptor_bytes() -> Result<()> {
    let (_dir, store) = temp_store("descriptor.img", 64 << 20)?;
    let slab = test_slab_port_for_store(&store);
    let mut tx = TableWriteTx::new(store.snapshot()?, slab.clone());
    let table_id = TableId(42);
    let mut ptrs = Vec::new();
    for i in 1..=4u8 {
        let pk = format!("row-{i}");
        let item = Item::from([
            ("pk".into(), AttributeValue::S(pk.clone())),
            ("blob".into(), AttributeValue::B(vec![i; 350 * 1024])),
        ]);
        let rec = TableStreamRecord {
            table_id,
            partition_id: PartitionId(1),
            sequence: u64::from(i),
            timestamp_ms: 42,
            kind: CdcEventKind::Insert,
            key: tkey(&pk, None),
            old_image: None,
            new_image: Some(item.clone()),
        };
        let row = encode_row_for_write_tx(&mut tx, &item, None)?;
        let cdc = encode_cdc_for_write_tx(&mut tx, &rec)?;
        for (raw, expected) in [
            (&row, encode_item_bytes_with_limit(&item, MAX_ITEM_BYTES)?),
            (&cdc, encode_cdc_record(&rec)?),
        ] {
            assert_eq!(&raw[..3], &[ROW_TAG_SLAB_MULTI, 0, 2]);
            assert_eq!(
                decode_tagged_or_slab(slab.as_ref(), raw)?.as_ref(),
                expected
            );
            ptrs.extend(decode_slab_row_ptrs(raw)?);
        }
        tx.put_owned(keys::row_key(table_id, &rec.key)?, row)?;
        tx.put_owned(keys::cdc_key(table_id, rec.sequence)?, cdc)?;
    }
    // Distinct keys, no removals. The last insert is the peak retained capacity.
    assert_eq!(tx.staged.len(), 8);
    let mut len = 0;
    let mut capacity = 0;
    for value in tx.staged.values() {
        let StagedValue::Put { bytes, .. } = value else {
            panic!("expected put")
        };
        len += bytes.len();
        capacity += bytes.capacity();
    }
    eprintln!("staged length {len}, capacity {capacity}");
    assert_eq!(capacity, len);
    let keys: Vec<_> = tx.staged.keys().cloned().collect();
    drop(tx);
    let snap = store.snapshot()?;
    for key in keys {
        assert!(snap.get(&key)?.is_none());
    }
    for ptr in ptrs {
        assert!(matches!(slab.pin(&ptr), Err(Error::NotFound)));
    }
    Ok(())
}

#[test]
fn spill_boundaries_preserve_inline_storage_and_reject_invalid_old_descriptor() -> Result<()> {
    let (_dir, store) = temp_store("threshold.img", 32 << 20)?;
    let slab = test_slab_port_for_store(&store);
    let mut tx = TableWriteTx::new(store.snapshot()?, slab.clone());
    for (size, tag) in [
        (SLAB_SPILL_THRESHOLD_BYTES - 1, ROW_TAG_INLINE),
        (SLAB_SPILL_THRESHOLD_BYTES, ROW_TAG_SLAB),
        (SLAB_MULTI_CHUNK_BYTES, ROW_TAG_SLAB),
        (SLAB_MULTI_CHUNK_BYTES + 1, ROW_TAG_SLAB_MULTI),
    ] {
        let mut bytes = vec![7; size + 1];
        bytes[0] = ROW_TAG_INLINE;
        let original = bytes.as_ptr();
        let raw = TaggedPayload(bytes).store_tx(&mut tx, None)?;
        assert_eq!(raw[0], tag);
        if tag == ROW_TAG_INLINE {
            assert_eq!(raw.as_ptr(), original);
        } else {
            assert_eq!(raw.capacity(), raw.len());
        }
        assert_eq!(
            decode_tagged_or_slab(slab.as_ref(), &raw)?.as_ref(),
            vec![7; size]
        );
    }
    let result = encode_raw_or_slab_owned_tx(
        &mut tx,
        vec![9; SLAB_SPILL_THRESHOLD_BYTES],
        Some(&[ROW_TAG_SLAB]),
    );
    assert!(matches!(result, Err(Error::Corruption(_))));
    assert!(tx.is_empty());
    Ok(())
}

#[test]
fn spilled_rows_and_cdc_survive_k4_restart_and_failover() -> Result<()> {
    use crate::test_support::{
        K4TableCluster, assert_primary_to_follower_failover_parity, assert_zero_residual_storage,
        get, put, simple_schema,
    };
    use contracts::table::{PollCdcReq, StreamConsumerPort, StreamSpecification, StreamViewType};

    let mut cluster = K4TableCluster::new("spill-capacity")?;
    let tid = TableId(1698);
    let mut schema = simple_schema(tid, "spill-capacity", "pk", true);
    schema.incarnation = 1;
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::NewImage),
        label_ms: 1,
    });
    let req = PollCdcReq {
        table_id: tid,
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 4,
    };
    let mut keys = Vec::new();
    let mut approved = Vec::new();
    for (s, primary) in cluster.primary_engines.iter().enumerate() {
        primary.create_table(&schema)?;
        let follower = &cluster.follower_engines[s];
        let pk = format!("shard-{s}");
        let key = tkey(&pk, Some(1));
        let item = Item::from([
            ("pk".into(), AttributeValue::S(pk)),
            ("sk".into(), AttributeValue::N("1".into())),
            (
                "blob".into(),
                AttributeValue::B(vec![s as u8 + 1; 350 * 1024]),
            ),
        ]);
        for seq in 1..=2 {
            let mut next = item.clone();
            next.insert("version".into(), AttributeValue::N(seq.to_string()));
            put(primary, tid, next.clone())?;
            // Acknowledged writes must already be visible in order on the follower.
            assert_eq!(get(follower, tid, key.clone(), true)?, Some(next.clone()));
            let events = follower.poll_cdc(&req)?;
            assert_eq!(events.records.len() as u64, seq);
            let last = events.records.last().unwrap();
            assert_eq!(last.sequence, seq);
            assert_eq!(last.new_image.as_ref(), Some(&next));
        }
        approved.push(primary.poll_cdc(&req)?);
        keys.push(vec![key]);
    }
    assert_primary_to_follower_failover_parity(&mut cluster, tid, &keys)?;
    for (s, expected) in approved.iter().enumerate() {
        let primary = &cluster.primary_engines[s];
        assert_eq!(&primary.poll_cdc(&req)?, expected);
        assert_eq!(&cluster.follower_engines[s].poll_cdc(&req)?, expected);
        primary.delete_table(tid)?;
    }
    cluster.restart();
    assert_zero_residual_storage(&cluster.primary_stores, &[tid], &cluster.slab)?;
    assert_zero_residual_storage(&cluster.follower_stores, &[tid], &cluster.slab)
}
