use super::*;

// Encode raw records so malformed persisted samples bypass the checked writer.
fn sample(indices: Option<&[u8]>, count: u8) -> Vec<u8> {
    let mut w = BinaryWriter::with_capacity(256);
    w.write_u8(if indices.is_some() {
        STRIPE_REC_FULL
    } else {
        STRIPE_REC_COMPACT
    });
    w.write_u16_be(StripeHeader::VERSION);
    w.write_u64_be(1);
    w.write_u32_be(0);
    w.write_u32_be(0);
    w.write_u32_be(1);
    w.write_u32_be(8192);
    w.write_u32_be(4096);
    ErasureProfile::RS_2_1.encode_fields(&mut w);
    if indices.is_some() {
        w.write_str_u16("primary", 256, "node", Endian::Big)
            .unwrap();
        w.write_bytes(&[0; 16]);
    }
    w.write_u8(count);
    for slot in 0..count {
        if let Some(indices) = indices {
            w.write_u8(indices[usize::from(slot)]);
            w.write_bytes(&[slot; 16]);
            w.write_str_u16("node", 256, "node", Endian::Big).unwrap();
        }
        if slot == 1 {
            w.write_u8(0);
        } else {
            w.write_u8(1);
            w.write_u64_be(u64::from(slot));
        }
        w.write_bytes(&[slot; 32]);
    }
    w.into_bytes()
}

fn decode(bytes: Vec<u8>, locations: &mut HashMap<SlabId, Arc<SlabLoc>>) -> Result<StripeRecord> {
    decode_stripe_record(&mut BinaryReader::new(&bytes, "stripe"), locations)
}

#[test]
fn malformed_full_records_return_corruption_before_location_is_cached() {
    for indices in [
        &[][..],
        &[0, 1],
        &[0, 1, 2, 3],
        &[0, 0, 2],
        &[1, 0, 2],
        &[0, 1, 255],
    ] {
        let mut cache = HashMap::new();
        assert!(matches!(
            decode(sample(Some(indices), indices.len() as u8), &mut cache),
            Err(Error::Corruption(_))
        ));
        assert!(cache.is_empty());
    }
}

#[test]
fn compact_records_require_exact_counts_and_preserve_missing_offsets() {
    let mut cache = HashMap::new();
    let full = decode(sample(Some(&[0, 1, 2]), 3), &mut cache).unwrap();
    for count in [0, 2, 4] {
        assert!(matches!(
            decode(sample(None, count), &mut cache),
            Err(Error::Corruption(_))
        ));
    }
    let compact = decode(sample(None, 3), &mut cache).unwrap();
    assert_eq!(full, compact);
    let offsets: Vec<_> = compact
        .validated_shards()
        .unwrap()
        .map(|(_, offset, _)| offset)
        .collect();
    assert_eq!(offsets, [Some(0), None, Some(2)]);
}

#[test]
fn writer_rejects_inconsistent_parallel_arrays() {
    let record = decode(sample(Some(&[0, 1, 2]), 3), &mut HashMap::new()).unwrap();
    for len in [2, 4] {
        for change_offsets in [false, true] {
            let mut malformed = record.clone();
            if change_offsets {
                malformed.shard_disk_offsets.resize(len, None);
            } else {
                malformed.shard_digests.resize(len, ChunkId([0; 32]));
            }
            let mut w = BinaryWriter::with_capacity(256);
            assert!(matches!(
                encode_stripe_record(&mut w, &malformed, true),
                Err(Error::Corruption(_))
            ));
        }
    }
}
