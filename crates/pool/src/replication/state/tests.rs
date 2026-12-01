use super::{codec::*, *};
use crate::test_support::{grp_id, rep_id, seg_id};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, ShardDigest, ShardKey, ShardPlacement, StripeManifest,
    StripeState,
};

fn sample_manifest(scheme: ErasureScheme, state: StripeState, released: bool) -> StripeManifest {
    let segment_bytes = 123_456;
    let shards = (0..scheme.total_shards())
        .map(|i| ShardPlacement {
            shard_index: i as u8,
            replica: rep_id((i + 1) as u8),
            node: format!("node-{i}"),
            digest: ShardDigest::from_bytes(&[i as u8; 8]),
        })
        .collect();
    StripeManifest {
        version: StripeManifest::VERSION,
        segment: seg_id(9),
        group: grp_id(3),
        manifest_epoch: 7,
        scheme,
        segment_bytes,
        shard_bytes: scheme.shard_bytes_for(segment_bytes).unwrap(),
        segment_digest: ShardDigest::from_bytes(b"whole-segment"),
        shards,
        state,
        hot_local_released: released,
    }
}

#[test]
fn binary_repl_meta_roundtrips_and_rejects_corrupt_frames() -> Result<()> {
    let meta = ReplMeta {
        version: ReplMeta::VERSION,
        group: grp_id(1),
        replica: rep_id(2),
        current_term: AuthorityTerm(9),
        committed_order: 42,
        committed_term: AuthorityTerm(8),
    };
    let encoded = encode_meta(&meta)?;
    assert_eq!(encoded.len(), META_BINARY_BYTES);
    assert_eq!(&encoded[..4], META_CODEC_MAGIC);
    assert_eq!(decode_meta(&encoded)?, meta);

    let mut extended = encoded.to_vec();
    extended.push(0);
    let mut bad_magic = encoded;
    bad_magic[0] ^= 0xff;
    let mut bad_ver = encoded;
    bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
    for bad in [
        &encoded[..META_BINARY_BYTES - 1],
        &extended,
        &bad_magic,
        &bad_ver,
    ] {
        assert!(matches!(decode_meta(bad), Err(Error::Corruption(_))));
    }
    Ok(())
}

#[test]
fn binary_stripe_manifest_roundtrips_and_rejects_corrupt_or_truncated() -> Result<()> {
    for (scheme, state, released) in [
        (ErasureScheme::RS_2_1, StripeState::Sealed, false),
        (ErasureScheme::RS_4_2, StripeState::Repairing, true),
        (ErasureScheme::LRC_12_2_2, StripeState::Retired, true),
    ] {
        let manifest = sample_manifest(scheme, state, released);
        let encoded = encode_manifest(&manifest)?;
        assert_eq!(&encoded[..4], MANIFEST_CODEC_MAGIC);
        assert_eq!(decode_manifest(&encoded)?, manifest);
        for cut in 0..encoded.len() {
            assert!(decode_manifest(&encoded[..cut]).is_err(), "cut {cut}");
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert!(matches!(
            decode_manifest(&trailing),
            Err(Error::Corruption(_))
        ));
    }

    let base = encode_manifest(&sample_manifest(
        ErasureScheme::RS_2_1,
        StripeState::Sealed,
        false,
    ))?;
    let state_off = 4 + 2 + 16 + 16 + 8 + 3 + 8 + 8 + 32;
    let node_len_off = state_off + 3 + 1 + 16;
    let mutations: &[(usize, &[u8])] = &[
        (3, b"X"),
        (4, &2u16.to_le_bytes()),
        (4 + 2 + 16 + 16 + 8, &[9]),
        (state_off, &[7]),
        (state_off + 1, &[2]),
        (state_off + 2, &[99]),
        (node_len_off, &500u16.to_le_bytes()),
    ];
    for &(off, bytes) in mutations {
        let mut bad = base.clone();
        bad[off..off + bytes.len()].copy_from_slice(bytes);
        assert!(matches!(decode_manifest(&bad), Err(Error::Corruption(_))));
    }
    assert!(matches!(
        decode_manifest(&vec![0u8; MAX_MANIFEST_BYTES + 1]),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn binary_pending_shard_delete_roundtrips_and_rejects_corrupt() -> Result<()> {
    for reason in [
        OrphanReason::HealerRelocated,
        OrphanReason::StripeRetired,
        OrphanReason::ManifestSuperseded,
        OrphanReason::ReverseScrub,
    ] {
        let record = StoredPendingShardDelete {
            entry: PendingShardDelete {
                key: ShardKey {
                    segment: seg_id(4),
                    shard_index: 2,
                },
                target_replica: rep_id(5),
                enqueued_at_ms: 1_000,
                grace_until_ms: 61_000,
                reason,
            },
            shard_bytes: 65_536,
        };
        let encoded = encode_pending_delete(&record)?;
        assert_eq!(
            (encoded.len(), &encoded[..4]),
            (
                PENDING_DELETE_BINARY_BYTES,
                PENDING_DELETE_CODEC_MAGIC.as_slice()
            )
        );
        assert_eq!(decode_pending_delete(&encoded)?, record);
    }

    let sample = encode_pending_delete(&StoredPendingShardDelete {
        entry: PendingShardDelete {
            key: ShardKey {
                segment: seg_id(4),
                shard_index: 2,
            },
            target_replica: rep_id(5),
            enqueued_at_ms: 1_000,
            grace_until_ms: 61_000,
            reason: OrphanReason::HealerRelocated,
        },
        shard_bytes: 1024,
    })?;
    assert!(matches!(
        decode_pending_delete(&sample[..PENDING_DELETE_BINARY_BYTES - 1]),
        Err(Error::Corruption(_))
    ));
    for (off, bytes) in [(0usize, &b"X"[..]), (4, &3u16.to_le_bytes()), (55, &[9])] {
        let mut bad = sample;
        bad[off..off + bytes.len()].copy_from_slice(bytes);
        assert!(matches!(
            decode_pending_delete(&bad),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}
