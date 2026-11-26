use super::{codec::*, *};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardDigest, ShardKey,
    ShardPlacement, StripeManifest, StripeState,
};

fn seg(n: u8) -> SegmentId {
    let mut b = [0u8; 16];
    b[15] = n;
    SegmentId(b)
}

fn grp(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

fn rep(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn sample_manifest(scheme: ErasureScheme, state: StripeState, released: bool) -> StripeManifest {
    let total = scheme.total_shards();
    let segment_bytes = 123_456;
    let shard_bytes = scheme.shard_bytes_for(segment_bytes).unwrap();
    let shards = (0..total)
        .map(|i| ShardPlacement {
            shard_index: i as u8,
            replica: rep((i + 1) as u8),
            node: format!("node-{i}"),
            digest: ShardDigest::from_bytes(&[i as u8; 8]),
        })
        .collect();
    StripeManifest {
        version: StripeManifest::VERSION,
        segment: seg(9),
        group: grp(3),
        manifest_epoch: 7,
        scheme,
        segment_bytes,
        shard_bytes,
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
        group: grp(1),
        replica: rep(2),
        current_term: AuthorityTerm(9),
        committed_order: 42,
        committed_term: AuthorityTerm(8),
    };
    let encoded = encode_meta(&meta)?;
    assert_eq!(encoded.len(), META_BINARY_BYTES);
    assert_eq!(&encoded[..4], META_CODEC_MAGIC);
    assert_eq!(decode_meta(&encoded)?, meta);

    // Truncated & trailing bytes rejected.
    assert!(matches!(
        decode_meta(&encoded[..META_BINARY_BYTES - 1]),
        Err(Error::Corruption(_))
    ));
    let mut extended = encoded.to_vec();
    extended.push(0);
    assert!(matches!(decode_meta(&extended), Err(Error::Corruption(_))));

    // Wrong magic & wrong version rejected.
    let mut bad_magic = encoded;
    bad_magic[0] ^= 0xff;
    assert!(matches!(decode_meta(&bad_magic), Err(Error::Corruption(_))));

    let mut bad_ver = encoded;
    bad_ver[4..6].copy_from_slice(&99u16.to_le_bytes());
    assert!(matches!(decode_meta(&bad_ver), Err(Error::Corruption(_))));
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

        // Every truncated prefix must fail cleanly without panic.
        for cut in 0..encoded.len() {
            assert!(
                decode_manifest(&encoded[..cut]).is_err(),
                "expected error for truncation at {cut}"
            );
        }
        // Trailing byte rejected.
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

    // Bad magic, bad version, bad scheme tag, bad bool/state, overlong node_len, oversize frame.
    let mut bad_magic = base.clone();
    bad_magic[3] = b'X';
    assert!(matches!(
        decode_manifest(&bad_magic),
        Err(Error::Corruption(_))
    ));

    let mut bad_ver = base.clone();
    bad_ver[4..6].copy_from_slice(&2u16.to_le_bytes());
    assert!(matches!(
        decode_manifest(&bad_ver),
        Err(Error::Corruption(_))
    ));

    let mut bad_scheme = base.clone();
    bad_scheme[4 + 2 + 16 + 16 + 8] = 9;
    assert!(matches!(
        decode_manifest(&bad_scheme),
        Err(Error::Corruption(_))
    ));

    // Corrupt hot_local_released flag (byte before shard_count).
    let scheme_end = 4 + 2 + 16 + 16 + 8 + 3;
    let state_off = scheme_end + 8 + 8 + 32;
    let mut bad_state = base.clone();
    bad_state[state_off] = 7;
    assert!(matches!(
        decode_manifest(&bad_state),
        Err(Error::Corruption(_))
    ));

    let mut bad_bool = base.clone();
    bad_bool[state_off + 1] = 2;
    assert!(matches!(
        decode_manifest(&bad_bool),
        Err(Error::Corruption(_))
    ));

    let mut bad_shard_count = base.clone();
    bad_shard_count[state_off + 2] = 99;
    assert!(matches!(
        decode_manifest(&bad_shard_count),
        Err(Error::Corruption(_))
    ));

    // Node length exceeding MAX_DOMAIN_ID_BYTES (128) rejected before slice read.
    let first_node_len_off = state_off + 3 + 1 + 16;
    let mut bad_node_len = base;
    bad_node_len[first_node_len_off..first_node_len_off + 2].copy_from_slice(&500u16.to_le_bytes());
    assert!(matches!(
        decode_manifest(&bad_node_len),
        Err(Error::Corruption(_))
    ));

    let oversized = vec![0u8; MAX_MANIFEST_BYTES + 1];
    assert!(matches!(
        decode_manifest(&oversized),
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
                    segment: seg(4),
                    shard_index: 2,
                },
                target_replica: rep(5),
                enqueued_at_ms: 1_000,
                grace_until_ms: 61_000,
                reason,
            },
            shard_bytes: 65_536,
        };
        let encoded = encode_pending_delete(&record)?;
        assert_eq!(encoded.len(), PENDING_DELETE_BINARY_BYTES);
        assert_eq!(&encoded[..4], PENDING_DELETE_CODEC_MAGIC);
        assert_eq!(decode_pending_delete(&encoded)?, record);
    }

    let sample = encode_pending_delete(&StoredPendingShardDelete {
        entry: PendingShardDelete {
            key: ShardKey {
                segment: seg(4),
                shard_index: 2,
            },
            target_replica: rep(5),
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
    let mut bad_magic = sample;
    bad_magic[0] = b'X';
    assert!(matches!(
        decode_pending_delete(&bad_magic),
        Err(Error::Corruption(_))
    ));
    let mut bad_ver = sample;
    bad_ver[4..6].copy_from_slice(&3u16.to_le_bytes());
    assert!(matches!(
        decode_pending_delete(&bad_ver),
        Err(Error::Corruption(_))
    ));
    let mut bad_reason = sample;
    bad_reason[55] = 9;
    assert!(matches!(
        decode_pending_delete(&bad_reason),
        Err(Error::Corruption(_))
    ));
    Ok(())
}
