use super::{codec::*, *};
use crate::test_support::{grp_id, rep_id, seg_id};
use contracts::replication::{
    AuthorityTerm, ErasureScheme, ShardDigest, ShardKey, ShardPlacement, StripeManifest,
    StripeState,
};
use model::binary::{BLAKE3_TRAILER_LEN, seal_blake3_frame};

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

fn reseal_with_patch(frame: &[u8], magic: &[u8], off: usize, patch: &[u8]) -> Vec<u8> {
    let mut body = frame[magic.len()..frame.len() - BLAKE3_TRAILER_LEN].to_vec();
    let rel = off - magic.len();
    body[rel..rel + patch.len()].copy_from_slice(patch);
    seal_blake3_frame(magic, &body)
}

#[test]
fn binary_repl_meta_roundtrips_and_rejects_corrupt_frames_and_legacy_json() -> Result<()> {
    let meta = ReplMeta {
        version: ReplMeta::VERSION,
        group: grp_id(1),
        replica: rep_id(2),
        current_term: AuthorityTerm(9),
        committed_order: 42,
        committed_term: AuthorityTerm(8),
        voted_for: Some(rep_id(3)),
    };
    model::binary::assert_sealed_codec_contract(
        &meta,
        model::binary::Magic::ReplicationMeta,
        |m| encode_meta(m).map(|buf| buf.to_vec()),
        decode_meta,
    );
    let encoded = encode_meta(&meta)?;
    assert_eq!(encoded.len(), META_BINARY_BYTES);

    let bad_ver = reseal_with_patch(&encoded, META_CODEC_MAGIC, 4, &99u16.to_le_bytes());
    let legacy_json = serde_json::to_vec(&meta).unwrap();
    for bad in [&bad_ver, &legacy_json] {
        assert!(matches!(decode_meta(bad), Err(Error::Corruption(_))));
    }
    Ok(())
}

#[test]
fn binary_stripe_manifest_roundtrips_and_rejects_corrupt_truncated_or_json() -> Result<()> {
    for (scheme, state, released) in [
        (ErasureScheme::RS_2_1, StripeState::Sealed, false),
        (ErasureScheme::RS_4_2, StripeState::Repairing, true),
        (ErasureScheme::LRC_12_2_2, StripeState::Retired, true),
    ] {
        let manifest = sample_manifest(scheme, state, released);
        model::binary::assert_sealed_codec_contract(
            &manifest,
            model::binary::Magic::ReplicationManifest,
            encode_manifest,
            decode_manifest,
        );
        let legacy_json = serde_json::to_vec(&manifest).unwrap();
        assert!(matches!(
            decode_manifest(&legacy_json),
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
        (4, &2u16.to_le_bytes()),
        (4 + 2 + 16 + 16 + 8, &[9]),
        (state_off, &[7]),
        (state_off + 1, &[2]),
        (state_off + 2, &[99]),
        (node_len_off, &500u16.to_le_bytes()),
    ];
    for &(off, bytes) in mutations {
        // Both raw bit-flip (rejected by BLAKE3) and re-sealed semantic corruption must fail closed.
        let mut raw_bad = base.clone();
        raw_bad[off..off + bytes.len()].copy_from_slice(bytes);
        assert!(matches!(
            decode_manifest(&raw_bad),
            Err(Error::Corruption(_))
        ));

        let resealed = reseal_with_patch(&base, MANIFEST_CODEC_MAGIC, off, bytes);
        assert!(matches!(
            decode_manifest(&resealed),
            Err(Error::Corruption(_))
        ));
    }
    assert!(matches!(
        decode_manifest(&vec![0u8; MAX_MANIFEST_BYTES + 1]),
        Err(Error::Corruption(_))
    ));
    Ok(())
}

#[test]
fn binary_pending_shard_delete_roundtrips_and_rejects_corrupt_or_json() -> Result<()> {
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
        model::binary::assert_sealed_codec_contract(
            &record,
            model::binary::Magic::ReplicationPendingDelete,
            |r| encode_pending_delete(r).map(|buf| buf.to_vec()),
            decode_pending_delete,
        );
        let encoded = encode_pending_delete(&record)?;
        assert_eq!(encoded.len(), PENDING_DELETE_BINARY_BYTES);
    }

    let sample_entry = PendingShardDelete {
        key: ShardKey {
            segment: seg_id(4),
            shard_index: 2,
        },
        target_replica: rep_id(5),
        enqueued_at_ms: 1_000,
        grace_until_ms: 61_000,
        reason: OrphanReason::HealerRelocated,
    };
    let sample = encode_pending_delete(&StoredPendingShardDelete {
        entry: sample_entry,
        shard_bytes: 1024,
    })?;
    let legacy_json = serde_json::to_vec(&sample_entry).unwrap();
    assert!(matches!(
        decode_pending_delete(&legacy_json),
        Err(Error::Corruption(_))
    ));

    for (off, bytes) in [(4usize, &3u16.to_le_bytes()[..]), (55, &[9][..])] {
        let mut raw_bad = sample;
        raw_bad[off..off + bytes.len()].copy_from_slice(bytes);
        assert!(matches!(
            decode_pending_delete(&raw_bad),
            Err(Error::Corruption(_))
        ));

        let resealed = reseal_with_patch(&sample, PENDING_DELETE_CODEC_MAGIC, off, bytes);
        assert!(matches!(
            decode_pending_delete(&resealed),
            Err(Error::Corruption(_))
        ));
    }
    Ok(())
}
