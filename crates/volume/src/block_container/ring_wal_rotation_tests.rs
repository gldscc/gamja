//! Crash-injection tests for dual-slot `RingWal` header rotation and in-place frame encoding.

use super::*;
use std::fs::OpenOptions;

const LANE_LEN: u64 = 64 * 1024;
const BOUNDS: RegionBounds = RegionBounds {
    offset: 0,
    len: LANE_LEN,
};

fn lane_file(dir: &tempfile::TempDir) -> Result<Arc<IoFile>> {
    let raw = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(dir.path().join("ring.img"))?;
    raw.set_len(LANE_LEN)?;
    Ok(Arc::new(IoFile::new(raw)))
}

fn slot_headers(file: &IoFile) -> Result<[Option<RingWalHeader>; 2]> {
    let mut out = [None, None];
    for (slot, header) in out.iter_mut().enumerate() {
        let mut page = [0u8; PAGE_BYTES];
        file.read_exact_at(&mut page, BOUNDS.offset + (slot * PAGE_BYTES) as u64)?;
        *header = RingWalHeader::decode(&page).ok();
    }
    Ok(out)
}

fn generation(header: &Option<RingWalHeader>) -> Option<u64> {
    header.as_ref().map(|h| h.generation)
}

fn append_three(wal: &RingWal) -> Result<()> {
    for i in 0..3u8 {
        wal.append_frame(&[i; 900])?;
    }
    Ok(())
}

const CRASH_POINTS: [HeaderFault; 3] = [
    HeaderFault::BeforeWrite,
    HeaderFault::TornWrite,
    HeaderFault::SyncAfterWrite,
];

#[test]
fn first_checkpoint_rotates_into_cleared_slot_and_keeps_bootstrap_header() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = lane_file(&dir)?;
    let wal = RingWal::format_lane(Arc::clone(&file), BOUNDS)?;
    assert_eq!(
        slot_headers(&file)?.map(|h| generation(&h)),
        [Some(1), None]
    );
    append_three(&wal)?;
    wal.checkpoint(2, None)?;
    assert_eq!(
        slot_headers(&file)?.map(|h| generation(&h)),
        [Some(1), Some(2)],
        "first checkpoint must not overwrite the only valid header"
    );
    wal.checkpoint(3, None)?;
    assert_eq!(
        slot_headers(&file)?.map(|h| generation(&h)),
        [Some(3), Some(2)]
    );
    drop(wal);
    let reopened = RingWal::open_lane(file, BOUNDS, false)?;
    assert_eq!(reopened.checkpoint_seq(), 3);
    assert!(reopened.replay()?.is_empty());
    Ok(())
}

#[test]
fn interrupted_first_checkpoint_recovers_previous_header_at_every_crash_point() -> Result<()> {
    for fault in CRASH_POINTS {
        for full in [false, true] {
            let dir = tempfile::tempdir()?;
            let file = lane_file(&dir)?;
            let wal = RingWal::format_lane(Arc::clone(&file), BOUNDS)?;
            append_three(&wal)?;
            wal.inject_next_header_fault(fault);
            let up_to = if full { 3 } else { 2 };
            assert!(wal.checkpoint(up_to, None).is_err(), "{fault:?}");
            assert_eq!(generation(&slot_headers(&file)?[0]), Some(1), "{fault:?}");
            drop(wal);

            let reopened = RingWal::open_lane(Arc::clone(&file), BOUNDS, false)?;
            let seqs: Vec<u64> = reopened.replay()?.into_iter().map(|(s, _)| s).collect();
            if fault == HeaderFault::SyncAfterWrite {
                // The full successor header reached its slot: either header is a valid
                // recovery point and only frames above its checkpoint replay.
                assert_eq!(reopened.checkpoint_seq(), up_to, "{fault:?}");
                assert_eq!(seqs, ((up_to + 1)..=3).collect::<Vec<_>>(), "{fault:?}");
            } else {
                assert_eq!(reopened.checkpoint_seq(), 0, "{fault:?}");
                assert_eq!(seqs, vec![1, 2, 3], "{fault:?}");
            }
            // The recovered ring keeps rotating into the non-active slot.
            reopened.checkpoint(3, None)?;
            drop(reopened);
            let again = RingWal::open_lane(Arc::clone(&file), BOUNDS, false)?;
            assert_eq!(again.checkpoint_seq(), 3, "{fault:?}");
            assert!(again.replay()?.is_empty(), "{fault:?}");
        }
    }
    Ok(())
}

#[test]
fn interrupted_later_checkpoint_and_snapshot_keep_active_header() -> Result<()> {
    for fault in CRASH_POINTS {
        for snapshot in [false, true] {
            let dir = tempfile::tempdir()?;
            let file = lane_file(&dir)?;
            let wal = RingWal::format_lane(Arc::clone(&file), BOUNDS)?;
            append_three(&wal)?;
            wal.checkpoint(1, None)?;
            wal.checkpoint(2, None)?;
            let active = slot_headers(&file)?;
            assert_eq!(active.clone().map(|h| generation(&h)), [Some(3), Some(2)]);
            wal.inject_next_header_fault(fault);
            let snap = snapshot.then_some(b"snap".as_slice());
            assert!(wal.checkpoint(3, snap).is_err(), "{fault:?}");
            // Rotation targets slot 1 (inactive); the active slot 0 header is untouched.
            assert_eq!(slot_headers(&file)?[0], active[0], "{fault:?}");
            drop(wal);

            let reopened = RingWal::open_lane(Arc::clone(&file), BOUNDS, false)?;
            let replayed = reopened.replay()?;
            if fault == HeaderFault::SyncAfterWrite {
                assert_eq!(reopened.checkpoint_seq(), 3, "{fault:?}");
                let expected = if snapshot {
                    vec![(4, b"snap".to_vec())]
                } else {
                    Vec::new()
                };
                assert_eq!(replayed, expected, "{fault:?}");
            } else {
                assert_eq!(reopened.checkpoint_seq(), 2, "{fault:?}");
                assert_eq!(replayed, vec![(3, vec![2u8; 900])], "{fault:?}");
            }
        }
    }
    Ok(())
}

#[test]
fn legacy_image_with_rotated_slot_zero_recovers_and_rotates_into_slot_one() -> Result<()> {
    // Images rotated by the parity-mapped writer hold generation 2 in slot 0 and an empty
    // slot 1; recovery must treat slot 0 as active and keep it through the next rotation.
    let dir = tempfile::tempdir()?;
    let file = lane_file(&dir)?;
    let wal = RingWal::format_lane(Arc::clone(&file), BOUNDS)?;
    append_three(&wal)?;
    drop(wal);
    let legacy = RingWalHeader {
        generation: 2,
        epoch: 1,
        checkpoint_seq: 1,
        head_offset: PAGE_BYTES as u64,
        tail_offset: 3 * PAGE_BYTES as u64,
    };
    file.write_all_at(&legacy.encode()?, BOUNDS.offset)?;
    file.sync_data()?;

    let reopened = RingWal::open_lane(Arc::clone(&file), BOUNDS, false)?;
    assert_eq!(reopened.checkpoint_seq(), 1);
    reopened.inject_next_header_fault(HeaderFault::TornWrite);
    assert!(reopened.checkpoint(3, None).is_err());
    assert_eq!(slot_headers(&file)?[0], Some(legacy.clone()));
    drop(reopened);

    let recovered = RingWal::open_lane(Arc::clone(&file), BOUNDS, false)?;
    let seqs: Vec<u64> = recovered.replay()?.into_iter().map(|(s, _)| s).collect();
    assert_eq!(seqs, vec![2, 3]);
    recovered.checkpoint(3, None)?;
    assert_eq!(
        slot_headers(&file)?.map(|h| generation(&h)),
        [Some(2), Some(3)]
    );
    Ok(())
}

#[test]
fn max_payload_len_is_the_exact_empty_ring_admission_boundary() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = lane_file(&dir)?;
    let wal = RingWal::format_lane(Arc::clone(&file), BOUNDS)?;
    let max = wal.max_payload_len();
    assert_eq!(
        RingWal::padded_frame_len(max)?,
        wal.data_capacity() - PAGE_BYTES as u64
    );
    let mut oversized = RingFrameBuf::default();
    oversized.prepare(max + 1)?.fill(0xEE);
    assert!(matches!(
        wal.append_prepared(&mut oversized),
        Err(Error::InvalidArgument(_))
    ));
    let mut frame = RingFrameBuf::default();
    frame.prepare(max)?.fill(0xAB);
    assert_eq!(frame.capacity(), frame.padded_len());
    assert_eq!(wal.append_prepared(&mut frame)?, 1);
    drop(wal);

    let reopened = RingWal::open_lane(file, BOUNDS, false)?;
    assert_eq!(reopened.replay()?, vec![(1, vec![0xAB; max])]);
    reopened.checkpoint(1, None)?;
    frame.prepare(10)?.fill(0x11);
    assert_eq!(reopened.append_prepared(&mut frame)?, 2);
    // A sealed frame cannot be resubmitted without re-encoding.
    assert!(matches!(
        reopened.append_prepared(&mut frame),
        Err(Error::InvalidArgument(_))
    ));
    Ok(())
}

#[test]
fn prepared_frame_matches_reference_frame_encoding() -> Result<()> {
    // Reference: the frame layout written by the previous copy-based encoder.
    let payload: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    let (epoch, seq) = (7u64, 42u64);
    let padded = frame_padded_len(payload.len())?;
    let mut reference = vec![0u8; padded];
    reference[..8].copy_from_slice(Magic::VolumeRingWalFrame.as_bytes());
    reference[8..16].copy_from_slice(&epoch.to_be_bytes());
    reference[16..24].copy_from_slice(&seq.to_be_bytes());
    reference[24..28].copy_from_slice(&(payload.len() as u32).to_be_bytes());
    let end = FRAME_HEADER_BYTES + payload.len();
    reference[FRAME_HEADER_BYTES..end].copy_from_slice(&payload);
    let digest = blake3::hash(&reference[..end]);
    reference[end..end + BLAKE3_TRAILER_LEN].copy_from_slice(digest.as_bytes());

    let mut frame = RingFrameBuf::default();
    frame.prepare(64)?.fill(0xFF);
    frame.prepare(payload.len())?.copy_from_slice(&payload);
    assert_eq!(frame.seal(epoch, seq)?, reference.as_slice());
    Ok(())
}
