use super::*;
use contracts::branch::BranchScope;
use std::{collections::BTreeMap, sync::Arc, time::Duration};
use volume::{Limits, Store, device::Group};

fn open_test_store() -> (tempfile::TempDir, Arc<Store>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let group = Group::create_image(dir.path().join("branch_view.img"), 32 << 20).expect("image");
    let store = Arc::new(Store::new(group, Limits::default()).expect("store"));
    (dir, store)
}

fn write_branch_meta(store: &Store, name: &str, parent: Option<&str>, base_gen: u64) -> BranchId {
    let bid = BranchId::parse(name).expect("valid branch id");
    let parent_id = parent.map(|p| BranchId::parse(p).expect("valid parent id"));
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            let meta = BranchRef {
                branch_id: bid.clone(),
                parent_branch: parent_id.clone(),
                scope: BranchScope::Table("t".to_owned()),
                base_generation: base_gen,
                base_timestamp_ms: 1_000,
                created_at_ms: 1_000,
                overlay_key_count: 0,
                status: BranchStatus::Active,
            };
            let json = serde_json::to_vec(&meta).expect("serialize BranchRef");
            tx.put(&branch_meta_key(&bid), &json)?;
            let mut pin_key = Vec::from(BRANCH_PIN_PREFIX);
            pin_key.extend_from_slice(bid.as_bytes());
            tx.put(&pin_key, &base_gen.to_be_bytes())?;
            Ok(())
        })
        .expect("write branch meta");
    bid
}

#[test]
fn scan_merged_range_matches_reference_across_tombstones_history_and_after_exclusive() {
    let (_dir, store) = open_test_store();

    // Populate base keys + an internal branch key that must never appear.
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            for (k, v) in [
                (b"u/01".as_slice(), b"base-01".as_slice()),
                (b"u/02", b"base-02"),
                (b"u/03", b"base-03"),
                (b"u/04", b"base-04"),
                (b"u/05", b"base-05"),
                (b"u/06", b"base-06"),
                (b"u/07", b"base-07"),
                (b"u/08", b"base-08"),
                (b"\x82branch/ignored", b"internal"),
            ] {
                tx.put(k, v)?;
            }
            Ok(())
        })
        .expect("write base");

    let as_of_gen = store.generation().expect("generation");
    let parent = write_branch_meta(&store, "parent", None, as_of_gen);
    let child = write_branch_meta(&store, "child", Some("parent"), as_of_gen);

    // Write history pre-images (wgen <= as_of_gen ignored; smallest wgen > as_of_gen wins).
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            // u/02 was tombstoned at as_of_gen via pre-image at as_of_gen+1 (and overwritten at +2).
            tx.put(
                &branch_hist_key(b"u/02", as_of_gen)?,
                &encode_live_overlay(b"stale-hist")?,
            )?;
            tx.put(
                &branch_hist_key(b"u/02", as_of_gen + 1)?,
                &[OVERLAY_TOMBSTONE],
            )?;
            tx.put(
                &branch_hist_key(b"u/02", as_of_gen + 2)?,
                &encode_live_overlay(b"newer-hist")?,
            )?;
            // u/03 had historical value at as_of_gen+1.
            tx.put(
                &branch_hist_key(b"u/03", as_of_gen + 1)?,
                &encode_live_overlay(b"hist-03")?,
            )?;
            tx.put(
                &branch_hist_key(b"u/03", as_of_gen + 3)?,
                &encode_live_overlay(b"later-03")?,
            )?;
            // u/07 was absent at as_of_gen (tombstone pre-image), then inserted later into base.
            tx.put(
                &branch_hist_key(b"u/07", as_of_gen + 1)?,
                &[OVERLAY_TOMBSTONE],
            )?;
            Ok(())
        })
        .expect("write history");

    // Parent overlay: sets u/02 (resurrecting over hist tombstone), u/04, tombstones u/05, adds u/09.
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &branch_overlay_key(&parent, b"u/02")?,
                &encode_live_overlay(b"parent-02")?,
            )?;
            tx.put(
                &branch_overlay_key(&parent, b"u/04")?,
                &encode_live_overlay(b"parent-04")?,
            )?;
            tx.put(&branch_overlay_key(&parent, b"u/05")?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_overlay_key(&parent, b"u/09")?,
                &encode_live_overlay(b"parent-09")?,
            )?;
            Ok(())
        })
        .expect("write parent overlay");

    // Child overlay: tombstones u/04 (hiding parent+base), overrides u/06, resurrects u/07.
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(&branch_overlay_key(&child, b"u/04")?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_overlay_key(&child, b"u/06")?,
                &encode_live_overlay(b"child-06")?,
            )?;
            tx.put(
                &branch_overlay_key(&child, b"u/07")?,
                &encode_live_overlay(b"child-07")?,
            )?;
            Ok(())
        })
        .expect("write child overlay");

    let snap = store.snapshot().expect("snapshot");
    let view = ResolvedBranchView::open(
        &snap,
        &BranchSelector {
            branch_name: Some("child".to_owned()),
            as_of_ms: None,
        },
    )
    .expect("open child view");

    let reference: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::from([
        (b"u/01".to_vec(), b"base-01".to_vec()),
        (b"u/02".to_vec(), b"parent-02".to_vec()),
        (b"u/03".to_vec(), b"hist-03".to_vec()),
        (b"u/06".to_vec(), b"child-06".to_vec()),
        (b"u/07".to_vec(), b"child-07".to_vec()),
        (b"u/08".to_vec(), b"base-08".to_vec()),
        (b"u/09".to_vec(), b"parent-09".to_vec()),
    ]);

    let collect_streaming =
        |start: &[u8], end: Option<&[u8]>, after: Option<&[u8]>, forward: bool| {
            let mut out = Vec::new();
            view.scan_merged_range(&snap, start, end, after, forward, |k, v| {
                out.push((k.to_vec(), v.to_vec()));
                Ok(true)
            })
            .expect("scan_merged_range");
            out
        };

    let expected_slice = |start: &[u8], end: Option<&[u8]>, after: Option<&[u8]>, forward: bool| {
        let mut rows: Vec<(Vec<u8>, Vec<u8>)> = reference
            .iter()
            .filter(|(k, _)| {
                k.as_slice() >= start
                    && end.is_none_or(|e| k.as_slice() < e)
                    && match after {
                        Some(a) if forward => k.as_slice() > a,
                        Some(a) => k.as_slice() < a,
                        None => true,
                    }
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !forward {
            rows.reverse();
        }
        rows
    };

    for (start, end, after, forward) in [
        (b"u/01".as_slice(), Some(b"u/99".as_slice()), None, true),
        (
            b"u/01".as_slice(),
            Some(b"u/99".as_slice()),
            Some(b"u/04".as_slice()),
            true,
        ),
        (
            b"u/02".as_slice(),
            Some(b"u/08".as_slice()),
            Some(b"u/01".as_slice()),
            true,
        ),
        (b"u/01".as_slice(), Some(b"u/99".as_slice()), None, false),
        (
            b"u/01".as_slice(),
            Some(b"u/99".as_slice()),
            Some(b"u/06".as_slice()),
            false,
        ),
        (
            b"u/02".as_slice(),
            Some(b"u/08".as_slice()),
            Some(b"u/09".as_slice()),
            false,
        ),
    ] {
        assert_eq!(
            collect_streaming(start, end, after, forward),
            expected_slice(start, end, after, forward),
            "mismatch for start={start:?}, end={end:?}, after={after:?}, forward={forward}"
        );
    }
}

#[test]
fn scan_merged_range_early_exit_stops_visiting_further_keys() {
    let (_dir, store) = open_test_store();
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            for i in 0u32..160 {
                let key = format!("k/{i:04}");
                let val = format!("base-{i:04}");
                tx.put(key.as_bytes(), val.as_bytes())?;
            }
            Ok(())
        })
        .expect("seed base");

    let base_gen = store.generation().expect("generation");
    let feat = write_branch_meta(&store, "early-exit", None, base_gen);
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &branch_overlay_key(&feat, b"k/0001")?,
                &encode_live_overlay(b"ov-1")?,
            )?;
            tx.put(&branch_overlay_key(&feat, b"k/0002")?, &[OVERLAY_TOMBSTONE])?;
            Ok(())
        })
        .expect("seed overlay");

    let snap = store.snapshot().expect("snapshot");
    let view = ResolvedBranchView::open(
        &snap,
        &BranchSelector {
            branch_name: Some("early-exit".to_owned()),
            as_of_ms: None,
        },
    )
    .expect("open view");

    let mut fwd_visited = Vec::new();
    view.scan_merged_range(&snap, b"k/", Some(b"k0"), None, true, |k, v| {
        fwd_visited.push((k.to_vec(), v.to_vec()));
        Ok(fwd_visited.len() < 3)
    })
    .expect("forward early exit");
    assert_eq!(
        fwd_visited,
        vec![
            (b"k/0000".to_vec(), b"base-0000".to_vec()),
            (b"k/0001".to_vec(), b"ov-1".to_vec()),
            (b"k/0003".to_vec(), b"base-0003".to_vec()),
        ]
    );

    let mut rev_visited = Vec::new();
    view.scan_merged_range(&snap, b"k/", Some(b"k0"), None, false, |k, v| {
        rev_visited.push((k.to_vec(), v.to_vec()));
        Ok(rev_visited.len() < 2)
    })
    .expect("reverse early exit");
    assert_eq!(
        rev_visited,
        vec![
            (b"k/0159".to_vec(), b"base-0159".to_vec()),
            (b"k/0158".to_vec(), b"base-0158".to_vec()),
        ]
    );
}
