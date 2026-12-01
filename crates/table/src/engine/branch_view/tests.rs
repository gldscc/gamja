use super::*;
use crate::test_support::{create_branch_meta, temp_store};
use std::{collections::BTreeMap, time::Duration};

#[test]
fn scan_merged_range_matches_reference_and_supports_early_exit() {
    let (_dir, store) = temp_store("branch_view.img", 32 << 20).unwrap();
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            for i in 1..=8u8 {
                tx.put(
                    format!("u/{i:02}").as_bytes(),
                    format!("base-{i:02}").as_bytes(),
                )?;
            }
            tx.put(b"\x82branch/ignored", b"internal")
        })
        .unwrap();
    let as_of = store.generation().unwrap();
    let parent = create_branch_meta(&store, "parent", None, "t", Some(as_of), 1_000);
    let child = create_branch_meta(&store, "child", Some("parent"), "t", Some(as_of), 1_000);
    store
        .transaction_wait(Duration::from_secs(5), |tx| {
            tx.put(
                &branch_hist_key(b"u/02", as_of)?,
                &encode_live_overlay(b"stale-hist")?,
            )?;
            tx.put(&branch_hist_key(b"u/02", as_of + 1)?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_hist_key(b"u/03", as_of + 1)?,
                &encode_live_overlay(b"hist-03")?,
            )?;
            tx.put(&branch_hist_key(b"u/07", as_of + 1)?, &[OVERLAY_TOMBSTONE])?;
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
            tx.put(&branch_overlay_key(&child, b"u/04")?, &[OVERLAY_TOMBSTONE])?;
            tx.put(
                &branch_overlay_key(&child, b"u/06")?,
                &encode_live_overlay(b"child-06")?,
            )?;
            tx.put(
                &branch_overlay_key(&child, b"u/07")?,
                &encode_live_overlay(b"child-07")?,
            )
        })
        .unwrap();

    let snap = store.snapshot().unwrap();
    let view = ResolvedBranchView::open(
        &snap,
        &BranchSelector {
            branch_name: Some("child".into()),
            as_of_ms: None,
        },
    )
    .unwrap();
    let reference: BTreeMap<Vec<u8>, Vec<u8>> = [
        ("u/01", "base-01"),
        ("u/02", "parent-02"),
        ("u/03", "hist-03"),
        ("u/06", "child-06"),
        ("u/07", "child-07"),
        ("u/08", "base-08"),
        ("u/09", "parent-09"),
    ]
    .into_iter()
    .map(|(k, v)| (k.into(), v.into()))
    .collect();

    for (start, end, after, fwd) in [
        (b"u/01".as_slice(), Some(b"u/99".as_slice()), None, true),
        (b"u/01", Some(b"u/99"), Some(b"u/04".as_slice()), true),
        (b"u/01", Some(b"u/99"), None, false),
        (b"u/01", Some(b"u/99"), Some(b"u/06"), false),
    ] {
        let mut got = vec![];
        view.scan_merged_range(&snap, start, end, after, fwd, |k, v| {
            got.push((k.to_vec(), v.to_vec()));
            Ok(true)
        })
        .unwrap();
        let mut exp: Vec<_> = reference
            .iter()
            .filter(|(k, _)| {
                k.as_slice() >= start
                    && end.is_none_or(|e| k.as_slice() < e)
                    && match after {
                        Some(a) if fwd => k.as_slice() > a,
                        Some(a) => k.as_slice() < a,
                        None => true,
                    }
            })
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !fwd {
            exp.reverse();
        }
        assert_eq!(got, exp);
    }
    let (mut fwd, mut rev) = (vec![], vec![]);
    view.scan_merged_range(&snap, b"u/01", Some(b"u/99"), None, true, |k, v| {
        fwd.push((k.to_vec(), v.to_vec()));
        Ok(fwd.len() < 3)
    })
    .unwrap();
    view.scan_merged_range(&snap, b"u/01", Some(b"u/99"), None, false, |k, v| {
        rev.push((k.to_vec(), v.to_vec()));
        Ok(rev.len() < 2)
    })
    .unwrap();
    assert_eq!(
        (
            fwd.len(),
            rev.len(),
            fwd[2].1.as_slice(),
            rev[0].1.as_slice()
        ),
        (3, 2, b"hist-03".as_slice(), b"parent-09".as_slice())
    );
}
