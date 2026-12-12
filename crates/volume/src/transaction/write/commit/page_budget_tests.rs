use crate::{
    KvOp, Limits, PAGE_BYTES, Store,
    device::Group,
    tree::{MAX_KEY_BYTES, MAX_VALUE_BYTES, max_appended_pages},
};
use std::time::Duration;

fn sample(random: &mut u64, range: usize) -> usize {
    *random ^= *random << 13;
    *random ^= *random >> 7;
    *random ^= *random << 17;
    (*random as usize) % range
}

#[test]
fn entry_bound_covers_exact_appends_across_tree_shapes_and_flush_states() -> crate::Result<()> {
    let dir = tempfile::tempdir()?;
    let timeout = Duration::from_secs(5);
    let mut random = 0x0054_4b56_3142_4e44;

    for seed in 0..16 {
        let store = Store::new(
            Group::create_image(dir.path().join(format!("{seed}.img")), 32 << 20)?,
            Limits::default(),
        )?;
        store.approve_backings(&store.stable_backing_ids()?.unwrap())?;
        let lengths = [4, 28, 255, 256, 257, MAX_KEY_BYTES];
        let widths = [0, 26, 253, 256, 257, PAGE_BYTES, MAX_VALUE_BYTES];
        let keys: Vec<_> = (0..192u32)
            .map(|id| {
                let mut key = id.to_be_bytes().to_vec();
                key.resize(lengths[sample(&mut random, lengths.len())], b'k');
                key
            })
            .collect();
        let mut preimage: Vec<_> = (0..keys.len())
            .filter(|_| sample(&mut random, 3) != 0)
            .collect();
        for index in (1..preimage.len()).rev() {
            preimage.swap(index, sample(&mut random, index + 1));
        }
        for (index, keys_to_seed) in preimage.chunks(9).enumerate() {
            let values: Vec<_> = keys_to_seed
                .iter()
                .map(|_| vec![2u8; widths[sample(&mut random, widths.len())]])
                .collect();
            let ops: Vec<_> = keys_to_seed
                .iter()
                .zip(&values)
                .map(|(&id, value)| KvOp::Put(&keys[id], value))
                .collect();
            store.commit_kv_ops(&ops, timeout)?;
            if index % 3 == 0 {
                store.flush_delta_overlay()?;
            }
        }
        if seed % 2 == 0 {
            store.flush_delta_overlay()?;
        } else {
            store.put_kv(b"pending", b"flush me")?;
            assert!(store.overlay_pending_ops() > 0);
        }

        let max_key = vec![255; MAX_KEY_BYTES];
        let mut edits = vec![(max_key.as_slice(), Some(vec![1; MAX_VALUE_BYTES]))];
        for key in &keys {
            if sample(&mut random, 8) == 0 {
                let choice = sample(&mut random, widths.len() + 1);
                edits.push((key, widths.get(choice).map(|&len| vec![1; len])));
            }
        }
        let max_pages = max_appended_pages(
            edits
                .iter()
                .map(|(key, value)| (key.len(), value.as_ref().map(Vec::len))),
        );
        let mut tx = store.begin_write_wait(timeout)?;
        for (key, value) in &edits {
            match value {
                Some(value) => tx.put(key, value)?,
                None => tx.delete(key)?,
            }
        }
        tx.apply_mutations(None, usize::MAX)?;
        let pages = tx.appended_bytes() / PAGE_BYTES;
        assert!(
            pages > 0 && pages <= max_pages,
            "seed {seed}: {pages} > {max_pages}"
        );
        tx.abort()?;
        assert!(
            store.get(&max_key)?.is_none(),
            "aborted insert became visible"
        );

        store.transaction_wait(timeout, |tx| {
            for key in &keys {
                tx.delete(key)?;
            }
            tx.delete(b"pending")
        })?;
        assert!(store.snapshot()?.scan(None, 1)?.entries.is_empty());
    }
    Ok(())
}
