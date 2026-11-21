//! Compare exact lookup through a full pending approval window.
use std::{sync::Arc, time::Instant};
use volume::{
    Error, Limits, PAGE_BYTES, Result, Store,
    device::{Group, IoOp},
    journal::{Index, SLOTS, Shard},
};

const SAMPLES: usize = 2048;

fn main() -> Result<()> {
    let [parent, mode]: [String; 2] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| Error::InvalidArgument("usage: live_index <parent> <walk|live>"))?;
    let fixture = tempfile::tempdir_in(parent)?;
    let store = Arc::new(Store::new(
        Group::create_image(fixture.path().join("pool"), 64 << 20)?,
        Limits::default(),
    )?);
    let shard = Shard::create(&fixture.path().join("shard"), store.clone(), 0, 8 << 20)?;
    let before_index = store.budget_stats().used_bytes;
    let index = match mode.as_str() {
        "walk" => Index::new(shard),
        "live" => Index::with_live_projection(shard)?,
        _ => return Err(Error::InvalidArgument("unknown index mode")),
    };
    let index_bytes = store.budget_stats().used_bytes - before_index;
    store.enable_device_queue()?;
    index.put(b"base", &[9; PAGE_BYTES])?;
    index.checkpoint(1)?;
    for seq in 0..SLOTS {
        index.put_pair([
            (&[0, seq as u8], &[7; PAGE_BYTES]),
            (&[1, seq as u8], &[8; PAGE_BYTES]),
        ])?;
    }
    let _memory = store.reserve_memory(SAMPLES * size_of::<u64>() + PAGE_BYTES)?;
    for (label, key, expected) in [
        ("oldest", [0u8, 0].as_slice(), Some(7)),
        ("newest", [1, SLOTS as u8 - 1].as_slice(), Some(8)),
        ("base", b"base".as_slice(), Some(9)),
        ("missing", b"missing".as_slice(), None),
    ] {
        let mut elapsed = Vec::with_capacity(SAMPLES);
        let mut body = [0; PAGE_BYTES];
        let initial = reads(&store)?;
        for _ in 0..SAMPLES {
            let start = Instant::now();
            let found = index.get(key)?;
            if let Some(extent) = found {
                index.read(extent, &mut body)?;
            }
            elapsed.push(start.elapsed().as_nanos() as u64);
            assert_eq!(found.is_some(), expected.is_some());
            if let Some(value) = expected {
                assert_eq!(body, [value; PAGE_BYTES]);
            }
        }
        let operations = reads(&store)? - initial;
        elapsed.sort_unstable();
        println!(
            "{{\"mode\":\"{mode}\",\"key\":\"{label}\",\"samples\":{SAMPLES},\"p99_ns\":{},\"device_reads\":{operations},\"projection_bytes\":{index_bytes},\"peak_store_bytes\":{}}}",
            elapsed[(SAMPLES * 99 - 1) / 100],
            store.budget_stats().peak_bytes,
        );
    }
    Ok(())
}

fn reads(store: &Store) -> Result<u64> {
    Ok(store
        .device_io_stats()?
        .iter()
        .map(|device| device.by_op[IoOp::Read as usize].operations)
        .sum())
}
