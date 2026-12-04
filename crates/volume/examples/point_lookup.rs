//! In-memory page-source experiment; measures tree CPU/latency, not NVMe or server RSS.
use std::{cell::Cell, time::Instant};
use volume::{
    Address, PAGE_BYTES, Result, SEGMENT_BYTES,
    page::{PageRead, PageWrite},
    tree::BulkBuilder,
};

struct Pages {
    bytes: Vec<[u8; PAGE_BYTES]>,
    reads: Cell<usize>,
}
impl PageRead for Pages {
    fn read_page(&self, a: Address) -> Result<[u8; PAGE_BYTES]> {
        self.reads.set(self.reads.get() + 1);
        let index = (a.segment * SEGMENT_BYTES + u64::from(a.offset)) / PAGE_BYTES as u64;
        self.bytes
            .get(index as usize)
            .copied()
            .ok_or(volume::Error::InvalidArgument("benchmark address".into()))
    }
}
impl PageWrite for Pages {
    fn append_page(&mut self, p: &[u8; PAGE_BYTES]) -> Result<Address> {
        let offset = self.bytes.len() as u64 * PAGE_BYTES as u64;
        self.bytes.push(*p);
        Ok(Address {
            device: 1,
            segment: offset / SEGMENT_BYTES,
            generation: 1,
            offset: (offset % SEGMENT_BYTES) as u32,
        })
    }
}
fn number(name: &str, default: usize, low: usize, high: usize) -> Result<usize> {
    let n = match std::env::var(name) {
        Ok(s) => s
            .parse()
            .map_err(|_| volume::Error::InvalidArgument("numeric benchmark setting".into()))?,
        Err(_) => default,
    };
    assert!((low..=high).contains(&n), "benchmark setting outside bound");
    Ok(n)
}
fn key(index: u64, length: usize) -> Vec<u8> {
    let mut key = vec![0x65; length];
    key[..8].copy_from_slice(&index.to_be_bytes());
    key
}
fn main() -> Result<()> {
    let keys = number("GAMJA_BENCH_INDEX_KEYS", 16384, 1, 65536)?;
    let operations = number("GAMJA_BENCH_INDEX_LOOKUPS", 10000, 1000, 100000)?;
    let key_bytes = number("GAMJA_BENCH_INDEX_KEY_BYTES", 32, 8, 8192)?;
    let value_bytes = number("GAMJA_BENCH_INDEX_VALUE_BYTES", 56, 0, 65536)?;
    assert!(
        keys * (key_bytes + value_bytes + 128) <= 64 * 1024 * 1024,
        "fixture exceeds64MiB input bound"
    );
    let mut pages = Pages {
        bytes: Vec::new(),
        reads: Cell::new(0),
    };
    let value = vec![0x9d; value_bytes];
    let mut builder = BulkBuilder::new();
    for i in 0..keys {
        builder.push(&mut pages, &key(i as u64 * 2, key_bytes), &value)?;
    }
    let tree = builder.finish(&mut pages)?;
    let page_count = pages.bytes.len();
    let mut rng = 20261114u64;
    let queries: Vec<_> = (0..operations)
        .map(|_| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let n = rng % (keys as u64 * 2);
            (key(n, key_bytes), n.is_multiple_of(2))
        })
        .collect();
    // Preflight every timed query; identical inputs and pages across both binaries.
    for (key, hit) in &queries {
        assert_eq!(tree.get(&pages, key)?, hit.then(|| value.clone()));
    }
    pages.reads.set(0);
    let mut latencies = Vec::with_capacity(operations);
    let mut hits = 0;
    let wall = Instant::now();
    for (key, expected_hit) in &queries {
        let start = Instant::now();
        let got = tree.get(&pages, key)?;
        latencies.push(start.elapsed().as_nanos() as u64);
        assert_eq!(
            got.as_ref().map(Vec::len),
            expected_hit.then_some(value_bytes)
        );
        hits += usize::from(got.is_some());
        std::hint::black_box(got);
    }
    let elapsed = wall.elapsed().as_nanos();
    latencies.sort_unstable();
    println!(
        "{{\"keys\":{keys},\"operations\":{operations},\"key_bytes\":{key_bytes},\"value_bytes\":{value_bytes},\"hits\":{hits},\"fixture_pages\":{page_count},\"page_reads\":{},\"elapsed_ns\":{elapsed},\"p50_ns\":{},\"p99_ns\":{},\"max_ns\":{},\"os\":\"{}\",\"arch\":\"{}\",\"debug_assertions\":{}}}",
        pages.reads.get(),
        latencies[(operations * 50).div_ceil(100) - 1],
        latencies[(operations * 99).div_ceil(100) - 1],
        latencies[operations - 1],
        std::env::consts::OS,
        std::env::consts::ARCH,
        cfg!(debug_assertions)
    );
    Ok(())
}
