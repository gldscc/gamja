use std::collections::BTreeMap;
use volume::{
    Address, PAGE_BYTES, Result,
    page::{PageRead, PageWrite},
    tree::{BulkEstimate, Tree},
};
#[derive(Default)]
struct Pages(BTreeMap<Address, [u8; PAGE_BYTES]>);
impl PageRead for Pages {
    fn read_page(&self, a: Address) -> Result<[u8; PAGE_BYTES]> {
        Ok(*self.0.get(&a).unwrap())
    }
}
impl PageWrite for Pages {
    fn append_page(&mut self, p: &[u8; PAGE_BYTES]) -> Result<Address> {
        let a = Address {
            device: 0,
            segment: self.0.len() as u64 / 16383,
            generation: 1,
            offset: (self.0.len() % 16383 + 1) as u32 * PAGE_BYTES as u32,
        };
        self.0.insert(a, *p);
        Ok(a)
    }
}
#[test]
fn upper_bound_covers_mixed_leaf_fill_and_overflow_without_retaining_rows() {
    for count in [0, 1, 13, 14, 15, 127, 1024] {
        for shape in 0..4 {
            let mut estimate = BulkEstimate::default();
            let rows = (0..count).map(|n: u32| {
                let mut key = n.to_be_bytes().to_vec();
                key.resize(
                    match shape {
                        0 => 4,
                        1 => 256,
                        2 => 8192,
                        _ => n as usize % 512 + 4,
                    },
                    9,
                );
                let value = vec![
                    7;
                    match shape {
                        0 => 0,
                        1 => 256,
                        2 => 65536,
                        _ => n as usize % 8192,
                    }
                ];
                estimate.add(key.len(), value.len()).unwrap();
                Ok((key, value))
            });
            let mut pages = Pages::default();
            Tree::bulk_load(&mut pages, rows).unwrap();
            assert!(
                estimate.pages_upper_bound().unwrap() >= pages.0.len() as u64,
                "count={count},shape={shape},estimate={estimate:?},actual={}",
                pages.0.len()
            );
            assert_eq!(estimate.entries(), count as u64);
        }
    }
}
