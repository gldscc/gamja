#![allow(dead_code)]
use blob::BlobStore;
use filesystem::FileSystem;
use metadata::MetadataStore;
use model::DatasetId;
use std::{path::Path, sync::Arc};

pub const CACHE: usize = 1024 * 1024;
pub const BLOCK: usize = 64 * 1024;
pub const DATASET: DatasetId = DatasetId(42);
pub type Fs = FileSystem<MetadataStore, BlobStore>;

pub fn create(root: &Path) -> Fs {
    let metadata = Arc::new(MetadataStore::create(root.join("allocator.redb"), CACHE).unwrap());
    let blob = Arc::new(BlobStore::create(root.join("blob")).unwrap());
    FileSystem::create(root.join("filesystem.redb"), DATASET, metadata, blob, CACHE).unwrap()
}
pub fn open(root: &Path) -> Fs {
    let metadata = Arc::new(MetadataStore::open(root.join("allocator.redb"), CACHE).unwrap());
    let blob = Arc::new(BlobStore::open(root.join("blob")).unwrap());
    FileSystem::open(root.join("filesystem.redb"), DATASET, metadata, blob, CACHE).unwrap()
}
pub fn bytes(seed: u64, length: usize) -> Vec<u8> {
    let mut state = seed;
    let mut result = Vec::with_capacity(length);
    for _ in 0..length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        result.push(state as u8);
    }
    result
}
pub fn read(fs: &Fs, inode: u64) -> Vec<u8> {
    let size = fs.getattr(inode).unwrap().size as usize;
    let mut result = vec![0; size];
    let mut offset = 0;
    while offset < size {
        let count = (size - offset).min(BLOCK);
        assert_eq!(
            fs.read(inode, offset as u64, &mut result[offset..offset + count])
                .unwrap(),
            count
        );
        offset += count;
    }
    result
}
