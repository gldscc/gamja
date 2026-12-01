#![allow(dead_code)]
use bytes::Bytes;
use contracts::{
    ObjectService,
    block::Access,
    frames::{FrameCredit, FrameSink},
};
use filesystem::model::{Kind, SetAttributes};
use model::{DatasetId, Error, ObjectInfo, Result};
use pool::{
    Pool,
    approval::{Owner, Runtime},
    block::NativeBlockShard,
};
use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
    thread,
    time::Duration,
};
use volume::Limits;

pub fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub fn create_pool(name: &str, bytes: u64) -> (tempfile::TempDir, PathBuf, Pool) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(name);
    let pool = Pool::create_image(&path, bytes, Limits::default()).unwrap();
    (dir, path, pool)
}

pub fn create_image(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Result<PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, bytes, limits)?);
    Ok(path)
}

pub fn read_object(service: &dyn ObjectService, object: &ObjectInfo) -> Vec<u8> {
    let mut bytes = Vec::new();
    service
        .get_range(object, 0, object.size, &mut bytes)
        .unwrap();
    bytes
}

pub struct Unreadable;
impl Read for Unreadable {
    fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
        panic!("must not consume body")
    }
}

pub struct PartialRead {
    pub bytes: Cursor<Vec<u8>>,
    pub left: usize,
}
impl Read for PartialRead {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("interrupted upload"));
        }
        let max_len = output.len().min(self.left);
        let n = self.bytes.read(&mut output[..max_len])?;
        self.left -= n;
        Ok(n)
    }
}

#[derive(Default)]
pub struct CountingSink {
    pub data: Vec<u8>,
    pub copied: usize,
}
impl FrameSink for CountingSink {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, bytes: Bytes) -> Result<()> {
        self.data.extend_from_slice(&bytes);
        Ok(())
    }
    fn push_copy(&mut self, c: FrameCredit, bytes: &[u8]) -> Result<()> {
        self.copied += bytes.len();
        self.push(c, Bytes::copy_from_slice(bytes))
    }
}

pub struct Workers {
    pub runtime: std::sync::Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}
impl Workers {
    pub fn start(runtime: &std::sync::Arc<Runtime>, dispatchers: usize, checkpoint: bool) -> Self {
        let mut handles = Vec::with_capacity(dispatchers + usize::from(checkpoint));
        for _ in 0..dispatchers {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                while !rt.is_closed_and_idle()? {
                    rt.dispatch_batch(Duration::from_millis(10))?;
                }
                Ok(())
            }));
        }
        if checkpoint {
            let rt = runtime.clone();
            handles.push(thread::spawn(move || -> Result<()> {
                let batch = rt.checkpoint_batch_limit();
                while !rt.is_closed_and_idle()? {
                    if !rt.pending_status()?.is_empty() {
                        match rt.checkpoint(batch) {
                            Ok(_) | Err(Error::ResourceExhausted(_)) => {}
                            Err(e) => return Err(e),
                        }
                    } else {
                        rt.wait_checkpoint(Duration::from_millis(20));
                    }
                }
                Ok(())
            }));
        }
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }
    pub fn shutdown(self) -> Result<()> {
        self.runtime.close_admission()?;
        for h in self.handles {
            h.join().expect("approval worker panicked")?;
        }
        Ok(())
    }
}

pub fn setup_runtime_with_vol_and_file(
    dir: &Path,
    name: &str,
    limits: Limits,
    files_ds: DatasetId,
    access: Access,
    vol_bytes: u64,
) -> Result<(PathBuf, std::sync::Arc<Runtime>, u64)> {
    let image = create_image(dir, name, 32 << 20, limits.clone())?;
    let pool = Pool::open(std::slice::from_ref(&image), limits.clone())?;
    let files = pool.filesystem(files_ds, true)?;
    let inode = files
        .create_node(
            files.root(),
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .map_err(|e| Error::Backend(Box::new(e)))?;
    let native = NativeBlockShard::new(pool.raw_store(), access.shard);
    native.create_volume(access.volume, access.owner_epoch, vol_bytes)?;
    native.attach(access.volume, access.owner_epoch, access.attachment)?;
    drop((files, native, pool));
    let runtime =
        Owner::open_for_serving(std::slice::from_ref(&image), None, limits)?.into_runtime();
    Ok((image, runtime, inode))
}
