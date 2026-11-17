use crate::{
    format::{self, corrupt},
    index::DiskIndex,
};
use model::Result;
use std::{
    fs::{self, File, OpenOptions},
    io::Read,
    path::{Path, PathBuf},
    sync::Arc,
};

const FORMAT: &[u8] = b"gamja-blob\n2\nfastcdc=16384/65536/262144\nzstd-rust\n";
pub(crate) struct Generation {
    pub id: u64,
    pub root: PathBuf,
    pub index: DiskIndex,
    pub packs: PathBuf,
}
impl Generation {
    pub fn create(root: &Path, id: u64) -> Result<Arc<Self>> {
        let path = root.join("data").join(format!("{id:016x}"));
        fs::create_dir(&path)?;
        fs::create_dir(path.join("index"))?;
        fs::create_dir(path.join("packs"))?;
        format::sync_directory(&path)?;
        format::sync_directory(path.parent().unwrap())?;
        Self::open(root, id)
    }
    pub fn open(root: &Path, id: u64) -> Result<Arc<Self>> {
        let path = root.join("data").join(format!("{id:016x}"));
        if !path.join("index").is_dir() || !path.join("packs").is_dir() {
            return Err(corrupt("active data generation is missing"));
        }
        Ok(Arc::new(Self {
            id,
            index: DiskIndex::new(path.join("index")),
            packs: path.join("packs"),
            root: path,
        }))
    }
}
pub(crate) fn initialize(root: &Path) -> Result<Arc<Generation>> {
    fs::create_dir(root.join("manifests"))?;
    fs::create_dir(root.join("data"))?;
    let mut formatfile = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("format"))?;
    use std::io::Write;
    formatfile.write_all(FORMAT)?;
    formatfile.sync_all()?;
    let generation = Generation::create(root, 0)?;
    publish(root, 0)?;
    Ok(generation)
}
pub(crate) fn open(root: &Path) -> Result<Arc<Generation>> {
    let mut file = File::open(root.join("format"))?;
    if file.metadata()?.len() != FORMAT.len() as u64 {
        return Err(corrupt(
            "unsupported Blob format; explicit migration required",
        ));
    }
    let mut bytes = [0u8; 128];
    file.read_exact(&mut bytes[..FORMAT.len()])?;
    if &bytes[..FORMAT.len()] != FORMAT {
        return Err(corrupt(
            "unsupported Blob format; explicit migration required",
        ));
    }
    let mut active = File::open(root.join("active"))?;
    if active.metadata()?.len() != 48 {
        return Err(corrupt("invalid active generation marker"));
    }
    let mut b = [0; 48];
    format::read_exact(&mut active, &mut b)?;
    if &b[..8] != b"GAMJAG02" || blake3::hash(&b[..16]).as_bytes() != &b[16..] {
        return Err(corrupt("active generation checksum mismatch"));
    }
    let id = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let generation = Generation::open(root, id)?;
    // Only the durable active root is authoritative; interrupted builds/retired generations are unreferenced.
    for item in fs::read_dir(root.join("data"))? {
        let item = item?;
        if item.path() != generation.root {
            let name = item.file_name();
            let name = name.to_string_lossy();
            if !item.file_type()?.is_dir()
                || name.len() != 16
                || !name.bytes().all(|b| b.is_ascii_hexdigit())
            {
                return Err(corrupt("unexpected data-generation entry"));
            }
            fs::remove_dir_all(item.path())?;
        }
    }
    format::sync_directory(&root.join("data"))?;
    Ok(generation)
}
pub(crate) fn publish(root: &Path, id: u64) -> Result<()> {
    let mut b = [0; 48];
    b[..8].copy_from_slice(b"GAMJAG02");
    b[8..16].copy_from_slice(&id.to_le_bytes());
    let hash = blake3::hash(&b[..16]);
    b[16..].copy_from_slice(hash.as_bytes());
    format::atomic_write(&root.join("active"), &b)
}
