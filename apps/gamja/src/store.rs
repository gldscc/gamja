use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
    sync::Arc,
};

use blob::BlobStore;
use metadata::MetadataStore;
use model::{Error, Result};
use storage::{Storage, config::Config};

const FORMAT: &[u8] = b"gamja-store-v2\n";

pub fn initialize(root: &Path, config: &Config) -> Result<()> {
    config
        .validate()
        .map_err(|error| Error::Backend(Box::new(error)))?;
    fs::create_dir(root)?;
    let _metadata = MetadataStore::create(
        root.join("metadata.redb"),
        config.memory.metadata_cache_bytes,
    )?;
    let _blob = BlobStore::create(root.join("blob"))?;
    let mut format = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(root.join("format"))?;
    format.write_all(FORMAT)?;
    format.sync_all()?;
    File::open(root)?.sync_all()?;
    let parent = root
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn open(root: &Path, config: &Config) -> Result<Storage<MetadataStore, BlobStore>> {
    config
        .validate()
        .map_err(|error| Error::Backend(Box::new(error)))?;
    let mut format = Vec::new();
    File::open(root.join("format"))?
        .take(64)
        .read_to_end(&mut format)?;
    if format != FORMAT {
        return Err(Error::Corruption(
            "unsupported or incomplete store layout".into(),
        ));
    }
    let metadata = MetadataStore::open(
        root.join("metadata.redb"),
        config.memory.metadata_cache_bytes,
    )?;
    let blob = BlobStore::open(root.join("blob"))?;
    Ok(Storage::new(metadata, blob))
}

pub struct Services {
    pub metadata: Arc<MetadataStore>,
    pub blob: Arc<BlobStore>,
    pub objects: Arc<Storage<Arc<MetadataStore>, Arc<BlobStore>>>,
}

pub fn open_services(root: &Path, config: &Config) -> Result<Services> {
    config.validate().map_err(|e| Error::Backend(Box::new(e)))?;
    let mut format = Vec::new();
    File::open(root.join("format"))?
        .take(64)
        .read_to_end(&mut format)?;
    if format != FORMAT {
        return Err(Error::Corruption("unsupported store layout".into()));
    }
    let metadata = Arc::new(MetadataStore::open(
        root.join("metadata.redb"),
        config.memory.metadata_cache_bytes,
    )?);
    let blob = Arc::new(BlobStore::open(root.join("blob"))?);
    let objects = Arc::new(Storage::new(metadata.clone(), blob.clone()));
    Ok(Services {
        metadata,
        blob,
        objects,
    })
}
