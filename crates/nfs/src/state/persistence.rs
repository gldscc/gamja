//! Native protocol records use StateStore only; file reference mode owns one locked directory.
use crate::wire::*;
use contracts::{
    StateCondition, StateMutation, StateStore, StateValue,
    state::{MAX_ATOMIC_STATE_BYTES, MAX_STATE_BYTES},
};
use std::{
    cell::RefCell,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
};

pub(super) enum Backend {
    File {
        path: PathBuf,
        _owner: File,
    },
    Native {
        store: Arc<dyn StateStore>,
        prefix: String,
    },
}
pub(crate) struct Persistence {
    backend: Backend,
    revision: RefCell<Option<StateValue>>,
}

impl Persistence {
    pub fn files(path: &Path) -> Result<Self> {
        if !path.exists() {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            builder.create(path)?;
            sync_parent(path)?;
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let owner = options.open(path.join("owner.lock"))?;
        owner.try_lock().map_err(|_| NfsError(RESOURCE))?;
        Ok(Self {
            backend: Backend::File {
                path: path.to_owned(),
                _owner: owner,
            },
            revision: RefCell::new(None),
        })
    }
    pub fn native(store: Arc<dyn StateStore>, export: [u8; 16]) -> Self {
        Self {
            backend: Backend::Native {
                store,
                prefix: format!("nfs/v1/{}/", model::hex::encode(&export)),
            },
            revision: RefCell::new(None),
        }
    }
    pub fn load_control(&self) -> Result<Option<StateValue>> {
        let raw = match &self.backend {
            Backend::File { path, .. } => read_file(&path.join("state"), 128 + 2048 * 32 + 256)?,
            Backend::Native { store, prefix } => {
                store.load(&format!("{prefix}recovery")).map_err(error)?
            }
        };
        let body = match (&self.backend, raw.as_ref()) {
            (Backend::Native { store, prefix }, Some(raw)) if raw.starts_with(b"GAMJAP01") => {
                let (digest, length) = pointer(raw)?;
                let bytes = store
                    .load(&format!(
                        "{prefix}recovery-values/{}",
                        model::hex::encode(&digest)
                    ))
                    .map_err(error)?
                    .ok_or(NfsError(SERVERFAULT))?;
                if bytes.len() != length || blake3::hash(&bytes).as_bytes() != &digest {
                    return Err(NfsError(SERVERFAULT));
                }
                Some(bytes)
            }
            (_, Some(bytes)) => {
                if bytes.len() > 128 + 2048 * 32 + 256 {
                    return Err(NfsError(RESOURCE));
                }
                Some(bytes.clone())
            }
            (_, None) => None,
        };
        *self.revision.borrow_mut() = raw;
        Ok(body)
    }
    pub fn replace_control(&self, bytes: &[u8]) -> Result<()> {
        let previous = self.revision.borrow();
        let raw: StateValue = match &self.backend {
            Backend::File { path, .. } => {
                let current = read_file(&path.join("state"), 128 + 2048 * 32 + 256)?;
                if current.as_deref() != previous.as_deref() {
                    return Err(NfsError(STALE_CLIENTID));
                }
                write_file(&path.join("state"), bytes)?;
                bytes.to_vec().into()
            }
            Backend::Native { store, prefix } => {
                let raw = if bytes.len() > MAX_ATOMIC_STATE_BYTES {
                    let digest = *blake3::hash(bytes).as_bytes();
                    let key = format!("{prefix}recovery-values/{}", model::hex::encode(&digest));
                    if let Some(existing) = store.load(&key).map_err(error)? {
                        if existing != bytes {
                            return Err(NfsError(SERVERFAULT));
                        }
                    } else {
                        store.save(&key, bytes).map_err(error)?;
                    }
                    let mut raw = b"GAMJAP01".to_vec();
                    raw.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                    raw.extend_from_slice(&digest);
                    let checksum = blake3::hash(&raw);
                    raw.extend_from_slice(checksum.as_bytes());
                    raw
                } else {
                    bytes.to_vec()
                };
                let condition = previous
                    .as_deref()
                    .map_or(StateCondition::Missing, |bytes| {
                        StateCondition::Revision(model::ChunkId::from_bytes(bytes))
                    });
                store
                    .apply(&[StateMutation {
                        key: format!("{prefix}recovery"),
                        condition,
                        value: Some(raw.clone()),
                    }])
                    .map_err(error)?;
                raw.into()
            }
        };
        drop(previous);
        *self.revision.borrow_mut() = Some(raw);
        Ok(())
    }
    pub fn save_handoff(&self, id: [u8; 16], bytes: &[u8]) -> Result<()> {
        if bytes.len() > MAX_STATE_BYTES {
            return Err(NfsError(RESOURCE));
        }
        if let Some(existing) = self.load_handoff(id)? {
            if existing != bytes {
                return Err(NfsError(SERVERFAULT));
            }
            return Ok(());
        }
        let key_suffix = model::hex::encode(&id);
        match &self.backend {
            Backend::File { path, .. } => {
                write_file(&path.join(format!("handoff-{key_suffix}")), bytes)
            }
            Backend::Native { store, prefix } => store
                .save(&format!("{prefix}handoff/{key_suffix}"), bytes)
                .map_err(error),
        }
    }
    pub fn load_handoff(&self, id: [u8; 16]) -> Result<Option<StateValue>> {
        let key_suffix = model::hex::encode(&id);
        match &self.backend {
            Backend::File { path, .. } => {
                read_file(&path.join(format!("handoff-{key_suffix}")), MAX_STATE_BYTES)
            }
            Backend::Native { store, prefix } => {
                let result = store
                    .load(&format!("{prefix}handoff/{key_suffix}"))
                    .map_err(error)?;
                if result
                    .as_ref()
                    .is_some_and(|bytes| bytes.len() > MAX_STATE_BYTES)
                {
                    return Err(NfsError(RESOURCE));
                }
                Ok(result)
            }
        }
    }
    pub fn remove_handoff(&self, id: [u8; 16]) -> Result<()> {
        let key_suffix = model::hex::encode(&id);
        match &self.backend {
            Backend::File { path, .. } => {
                let file = path.join(format!("handoff-{key_suffix}"));
                match fs::remove_file(&file) {
                    Ok(()) => sync_parent(&file),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                    Err(error) => Err(error.into()),
                }
            }
            Backend::Native { store, prefix } => store
                .remove(&format!("{prefix}handoff/{key_suffix}"))
                .map_err(error),
        }
    }
}

fn pointer(bytes: &[u8]) -> Result<([u8; 32], usize)> {
    if bytes.len() != 76
        || &bytes[..8] != b"GAMJAP01"
        || blake3::hash(&bytes[..44]).as_bytes() != &bytes[44..]
    {
        return Err(NfsError(SERVERFAULT));
    }
    let mut cursor = model::binary::ByteCursor::new(&bytes[8..44]);
    let length = cursor.read_u32_be().map_err(|_| NfsError(SERVERFAULT))? as usize;
    if length > 128 + 2048 * 32 + 256 {
        return Err(NfsError(SERVERFAULT));
    }
    let digest = cursor
        .read_bytes::<32>()
        .map_err(|_| NfsError(SERVERFAULT))?;
    Ok((digest, length))
}
fn read_file(path: &Path, max: usize) -> Result<Option<StateValue>> {
    match File::open(path) {
        Ok(mut file) => {
            let size = usize::try_from(file.metadata()?.len()).map_err(|_| NfsError(RESOURCE))?;
            if size > max {
                return Err(NfsError(RESOURCE));
            }
            let mut bytes = vec![0; size];
            file.read_exact(&mut bytes)?;
            let mut extra = [0; 1];
            if file.read(&mut extra)? != 0 {
                return Err(NfsError(RESOURCE));
            }
            Ok(Some(bytes.into()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut nonce = [0; 16];
    getrandom::fill(&mut nonce).map_err(|_| NfsError(SERVERFAULT))?;
    let temp = path.with_extension(format!("{}.tmp", model::hex::encode(&nonce)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, path)?;
    sync_parent(path)
}
fn sync_parent(path: &Path) -> Result<()> {
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}
pub(super) fn error(error: model::Error) -> NfsError {
    NfsError(match error {
        model::Error::NotFound => NOENT,
        model::Error::Unauthorized => ACCESS,
        model::Error::ResourceExhausted(_) => RESOURCE,
        model::Error::Conflict(_) => STALE_CLIENTID,
        model::Error::Corruption(_) => SERVERFAULT,
        model::Error::Io(e) if e.kind() == std::io::ErrorKind::StorageFull => NOSPC,
        _ => IO,
    })
}
