//! Resolve and classify paths supplied by kubelet before touching a bind mount.
use std::{
    fs, io,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
};
use tonic::Status;

pub(super) fn resolve(kubelet: &Path, path: &str) -> Result<PathBuf, Status> {
    let path = Path::new(path);
    let name = path
        .file_name()
        .ok_or_else(|| Status::invalid_argument("invalid kubelet target path"))?;
    let parent = path
        .parent()
        .and_then(|p| p.canonicalize().ok())
        .ok_or_else(|| Status::invalid_argument("kubelet target parent must exist"))?;
    if !path.is_absolute() || parent == kubelet || !parent.starts_with(kubelet) {
        return Err(Status::invalid_argument(
            "target must be under the configured kubelet root",
        ));
    }
    let exact = parent.join(name);
    if fs::symlink_metadata(&exact).is_ok_and(|metadata| metadata.is_symlink()) {
        return Err(Status::invalid_argument(
            "kubelet target cannot be a symlink",
        ));
    }
    Ok(exact)
}

pub(super) enum Target {
    Missing,
    Placeholder,
    Block(u64),
    Occupied,
}

impl Target {
    pub fn inspect(path: &Path) -> io::Result<Self> {
        match fs::metadata(path) {
            Ok(metadata) if metadata.file_type().is_block_device() => {
                Ok(Self::Block(metadata.rdev()))
            }
            Ok(metadata) if metadata.is_file() && metadata.len() == 0 => Ok(Self::Placeholder),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Self::Missing),
            Ok(_) => Ok(Self::Occupied),
            Err(error) => Err(error),
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn checks_the_bind_target_and_rejects_links_outside_the_kubelet_root() -> io::Result<()> {
        let kubelet = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let root = kubelet.path().canonicalize()?;
        assert!(resolve(&root, root.join("data").to_str().unwrap()).is_err());
        let stage = root.join("volume");
        fs::create_dir(&stage)?;
        let data = stage.join("data");
        assert_eq!(resolve(&root, data.to_str().unwrap()).unwrap(), data);
        assert!(matches!(Target::inspect(&data)?, Target::Missing));

        fs::File::create(&data)?;
        assert!(matches!(Target::inspect(&data)?, Target::Placeholder));
        fs::write(&data, b"occupied")?;
        assert!(matches!(Target::inspect(&data)?, Target::Occupied));

        let escape = stage.join("escape");
        symlink(outside.path(), &escape)?;
        assert!(resolve(&root, escape.join("data").to_str().unwrap()).is_err());
        let alias = stage.join("alias");
        symlink(data, &alias)?;
        assert!(resolve(&root, alias.to_str().unwrap()).is_err());
        Ok(())
    }
}
