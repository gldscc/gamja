//! Safe positional buffered I/O. Raw Linux geometry uses rustix's checked ioctl wrappers.
use crate::{Error, PAGE_BYTES, Result, format};
#[cfg(target_os = "linux")]
use std::io::{Seek, SeekFrom};
use std::{
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

#[cfg(all(test, unix))]
std::thread_local! {
    static READ_SYSCALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static WRITE_SYSCALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}
#[cfg(all(test, unix))]
pub(crate) fn read_syscalls() -> usize {
    READ_SYSCALLS.with(std::cell::Cell::get)
}
#[cfg(all(test, unix))]
pub(super) fn write_syscalls() -> usize {
    WRITE_SYSCALLS.with(std::cell::Cell::get)
}

pub(super) struct Physical {
    pub file: Arc<File>,
    pub path: PathBuf,
    pub capacity: u64,
    pub logical_sector: u32,
    pub physical_sector: u32,
    pub image: bool,
}

impl Physical {
    pub(super) fn observed_capacity(&self) -> Result<u64> {
        Ok(geometry(&self.file)?.1)
    }
    pub fn create_image(path: &Path, capacity: u64) -> Result<Self> {
        if !format::capacity_valid(capacity) {
            return Err(Error::InvalidArgument(
                "image capacity must be page-aligned and contain header plus payload",
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)?;
        lock(&file)?;
        file.set_len(capacity)?;
        Ok(Self {
            file: Arc::new(file),
            path: path.to_owned(),
            capacity,
            logical_sector: PAGE_BYTES as u32,
            physical_sector: PAGE_BYTES as u32,
            image: true,
        })
    }
    pub fn open(path: &Path) -> Result<Self> {
        let metadata = fs::metadata(path)?;
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
            if metadata.file_type().is_block_device() {
                options.custom_flags(rustix::fs::OFlags::EXCL.bits() as i32);
            }
        }
        let file = options.open(path)?;
        lock(&file)?;
        let (image, capacity, logical_sector, physical_sector) = geometry(&file)?;
        if image != metadata.is_file() {
            return Err(Error::Conflict(
                "device path changed type while opening".into(),
            ));
        }
        Ok(Self {
            file: Arc::new(file),
            path: path.to_owned(),
            capacity,
            logical_sector,
            physical_sector,
            image,
        })
    }
    pub fn refresh(&mut self) -> Result<u64> {
        let (image, capacity, logical, physical) = geometry(&self.file)?;
        if image != self.image || logical != self.logical_sector || physical != self.physical_sector
        {
            return Err(Error::Corruption(
                "device geometry changed incompatibly".into(),
            ));
        }
        self.capacity = capacity;
        Ok(capacity)
    }
    pub fn same(&self, path: &Path) -> Result<bool> {
        let other = match fs::metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error.into()),
        };
        let own = self.file.metadata()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{FileTypeExt, MetadataExt};
            if own.file_type().is_block_device() && other.file_type().is_block_device() {
                return Ok(own.rdev() == other.rdev());
            }
            Ok(own.dev() == other.dev() && own.ino() == other.ino())
        }
        #[cfg(not(unix))]
        {
            Ok(fs::canonicalize(&self.path)? == fs::canonicalize(path)?)
        }
    }
}
fn lock(file: &File) -> Result<()> {
    file.try_lock().map_err(|error| {
        Error::Conflict(format!("device already owned or cannot be locked: {error}"))
    })
}
fn geometry(file: &File) -> Result<(bool, u64, u32, u32)> {
    let metadata = file.metadata()?;
    if metadata.is_file() {
        let capacity = metadata.len();
        if !format::capacity_valid(capacity) {
            return Err(Error::Corruption(
                "invalid image capacity or geometry".into(),
            ));
        }
        return Ok((true, capacity, PAGE_BYTES as u32, PAGE_BYTES as u32));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::FileTypeExt;
        if metadata.file_type().is_block_device() {
            let logical = rustix::fs::ioctl_blksszget(file)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            let physical = rustix::fs::ioctl_blkpbszget(file)
                .map_err(|e| io::Error::from_raw_os_error(e.raw_os_error()))?;
            if logical == 0
                || !logical.is_power_of_two()
                || physical < logical
                || !physical.is_power_of_two()
                || physical > PAGE_BYTES as u32
                || PAGE_BYTES as u32 % logical != 0
            {
                return Err(Error::InvalidArgument(
                    "unsupported raw block sector geometry",
                ));
            }
            let capacity = file.try_clone()?.seek(SeekFrom::End(0))?;
            if !format::capacity_valid(capacity) {
                return Err(Error::Corruption(
                    "unaligned or too small raw block capacity".into(),
                ));
            }
            return Ok((false, capacity, logical, physical));
        }
    }
    Err(Error::InvalidArgument(
        "only regular images and Linux block devices are supported",
    ))
}
pub(super) fn read(file: &File, mut offset: u64, mut output: &mut [u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        while !output.is_empty() {
            #[cfg(test)]
            READ_SYSCALLS.with(|calls| calls.set(calls.get() + 1));
            match file.read_at(output, offset) {
                Ok(0) => return Err(Error::Corruption("short raw device read".into())),
                Ok(count) => {
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(Error::InvalidArgument("device offset overflow"))?;
                    output = &mut output[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, offset, output);
        Err(Error::InvalidArgument(
            "positional raw I/O requires a supported Unix target",
        ))
    }
}
pub(super) fn write(file: &File, mut offset: u64, mut input: &[u8]) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileExt;
        while !input.is_empty() {
            #[cfg(test)]
            WRITE_SYSCALLS.with(|calls| calls.set(calls.get() + 1));
            match file.write_at(input, offset) {
                Ok(0) => {
                    return Err(
                        io::Error::new(io::ErrorKind::WriteZero, "short raw device write").into(),
                    );
                }
                Ok(count) => {
                    offset = offset
                        .checked_add(count as u64)
                        .ok_or(Error::InvalidArgument("device offset overflow"))?;
                    input = &input[count..];
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (file, offset, input);
        Err(Error::InvalidArgument(
            "positional raw I/O requires a supported Unix target",
        ))
    }
}
pub(super) fn parent_sync(path: &Path) -> Result<()> {
    File::open(
        path.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new(".")),
    )?
    .sync_all()?;
    Ok(())
}
