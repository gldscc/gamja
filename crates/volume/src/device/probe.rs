//! Bounded, observational media fingerprinting. A zero prefix grants no write authority.
use super::{AlignedPage, IoFile, direct_io, io};
use crate::format::transition::{Phase, Record, TARGET_OFFSET};
use crate::{PAGE_BYTES, Result, format::DeviceHeader};
use std::{fs, io::ErrorKind, path::Path};

pub enum DeviceProbe {
    Missing,
    Header(DeviceHeader),
    Transition(Phase),
    Nonblank,
    Unverified { raw: bool },
    Unsupported,
}

pub fn inspect_device(path: &Path) -> Result<DeviceProbe> {
    direct_io::verify_io_backend()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let metadata = match fs::metadata(path) {
            Ok(value) => value,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return match fs::symlink_metadata(path) {
                    Err(error) if error.kind() == ErrorKind::NotFound => Ok(DeviceProbe::Missing),
                    Err(error) => Err(error.into()),
                    Ok(_) => Ok(DeviceProbe::Unsupported),
                };
            }
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_file()
            && !(cfg!(target_os = "linux") && metadata.file_type().is_block_device())
        {
            return Ok(DeviceProbe::Unsupported);
        }
    }
    let file = IoFile::new(direct_io::open_device_file(
        path,
        direct_io::DirectOpenFlags::read_only(),
    )?);
    let metadata = file.metadata()?;
    let raw = {
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::FileTypeExt;
            metadata.file_type().is_block_device()
        }
        #[cfg(not(target_os = "linux"))]
        false
    };
    if !metadata.is_file() && !raw {
        return Ok(DeviceProbe::Unsupported);
    }
    if !raw && metadata.len() < PAGE_BYTES as u64 {
        return Ok(if metadata.len() == 0 {
            DeviceProbe::Unverified { raw }
        } else {
            DeviceProbe::Unsupported
        });
    }
    let mut page = AlignedPage::zeroed();
    io::read(&file, 0, page.as_mut_slice())?;
    if let Ok(sb) = crate::block_container::BlockSuperblock::decode(&*page) {
        let mut inner = AlignedPage::zeroed();
        io::read(&file, sb.btree_region.offset, inner.as_mut_slice())?;
        if let Ok(header) = DeviceHeader::decode(&inner) {
            return Ok(DeviceProbe::Header(header));
        }
        return Ok(DeviceProbe::Nonblank);
    }
    if let Ok(header) = DeviceHeader::decode(&page) {
        return Ok(DeviceProbe::Header(header));
    }
    if let Ok(proof) = Record::decode(&page) {
        return Ok(DeviceProbe::Transition(proof.phase));
    }
    if page.iter().any(|byte| *byte != 0) {
        return Ok(DeviceProbe::Nonblank);
    }
    if raw || metadata.len() >= TARGET_OFFSET + PAGE_BYTES as u64 {
        io::read(&file, TARGET_OFFSET, page.as_mut_slice())?;
        if let Ok(proof) = Record::decode(&page) {
            return Ok(DeviceProbe::Transition(proof.phase));
        }
        if page.iter().any(|byte| *byte != 0) {
            return Ok(DeviceProbe::Nonblank);
        }
    }
    Ok(DeviceProbe::Unverified { raw })
}
