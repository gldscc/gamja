//! Secret values never enter the config overlay or error text.
use model::{Error, Result};
use std::{ffi::OsString, io::Read, path::Path};
pub(super) fn secret(name: &str) -> Result<zeroize::Zeroizing<String>> {
    load(
        name,
        |name| std::env::var_os(name),
        |path, limit| {
            let mut bytes = zeroize::Zeroizing::new(Vec::new());
            std::fs::File::open(path)?
                .take(limit as u64)
                .read_to_end(&mut bytes)?;
            Ok(std::mem::take(&mut *bytes))
        },
    )
}
pub(super) fn load(
    name: &str,
    mut environment: impl FnMut(&str) -> Option<OsString>,
    mut read: impl FnMut(&Path, usize) -> std::io::Result<Vec<u8>>,
) -> Result<zeroize::Zeroizing<String>> {
    validate_name(name)?;
    let value = environment(name);
    let file = environment(&format!("{name}_FILE"));
    let text = zeroize::Zeroizing::new(match (value, file) {
        (Some(_), Some(_)) => {
            return Err(Error::InvalidArgument(
                "secret value and secret file are mutually exclusive",
            ));
        }
        (None, None) => return Err(Error::InvalidArgument("required native secret is missing")),
        (Some(value), None) => value
            .into_string()
            .map_err(|_| Error::InvalidArgument("native secret is not UTF8"))?,
        (None, Some(path)) => {
            let path = path
                .into_string()
                .map_err(|_| Error::InvalidArgument("native secret file path is not UTF8"))?;
            if path.is_empty() || path.len() > 4096 {
                return Err(Error::InvalidArgument("invalid native secret file path"));
            }
            let mut bytes = zeroize::Zeroizing::new(
                read(Path::new(&path), 1027)
                    .map_err(|_| Error::InvalidArgument("native secret file could not be read"))?,
            );
            if bytes.len() > 1026 {
                return Err(Error::InvalidArgument("native secret file exceeds bound"));
            }
            if bytes.ends_with(b"\r\n") {
                let length = bytes.len() - 2;
                bytes.truncate(length);
            } else if bytes.ends_with(b"\n") {
                bytes.pop();
            }
            std::str::from_utf8(&bytes)
                .map_err(|_| Error::InvalidArgument("native secret file is not UTF8"))?
                .to_owned()
        }
    });
    if text.is_empty() || text.len() > 1024 {
        return Err(Error::InvalidArgument("native secret has invalid length"));
    }
    Ok(text)
}
pub(super) fn validate_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 128
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err(Error::InvalidArgument(
            "invalid secret environment variable name",
        ));
    }
    Ok(())
}
