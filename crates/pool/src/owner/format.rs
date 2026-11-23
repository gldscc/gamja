use model::{Error, Result};

pub(crate) const FORMAT_KEY: &[u8] = b"\x80pool/format";
pub(crate) const FORMAT: &[u8] = b"gamja-native-pool";

pub(crate) fn check(bytes: Option<&[u8]>) -> Result<()> {
    if bytes == Some(FORMAT) {
        Ok(())
    } else {
        Err(Error::Corruption(
            "unsupported or incomplete native pool".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_format_accepts_only_current_tag() -> Result<()> {
        check(Some(FORMAT))?;
        for invalid in [
            None,
            Some(b"".as_slice()),
            Some(b"gamja-native-pool/v1".as_slice()),
            Some(b"gamja-native-pool/v6-shared-approval".as_slice()),
        ] {
            assert!(matches!(check(invalid), Err(Error::Corruption(_))));
        }
        Ok(())
    }
}
