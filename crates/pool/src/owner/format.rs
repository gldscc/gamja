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
