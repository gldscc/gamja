use hyper::HeaderMap;
use model::{Error, Result};

pub(crate) fn validate_token(token: &str) -> Result<()> {
    if !(32..=256).contains(&token.len()) || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(Error::InvalidArgument(
            "RPC bearer token must contain 32..=256 printable non-space ASCII bytes".into(),
        ));
    }
    Ok(())
}
pub(crate) struct Authorization {
    expected: [u8; 32],
}
impl Authorization {
    pub fn new(token: &str) -> Result<Self> {
        validate_token(token)?;
        Ok(Self {
            expected: *blake3::hash(token.as_bytes()).as_bytes(),
        })
    }
    pub fn authorize(&self, headers: &HeaderMap) -> Result<()> {
        let mut values = headers.get_all(hyper::header::AUTHORIZATION).iter();
        let header = values.next().ok_or(Error::Unauthorized)?;
        if values.next().is_some() {
            return Err(Error::Unauthorized);
        }
        let bytes = header.as_bytes();
        let token = bytes.strip_prefix(b"Bearer ").ok_or(Error::Unauthorized)?;
        if !(32..=256).contains(&token.len()) {
            return Err(Error::Unauthorized);
        }
        if !constant_time_eq::constant_time_eq_32(&self.expected, blake3::hash(token).as_bytes()) {
            return Err(Error::Unauthorized);
        }
        Ok(())
    }
}
