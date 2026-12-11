//! Per-session AEAD cursors: fixed padding hides denied key names and lengths without a RAM index.
use crate::Authority;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use model::{Error, Result};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
const PAYLOAD: usize = 4098;
impl Authority {
    fn cursor_key(&self, domain: &str, subject: &str) -> Result<LessSafeKey> {
        UnboundKey::new(
            &aead::CHACHA20_POLY1305,
            &self.signature(domain, subject.as_bytes()),
        )
        .map(LessSafeKey::new)
        .map_err(|_| Error::Unauthorized)
    }
    pub fn seal_cursor(
        &self,
        cookie: &str,
        bucket: &str,
        prefix: &str,
        revision: &str,
        after: &str,
    ) -> Result<String> {
        self.seal_position::<PAYLOAD>(
            "catalog-cursor-v1",
            cookie,
            &format!("{bucket}\0{prefix}\0{revision}"),
            after,
        )
    }

    pub(crate) fn seal_position<const SIZE: usize>(
        &self,
        domain: &str,
        subject: &str,
        scope: &str,
        after: &str,
    ) -> Result<String> {
        if after.len() > SIZE - 2 {
            return Err(Error::InvalidArgument(
                "cursor position exceeds size limit".into(),
            ));
        }
        let mut nonce = [0; 12];
        getrandom::fill(&mut nonce).map_err(Error::backend)?;
        let after_len = model::binary::checked_u16_len(after.len(), "sealed cursor")?;
        let mut bytes = vec![0; SIZE];
        bytes[..2].copy_from_slice(&after_len.to_be_bytes());
        bytes[2..2 + after.len()].copy_from_slice(after.as_bytes());
        self.cursor_key(domain, subject)?
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(scope),
                &mut bytes,
            )
            .map_err(|_| Error::Unauthorized)?;
        let mut token = nonce.to_vec();
        token.extend(bytes);
        Ok(format!("c1.{}", URL_SAFE_NO_PAD.encode(token)))
    }
    pub fn open_cursor(
        &self,
        cookie: &str,
        bucket: &str,
        prefix: &str,
        revision: &str,
        token: &str,
    ) -> Result<String> {
        self.open_position::<PAYLOAD>(
            "catalog-cursor-v1",
            cookie,
            &format!("{bucket}\0{prefix}\0{revision}"),
            token,
        )
    }

    pub(crate) fn open_position<const SIZE: usize>(
        &self,
        domain: &str,
        subject: &str,
        scope: &str,
        token: &str,
    ) -> Result<String> {
        if token.len() > 3 + (12 + SIZE + 16).div_ceil(3) * 4 {
            return Err(Error::InvalidArgument("invalid sealed cursor".into()));
        }
        let mut bytes = URL_SAFE_NO_PAD
            .decode(
                token
                    .strip_prefix("c1.")
                    .ok_or(Error::InvalidArgument("invalid sealed cursor".into()))?,
            )
            .map_err(|_| Error::InvalidArgument("invalid sealed cursor".into()))?;
        if bytes.len() != 12 + SIZE + 16 {
            return Err(Error::InvalidArgument("invalid sealed cursor size".into()));
        }
        let nonce = Nonce::assume_unique_for_key(model::binary::read_bytes(&bytes[..12])?);
        let plain = self
            .cursor_key(domain, subject)?
            .open_in_place(nonce, Aad::from(scope), &mut bytes[12..])
            .map_err(|_| Error::InvalidArgument("sealed cursor expired or scope changed".into()))?;
        let length = model::binary::read_u16_be(&plain[..2])? as usize;
        if length > SIZE - 2 {
            return Err(Error::InvalidArgument("invalid cursor payload".into()));
        }
        std::str::from_utf8(&plain[2..2 + length])
            .map(str::to_owned)
            .map_err(|_| Error::InvalidArgument("invalid cursor encoding".into()))
    }
}
