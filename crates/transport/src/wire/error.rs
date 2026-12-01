use super::{Decoder, Encoder, MAX_ERROR};
use model::{Error, Result};
use std::io;

impl Encoder {
    pub fn domain_error(&mut self, error: &Error) {
        let (tag, message) = match error {
            Error::InvalidArgument(m) => (1, *m),
            Error::InvalidInput(m) => (1, m.as_ref()),
            Error::NotFound => (2, ""),
            Error::Conflict(m) => (3, m.as_str()),
            Error::Corruption(m) => (4, m.as_str()),
            Error::ResourceExhausted(m) => (5, m.as_str()),
            Error::OutcomeUnknown(m) => (6, m.as_str()),
            Error::Io(_) => (7, "remote I/O failure"),
            Error::Backend(_) => (8, "remote internal service error"),
            Error::Unauthorized => (9, "unauthorized"),
        };
        self.u8(tag);
        let mut end = message.len().min(MAX_ERROR);
        while !message.is_char_boundary(end) {
            end -= 1
        }
        let _ = self.string(&message[..end]);
    }
}
impl Decoder<'_> {
    pub fn remote_error(&mut self) -> Result<Error> {
        let tag = self.u8()?;
        let message = self.string()?;
        if message.len() > MAX_ERROR {
            return Err(Error::Corruption("remote error exceeds limit".into()));
        }
        Ok(match tag {
            1 => Error::InvalidArgument("remote RPC rejected arguments"),
            2 => Error::NotFound,
            3 => Error::Conflict(message),
            4 => Error::Corruption(message),
            5 => Error::ResourceExhausted(message),
            6 => Error::OutcomeUnknown(message),
            7 => Error::Io(io::Error::other(message)),
            8 => Error::Backend(Box::new(io::Error::other(message))),
            9 => Error::Unauthorized,
            _ => return Err(Error::Corruption("unknown remote error tag".into())),
        })
    }
}

pub(crate) fn response(error: &Error) -> Vec<u8> {
    let mut encoder = Encoder::error();
    encoder.domain_error(error);
    encoder.finish().unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_input_encodes_as_wire_invalid_argument_tag() {
        let frame = response(&Error::invalid_input("invalid config", "line 7"));
        let decoded = Decoder::response(&frame).err().expect("error frame");
        assert!(matches!(decoded, Error::InvalidArgument(_)));
        assert_eq!(decoded.http_status(), 400);
    }
}
