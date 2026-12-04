use super::{Decoder, Encoder, MAX_ERROR};
use model::{Error, ErrorKind, Result};
use std::{borrow::Cow, io};

/// Fixed text that replaces every `Io` error detail on the wire.
const REMOTE_IO_TEXT: &str = "remote I/O failure";

/// Stable wire tokens for the [`io::ErrorKind`] carried by an `Io` error.
///
/// The token travels as a `" (token)"` suffix on [`REMOTE_IO_TEXT`], so the
/// tag and the redaction are unchanged and older decoders still read plain
/// text. Kinds absent from this table (`Other`, uncategorized) send the bare
/// text. Tokens are part of the wire contract: never rename one.
const IO_KIND_TOKENS: &[(io::ErrorKind, &str)] = &[
    (io::ErrorKind::NotFound, "not_found"),
    (io::ErrorKind::PermissionDenied, "permission_denied"),
    (io::ErrorKind::ConnectionRefused, "connection_refused"),
    (io::ErrorKind::ConnectionReset, "connection_reset"),
    (io::ErrorKind::ConnectionAborted, "connection_aborted"),
    (io::ErrorKind::HostUnreachable, "host_unreachable"),
    (io::ErrorKind::NetworkUnreachable, "network_unreachable"),
    (io::ErrorKind::NetworkDown, "network_down"),
    (io::ErrorKind::NotConnected, "not_connected"),
    (io::ErrorKind::AddrInUse, "addr_in_use"),
    (io::ErrorKind::AddrNotAvailable, "addr_not_available"),
    (io::ErrorKind::BrokenPipe, "broken_pipe"),
    (io::ErrorKind::AlreadyExists, "already_exists"),
    (io::ErrorKind::WouldBlock, "would_block"),
    (io::ErrorKind::NotADirectory, "not_a_directory"),
    (io::ErrorKind::IsADirectory, "is_a_directory"),
    (io::ErrorKind::DirectoryNotEmpty, "directory_not_empty"),
    (io::ErrorKind::ReadOnlyFilesystem, "read_only_filesystem"),
    (
        io::ErrorKind::StaleNetworkFileHandle,
        "stale_network_file_handle",
    ),
    (io::ErrorKind::InvalidInput, "invalid_input"),
    (io::ErrorKind::InvalidData, "invalid_data"),
    (io::ErrorKind::TimedOut, "timed_out"),
    (io::ErrorKind::WriteZero, "write_zero"),
    (io::ErrorKind::StorageFull, "storage_full"),
    (io::ErrorKind::NotSeekable, "not_seekable"),
    (io::ErrorKind::QuotaExceeded, "quota_exceeded"),
    (io::ErrorKind::FileTooLarge, "file_too_large"),
    (io::ErrorKind::ResourceBusy, "resource_busy"),
    (io::ErrorKind::ExecutableFileBusy, "executable_file_busy"),
    (io::ErrorKind::Deadlock, "deadlock"),
    (io::ErrorKind::CrossesDevices, "crosses_devices"),
    (io::ErrorKind::TooManyLinks, "too_many_links"),
    (io::ErrorKind::InvalidFilename, "invalid_filename"),
    (io::ErrorKind::ArgumentListTooLong, "argument_list_too_long"),
    (io::ErrorKind::Interrupted, "interrupted"),
    (io::ErrorKind::Unsupported, "unsupported"),
    (io::ErrorKind::UnexpectedEof, "unexpected_eof"),
    (io::ErrorKind::OutOfMemory, "out_of_memory"),
];

fn io_kind_token(kind: io::ErrorKind) -> Option<&'static str> {
    IO_KIND_TOKENS
        .iter()
        .find(|(k, _)| *k == kind)
        .map(|(_, token)| *token)
}

fn io_kind_from_token(token: &str) -> Option<io::ErrorKind> {
    IO_KIND_TOKENS
        .iter()
        .find(|(_, t)| *t == token)
        .map(|(kind, _)| *kind)
}

/// Redacted `Io` wire text: the fixed text plus the kind token when stable.
fn encode_io_text(err: &io::Error) -> Cow<'static, str> {
    match io_kind_token(err.kind()) {
        Some(token) => Cow::Owned(format!("{REMOTE_IO_TEXT} ({token})")),
        None => Cow::Borrowed(REMOTE_IO_TEXT),
    }
}

/// Rebuild a remote `Io` error, restoring its kind from the wire token.
fn decode_io_error(message: String) -> Error {
    let kind = message
        .strip_prefix(REMOTE_IO_TEXT)
        .and_then(|rest| rest.strip_prefix(" ("))
        .and_then(|rest| rest.strip_suffix(')'))
        .and_then(io_kind_from_token)
        .unwrap_or(io::ErrorKind::Other);
    Error::Io(io::Error::new(kind, message))
}

impl Encoder {
    /// Encode a domain error as its [`ErrorKind`] wire tag plus detail text.
    ///
    /// `Io` and `Backend` details are replaced by fixed text so internal
    /// causes never leave the process; `Io` keeps only its stable
    /// [`io::ErrorKind`] token.
    pub fn domain_error(&mut self, error: &Error) {
        let kind = error.kind();
        let message = match error {
            Error::Io(err) => encode_io_text(err),
            Error::Backend(_) => Cow::Borrowed("remote internal service error"),
            Error::Unauthorized => Cow::Borrowed("unauthorized"),
            Error::NotFound => Cow::Borrowed(""),
            _ => Cow::Borrowed(error.message().unwrap_or_default()),
        };
        self.u8(kind.wire_tag());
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
        let kind = ErrorKind::from_wire_tag(tag)
            .ok_or(Error::Corruption("unknown remote error tag".into()))?;
        if kind == ErrorKind::Io {
            return Ok(decode_io_error(message));
        }
        Ok(Error::from_kind(kind, message))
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
        assert_eq!(decoded.message(), Some("invalid config: line 7"));
        assert_eq!(decoded.http_status(), 400);
    }

    #[test]
    fn every_kind_round_trips_with_internal_detail_redacted() {
        for kind in ErrorKind::ALL {
            let frame = response(&Error::from_kind(kind, "detail"));
            let decoded = Decoder::response(&frame).err().expect("error frame");
            assert_eq!(decoded.kind(), kind);
            match kind {
                ErrorKind::Io | ErrorKind::Backend => {
                    assert!(!decoded.to_string().contains("detail"))
                }
                ErrorKind::Unauthorized | ErrorKind::NotFound => {}
                _ => assert_eq!(decoded.message(), Some("detail")),
            }
        }
    }

    #[test]
    fn io_kind_round_trips_as_a_stable_token_without_detail() {
        for kind in [
            io::ErrorKind::StorageFull,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::NotFound,
            io::ErrorKind::ReadOnlyFilesystem,
            io::ErrorKind::TimedOut,
        ] {
            let frame = response(&Error::Io(io::Error::new(kind, "/srv/pool/secret.img")));
            let decoded = Decoder::response(&frame).err().expect("error frame");
            let Error::Io(err) = &decoded else {
                panic!("expected Io, got {decoded:?}")
            };
            assert_eq!(err.kind(), kind);
            assert!(!decoded.to_string().contains("secret"));
            assert!(decoded.to_string().starts_with(REMOTE_IO_TEXT));
        }
    }

    #[test]
    fn io_without_stable_token_keeps_the_legacy_text() {
        let frame = response(&Error::Io(io::Error::other("disk on fire")));
        let decoded = Decoder::response(&frame).err().expect("error frame");
        let Error::Io(err) = &decoded else {
            panic!("expected Io")
        };
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert_eq!(err.to_string(), REMOTE_IO_TEXT);
    }

    #[test]
    fn unknown_or_legacy_io_text_decodes_as_other() {
        for text in [
            REMOTE_IO_TEXT,
            "remote I/O failure (future_kind)",
            "anything",
        ] {
            let mut enc = Encoder::error();
            enc.u8(ErrorKind::Io.wire_tag());
            let _ = enc.string(text);
            let frame = enc.finish().unwrap();
            let decoded = Decoder::response(&frame).err().expect("error frame");
            let Error::Io(err) = &decoded else {
                panic!("expected Io")
            };
            assert_eq!(err.kind(), io::ErrorKind::Other);
            assert_eq!(err.to_string(), text);
        }
    }

    #[test]
    fn io_kind_tokens_are_unique() {
        for (i, (kind, token)) in IO_KIND_TOKENS.iter().enumerate() {
            for (other_kind, other_token) in &IO_KIND_TOKENS[i + 1..] {
                assert_ne!(kind, other_kind);
                assert_ne!(token, other_token);
            }
        }
    }
}
