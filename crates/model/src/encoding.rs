//! Shared XML escaping and RFC 3986 / HTTP percent-encoding primitives.
#![forbid(unsafe_code)]

use crate::{Error, Result, hex};

const UPPER_HEX: &[u8; 16] = b"0123456789ABCDEF";

#[derive(Clone, Copy)]
enum XmlEscapeMode {
    /// General XML 5-character escaping (`&`, `<`, `>`, `"`, `'`).
    General,
    /// Exclusive XML Canonicalization (C14N) text node escaping (`&`, `<`, `>`, `\r`).
    C14nText,
    /// Exclusive XML Canonicalization (C14N) attribute value escaping (`&`, `<`, `"`, `\t`, `\n`, `\r`).
    C14nAttr,
}

fn push_xml_with(value: &str, out: &mut String, mode: XmlEscapeMode) {
    for ch in value.chars() {
        let escaped = match (mode, ch) {
            (_, '&') => Some("&amp;"),
            (_, '<') => Some("&lt;"),
            (XmlEscapeMode::General | XmlEscapeMode::C14nText, '>') => Some("&gt;"),
            (XmlEscapeMode::General | XmlEscapeMode::C14nAttr, '"') => Some("&quot;"),
            (XmlEscapeMode::General, '\'') => Some("&apos;"),
            (XmlEscapeMode::C14nAttr, '\t') => Some("&#x9;"),
            (XmlEscapeMode::C14nAttr, '\n') => Some("&#xA;"),
            (XmlEscapeMode::C14nText | XmlEscapeMode::C14nAttr, '\r') => Some("&#xD;"),
            _ => None,
        };
        if let Some(replacement) = escaped {
            out.push_str(replacement);
        } else {
            out.push(ch);
        }
    }
}

/// Escape general XML text/attribute content (`&`, `<`, `>`, `"`, `'`).
pub fn xml_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_xml_with(value, &mut out, XmlEscapeMode::General);
    out
}

/// Append Exclusive XML C14N text-escaped content (`&`, `<`, `>`, `\r`) to `out`.
pub fn push_xml_text_escaped(value: &str, out: &mut String) {
    push_xml_with(value, out, XmlEscapeMode::C14nText);
}

/// Escape Exclusive XML C14N text content (`&`, `<`, `>`, `\r`).
pub fn xml_escape_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_xml_text_escaped(value, &mut out);
    out
}

/// Append Exclusive XML C14N attribute-escaped content (`&`, `<`, `"`, `\t`, `\n`, `\r`) to `out`.
pub fn push_xml_attr_escaped(value: &str, out: &mut String) {
    push_xml_with(value, out, XmlEscapeMode::C14nAttr);
}

/// Escape Exclusive XML C14N attribute content (`&`, `<`, `"`, `\t`, `\n`, `\r`).
pub fn xml_escape_attr(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    push_xml_attr_escaped(value, &mut out);
    out
}

/// Percent-encode raw bytes into `out` using RFC 3986 unreserved characters
/// (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) and uppercase `%XX` hex escapes.
pub fn uri_encode_bytes(bytes: &[u8], out: &mut String) {
    for &b in bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(UPPER_HEX[(b >> 4) as usize] as char);
            out.push(UPPER_HEX[(b & 0x0f) as usize] as char);
        }
    }
}

/// Percent-encode raw bytes as a [`String`] using RFC 3986 unreserved characters.
pub fn uri_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    uri_encode_bytes(bytes, &mut out);
    out
}

fn percent_decode_inner<E>(
    bytes: &[u8],
    plus_as_space: bool,
    mut on_bad_escape: impl FnMut(&mut Vec<u8>) -> std::result::Result<(), E>,
) -> std::result::Result<Vec<u8>, E> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 < bytes.len()
                && let (Some(hi), Some(lo)) = (hex::nibble(bytes[i + 1]), hex::nibble(bytes[i + 2]))
            {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            on_bad_escape(&mut out)?;
            i += 1;
            continue;
        }
        if plus_as_space && bytes[i] == b'+' {
            out.push(b' ');
        } else {
            out.push(bytes[i]);
        }
        i += 1;
    }
    Ok(out)
}

/// Lossy percent-decoding of raw bytes (leaves malformed `%` sequences and `+` literal,
/// matching AWS SigV4 canonicalization).
pub fn percent_decode_bytes(raw: &[u8]) -> Vec<u8> {
    let Ok(decoded) = percent_decode_inner::<std::convert::Infallible>(raw, false, |out| {
        out.push(b'%');
        Ok(())
    });
    decoded
}

fn percent_decode_utf8_with(raw: &str, plus_as_space: bool) -> Result<String> {
    let decoded = percent_decode_inner(raw.as_bytes(), plus_as_space, |_| {
        Err(Error::InvalidArgument("invalid percent-encoding".into()))
    })?;
    String::from_utf8(decoded)
        .map_err(|_| Error::InvalidArgument("invalid UTF-8 in URL path/query".into()))
}

/// Strict URL/path percent-decoding into UTF-8: preserves `+` literally and rejects
/// malformed `%` sequences or invalid UTF-8 with `Error::InvalidArgument`.
pub fn percent_decode_utf8(raw: &str) -> Result<String> {
    percent_decode_utf8_with(raw, false)
}

/// Strict form/URL percent-decoding into UTF-8: decodes `+` as space and rejects
/// malformed `%` sequences or invalid UTF-8 with `Error::InvalidArgument`.
pub fn percent_decode_form_utf8(raw: &str) -> Result<String> {
    percent_decode_utf8_with(raw, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn xml_escape_variants_preserve_protocol_rules() {
        let sample = "a&b<c>d\"e'f\t\n\r";
        assert_eq!(xml_escape(sample), "a&amp;b&lt;c&gt;d&quot;e&apos;f\t\n\r");
        assert_eq!(xml_escape_text(sample), "a&amp;b&lt;c&gt;d\"e'f\t\n&#xD;");
        assert_eq!(
            xml_escape_attr(sample),
            "a&amp;b&lt;c>d&quot;e'f&#x9;&#xA;&#xD;"
        );
    }

    #[test]
    fn uri_encode_uses_rfc3986_unreserved_and_uppercase_hex() {
        assert_eq!(uri_encode(b"AZaz09-._~ /?\x80"), "AZaz09-._~%20%2F%3F%80");
    }

    #[test]
    fn percent_decode_bytes_is_lossy_and_preserves_plus() {
        assert_eq!(percent_decode_bytes(b"a+b%20c%2fd%ZZ%2"), b"a+b c/d%ZZ%2");
        assert_eq!(percent_decode_bytes(b"%ff%00"), vec![0xff, 0x00]);
    }

    #[test]
    fn percent_decode_utf8_preserves_plus_and_rejects_invalid_inputs() {
        assert_eq!(
            percent_decode_utf8("hello+world%2F%EA%B0%90").unwrap(),
            "hello+world/감"
        );
        assert!(matches!(
            percent_decode_utf8("bad%2"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            percent_decode_utf8("bad%ZZ"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            percent_decode_utf8("%FF"),
            Err(Error::InvalidArgument(_))
        ));
    }

    #[test]
    fn percent_decode_form_utf8_decodes_plus_and_rejects_invalid_inputs() {
        assert_eq!(
            percent_decode_form_utf8("hello+world%2F%EA%B0%90").unwrap(),
            "hello world/감"
        );
        assert!(matches!(
            percent_decode_form_utf8("bad%2"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            percent_decode_form_utf8("bad%ZZ"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            percent_decode_form_utf8("%FF"),
            Err(Error::InvalidArgument(_))
        ));
    }
}
