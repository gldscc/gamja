use model::{Error, Result};
pub fn decode(raw: &str) -> Result<String> {
    if raw.len() > 16 * 1024 || !raw.starts_with('/') {
        return Err(Error::InvalidArgument("invalid DAV path"));
    }
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return Err(Error::InvalidArgument("invalid percent encoding"));
            }
            let x = u8::from_str_radix(&raw[i + 1..i + 3], 16)
                .map_err(|_| Error::InvalidArgument("invalid DAV escape"))?;
            if matches!(x, b'/' | b'\\' | 0) {
                return Err(Error::InvalidArgument(
                    "encoded DAV separators are forbidden",
                ));
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let value = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .map_err(|_| Error::InvalidArgument("DAV paths must be UTF8"))?
        .into_owned();
    let value = value.trim_end_matches('/');
    if value.split('/').skip(1).count() > 66 {
        return Err(Error::InvalidArgument(
            "DAV path depth exceeds64 components",
        ));
    }
    if value.chars().any(char::is_control)
        || value.contains('\\')
        || value.contains('\0')
        || value
            .split('/')
            .skip(1)
            .any(|s| s.is_empty() || s == "." || s == ".." || s.len() > 255)
    {
        return Err(Error::InvalidArgument("invalid DAV component"));
    }
    Ok(value.into())
}
pub fn url(path: &str) -> String {
    format!(
        "/{}",
        path.split('/')
            .filter(|s| !s.is_empty())
            .map(
                |s| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC)
                    .to_string()
            )
            .collect::<Vec<_>>()
            .join("/")
    )
}
pub fn xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn confines_paths_without_double_decoding() {
        for p in [
            "/dav/x/../a",
            "/dav/x/%2e%2e/a",
            "/dav/x/%2fetc",
            "/dav/x/%5ca",
            "/dav/x/a//b",
            "/dav/x/%",
            "/dav/x/%00",
        ] {
            assert!(decode(p).is_err(), "{p}");
        }
        assert_eq!(decode("/dav/x/a%20b/").unwrap(), "/dav/x/a b");
        assert_eq!(decode("/dav/x/%252e%252e").unwrap(), "/dav/x/%2e%2e");
    }
}
