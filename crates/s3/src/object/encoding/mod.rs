//! Object content codings are bounded opaque metadata. Only s3s removes AWS framing.
use s3s::S3Result;
const MAX_BYTES: usize = 512;
const MAX_CODINGS: usize = 16;
const MAX_TOKEN: usize = 64;

pub(crate) fn normalize(
    value: Option<&str>,
    decoded_aws_chunked: bool,
) -> S3Result<Option<String>> {
    let Some(value) = value else { return Ok(None) };
    if value.is_empty() || value.len() > MAX_BYTES {
        return Err(s3s::s3_error!(InvalidArgument, "Invalid Content-Encoding"));
    }
    let mut result = String::with_capacity(value.len());
    let mut transport = false;
    for (position, token) in value.split(',').enumerate() {
        let token = token.trim_matches([' ', '\t']);
        if position >= MAX_CODINGS
            || token.is_empty()
            || token.len() > MAX_TOKEN
            || !token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
            || transport
        {
            return Err(s3s::s3_error!(
                InvalidArgument,
                "Invalid Content-Encoding token list"
            ));
        }
        if token.eq_ignore_ascii_case("aws-chunked") {
            if !decoded_aws_chunked {
                return Err(s3s::s3_error!(
                    InvalidRequest,
                    "aws-chunked requires decoded AWS streaming framing"
                ));
            }
            transport = true;
            continue;
        }
        let length = result.len() + usize::from(!result.is_empty()) * 2 + token.len();
        if length > MAX_BYTES {
            return Err(s3s::s3_error!(
                InvalidArgument,
                "Content-Encoding exceeds limit"
            ));
        }
        if !result.is_empty() {
            result.push_str(", ");
        }
        result.push_str(token);
    }
    Ok((!result.is_empty()).then_some(result))
}
pub(crate) fn request(
    value: Option<&str>,
    headers: &http::HeaderMap,
    decoded_aws_chunked: bool,
) -> S3Result<Option<String>> {
    let mut all = headers.get_all(http::header::CONTENT_ENCODING).iter();
    let raw = all
        .next()
        .map(|value| {
            value
                .to_str()
                .map_err(|_| s3s::s3_error!(InvalidArgument, "Invalid Content-Encoding"))
        })
        .transpose()?;
    if all.next().is_some() {
        return Err(s3s::s3_error!(
            InvalidArgument,
            "Duplicate Content-Encoding fields"
        ));
    }
    normalize(value.or(raw), decoded_aws_chunked)
}
pub(crate) fn part(headers: &http::HeaderMap, decoded_aws_chunked: bool) -> S3Result<()> {
    if request(None, headers, decoded_aws_chunked)?.is_some() {
        return Err(s3s::s3_error!(
            NotImplemented,
            "Set object Content-Encoding when creating the multipart upload"
        ));
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_tokens_and_decoded_transport_are_explicit() {
        assert_eq!(
            normalize(Some("gzip, br"), false).unwrap().as_deref(),
            Some("gzip, br")
        );
        assert_eq!(
            normalize(Some("gzip, aws-chunked"), true)
                .unwrap()
                .as_deref(),
            Some("gzip")
        );
        assert_eq!(normalize(Some("aws-chunked"), true).unwrap(), None);
        for text in [
            "",
            "gzip,",
            ",gzip",
            "gzip; q=1",
            "gzip\r\nx:1",
            "aws-chunked, gzip",
            "aws-chunked, aws-chunked",
        ] {
            assert!(normalize(Some(text), true).is_err(), "{text:?}");
        }
        assert!(normalize(Some("gzip, aws-chunked"), false).is_err());
        assert!(normalize(Some(&"a".repeat(MAX_BYTES + 1)), false).is_err());
        assert!(normalize(Some(&vec!["gzip"; MAX_CODINGS + 1].join(",")), false).is_err());
    }
}
