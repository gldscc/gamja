//! Bounded HTTP body collection helpers (enabled via the `http` feature).

use bytes::Bytes;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use std::fmt;

/// Error returned when collecting an HTTP body under a byte ceiling fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyReadError {
    /// The body exceeded `max_bytes` (either via size hint or streamed frames).
    TooLarge,
    /// The underlying HTTP body stream returned a frame error before completing.
    StreamFailed,
}

impl fmt::Display for BodyReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("HTTP body exceeds size limit"),
            Self::StreamFailed => f.write_str("HTTP body stream failed"),
        }
    }
}

impl std::error::Error for BodyReadError {}

/// Collect an HTTP body into a contiguous [`Bytes`] buffer, rejecting bodies larger than
/// `max_bytes` without buffering unbounded payload frames.
pub async fn collect_limited_body<B>(
    body: B,
    max_bytes: usize,
) -> std::result::Result<Bytes, BodyReadError>
where
    B: BodyExt,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    if body
        .size_hint()
        .upper()
        .is_some_and(|upper| upper > max_bytes as u64)
    {
        return Err(BodyReadError::TooLarge);
    }
    match Limited::new(body, max_bytes).collect().await {
        Ok(collected) => Ok(collected.to_bytes()),
        Err(err) if err.is::<LengthLimitError>() => Err(BodyReadError::TooLarge),
        Err(_) => Err(BodyReadError::StreamFailed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;

    #[tokio::test]
    async fn collects_body_within_limit_and_empty() {
        let empty = collect_limited_body(Full::new(Bytes::new()), 0)
            .await
            .unwrap();
        assert!(empty.is_empty());

        let payload = Bytes::from_static(b"hello gamja");
        let collected = collect_limited_body(Full::new(payload.clone()), payload.len())
            .await
            .unwrap();
        assert_eq!(collected, payload);
    }

    #[tokio::test]
    async fn rejects_oversized_body_with_too_large() {
        let payload = Bytes::from_static(b"0123456789");
        let err = collect_limited_body(Full::new(payload), 4)
            .await
            .unwrap_err();
        assert_eq!(err, BodyReadError::TooLarge);
    }

    #[tokio::test]
    async fn maps_stream_frame_error_to_stream_failed() {
        let body = Full::new(Bytes::from_static(b"ok"))
            .map_err(|never| match never {})
            .with_trailers(async { Some(Err(std::io::Error::other("broken stream"))) });
        let err = collect_limited_body(body, 64).await.unwrap_err();
        assert_eq!(err, BodyReadError::StreamFailed);
    }
}
