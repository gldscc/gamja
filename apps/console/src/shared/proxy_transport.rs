//! Blocking-pool execution helper for `gamja-console`.

use model::{Error, Result};

/// Shared blocking-pool worker helper for `gamja-console`.
pub(crate) struct ProxyTransport;

impl ProxyTransport {
    pub(crate) async fn run_blocking<T, F>(label: &'static str, f: F) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce() -> Result<T> + Send + 'static,
    {
        tokio::task::spawn_blocking(f)
            .await
            .map_err(|_| Error::ResourceExhausted(label.into()))?
    }
}
