//! Loopback HTTP health probe (`/livez` and `/readyz`) delegated to `transport::probe_loopback`.

use model::Result;

pub fn run(url: &str) -> Result<()> {
    transport::probe_loopback(url)
}
