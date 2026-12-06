use model::{Error, Result};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    time::{Duration, Instant},
};

struct Attempt {
    start: Instant,
    last: Instant,
    count: u32,
}
pub(crate) struct Attempts {
    entries: BTreeMap<IpAddr, Attempt>,
    capacity: usize,
    limit: u32,
    window: Duration,
}
impl Attempts {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: BTreeMap::new(),
            capacity: capacity.max(1),
            limit: 5,
            window: Duration::from_secs(60),
        }
    }
    pub fn check(&mut self, ip: IpAddr) -> Result<()> {
        let now = Instant::now();
        if !self.entries.contains_key(&ip) && self.entries.len() >= self.capacity {
            let window = self.window;
            self.entries.retain(|_, a| a.start.elapsed() < window);
            if self.entries.len() >= self.capacity
                && let Some(key) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, a)| a.last)
                    .map(|(ip, _)| *ip)
            {
                self.entries.remove(&key);
            }
        }
        let attempt = self.entries.entry(ip).or_insert(Attempt {
            start: now,
            last: now,
            count: 0,
        });
        if attempt.start.elapsed() >= self.window {
            attempt.start = now;
            attempt.count = 0;
        }
        attempt.last = now;
        if attempt.count >= self.limit {
            return Err(Error::ResourceExhausted(
                "admin login rate limit reached".into(),
            ));
        }
        attempt.count += 1;
        Ok(())
    }
}
