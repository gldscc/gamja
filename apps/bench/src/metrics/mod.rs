use serde::Serialize;

#[derive(Default)]
pub struct Series {
    values: Vec<u64>,
    pub errors: u64,
    pub successful_bytes: u64,
}
impl Series {
    pub fn new(capacity: usize) -> Self {
        Self {
            values: Vec::with_capacity(capacity),
            ..Self::default()
        }
    }
    pub fn push(&mut self, ns: u64, bytes: u64, success: bool) {
        self.values.push(ns);
        if success {
            self.successful_bytes += bytes;
        } else {
            self.errors += 1;
        }
    }
    pub fn summarize(mut self) -> Latency {
        self.values.sort_unstable();
        let count = self.values.len();
        let quantile = |n: usize, d: usize| -> Option<u64> {
            if count == 0 {
                None
            } else {
                Some(self.values[(count * n).div_ceil(d) - 1])
            }
        };
        let mean = if count == 0 {
            None
        } else {
            Some((self.values.iter().map(|n| *n as u128).sum::<u128>() / count as u128) as u64)
        };
        Latency {
            count: count as u64,
            errors: self.errors,
            successful_bytes: self.successful_bytes,
            min_ns: self.values.first().copied(),
            max_ns: self.values.last().copied(),
            mean_ns: mean,
            p50_ns: quantile(50, 100),
            p95_ns: quantile(95, 100),
            p99_ns: quantile(99, 100),
            p999_ns: quantile(999, 1000),
        }
    }
}
#[derive(Debug, Serialize)]
pub struct Latency {
    pub count: u64,
    pub errors: u64,
    pub successful_bytes: u64,
    pub min_ns: Option<u64>,
    pub max_ns: Option<u64>,
    pub mean_ns: Option<u64>,
    pub p50_ns: Option<u64>,
    pub p95_ns: Option<u64>,
    pub p99_ns: Option<u64>,
    pub p999_ns: Option<u64>,
}

#[derive(Serialize)]
pub struct Row<'a> {
    pub iteration: usize,
    pub operation: &'a str,
    pub key: &'a str,
    pub duration_ns: u64,
    pub bytes: u64,
    pub status: &'a str,
    pub error: Option<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct DiskBytes {
    pub apparent_file_bytes: u64,
    pub allocated_bytes: Option<u64>,
    pub files: u64,
    pub directories: u64,
}
pub fn disk(path: &std::path::Path) -> std::io::Result<DiskBytes> {
    fn visit(path: &std::path::Path, depth: u8, out: &mut DiskBytes) -> std::io::Result<()> {
        if depth > 16 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected storage tree depth",
            ));
        }
        let metadata = std::fs::symlink_metadata(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let allocated = metadata
                .blocks()
                .checked_mul(512)
                .ok_or_else(|| std::io::Error::other("allocated size overflow"))?;
            out.allocated_bytes = Some(
                out.allocated_bytes
                    .unwrap_or(0)
                    .checked_add(allocated)
                    .ok_or_else(|| std::io::Error::other("allocated size overflow"))?,
            );
        }
        if metadata.is_file() {
            out.files += 1;
            out.apparent_file_bytes = out
                .apparent_file_bytes
                .checked_add(metadata.len())
                .ok_or_else(|| std::io::Error::other("file size overflow"))?;
        } else if metadata.is_dir() {
            out.directories += 1;
            for entry in std::fs::read_dir(path)? {
                visit(&entry?.path(), depth + 1, out)?;
            }
        } else {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected storage entry type",
            ));
        }
        Ok(())
    }
    let mut out = DiskBytes::default();
    visit(path, 0, &mut out)?;
    Ok(out)
}
