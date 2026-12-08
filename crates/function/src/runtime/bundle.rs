use crate::{FunctionError, FunctionResult};
use flate2::read::DeflateDecoder;
use rawzip::{CompressionMethod, ZipArchive};
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    time::Instant,
};

const MAX_ENTRIES: usize = 4096;
const MAX_ENTRY: u64 = 32 << 20;
const MAX_TOTAL: u64 = 128 << 20;
const EXTENSIONS: [&str; 3] = [".js", ".cjs", ".mjs"];

pub(super) struct Bundle(HashMap<String, String>);

impl Bundle {
    pub(super) fn load(data: &[u8], deadline: Instant) -> FunctionResult<Self> {
        let archive = ZipArchive::from_slice(data).map_err(invalid_zip)?;
        let mut entries = archive.entries();
        let mut modules = HashMap::new();
        let mut total = 0;
        let mut count = 0;
        while let Some(header) = entries.next_entry().map_err(invalid_zip)? {
            count += 1;
            if count > MAX_ENTRIES {
                return Err(invalid_zip("too many entries"));
            }
            if header.flags().is_encrypted() || header.flags().has_strong_encryption() {
                return Err(invalid_zip("encrypted entries are unsupported"));
            }
            let raw = header.file_path();
            let path = std::str::from_utf8(raw.as_ref()).map_err(invalid_zip)?;
            validate_path(path)?;
            let cap = MAX_ENTRY.min(MAX_TOTAL - total);
            let expected = header.uncompressed_size_hint();
            if expected > cap {
                return Err(invalid_zip("uncompressed size limit exceeded"));
            }
            let entry = archive.get_entry(header.wayfinder()).map_err(invalid_zip)?;
            let source = EXTENSIONS.iter().any(|ext| path.ends_with(ext));
            let mut output = Vec::new();
            let sink: &mut dyn Write = if source { &mut output } else { &mut io::sink() };
            let actual = match header.compression_method() {
                CompressionMethod::STORE => copy_bounded(
                    entry.verifying_reader(entry.data()),
                    sink,
                    expected,
                    deadline,
                ),
                CompressionMethod::DEFLATE => copy_bounded(
                    entry.verifying_reader(DeflateDecoder::new(entry.data())),
                    sink,
                    expected,
                    deadline,
                ),
                _ => return Err(invalid_zip("unsupported compression method")),
            }
            .map_err(invalid_zip)?;
            if actual != expected {
                return Err(invalid_zip("uncompressed size mismatch"));
            }
            total += actual;
            if source {
                let code = String::from_utf8(output).map_err(invalid_zip)?;
                if modules.insert(path.to_owned(), code).is_some() {
                    return Err(invalid_zip("duplicate module path"));
                }
            }
        }
        Ok(Self(modules))
    }

    fn module(&self, path: &str) -> Option<(&str, &str)> {
        self.0
            .get_key_value(path)
            .map(|(k, v)| (k.as_str(), v.as_str()))
    }

    pub(super) fn resolve(&self, path: &str) -> Option<(&str, &str)> {
        EXTENSIONS
            .iter()
            .find_map(|ext| self.module(&format!("{path}{ext}")))
    }

    pub(super) fn relative(&self, parent: &str, specifier: &str) -> Option<(&str, &str)> {
        if !(specifier.starts_with("./") || specifier.starts_with("../"))
            || specifier.contains(['\\', '\0', ':'])
        {
            return None;
        }
        let mut segments: Vec<_> = parent
            .rsplit_once('/')
            .map_or("", |(dir, _)| dir)
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        for segment in specifier.split('/') {
            match segment {
                "" | "." => {}
                ".." => {
                    segments.pop()?;
                }
                segment => segments.push(segment),
            }
        }
        let path = segments.join("/");
        self.module(&path)
            .or_else(|| self.resolve(&path))
            .or_else(|| self.resolve(&format!("{path}/index")))
    }
}

fn copy_bounded(
    reader: impl Read,
    out: &mut dyn Write,
    expected: u64,
    deadline: Instant,
) -> io::Result<u64> {
    struct CheckedRead<R> {
        reader: R,
        deadline: Instant,
    }
    impl<R: Read> Read for CheckedRead<R> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "bundle extraction timed out",
                ));
            }
            self.reader.read(buffer)
        }
    }
    io::copy(
        &mut CheckedRead {
            reader: reader.take(expected + 1),
            deadline,
        },
        out,
    )
}

fn validate_path(path: &str) -> FunctionResult<()> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains(['\\', '\0', ':'])
        || path
            .trim_end_matches('/')
            .split('/')
            .any(|s| matches!(s, "" | "." | ".."))
    {
        return Err(invalid_zip("unsafe entry path"));
    }
    Ok(())
}

fn invalid_zip(error: impl std::fmt::Display) -> FunctionError {
    FunctionError::invalid(format!("Invalid ZIP bundle: {error}"))
}
