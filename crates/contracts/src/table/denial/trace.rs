//! Gzip compression and 64 KiB cap enforcement for stored [`EvalTrace`] payloads.

use crate::authz::{Effect, EvalTrace, PolicySourceTrace, StageOutcome};
use flate2::{Compression, bufread::GzDecoder, write::GzEncoder};
use model::{Error, Result};
use std::io::{Read, Write};

/// Hard maximum byte size of a compressed `EvalTrace` stored in `_gamja.auth.denials` (`64 KiB`).
pub const MAX_DENIAL_TRACE_BYTES: usize = 64 * 1024;

/// Hard upper bound on decompressed `EvalTrace` JSON size (`2 MiB`) to prevent decompression bombs.
const MAX_DECOMPRESSED_TRACE_BYTES: usize = 2 * 1024 * 1024;

/// Compressed [`EvalTrace`] ready for persistence in `_gamja.auth.denials`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodedTrace {
    pub bytes: Vec<u8>,
    pub truncated: bool,
}

/// Serialize `trace` to JSON and compress with gzip without applying any size cap.
pub fn compress_trace_raw(trace: &EvalTrace) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(trace).map_err(Error::backend)?;
    compress_json(&json)
}

fn compress_json(json: &[u8]) -> Result<Vec<u8>> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(json).map_err(Error::backend)?;
    encoder.finish().map_err(Error::backend)
}

fn compress_if_fits(trace: &EvalTrace, max_bytes: usize) -> Result<Option<Vec<u8>>> {
    let json = serde_json::to_vec(trace).map_err(Error::backend)?;
    if json.len() > MAX_DECOMPRESSED_TRACE_BYTES {
        return Ok(None);
    }
    let bytes = compress_json(&json)?;
    Ok((bytes.len() <= max_bytes).then_some(bytes))
}

/// Compress `trace` with gzip and enforce the compressed and decoded caps.
///
/// When the compressed payload exceeds [`MAX_DENIAL_TRACE_BYTES`], statements and (if needed)
/// sources are pruned deterministically while prioritizing deciding deny statements, setting
/// `truncated = true` on both the stored [`EvalTrace`] and [`EncodedTrace`].
pub fn encode_trace(trace: &EvalTrace) -> Result<EncodedTrace> {
    encode_trace_with_cap(trace, MAX_DENIAL_TRACE_BYTES)
}

/// Compress `trace` with gzip and enforce an explicit compressed byte `max_bytes` cap.
pub fn encode_trace_with_cap(trace: &EvalTrace, max_bytes: usize) -> Result<EncodedTrace> {
    let max_bytes = max_bytes.min(MAX_DENIAL_TRACE_BYTES);
    if let Some(raw) = compress_if_fits(trace, max_bytes)? {
        return Ok(EncodedTrace {
            bytes: raw,
            truncated: trace.truncated,
        });
    }

    let mut deciding_total = 0usize;
    let mut other_total = 0usize;
    for src in &trace.sources {
        for stmt in &src.statements {
            if is_deciding_statement(stmt.effect, stmt.outcome) {
                deciding_total += 1;
            } else {
                other_total += 1;
            }
        }
    }

    // 1. Keep all deciding statements and binary-search how many non-deciding statements fit.
    let mut best: Option<Vec<u8>> = None;
    let candidate_deciding_only = build_pruned_trace(trace, deciding_total, 0);
    if let Some(deciding_only_bytes) = compress_if_fits(&candidate_deciding_only, max_bytes)? {
        best = Some(deciding_only_bytes);
        let mut lo = 1usize;
        let mut hi = other_total;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            let candidate = build_pruned_trace(trace, deciding_total, mid);
            if let Some(bytes) = compress_if_fits(&candidate, max_bytes)? {
                best = Some(bytes);
                lo = mid + 1;
            } else if mid == 0 {
                break;
            } else {
                hi = mid - 1;
            }
        }
        if let Some(bytes) = best {
            return Ok(EncodedTrace {
                bytes,
                truncated: true,
            });
        }
    }

    // 2. Even deciding statements alone exceed budget: binary-search kept deciding statements.
    let mut lo = 0usize;
    let mut hi = deciding_total;
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = build_pruned_trace(trace, mid, 0);
        if let Some(bytes) = compress_if_fits(&candidate, max_bytes)? {
            best = Some(bytes);
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    if let Some(bytes) = best {
        return Ok(EncodedTrace {
            bytes,
            truncated: true,
        });
    }

    // 3. Source metadata alone exceeds budget: binary-search kept sources with empty statements.
    let mut lo = 0usize;
    let mut hi = trace.sources.len();
    while lo <= hi {
        let mid = lo + (hi - lo) / 2;
        let candidate = build_sources_only_trace(trace, mid);
        if let Some(bytes) = compress_if_fits(&candidate, max_bytes)? {
            best = Some(bytes);
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }

    let bytes = best.ok_or_else(|| {
        Error::InvalidArgument("minimal denial trace exceeds configured byte cap".into())
    })?;
    Ok(EncodedTrace {
        bytes,
        truncated: true,
    })
}

/// Decompress a gzip-encoded [`EvalTrace`] with strict bounded-memory enforcement.
pub fn decode_trace(mut compressed: &[u8]) -> Result<EvalTrace> {
    if compressed.len() > MAX_DENIAL_TRACE_BYTES {
        return Err(Error::Corruption(
            "stored denial trace exceeds 64 KiB compressed cap".into(),
        ));
    }
    let mut json = Vec::new();
    GzDecoder::new(&mut compressed)
        .take((MAX_DECOMPRESSED_TRACE_BYTES as u64) + 1)
        .read_to_end(&mut json)
        .map_err(|e| Error::Corruption(format!("invalid compressed denial trace: {e}").into()))?;
    if json.len() > MAX_DECOMPRESSED_TRACE_BYTES {
        return Err(Error::Corruption(
            "decompressed denial trace exceeds 2 MiB bound".into(),
        ));
    }
    if !compressed.is_empty() {
        return Err(Error::Corruption("trailing bytes in denial trace".into()));
    }
    serde_json::from_slice(&json)
        .map_err(|e| Error::Corruption(format!("invalid denial trace JSON: {e}").into()))
}

fn is_deciding_statement(effect: Effect, outcome: StageOutcome) -> bool {
    matches!(outcome, StageOutcome::Denied | StageOutcome::Blocked)
        || (effect == Effect::Deny && outcome == StageOutcome::Matched)
}

fn build_pruned_trace(base: &EvalTrace, max_deciding: usize, max_other: usize) -> EvalTrace {
    let mut deciding_kept = 0usize;
    let mut other_kept = 0usize;
    let mut sources = Vec::with_capacity(base.sources.len());
    for src in &base.sources {
        let mut statements = Vec::new();
        for stmt in &src.statements {
            if is_deciding_statement(stmt.effect, stmt.outcome) {
                if deciding_kept < max_deciding {
                    statements.push(stmt.clone());
                    deciding_kept += 1;
                }
            } else if other_kept < max_other {
                statements.push(stmt.clone());
                other_kept += 1;
            }
        }
        sources.push(PolicySourceTrace {
            source: src.source,
            policy_arn: src.policy_arn.clone(),
            hidden: src.hidden,
            statements,
        });
    }
    EvalTrace {
        decision: base.decision.clone(),
        deciding_stage: base.deciding_stage,
        sources,
        truncated: true,
    }
}

fn build_sources_only_trace(base: &EvalTrace, max_sources: usize) -> EvalTrace {
    let sources = base
        .sources
        .iter()
        .take(max_sources)
        .map(|src| PolicySourceTrace {
            source: src.source,
            policy_arn: src.policy_arn.clone(),
            hidden: src.hidden,
            statements: Vec::new(),
        })
        .collect();
    EvalTrace {
        decision: base.decision.clone(),
        deciding_stage: base.deciding_stage,
        sources,
        truncated: true,
    }
}
