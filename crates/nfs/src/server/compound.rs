use super::{Config, operations};
use crate::{filesystem::FileSystem, rpc::Principal, state::State, wire::*};

pub fn run(
    bytes: &[u8],
    principal: &Principal,
    state: &mut State,
    fs: &dyn FileSystem,
    config: &Config,
) -> Vec<u8> {
    let mut d = Decoder::new(bytes);
    let tag = match d.opaque(1024) {
        Ok(tag) => tag,
        Err(_) => return response(BADXDR, b"", 0, &[]),
    };
    let minor = match d.u32() {
        Ok(n) => n,
        Err(_) => return response(BADXDR, tag, 0, &[]),
    };
    if minor != 0 {
        return response(MINOR_VERS_MISMATCH, tag, 0, &[]);
    }
    let count = match d.u32() {
        Ok(n) if n <= 64 => n,
        _ => return response(BADXDR, tag, 0, &[]),
    };
    if let Err(error) = state.ensure_serving().and_then(|_| state.expire_if_due(fs)) {
        return response(error.0, tag, 0, &[]);
    }
    let mut current = None;
    let mut saved = None;
    let mut results = Encoder::default();
    let mut status = OK;
    let mut completed = 0;
    for _ in 0..count {
        let opcode = match d.u32() {
            Ok(n) => n,
            Err(_) => {
                status = BADXDR;
                break;
            }
        };
        let trace = if matches!(opcode, 5 | 25 | 38) && super::request_trace::enabled() {
            super::request_trace::current()
        } else {
            None
        };
        if let Some(trace) = &trace {
            trace.set_operation(match opcode {
                5 => super::Operation::Flush,
                25 => super::Operation::Read,
                _ => super::Operation::Write,
            });
        }
        let reserve = if opcode == 25 || opcode == 26 {
            config.max_io_bytes as usize + 32
        } else {
            2048
        };
        if results.bytes.len() + reserve + tag.len() + 64 > config.max_reply_bytes {
            results.u32(opcode);
            results.u32(RESOURCE);
            if opcode == 34 {
                results.bitmap(0);
            }
            completed += 1;
            status = RESOURCE;
            break;
        }
        let result = operations::execute(
            opcode,
            &mut d,
            &mut current,
            &mut saved,
            &mut operations::Context {
                principal,
                state: &mut *state,
                fs,
                config,
                trace: trace.as_deref(),
            },
        );
        let (opstatus, mut body) = match result {
            Ok(out) => (OK, out.bytes),
            Err(error) => (error.status, error.body),
        };
        // SETATTR4res contains attrsset even on an error (it is not a union).
        if opcode == 34 && opstatus != OK && body.is_empty() {
            let mut attrs = Encoder::default();
            attrs.bitmap(0);
            body = attrs.bytes;
        }
        let opcode = if opstatus == OP_ILLEGAL {
            OP_ILLEGAL
        } else {
            opcode
        };
        let opstatus =
            if results.bytes.len() + body.len() + 8 + tag.len() + 64 > config.max_reply_bytes {
                RESOURCE
            } else {
                opstatus
            };
        results.u32(opcode);
        results.u32(opstatus);
        if opstatus != RESOURCE || opcode == 34 {
            results.fixed(&body);
        }
        completed += 1;
        status = opstatus;
        if status != OK {
            break;
        }
    }
    if status == OK && d.finish().is_err() {
        status = BADXDR;
    }
    if super::request_trace::enabled()
        && let Some(trace) = super::request_trace::current()
    {
        trace.set_status(status);
    }
    response(status, tag, completed, &results.bytes)
}
pub(super) fn paused(bytes: &[u8]) -> Vec<u8> {
    let mut input = Decoder::new(bytes);
    let tag = match input.opaque(1024) {
        Ok(tag) => tag,
        Err(_) => return response(BADXDR, b"", 0, &[]),
    };
    if input.u32() != Ok(0) {
        return response(MINOR_VERS_MISMATCH, tag, 0, &[]);
    }
    let count = match input.u32() {
        Ok(n) if n <= 64 => n,
        _ => return response(BADXDR, tag, 0, &[]),
    };
    if count == 0 {
        return response(DELAY, tag, 0, &[]);
    }
    let op = match input.u32() {
        Ok(n) => n,
        Err(_) => return response(BADXDR, tag, 0, &[]),
    };
    let mut out = Encoder::default();
    out.u32(op);
    out.u32(DELAY);
    if op == 34 {
        out.bitmap(0);
    }
    response(DELAY, tag, 1, &out.bytes)
}
pub(super) fn response(status: u32, tag: &[u8], count: u32, results: &[u8]) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u32(status);
    out.opaque(tag);
    out.u32(count);
    out.fixed(results);
    out.bytes
}
