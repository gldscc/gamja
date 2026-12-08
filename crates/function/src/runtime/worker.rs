//! Child side of a sandboxed invocation. Holds no credentials beyond the function's own and has
//! no network client: every call goes back to the gateway over stdin/stdout.

use super::{
    engine,
    host::HostPort,
    protocol::{
        HostCall, HostResponse, Invocation, SandboxRequest, WorkerMessage, read_frame, write_frame,
        write_ready,
    },
};
use std::{
    cell::RefCell,
    fs::OpenOptions,
    io::{self, BufReader, StdinLock, StdoutLock, Write},
    process::ExitCode,
    rc::Rc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;

struct StdioPort {
    input: RefCell<BufReader<StdinLock<'static>>>,
    output: RefCell<StdoutLock<'static>>,
}

impl StdioPort {
    fn send(&self, message: &WorkerMessage, blob: &[u8]) -> io::Result<()> {
        write_frame(&mut *self.output.borrow_mut(), message, &[blob])
    }
}

impl HostPort for StdioPort {
    fn call(&self, call: HostCall) -> Result<HostResponse, String> {
        let body = call.body.clone();
        self.send(&WorkerMessage::Call(call), &body)
            .and_then(|()| {
                read_frame::<Result<HostResponse, String>>(
                    &mut *self.input.borrow_mut(),
                    u32::MAX as usize,
                )
            })
            .map_err(|_| "sandbox host is unavailable".to_owned())
            .and_then(|(reply, body)| reply.map(|response| HostResponse { body, ..response }))
    }

    fn log(&self, line: &str) {
        // A lost gateway also fails the final result, which ends the process.
        let _ = self.send(&WorkerMessage::Log(line.to_owned()), &[]);
    }
}

/// Serve exactly one invocation over stdin/stdout, then return the process exit code.
///
/// Call this from `main` of the program named by [`super::SandboxWorkerSpec`], before reading any
/// configuration or secrets, starting a Tokio runtime, or writing to stdout.
pub fn run_sandbox_worker_stdio() -> ExitCode {
    prefer_as_oom_victim();
    let served = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .and_then(|runtime| {
            // V8 blocks its thread, so this one stays free to drive the deadline timer.
            runtime.block_on(async {
                tokio::task::spawn_blocking(|| serve(Handle::current()))
                    .await
                    .map_err(io::Error::other)?
            })
        });
    match served {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn serve(executor: Handle) -> io::Result<()> {
    let port = Rc::new(StdioPort {
        input: RefCell::new(BufReader::new(io::stdin().lock())),
        output: RefCell::new(io::stdout().lock()),
    });
    write_ready(&mut *port.output.borrow_mut())?;
    let (request, blob) =
        read_frame::<SandboxRequest<Invocation>>(&mut *port.input.borrow_mut(), u32::MAX as usize)?;
    let deadline = Instant::now() + Duration::from_millis(request.remaining_ms);
    let (code, payload) = blob
        .split_at_checked(request.bundle_len)
        .ok_or(io::ErrorKind::InvalidData)?;
    let result = engine::load_and_run(
        &request.invocation,
        code,
        payload,
        port.clone(),
        executor,
        deadline,
        request.capture_logs,
    );
    match result {
        Ok(payload) => port.send(&WorkerMessage::Finished(None), &payload),
        Err(error) => port.send(&WorkerMessage::Finished(Some(error)), &[]),
    }
}

/// If the container runs out of memory anyway, have the kernel pick this process, not the gateway.
/// Best effort: only Linux has the file, and raising one's own score needs no privilege.
fn prefer_as_oom_victim() {
    if let Ok(mut file) = OpenOptions::new()
        .write(true)
        .open("/proc/self/oom_score_adj")
    {
        let _ = file.write_all(b"1000");
    }
}
