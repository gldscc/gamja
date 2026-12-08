//! One invocation in one fresh V8 isolate. The engine reaches the outside only through [`Host`].

use super::{
    bundle::Bundle,
    host::{self, Host, HostPort},
    protocol::{ExecutionError, Invocation},
};
use crate::aws::validation::parse_handler;
use bytes::Bytes;
use serde_json::json;
use std::{
    cell::RefCell,
    ffi::c_void,
    rc::Rc,
    sync::{
        Arc, Once,
        atomic::{AtomicBool, Ordering},
    },
    time::Instant,
};
use tokio::{runtime::Handle, task::JoinHandle};

pub(super) const MIB: usize = 1 << 20;
const MEMORY_GUARD: &str = include_str!("memory_guard.js");
const BOOTSTRAP: &str = include_str!("bootstrap.js");

static V8_INIT: Once = Once::new();

thread_local! {
    static HEAP_GUARD: RefCell<Option<HeapGuard>> = const { RefCell::new(None) };
}

struct HeapGuard {
    handle: v8::IsolateHandle,
    exhausted: Arc<AtomicBool>,
}

extern "C" fn near_heap_limit(_: *mut c_void, current: usize, initial: usize) -> usize {
    HEAP_GUARD.with_borrow(|guard| {
        if let Some(guard) = guard {
            guard.exhausted.store(true, Ordering::Relaxed);
            guard.handle.terminate_execution();
        }
    });
    // V8 must be able to finish allocation and unwind to the termination check.
    current.saturating_add(initial.max(16 * MIB))
}

struct HeapRegistration;

impl HeapRegistration {
    fn install(isolate: &mut v8::Isolate, exhausted: Arc<AtomicBool>) -> Self {
        let handle = isolate.thread_safe_handle();
        HEAP_GUARD.set(Some(HeapGuard { handle, exhausted }));
        isolate.add_near_heap_limit_callback(near_heap_limit, std::ptr::null_mut());
        Self
    }
}

impl Drop for HeapRegistration {
    fn drop(&mut self) {
        HEAP_GUARD.set(None);
    }
}

/// Aborts its task on drop.
pub(super) struct Watchdog(pub(super) JoinHandle<()>);

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Unpack the bundle and run one invocation to completion. Blocks; `host.executor` drives the deadline timer.
pub(super) fn load_and_run(
    invocation: &Invocation,
    code: &[u8],
    payload: &[u8],
    port: Rc<dyn HostPort>,
    executor: Handle,
    deadline: Instant,
    capture_logs: bool,
) -> Result<Bytes, ExecutionError> {
    let bundle = Bundle::load(code, deadline);
    if Instant::now() >= deadline {
        return Err(ExecutionError::timeout());
    }
    let bundle = bundle.map_err(|e| ExecutionError::new("Runtime.InvalidBundle", e.detail()))?;
    let host = Rc::new(Host {
        bundle,
        port,
        executor,
        deadline,
        memory_bytes: invocation.memory_mb as usize * MIB,
        max_body_bytes: invocation.max_body_bytes,
        max_response_bytes: invocation.max_response_bytes,
        capture_logs,
    });
    V8_INIT.call_once(|| {
        let platform = v8::new_default_platform(0, false).make_shared();
        v8::V8::initialize_platform(platform);
        v8::V8::initialize();
    });

    let exhausted = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let mut isolate = v8::Isolate::new(
        v8::CreateParams::default()
            .heap_limits(0, host.memory_bytes)
            .allow_atomics_wait(false),
    );
    let _heap_registration = HeapRegistration::install(&mut isolate, exhausted.clone());
    isolate.set_microtasks_policy(v8::MicrotasksPolicy::Explicit);
    isolate.set_slot(host.clone());
    let handle = isolate.thread_safe_handle();
    let timeout_flag = timed_out.clone();
    let watchdog = Watchdog(host.executor.spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        timeout_flag.store(true, Ordering::Relaxed);
        handle.terminate_execution();
    }));

    let result = execute(&mut isolate, invocation, payload, &host);
    drop(watchdog);
    if exhausted.load(Ordering::Relaxed) {
        Err(ExecutionError::new(
            "Sandbox.OutOfMemory",
            "Function exceeded its V8 heap limit",
        ))
    } else if timed_out.load(Ordering::Relaxed) || Instant::now() >= deadline {
        Err(ExecutionError::timeout())
    } else {
        result
    }
}

fn execute(
    isolate: &mut v8::Isolate,
    invocation: &Invocation,
    payload: &[u8],
    host: &Host,
) -> Result<Bytes, ExecutionError> {
    let config = bootstrap_config(invocation)?;
    v8::scope!(let scope, isolate);
    let context = v8::Context::new(scope, v8::ContextOptions::default());
    let scope = &mut v8::ContextScope::new(scope, context);
    v8::tc_scope!(let tc, scope);
    let Some(promise) = start(tc, &config, payload) else {
        let error = tc.message().map(|message| message.get(tc));
        return Err(error.map_or_else(
            || ExecutionError::new("Runtime.Error", "Function setup failed"),
            |message| javascript_error(message, tc),
        ));
    };
    tc.perform_microtask_checkpoint();
    match promise.state() {
        v8::PromiseState::Fulfilled => {
            let result = v8::Local::<v8::String>::try_from(promise.result(tc)).map_err(|_| {
                ExecutionError::new("Runtime.SerializationError", "Expected a serialized result")
            })?;
            if result.utf8_length(tc) > invocation.max_response_bytes {
                return Err(ExecutionError::new(
                    "Runtime.ResponseTooLarge",
                    "Function response exceeded payload limit",
                ));
            }
            Ok(Bytes::from(result.to_rust_string_lossy(tc)))
        }
        v8::PromiseState::Rejected => {
            promise.mark_as_handled();
            let exception = promise.result(tc);
            let message = v8::Exception::create_message(tc, exception);
            let message = message.get(tc);
            Err(javascript_error(message, tc))
        }
        v8::PromiseState::Pending => {
            // Host work completes inside its callback. If the promise still has
            // no settlement, keep the invocation open until its deadline.
            host.executor.block_on(async {
                tokio::time::sleep_until(host.deadline.into()).await;
            });
            Err(ExecutionError::timeout())
        }
    }
}

fn start<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    config: &str,
    payload: &[u8],
) -> Option<v8::Local<'s, v8::Promise>> {
    let receiver = v8::undefined(scope).into();
    let reserve = v8::Function::new(scope, host::reserve_bytes)?;
    script(scope, MEMORY_GUARD)?.call(scope, receiver, &[reserve.into()])?;
    let bootstrap = script(scope, BOOTSTRAP)?;
    let native = host::bindings(scope)?;
    let config = v8::String::new(scope, config)?;
    let config = v8::json::parse(scope, config)?;
    let run = v8::Local::<v8::Function>::try_from(bootstrap.call(
        scope,
        receiver,
        &[native.into(), config],
    )?)
    .ok()?;
    let payload = v8::String::new(scope, std::str::from_utf8(payload).ok()?)?;
    let event = v8::json::parse(scope, payload)?;
    v8::Local::<v8::Promise>::try_from(run.call(scope, receiver, &[event])?).ok()
}

fn script<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source: &str,
) -> Option<v8::Local<'s, v8::Function>> {
    let source = v8::String::new(scope, source)?;
    let function = v8::Script::compile(scope, source, None)?.run(scope)?;
    v8::Local::<v8::Function>::try_from(function).ok()
}

fn bootstrap_config(invocation: &Invocation) -> Result<String, ExecutionError> {
    let handler = parse_handler(&invocation.handler)
        .map_err(|e| ExecutionError::new("Runtime.InvalidHandler", e.detail()))?;
    Ok(json!({
        "module": handler.module, "export": handler.export,
        "env": invocation.env, "egressEnabled": invocation.egress_enabled,
        "context": {
            "awsRequestId": invocation.request_id, "functionName": invocation.function_name,
            "functionVersion": invocation.executed_version,
            "invokedFunctionArn": invocation.function_arn,
            "memoryLimitInMB": invocation.memory_mb.to_string(),
        },
    })
    .to_string())
}

fn javascript_error(message: v8::Local<v8::String>, scope: &mut v8::PinScope) -> ExecutionError {
    let mut buffer = [0; 4096];
    let len = message.write_utf8_v2(
        scope,
        &mut buffer,
        v8::WriteFlags::kReplaceInvalidUtf8,
        None,
    );
    let message = String::from_utf8_lossy(&buffer[..len]);
    let message = message.strip_prefix("Uncaught ").unwrap_or(&message);
    match message.split_once(": ") {
        Some((kind, message)) => ExecutionError::new(kind, message),
        None => ExecutionError::new("Error", message),
    }
}
