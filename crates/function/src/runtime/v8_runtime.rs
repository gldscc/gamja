use super::{
    bundle::Bundle,
    credentials::{ExecutionCredentialCache, RoleAssumer},
    host::{self, Host},
};
use crate::{
    LambdaError, LambdaResult,
    aws::{types::LogType, validation::parse_handler},
    ports::{
        FunctionErrorKind, FunctionRuntime, InternalPlatformBridge, InvocationOutcome,
        InvocationRequest, RuntimePolicyConfig,
    },
};
use async_trait::async_trait;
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
    time::{Duration, Instant},
};
use tokio::{runtime::Handle, sync::Semaphore, task::JoinHandle};
use transport::http_client::{EgressPolicy, SafeEgressClient};

const MIB: usize = 1 << 20;
const CREDENTIAL_CACHE_CAPACITY: usize = 1024;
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

struct Watchdog(JoinHandle<()>);

impl Drop for Watchdog {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub struct V8FunctionRuntime {
    region: String,
    policy: RuntimePolicyConfig,
    permits: Arc<Semaphore>,
    credentials: ExecutionCredentialCache,
    bridge: Arc<dyn InternalPlatformBridge>,
    egress: Option<SafeEgressClient>,
}

impl V8FunctionRuntime {
    pub fn new(
        region: String,
        policy: RuntimePolicyConfig,
        assumer: Arc<dyn RoleAssumer>,
        bridge: Arc<dyn InternalPlatformBridge>,
    ) -> LambdaResult<Self> {
        let egress = EgressPolicy {
            max_response_bytes: policy.max_payload_bytes,
            ..EgressPolicy::default()
        };
        Self::with_egress_policy(region, policy, assumer, bridge, egress)
    }

    pub fn with_egress_policy(
        region: String,
        policy: RuntimePolicyConfig,
        assumer: Arc<dyn RoleAssumer>,
        bridge: Arc<dyn InternalPlatformBridge>,
        egress: EgressPolicy,
    ) -> LambdaResult<Self> {
        policy.validate().map_err(LambdaError::from)?;
        let egress = policy
            .egress_enabled
            .then(|| SafeEgressClient::new(egress))
            .transpose()
            .map_err(LambdaError::from)?;
        Ok(Self {
            region,
            permits: Arc::new(Semaphore::new(policy.max_isolates)),
            credentials: ExecutionCredentialCache::new(assumer, CREDENTIAL_CACHE_CAPACITY),
            policy,
            bridge,
            egress,
        })
    }

    pub fn invalidate_credentials(&self, function_arn: &str) {
        self.credentials.invalidate(function_arn);
    }
}

#[async_trait]
impl FunctionRuntime for V8FunctionRuntime {
    async fn invoke(&self, mut req: InvocationRequest) -> LambdaResult<InvocationOutcome> {
        let permit =
            self.permits.clone().try_acquire_owned().map_err(|_| {
                LambdaError::TooManyRequests("No function isolate is available".into())
            })?;
        if req.memory_mb == 0 || req.memory_mb > self.policy.max_memory_mb {
            return Err(LambdaError::invalid(
                "invocation memory exceeds runtime bounds",
            ));
        }
        if req.payload.len() > self.policy.max_payload_bytes {
            return Err(LambdaError::RequestTooLarge(
                "invocation payload exceeds runtime bounds".into(),
            ));
        }
        req.deadline = req
            .deadline
            .min(Instant::now() + Duration::from_secs(self.policy.max_timeout_seconds));
        let session_name = format!(
            "lambda-{}",
            model::text::truncate_utf8(&req.function_name, 57)
        );
        let assumption = self
            .credentials
            .get(&req.function_arn, &req.role_arn, &session_name);
        let credentials = match tokio::time::timeout_at(req.deadline.into(), assumption).await {
            Ok(result) => result?,
            Err(_) => return Ok(finish(req, Err(ExecutionError::timeout()), None)),
        };
        let config = self.policy.clone();
        let region = self.region.clone();
        let bridge = self.bridge.clone();
        let egress = self.egress.clone();
        let executor = Handle::current();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let bundle = match Bundle::load(&req.code_bytes, req.deadline) {
                Ok(bundle) => bundle,
                Err(_) if Instant::now() >= req.deadline => {
                    return finish(req, Err(ExecutionError::timeout()), None);
                }
                Err(error) => {
                    return finish(
                        req,
                        Err(ExecutionError::new("Runtime.InvalidBundle", error.detail())),
                        None,
                    );
                }
            };
            let host = Rc::new(Host {
                bundle,
                bridge,
                credentials,
                egress,
                executor,
                deadline: req.deadline,
                max_body_bytes: config.max_body_bytes,
                max_response_bytes: config.max_payload_bytes,
                logs: (req.log_type == LogType::Tail).then(RefCell::default),
            });
            let result = run(&req, &region, &host);
            let logs = host.logs.as_ref().map(|logs| logs.take());
            finish(req, result, logs)
        })
        .await
        .map_err(|e| LambdaError::Service(format!("V8 invocation task failed: {e}")))
    }
}

fn run(req: &InvocationRequest, region: &str, host: &Rc<Host>) -> Result<Bytes, ExecutionError> {
    if Instant::now() >= req.deadline {
        return Err(ExecutionError::timeout());
    }
    V8_INIT.call_once(|| {
        let platform = v8::new_default_platform(0, false).make_shared();
        v8::V8::initialize_platform(platform);
        v8::V8::initialize();
    });

    let exhausted = Arc::new(AtomicBool::new(false));
    let timed_out = Arc::new(AtomicBool::new(false));
    let mut isolate = v8::Isolate::new(
        v8::CreateParams::default()
            .heap_limits(0, req.memory_mb as usize * MIB)
            .allow_atomics_wait(false),
    );
    let _heap_registration = HeapRegistration::install(&mut isolate, exhausted.clone());
    isolate.set_microtasks_policy(v8::MicrotasksPolicy::Explicit);
    isolate.set_slot(host.clone());
    let handle = isolate.thread_safe_handle();
    let deadline = req.deadline;
    let timeout_flag = timed_out.clone();
    let watchdog = Watchdog(host.executor.spawn(async move {
        tokio::time::sleep_until(deadline.into()).await;
        timeout_flag.store(true, Ordering::Relaxed);
        handle.terminate_execution();
    }));

    let result = execute(&mut isolate, req, region, host);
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
    req: &InvocationRequest,
    region: &str,
    host: &Host,
) -> Result<Bytes, ExecutionError> {
    let config = bootstrap_config(req, region, host)?;
    v8::scope!(let scope, isolate);
    let context = v8::Context::new(scope, v8::ContextOptions::default());
    let scope = &mut v8::ContextScope::new(scope, context);
    v8::tc_scope!(let tc, scope);
    let Some(promise) = start(tc, &config, &req.payload) else {
        let error = tc.message().map(|message| message.get(tc));
        return Err(error.map_or_else(
            || ExecutionError::new("Runtime.Error", "Function setup failed"),
            |message| ExecutionError::javascript(message, tc),
        ));
    };
    tc.perform_microtask_checkpoint();
    match promise.state() {
        v8::PromiseState::Fulfilled => {
            let result = v8::Local::<v8::String>::try_from(promise.result(tc)).map_err(|_| {
                ExecutionError::new("Runtime.SerializationError", "Expected a serialized result")
            })?;
            if result.utf8_length(tc) > host.max_response_bytes {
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
            Err(ExecutionError::javascript(message, tc))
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
    let bootstrap = v8::String::new(scope, BOOTSTRAP)?;
    let bootstrap = v8::Script::compile(scope, bootstrap, None)?.run(scope)?;
    let bootstrap = v8::Local::<v8::Function>::try_from(bootstrap).ok()?;
    let native = host::bindings(scope)?;
    let config = v8::String::new(scope, config)?;
    let config = v8::json::parse(scope, config)?;
    let receiver = v8::undefined(scope).into();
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

fn bootstrap_config(
    req: &InvocationRequest,
    region: &str,
    host: &Host,
) -> Result<String, ExecutionError> {
    let handler = parse_handler(&req.handler)
        .map_err(|e| ExecutionError::new("Runtime.InvalidHandler", e.detail()))?;
    let mut env = req.environment.clone();
    env.extend([
        (
            "AWS_ACCESS_KEY_ID".into(),
            host.credentials.access_key_id.clone(),
        ),
        (
            "AWS_SECRET_ACCESS_KEY".into(),
            host.credentials
                .secret_access_key
                .expose_secret()
                .to_owned(),
        ),
        (
            "AWS_SESSION_TOKEN".into(),
            host.credentials.session_token.clone(),
        ),
        ("AWS_REGION".into(), region.to_owned()),
        ("AWS_LAMBDA_FUNCTION_NAME".into(), req.function_name.clone()),
        (
            "AWS_LAMBDA_FUNCTION_VERSION".into(),
            req.executed_version.clone(),
        ),
        (
            "AWS_LAMBDA_FUNCTION_MEMORY_SIZE".into(),
            req.memory_mb.to_string(),
        ),
        ("_HANDLER".into(), req.handler.clone()),
    ]);
    Ok(json!({
        "module": handler.module, "export": handler.export,
        "env": env, "egressEnabled": host.egress.is_some(),
        "context": {
            "awsRequestId": req.request_id, "functionName": req.function_name,
            "functionVersion": req.executed_version, "invokedFunctionArn": req.function_arn,
            "memoryLimitInMB": req.memory_mb.to_string(),
        },
    })
    .to_string())
}

struct ExecutionError {
    kind: String,
    message: String,
}

impl ExecutionError {
    fn new(kind: &str, message: &str) -> Self {
        Self {
            kind: model::text::truncate_utf8(kind, 128).to_owned(),
            message: model::text::truncate_utf8(message, 4096).to_owned(),
        }
    }

    fn javascript(message: v8::Local<v8::String>, scope: &mut v8::PinScope) -> Self {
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
            Some((kind, message)) => Self::new(kind, message),
            None => Self::new("Error", message),
        }
    }

    fn timeout() -> Self {
        Self::new("Sandbox.Timedout", "Function execution timed out")
    }
}

fn finish(
    req: InvocationRequest,
    result: Result<Bytes, ExecutionError>,
    logs: Option<String>,
) -> InvocationOutcome {
    let (payload, function_error) = match result {
        Ok(payload) => (payload, None),
        Err(error) => (
            Bytes::from(
                json!({"errorType": error.kind, "errorMessage": error.message}).to_string(),
            ),
            Some(FunctionErrorKind::Unhandled),
        ),
    };
    InvocationOutcome {
        payload,
        function_error,
        log_tail: (req.log_type == LogType::Tail).then(|| logs.unwrap_or_default()),
        executed_version: req.executed_version,
    }
}
