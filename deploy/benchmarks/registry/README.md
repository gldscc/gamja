# OCI blob load measurement

`run.py` uses real CA-verified HTTPS and the registry's external OIDC JWT through
Docker Basic authentication. `--username` is the configured registry role alias.
The coordinator owns images, fresh pools, protocol fixtures, sampling and cleanup.
The client never starts or stops a service.

Run `preload`, then `matrix`, with the same URL, role, repository, CA, JWT file,
seed and corpus settings. Each invocation requires a new output directory:

```sh
/usr/bin/python3 deploy/benchmarks/registry/run.py preload \
  --url https://localhost:19445 --repository test/load --username bench \
  --jwt-file /private/e2e/web-identity.jwt --ca-file /private/ca.crt \
  --output-dir /private/registry-preload

/usr/bin/python3 deploy/benchmarks/registry/run.py matrix \
  --url https://localhost:19445 --repository test/load --username bench \
  --jwt-file /private/e2e/web-identity.jwt --ca-file /private/ca.crt \
  --output-dir /private/registry-main --sizes 4096,65536 --concurrency 1,4
```

Defaults are 1,000 desired samples, at least eight seconds, and at most 60 seconds
of admission per cell. These are benchmark policies, not OCI or SSD standards.
The corresponding numeric defaults accept `GAMJA_BENCH_REGISTRY_SAMPLES`,
`MIN_SECONDS`, `MAX_SECONDS`, `TIMEOUT_SECONDS`, `SEED`, `GENERATION`,
`CORPUS_BYTES`, `CORPUS_OBJECT_BYTES` and `HOTSET_OBJECTS`. Sizes, concurrency and
phases also accept `GAMJA_BENCH_REGISTRY_SIZES`, `CONCURRENCY` and `PHASES`.
Explicit CLI values win. The default corpus is 128 MiB of one-MiB blobs; the
default phase list is `put,get,range` and default concurrency is `1,4,16`.

Every worker establishes TLS before the timed barrier and reuses its HTTP
connection. Input generation and GET verification are outside API timing but
inside wall throughput and client CPU. PUT timing covers one logical OCI upload:
POST session creation, SHA256 calculation, and final PUT including publication.
Thus its API IOPS are completed uploads/second; individual HTTP status counts are
separate. The runner preserves the returned upload query and rejects off-origin
locations. It never retries a measured request. Failed active sessions receive
one cleanup DELETE outside the API timer; cleanup failures remain explicit.

GET uses a bounded hotset; range reads span the fully preflighted corpus. Every
read verifies its expected SHA256 and size. Per-worker payload/response buffers
are bounded to approximately one MiB plus HTTP/TLS overhead. Each cell retains at
most 100,000 latency samples. Raw rows include unsuccessful attempts; summaries
report exact nearest-rank all-attempt and successful-only p50/p95/p99, errors,
setup/cleanup failures, sample/duration flags and client CPU. Small or failed
populations must not be presented as an SLO pass.

Join `started_unix_ns` / `ended_unix_ns` to the common Linux observer for main PID
RSS, cgroup memory and block I/O. Client API IOPS are not NVMe IOPS. Archive the
sanitized measurements, then unmount/drain and perform project-scoped cleanup.
