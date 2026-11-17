# S3 load matrix

This stdlib Python client reuses the Compose HTTPS/JWT test fixtures and CA. It does not build/start/stop containers or infer server IOPS/RSS from client observations. Run S3 and NFS workloads sequentially on the shared VM. Archive a separate server PID/cgroup/block-I/O sampler and join by the UTC timestamps in `events.jsonl` and each result row.

```sh
python3 deploy/benchmarks/s3/run.py preload \
  --fixtures-dir /private/runtime/e2e --ca-file /private/runtime/ca.crt \
  --output-dir /private/runtime/s3-preload-128m --corpus-bytes 134217728

python3 deploy/benchmarks/s3/run.py matrix \
  --fixtures-dir /private/runtime/e2e --ca-file /private/runtime/ca.crt \
  --output-dir /private/runtime/s3-baseline-128m --corpus-bytes 134217728 \
  --sizes 4096,65536,1048576 --concurrency 1,4,16 \
  --phases put,get,range --pattern unique \
  --operations 1000 --min-seconds 8 --max-seconds 30
```

Defaults can be supplied through explicit `GAMJA_BENCH_S3_*` environment variables; CLI options take precedence. See the [numeric policy and full variable table](../numeric-policy.md#benchmark-profile-and-environment-precedence). Effective values remain in settings.json, validation bounds are unchanged, and bad env values are sanitized.

Output directories must be new. Preload uses deterministic distinct one-MiB SHAKE256 streams, up to four GiB/4,096 objects, and checks existing object lengths plus signed SHA256 user metadata to resume the same prefix. Increasing the requested corpus from128MiB to1GiB adds only missing objects. The result distinguishes newly created and reused objects and confirms total logical corpus bytes; actual server unique chunks/allocated bytes require the external server inspection and are left null here.

Before **any** measured cell, matrix preflight HEADs every expected background corpus key (at most 4,096) and checks exact length and the signed SHA256 user-metadata value. An incomplete or mismatched corpus aborts before hotset loading, event creation or timing, rather than reporting missing-object errors as data-scale results. `preflight.json` persists expected/checked objects, confirmed logical bytes, HEAD/status/error counts, duration and success even if validation fails. Credentials can refresh during this setup. This explicitly warms the complete corpus **metadata**, outside measured API intervals; it does not download/prewarm every body. Result rows retain the preflight counts/preconditioning flag. Setup errors expose only numeric HTTP status and an allowlisted S3 code. Resume incomplete preload through a new output directory, and rerun matrix only after full preflight succeeds. Previously measured cells against an incomplete corpus are invalid and must be excluded.

PUT keys cycle within a bounded64-key write hotset, partitioned perworker so no two workers mutate the same key concurrently. Default unique mode generates a different deterministic incompressible stream peroperation, using the recorded seed/write-generation/object-size/concurrency/sequence. `--write-generation` defaults to a fresh timestamp: retain it to reproduce input, but use a new generation for each retained-store unique-write comparison, otherwise old chunks can deduplicate. Explicit `--pattern duplicate` reuses one stream perobject-size and is labeled as such. Historical bodies and metadata consume disk until explicit offline GC; bounded live keys do not bound historical allocation. Operator must budget data capacity, phase counts and disk headroom before running large PUT cells.

GET reads a separately preloaded64-key hotset for the requested object size. Background corpus size is **not** that GET working-set size. RANGE instead uniformly samples the entire one-MiB-object background corpus, with a random valid offset and requested4KiB/64KiB/1MiB transfer according to each size row. Sampling is deterministic for the seed/worker/object-size, independently of write generation. Every successful read/range is SHA256-verified against its generated stream. Neither corpus is retained in client RAM. Buffers are bounded to one-MiB object/read buffers perworker plus library/TLS transient copies; concurrency is at most16.

Each cell uses one persistent verified HTTPS/HTTP1.1 connection perworker. Initial TLS connections finish before the common timing barrier. Payload generation, SHA256/HMAC signing and output verification are outside the API latency interval, while wall throughput and client process CPU include that work. API latency includes request send, network/server wait and complete bounded body receipt. Broken connections are recorded; reconnect/setup time is separately reported, and requests are never silently retried. STS credentials are refreshed between cells before expiry, using the private fixture JWT; no credential/token/header is logged.

Cells continue until **both** the minimum duration and desired sample count are met, with a maximum30-second admission period by default. Already-started calls may finish afterward, bounded by the client socket timeout; exact elapsed time is recorded. A hard100,000-sample cap bounds retained latency values. Low sample count, unmet duration/count, setup errors and sample-cap hits remain explicit. Results include authoritative all-attempt nearest-rank p50/p95/p99 and clearly separate successful-only distributions, raw JSONL observations, every HTTP error/status, attempted/successful operations persecond, transferred bytes persecond, attempted/successful PUT bytes, preparation/verification/connect totals and client CPU in units of one core. They do not hide429/503/timeouts or relabel failed calls as successful throughput.

The initial27-cell matrix takes at most roughly13.5minutes of admission plus setup/preload/inflight completion, often less when1,000 samples and8seconds suffice. For smoke iteration use e.g `--sizes 4096 --concurrency 1 --operations 10 --min-seconds .2 --max-seconds 1`; for data scaling select only measured bottleneck rows rather than rerunning every combination blindly. The optional16MiB streaming probe is not included in this initial bounded one-MiB client.

Offline correctness checks: `python3 -m unittest discover -s deploy/benchmarks/s3 -p 'test_*.py'`. They check environment precedence, separate error/success latency populations, persistent workers, explicit503 accounting and full-corpus range verification with a local HTTP fixture. Those fixtures are not performance evidence. Actual baseline and optimized results must use the real verified-TLS service and external server sampler.

Normalize older baseline raw JSONL with the exact same quantiles/populations before comparing:

```sh
python3 deploy/benchmarks/s3/summarize.py /private/runtime/baseline/latencies.jsonl \
  --output /private/runtime/baseline/latency-populations.json
```

The normalizer streams one grouped cell at a time and retains at most100,000 samples perpopulation. Successful-only p99 is conditional on success; it must always be presented with error counts/status distributions and never replace the all-attempt population.
