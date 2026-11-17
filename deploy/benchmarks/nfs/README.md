# Linux kernel NFS load runner

This runner operates on an **already mounted isolated test export**. It never
formats storage, mounts/unmounts, starts/stops containers, changes Docker contexts,
or installs packages. Run on the dedicated Linux VM as the intended nonroot UID.
Use a fresh case name for preparation. Reports belong on VM `/var/tmp`, outside the
NFS mount and outside the server's observed data device.

```sh
# Only after the benchmark coordinator schedules NFS (not while S3 is running):
PYTHONDONTWRITEBYTECODE=1 python3 /path/to/deploy/benchmarks/nfs/run.py prepare \
  --mount /mnt/gamja-load-nfs --case baseline128 --bytes 134217728 \
  --seed 20261114 --report-dir /var/tmp/gamja-bench-nfs-prepare128

PYTHONDONTWRITEBYTECODE=1 python3 /path/to/deploy/benchmarks/nfs/run.py run \
  --mount /mnt/gamja-load-nfs --case baseline128 \
  --report-dir /var/tmp/gamja-bench-nfs-baseline128 --expect-nconnect 1 \
  --sizes 4096,65536,1048576 --concurrency 1,4,16 \
  --operations read,write_durable --samples 1000 --min-seconds 8 --seconds 30 \
  --io-mode auto > /var/tmp/gamja-bench-nfs-baseline128-events.jsonl
```

The primary matrix has 18 cells: read and durable random range writes, three I/O
sizes, three concurrency levels. New submissions stop once at least 1000 samples
and eight seconds are reached, or at 30 seconds. Thus the main matrix takes at
least 2.4 minutes and at most about nine minutes plus verification/close time.
A slow in-flight syscall on a hard mount can outlast that submission deadline.
A separate watchdog allows 15 seconds of in-flight tail by default, then flushes
completed raw records, writes an `*-aborted.json` with pending/censored counts,
emits `case_aborted` and exits124. That cell is invalid, not a performance row.
Tune `--inflight-timeout-seconds` deliberately; an external process timeout is
still appropriate for setup/preparation or kernel tasks that cannot terminate. `small_n` always flags fewer
than 1000 observed attempts, including deliberately short quick runs. There is
also a finite attempt/error limit; reaching it is reported rather than hidden.

For scale checks, prepare new 1 GiB / 2 GiB cases with 1073741824 / 2147483648
bytes. For a selected 64 KiB check use `--sizes 65536 --concurrency 1,4,16`.
The coordinator must reserve actual image/free space and observer windows;
append-only COW/history traffic can exceed logical corpus plus write bytes.

Logical image capacity is not physical VM headroom. A 32 GiB sparse image plus
preserved baseline images/build layers can exhaust a 40 GiB Docker filesystem.
An underlying ENOSPC can fence the owner and surface as NFS EIO; an engine
emergency-reserve shortage can surface as retryable NFS backpressure. Neither is
a valid steady-state performance row. Stop, preserve completed evidence, unmount
normally where possible, and let the coordinator recover capacity/reopen before
retesting. Do not grow or reset a case midway to present it as one comparable run.

## Environment defaults and precedence

Every workload field can use a `GAMJA_BENCH_NFS_*` environment default; explicit
CLI values win, including over an invalid corresponding env value. Invalid or
unknown env options are rejected without printing their contents. These are
benchmark workload policies, not protocol-standard or universally optimal
concurrency recommendations.

| Environment suffix | CLI | Default |
| --- | --- | --- |
| MOUNT / CASE / REPORT_DIR | --mount / --case / --report-dir | Required |
| CORPUS_BYTES | --bytes | Required for prepare; validates prepared size on run if supplied |
| SIZES | --sizes | 4096,65536,1048576 |
| CONCURRENCY | --concurrency | 1,4,16 |
| OPERATIONS | --operations | read,write_durable |
| SAMPLES | --samples | 1000 |
| MIN_SECONDS / MAX_SECONDS | --min-seconds / --seconds (--max-seconds alias) | 8 / 30 |
| IO_MODE | --io-mode | auto |
| SEED | --seed | 20261114 |
| NCONNECT | --expect-nconnect | Check only when supplied; never changes mount |
| PORT | --port | 12049 |
| MAX_ATTEMPTS / MAX_ERRORS | --max-attempts / --max-errors | 250000 / 1000 |
| INFLIGHT_TIMEOUT_SECONDS | --inflight-timeout-seconds | 15 |

Sizes/concurrency accept comma lists or JSON integer arrays. For example, export
`GAMJA_BENCH_NFS_SIZES=65536` and `GAMJA_BENCH_NFS_CONCURRENCY='[1,16]'` inside
the VM command environment, then override one invocation with `--concurrency 1`.
Host shell variables are not automatically forwarded through SSH.

Use `/var/tmp/gamja-bench-*` on the VM root disk for report persistence across VM
restarts; `/tmp` can be cleared at boot. Archive to the host immediately after a
cell/phase when possible, before any VM lifecycle action. Raw samples that were
not preserved cannot be reconstructed from percentile summaries and must never
be fabricated. Parent-coordinated lifecycle changes must wait for archive ACK.

## Data and integrity

Preparation writes **every byte**, fsyncs, drops client-cache hints, streams a full
readback and verifies SHA256. No truncate-based sparse corpus or zero fill is
used. Pages have a 24-byte magic/offset/generation header and 4072 deterministic
SHAKE256 pseudorandom bytes (99.4% payload entropy). Unit tests check compression
ratio above 99% for a one-MiB sample. A changed generation regenerates the whole
random body, avoiding identical-content/dedup-only write measurements.

The manifest seeds and monotonically reserved generation epochs let read
validation recognize data from prior cells/runs without a whole-file RAM model.
Each worker has a deterministic offset stream over a disjoint slot shard. Its
seed depends on the operation/size/concurrency profile, not matrix enumeration,
so selected before/after cells use the same streams at the same corpus size. Raw
records retain offsets and worker sequence for replay. Within a cell, at most
`max_attempts` last-write regions are retained for verification. After writeback
and worker close, every last completed write region is read and checked against
its exact generation. Reads check all returned page contents outside their API
latency interval. This verification/generation CPU is included in overall client
CPU and observed throughput and can limit a fast server; it is not server CPU.

## API, durability, cache, RPC accounting

| Workload | Timed latency | Durability/accounting |
| --- | --- | --- |
| `read` | aligned preadv return | Full byte verification outside API timer |
| `write_return` | pwritev return | May only be in client cache; never labeled durable |
| `write_durable` | pwritev through fsync | Main write metric; fsync after each successful full write |
| `fsync` | fsync only | Buffered prerequisite pwrite outside its latency timer; included in wall-time IOPS/RPCs |

Write-return is diagnostic: case end/RPC counters are captured **before closing
fds**, because NFS close itself may flush dirty writes. `close_seconds` and
`close_rpc_delta` report that phase separately, followed by explicit flush and
verification metrics. Per-attempt raw rows also retain pwrite-return and fsync
latencies for durable writes. Do not interpret an O_DIRECT fsync with no pending
writeback as a device flush benchmark; the gateway reports FILE_SYNC writes.

`--io-mode auto` probes page-aligned anonymous-mmap buffers with O_DIRECT
preadv+pwritev+fsync. If the filesystem reports unsupported/EINVAL, it falls back
to buffered I/O with POSIX_FADV_DONTNEED hints and records the reason. Direct mode
bypasses the **NFS client** data page cache, not the server's buffered backing-file
cache. DONTNEED is a hint, not a guarantee of a cold client cache. `fsync` workload
always uses buffered descriptors to measure dirty-data synchronization.

API IOPS count attempts and successful API operations separately. One one-MiB API
read/write may become 16 READ/WRITE RPCs at 64 KiB rsize/wsize; buffered operations
may coalesce. `/proc/self/mountstats` snapshots/deltas distinguish READ, WRITE,
COMMIT, OPEN, CLOSE, GETATTR and RENEW counts, retransmissions, bytes and cumulative
queue/RTT/execute time. These are client RPC counters, not physical block IOPS.
The common observer separately measures main-PID/cgroup memory, CPU and block I/O.

Baseline nconnect is one. Only compare nconnect four in a separately coordinated
remount, with no other mount sharing the same endpoint. Linux may retain the
first mount's transport policy; `--expect-nconnect` checks the actual mount option
and saved mountstats transport lines make the comparison auditable. It does not
change nconnect or remount anything itself.

## Output and observation windows

Stdout is JSONL events: prepare/run/case begin/end and verification begin/end.
Each has realtime and monotonic nanoseconds. The observer should slice primary
load by `case_begin` → `case_end`; generation/read verification and client logging
are part of the worker wall time, while fd close and post-write verification are
separate later phases. Server/client clocks and observer alignment still need to
be recorded by the coordinator.

Each cell produces raw sample JSONL and an incrementally written `summary.json`:

- requested/actual bytes, offset, worker, deterministic sequence, generation,
  latency, pwrite-return/fsync timing, client generation/verification timing,
  error class/errno for each attempt;
- all-attempt and success-only nearest-rank p50/p95/p99/max, errors and types;
- attempt/success IOPS, successful byte rate, process CPU seconds/percent;
- actual mount/cache mode, raw RPC snapshots and load/close/verification deltas;
- sample/time/attempt-cap flags and post-write integrity/durability failures.

Failed attempts remain in the raw population and all-attempt statistics. Any API
or post-write integrity failure produces a nonzero process exit, after preserving
completed cell summaries. Corrupt/setup failures are not valid performance rows.
No server memory or p99 guarantee is inferred from the client output.

## Read-only hot-path audit before baseline

The current gateway holds both the replay-cache mutex and protocol-state mutex
across `compound::run` and synchronous backend read/write/fsync. Thus unrelated
connections are serialized, not just duplicate RPC identities. The replay cache
also retains READ response bodies up to its configured byte cap. This can explain
concurrency plateaus and idle retained memory, but requires baseline evidence.

Potential optimization must preserve duplicate mutations, stateid/UID checks,
backend inode lifetime, share reservations, freeze/drain boundaries and handoff
replays. For example, a deferred read needs a temporary backend open reference
before releasing state protection, and that reference must be gone before handoff
is acknowledged. Increasing nconnect alone cannot remove a global protocol lock.
No server source change is part of this runner or its unit tests.

Run pure helper/scheduling tests without a server:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 deploy/benchmarks/nfs/test_runner.py
```

Those tests mock syscalls; only scheduled Linux kernel runs are benchmark evidence.

For fixed-work A/B, use `--work-assignment strided --samples 1000 --max-attempts 1000 --min-seconds 0` (or `GAMJA_BENCH_NFS_WORK_ASSIGNMENT=strided`). Each worker owns a fixed sample sequence and offset shard, so generation IDs and payloads do not depend on which build finishes a request first. The default shared assignment remains available for time-based runs. Global limits, errors and deadlines still apply; strided runs do not retry requests.
