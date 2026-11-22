# Storage load experiments

This directory contains reproducible clients and a separate Linux observer for the embedded native owner. Results are experiments on a controlled VM/container deployment, not device specifications or production latency/RSS guarantees. The coordinator owns Docker lifecycle, image formatting, mounts, observation windows and the final validated report. This index does not duplicate numeric results or private runtime artifact maps.

Numeric choices, standards boundaries and environment overrides are documented in [numeric policy](numeric-policy.md), with a [nonsecret environment example](environment.example).

## Tools and reproduction order

| Tool | Responsibility |
| --- | --- |
| [S3 runner](s3/README.md) | Verified HTTPS/SigV4, deterministic corpus, PUT/GET/RANGE matrix, raw observations and client CPU |
| [Kernel NFS runner](nfs/README.md) | Mounted-export preparation/readback, read/durable-write matrix, mountstats RPCs and integrity checks |
| [Linux observer](common/observe.py) | Explicit main PID/cgroup memory, CPU, process I/O and guest data-disk counters |
| [Window merger](common/merge.py) | Join protocol case timestamps with observer samples |
| [Point lookup experiment](../../crates/volume/examples/point_lookup.rs) | Deterministic in-memory page source, half hit/miss queries and exact lookup latency/page-read counts; no disk/RSS inference |

The point-lookup example runs with `cargo run --release --locked -p volume
--example point_lookup`. It accepts `GAMJA_BENCH_INDEX_KEYS` (default16,384,
at most65,536), `GAMJA_BENCH_INDEX_LOOKUPS` (default10,000,1,000..100,000),
`GAMJA_BENCH_INDEX_KEY_BYTES` (default32,8..8,192) and
`GAMJA_BENCH_INDEX_VALUE_BYTES` (default56,0..65,536). Fixture input is capped
at64MiB and every timed query is preflighted for correctness. These are selected
experimental controls, not protocol constants. Benchmark fixture pages and raw
latency samples intentionally reside in the client's RAM; their memory is not
the production engine's memory. Compare release binaries sequentially with the
same settings, without builds or other protocol loads during timing.

1. Reserve an isolated project and sufficient image/scratch space. Explicitly initialize a new image, configure the real HTTPS/IdP fixture or trusted NFS export, and archive the effective nonsecret settings and image identity. Serving never autoformats storage.
2. Start the observer on the **Linux VM**, using the host PID of the main `gamja` process rather than its container-namespace PID. Confirm cgroup v2 membership and the actual data-device major/minor. Keep output outside the measured data volume.
3. Prepare and verify the intended corpus. S3 matrix preflight must pass for every expected key; NFS preparation must finish full readback validation. Run S3 and NFS sequentially, with no build, compilation, profiling, other protocol load or diagnostic admin login during timed cells.
4. Run the selected client matrix using the protocol README. Preserve raw samples, setup/preflight reports, event windows, metadata/cache mode, error counts and client CPU. Do not replace failed requests with hidden retries.
5. Join each case to observer samples and classify eligibility. Preserve the merged JSON with the report. Record idle memory separately after load and an explicitly quiet interval. Follow the protocol instructions for graceful drain/stop and integrity verification.

Observer/merge examples (substitute the actual PID, paths and cgroup device):

```sh
python3 dev/benchmarks/common/observe.py --pid HOST_PID \
  --data-path /path/to/pool-data-on-guest \
  --interval .1 --duration 3600 > /tmp/gamja-server-samples.jsonl
python3 dev/benchmarks/common/merge.py --results /tmp/protocol-result.json \
  --samples /tmp/gamja-server-samples.jsonl --device MAJOR:MINOR \
  --output /tmp/protocol-merged.json
```

Client and observer realtime clocks must be aligned and their offset recorded; monotonic clocks are local to each process. The merger brackets case boundaries with approximately 100 ms samples, so counter windows include a small boundary margin. NFS close/verification and corpus setup are separate windows, not silently charged to the main API interval. If samples do not bracket a case, the output marks the server window as incomplete and reports the uncovered time at each end.

The CSV exporter for the fixed [November 14 profiles](../verification/2026-11-14-load-raw-manifest.json) is available at Git revision `3af9db92bd767e22afbe57af1f2700e1427353b7` under `dev/benchmarks/common/export_csv.py`.

## What each metric means

- **API IOPS** counts client attempts and successful calls separately. Report both rates and all HTTP/errno/error classes. One API operation can issue many storage transactions or NFS RPCs; API calls are not block-device I/O operations.
- **NFS RPC counters** come from client mountstats. A one-MiB call can split into multiple 64 KiB READ/WRITE RPCs, and buffered calls can coalesce. READ/WRITE/COMMIT, retransmissions and cumulative queue/RTT/execute counters are separate from API latency.
- **Cgroup block I/O** comes from the selected `io.stat` device. **Guest data-disk I/O and flush counters** cover the block device backing `--data-path`, including the filesystem journal and other activity on that device. The observer records its device identity. Process `read_bytes`/`write_bytes` and syscall counters have a separate scope. Physical host NVMe IOPS and NAND write amplification require host-device measurements.
- A standalone `gamja native block serve` owner with `GAMJA_IO_BLOCK_COMMIT_SUMMARY=1` prints its cumulative Store commit and I/O counters once after the listener stops and before Pool drain. Use a fresh owner per trial. These counters include all work since startup and exclude any drain work. Treat them separately from guest device deltas and timed request counts.
- The [raw CSI workload](block-csi/raw_io.py) reports `missed_busy` when the same worker's preceding WRITE+fsync covered the arrival cutoff, `missed_dispatch` for other skipped arrivals, and `missed_deadline` for slots discarded on exit at the end of the window. These sum to `missed`; none is a server rejection. `late_starts` counts requests issued past the arrival cutoff. In a separate diagnostic run, `--tail-ms` emits at most one event with up to 16 preceding syscall timelines from the triggering worker. Use the offset and guest monotonic timestamps for trace correlation; the dispatch counter alone cannot identify host scheduler delays.
- **Main RSS** is the explicit process's resident bytes. Keep anonymous/file-backed components and high-water marks distinct. **Cgroup memory** additionally charges other container processes, kernel/socket memory and file cache. A near-limit cache charge is not the same as a main-process heap leak; no OOM event alone does not prove a memory bound.
- The native default **32 MiB requested-memory budget** and configured **2 MiB cache** are software accounting/admission settings, not a process RSS or cgroup ceiling. Preserve bytes in artifacts and label decimal MB versus binary MiB in displays.

The controlled baseline/post deployment uses the same four-CPU/six-GB VM envelope and a 256 MiB main-container limit. Record limits for proxy/fixture/client processes separately. S3's host HTTPS/proxy path and NFS's Linux kernel client are different measurement paths; do not infer backend capacity from a host/SSH-forwarded endpoint or directly rank the protocols without accounting for those paths. Client CPU/generation work can limit throughput.

## Populations, working sets and duration

The clients are **closed-loop**. Each worker waits for completion before submitting more work; they do not establish an open-loop offered-arrival overload SLO and can exhibit coordinated omission. Payload generation/signing and read verification occur outside the API latency interval, but their CPU and elapsed time remain in wall throughput/client CPU.

The normal target is both at least eight seconds and 1,000 observations, with a 30-second submission ceiling. In-flight tails, hard attempt caps, timeouts and aborted/censored NFS cases remain explicit. Flag fewer than 1,000 observations in each reported population, including successful-only samples: a large population of fast rejects cannot qualify successful-operation p99. Quantiles use exact nearest rank. Present all-attempt and conditional successful-only distributions together with successes/errors; neither replaces the other.

S3 GET uses a bounded per-size hotset. S3 RANGE samples uniformly from the full background corpus of one-MiB objects and verifies the requested random range; background capacity is not the hot GET working set. Preflight HEADs warm corpus metadata outside timing and this preconditioning is recorded. NFS uses its verified file/slot corpus and reports actual client cache/direct-I/O mode and transport count. Client O_DIRECT does not bypass the server's buffered image/page cache; cache hints are not proof of cold storage.

Streams use recorded seeds and generations and regenerate data for unique writes. Before/after replay profiles retain matched input identities; on a retained image, repeating a write generation can deduplicate old inputs and must be deliberate. Closed-loop operation counts and total input bytes naturally differ when throughput changes, even with matched generators and time bounds. Record attempts, successful logical bytes and the live-key/corpus model. Physical unique-chunk bytes remain **unknown** unless separately measured by the server; client pseudorandom input and requested corpus size are not a substitute.

## Eligibility and comparison limits

An incomplete one-GiB S3 preload produced missing-object RANGE observations. Those rows are **invalid and excluded**, not evidence of large-corpus read performance. The full bounded size/hash-metadata preflight was added to prevent recurrence; retain failed setup/raw evidence and the exclusion reason. Only a completed, verified corpus qualifies subsequent cells.

Baseline image capacity was 16 GiB; the later post-change image has 32 GiB headroom. Unique writes, COW metadata and retained historical bodies can consume much more disk than the live corpus. Late baseline capacity pressure is a confound, not a throughput improvement attributable to code. The primary matched 128 MiB comparison is restricted to eligible windows before pressure. Capacity-pressure 512 MiB NFS write cells are invalid performance comparisons and must not enter primary speedup/p99 claims. Any retained scaled/read-only or diagnostic rows need explicit corpus, integrity, mount/cache, free-space and observer eligibility; do not silently promote them into the primary profile.

The post-change runtime is a **bundle**: request/response deadline correction, TCP_NODELAY, bounded FIFO admission, native atomic publication/branch fixes and an allocator configuration change. Record the exact libc environment/profile alongside the binary/source/image identity. The later full-post candidate uses arena count2, mmap threshold1,048,576 and trim threshold131,072; see [numeric policy](numeric-policy.md) for provenance and the distinction from defaults. This combined experiment does not isolate each change's causal contribution; an allocator setting change must not be described as an index-structure memory proof. Dedicated one-factor A/B runs would be needed for attribution.

Assess the idle-30-MB goal with an explicitly defined unit and quiet-window main RSS after at least 60 seconds, retaining cold/load/post-idle and cgroup-cache context. Admin password login allocates Argon workspace and perturbs that window; if needed for diagnostics, log in outside timing and wait again. Background maintenance remains part of the recorded deployment. A passing empty/small-corpus idle observation is not a hard RSS ceiling, large-capacity proof, 100-million-chunk qualification or loaded p99 guarantee.

Keep credentials, JWTs, cookies, passwords and private fixture keys out of reports. Archive sanitized settings, raw measurements, merged results and exclusion/validation records alongside the final report.

## Default end-of-test cleanup

After each completed or aborted experiment, retain sanitized evidence and remove its test resources by default. Cleanup is a separate phase after all timed/idle observation windows; it is not part of API latency or a reason to discard failed rows.

1. Archive validated/raw latency records, observer samples, effective **nonsecret** settings, image/source identity, integrity results and exclusion reasons outside the private runtime directory. Preserve failure/capacity evidence too. Do not archive passwords, JWTs, STS credentials, cookies, private keys, unreviewed logs or whole private runtime directories.
2. Stop load clients and finish/record their outstanding work. On the Linux VM, normally unmount the exact test NFS mount after descriptors/dirty writes are settled (`umount /mnt/gamja-load-nfs`). A busy or failed unmount must be resolved; lazy/forced unmount is not the normal cleanup path.
3. Drain the embedded owner, stop the selected Compose services, then run **project-specific** Compose `down --remove-orphans` with the same context, project, files and environment used for startup. Omit `--volumes` here so guarded volume removal remains reviewable. If the owner was already fenced/crashed or drain failed, retain that failure and stop it; cleanup does not turn it into a successful durability test.
4. Preview the stopped project's labeled containers/volumes/networks with the guarded helper, then apply that exact selection:

```sh
python3 dev/benchmarks/common/cleanup.py \
  --context colima-gamja --project gamja-load-example
python3 dev/benchmarks/common/cleanup.py \
  --context colima-gamja --project gamja-load-example --apply
```

Substitute the actual test project; the helper accepts explicit `gamja-load-*`, `gamja-runtime-*` and `gamja-nfs-runtime-*` names only. It checks Compose ownership labels, refuses running/paused containers, outside-project volume references and attached network endpoints. It does not stop active work, unmount NFS or decide which report rows are valid. Review the preview before removal.

5. Delete only that run's private secret/signing files, temporary corpus/spools, command fixtures and copied runtime helpers after mounts/containers are gone. Keep the metrics archive. Images/build caches and VM profiles can be shared: remove an explicitly identified test-only artifact only after checking references; never use global `docker system/volume prune`, delete unrelated projects/profiles or change Docker's active context as a cleanup shortcut.

The same order applies to future runs; deliberate temporary retention for an in-progress comparison must have an owner and an end-of-test cleanup step. Logical image capacities do not account for retained baseline/post volumes, historical writes or VM filesystem headroom.

When running a Colima comparison on macOS, hold an idle-sleep assertion for the experiment process (for example `caffeinate -i python3 ...`) and record independent host/guest heartbeats. Keep all gaps and affected requests in the raw results; do not attribute a shared multi-second host/VM gap to the storage engine without further evidence. This is an experiment guard, not a service limit or an open-loop latency guarantee.

The process observer also records cumulative PSI `some`/`full` microseconds for the
application cgroup and guest, plus selected TCP/TcpExt counters with network
namespace identity. TCP counters cover the entire namespace. Check availability,
namespace identity and counter monotonicity before computing deltas; a missing
field is unavailable, rather than zero. RPC retransmission counters do not cover
TCP retransmissions. These observations leave the configured sample interval and
service limits unchanged.

For a separate same-filesystem I/O probe, use a private file outside the application
cgroup and a recorded low rate (the NFS-tail experiment uses one 4KiB overwrite and
fsync per second). Record syscall and scheduling times with independent heartbeats.
The probe shares the backing filesystem/device and adds observation load. A shared
spike supports shared-path contention; a 1Hz probe can miss short stalls. Retain
every API attempt in the primary p99 and label conditional cohorts as diagnostics.

### CSI Block COW writes

Use [the raw CSI driver](block-csi/raw_io.py) in a benchmark Pod with a 64 MiB
raw PVC at `/dev/gamja-data`. The `seed` case initializes two disjoint ranges.
The `repeat` case writes the seeded bytes and `change` writes distinct
per-cell colors. Compare both modes at the same offered rate and worker count,
starting with identical disposable Pool images for each cell. The driver
reports successful p99, missed pacing slots and errors separately.
