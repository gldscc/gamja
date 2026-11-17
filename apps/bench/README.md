# Storage API benchmark

```sh
cargo run --release -p bench -- /tmp/gamja-bench-new \
  --iterations 100 --bytes 1048576 --groups 10 --range-bytes 4096 --seed 1
```

The directory must not exist, and its parent must exist. Existing directories are refused even when empty. No files are removed automatically, including after an error. A run creates its own `store/` layout plus `settings.json`, `result.json`, raw `latencies.jsonl` and the build's `dependencies.lock`. Use `--json` for machine-readable stdout. Errors or deferred finalizations produce a nonzero exit status, with a report when the measured workload completes. Fatal initialization/reopen failures leave partial artifacts for inspection.

The default is the file/redb reference backend. Use explicit native mode for the same workload on a new regular sparse image with `pool::Pool` and the raw COW storage format:

```sh
cargo run --release -p bench -- /tmp/gamja-bench-native-new \
  --native --capacity-bytes 1073741824 \
  --iterations 100 --bytes 1048576 --groups 10 --range-bytes 4096 --seed 1 --json
```

Native mode never opens a caller-supplied device or existing image. It creates only `store/pool.img` inside the newly created output directory, closes/reopens `Pool` for each measured open phase, and verifies data after populated reopen. Durable metadata and blob data share that raw image; no redb file is created. The report identifies the source as `native-pool-image`, while reference results remain `file-redb-reference-v1`. Both are regular-filesystem experiments, with OS caching; native-image results do not establish real Raw Block PVC, O_DIRECT, CSI or device-level latency behavior.

## Workload and bounds

Each serial iteration durably uploads a new object, then alternates a whole-object read and a deterministic range read. All read bytes are verified. There is no concurrency, warmup or open-loop arrival schedule. The namespace grows throughout the run. Timing includes BLAKE3-XOF input generation, byte verification and the actual service API work. JSONL instrumentation is buffered and RSS sampling runs concurrently; they still add overhead and can affect the storage device.

`--groups` chooses how many deterministic input streams are reused. A group always produces the same bytes for a given seed, so fewer groups deliberately generate whole-object duplicates under different keys. This is a controlled corpus, not a prediction of production deduplication. BLAKE3-XOF gives pseudorandom stream contents; it is not a measured compression baseline for user data. Neither input nor verification output is buffered as a whole object. A range verifier seeks its expected XOF stream directly to the requested offset.

Bounds: 1–100,000 iterations, 1 byte–1 GiB/object, at most 1 TiB logical writes, 1–iterations groups, range 1–object bytes, metadata cache 64 KiB–256 MiB. Native image capacity defaults to 1 GiB and must be page-aligned (4 KiB), 256 MiB–1 TiB. `--capacity-bytes` without `--native` is rejected. Capacity does not reserve RAM and may be insufficient for a chosen corpus plus COW metadata; disk-full failures are measured, not hidden. `--cache-bytes` controls redb metadata cache in reference mode and the raw page cache in native mode; the historical JSON field remains `metadata_cache_bytes`. Native mode uses the existing 32 MiB requested-memory Store budget and refuses a cache cap above it. The full effective native limits are included in the report.

Defaults are 100 iterations, 1 MiB objects, all unique groups, ranges up to 4 KiB, seed 1 and a 4 MiB metadata cache cap. Sixteen operation errors stop the workload; all attempts and failures are recorded. The configured cache cap is an experimental parameter and does not enforce process RSS.

## Interpreting results

- Write latency ends after Blob's durable prepare, Metadata Immediate commit and the attempted Blob notification. A durable commit with failed notification is marked `committed_deferred` and reported separately; it is not counted as an uncommitted write.
- p50/p95/p99/p99.9 use exact nearest rank `ceil(p*n)` on **all attempted operations**, including failures. Samples are bounded to two operations per iteration, at most 1.6 MB of u64 capacity. The raw nanosecond observations remain available, including status/error text, so users can recompute successful-only or error distributions. Low sample counts cannot qualify a tail-latency SLO.
- API IOPS count successful API calls, not physical NVMe I/O. Logical throughput combines successfully written/read bytes and includes workload-loop overhead. Reopen verification is a separate phase and is excluded from workload throughput and the three latency summaries.
- Native write durability includes the actual COW root/witness flush barriers invoked by Blob/metadata operations; no relaxed sync shortcut is used. This workload does not invoke GC or collection.
- Initialization includes creating/closing empty stores. Fresh-handle open and populated reopen measure new DB/Blob handles within the same process. OS/device caches are **not evicted**; these are not cold-disk measurements.
- Linux reads `/proc/self/status` VmRSS and VmHWM (kernel kB ×1024). macOS samples `ps -o rss= -p PID` (KiB ×1024), which omits compressed pages, and reports OS peak as null. Sampling every 100 ms can miss spikes. Point RSS and sampled peak are different from an OS high-water mark. The memory result includes this benchmark's capped samples, verifier and sampler.
- Disk apparent bytes include storage files only, excluding benchmark artifacts. For native mode this includes the image's complete logical capacity, not only live records; sparse allocated bytes are reported separately. On Unix, allocated bytes sum `st_blocks ×512` for files and directories. This is not unique physical NAND consumption or device write amplification.
- Blob stats report each backend's actual counters: reference Pack/index/Manifest sizes, or native stage/manifest-block counters. Native `after_workload` and `after_reopen` additionally report stable group/generation, device geometry/tails, buffered-I/O/image flags and raw requested-memory current/peak/cache counters with their effective limits. These counters are separate from process RSS. Requested-memory peaks belong to each opened Store; reopen starts a new counter population. Inspection is outside workload timing, but can warm caches before reopen. The JSON schema version is 2.

The JSON records settings, compiler version, package version, build debug-assertion state, OS/architecture and a digest of the embedded dependency lockfile. Set `GAMJA_SOURCE_REVISION` at build time to record a reviewed source revision; otherwise it is explicitly `unrecorded`. Archive that revision/source and binary with results. For a comparison, additionally record hardware, filesystem, mount options, device fullness and system load externally.

This benchmark does not establish a 30 MB idle bound, 100-million-key behavior, sustainable overload p99, kernel NFS/S3 network performance or power-loss safety. Those need their dedicated experiments.
