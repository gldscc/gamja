# Numeric policy: contracts, negotiation and operating defaults

A number is not made portable by calling it a standard. Keep wire/format contracts fixed, honor protocol-negotiated values, and expose workload/resource policy as validated configuration. The defaults below preserve the measured implementation's behavior; changing them creates a new profile that must be recorded and revalidated.

## Fixed or versioned contracts

The native 4,096-byte page, 24-byte physical address, 32-byte hash identifiers and tree-depth/corruption guards belong to the existing format/security contract. They are not environment tuning switches. Changing them requires format/protocol compatibility and recovery review. This does not imply that every operating system has a 4 KiB kernel page.

API interoperability constraints are separate. For example, AWS documents multipart part numbers 1–10,000 and parts of 5 MiB–5 GiB, with a last-part exception. They do not prescribe this engine's worker count or small-object optimization threshold. Product object/quota limits can be stricter and do not imply complete AWS service-limit compatibility. [AWS multipart limits](https://docs.aws.amazon.com/AmazonS3/latest/userguide/qfacts.html).

## Advertised protocol values

NFSv4 exposes `maxread`, `maxwrite` and server `lease_time`; clients must respect the server's capabilities and lease/recovery semantics. Our 65,536-byte I/O and 90-second lease defaults are implementation choices, not fixed values mandated by NFS. Existing native `nfs.max_io_bytes` and `lease_seconds` settings are available through `GAMJA_CONFIG__NFS__...`; changing them must preserve supported record/body limits and the configured handoff policy. [RFC7530 required/maximum attributes](https://www.rfc-editor.org/rfc/rfc7530.html#section-5.8.1.11), [maxread/maxwrite](https://www.rfc-editor.org/rfc/rfc7530.html#section-5.8.2.16).

## Measured operational policy

| Setting | Unchanged default | Environment control | Validation/ground |
| --- | --- | --- | --- |
| Native small-object atomic path | 65,536 bytes | `GAMJA_CONFIG__STORAGE__SMALL_OBJECT_THRESHOLD_BYTES` | 0 disables; at most native `MAX_SMALL_BYTES` (1 MiB). Measured/common 64 KiB boundary, **not an RFC standard**; larger inputs retain the streaming fallback. |
| S3 storage workers | 2 | `GAMJA_CONFIG__S3__STORAGE_WORKERS` | Native 1–`max_blocking_workers`; standalone library 1–64. Resource/concurrency policy, not universal optimum. |
| S3 read workers | 2 | `GAMJA_CONFIG__S3__READ_WORKERS` | Same bounds; distinct pool, configured quiesce waits all its actual permits. |
| Native blocking runtime | 4 | `GAMJA_CONFIG__MAX_BLOCKING_WORKERS` | Existing native 1–16 cap. Coordinate CPU, codec memory, read/write mix and worker counts. |
| Active S3 requests | 4 | `GAMJA_CONFIG__S3__MAX_ACTIVE_REQUESTS` | Existing bounded FIFO admission; do not increase without memory/latency evidence. |
| Native requested memory/cache | 32 MiB / 2 MiB engine defaults | `GAMJA_CONFIG__LIMITS__MEMORY_BYTES` / `CACHE_BYTES` | Requested allocation accounting and cache policy, not process RSS/cgroup ceilings. |

The daemon and offline ordinary raw-object PUT honor the configured small-object threshold; shared filesystem buckets retain their filesystem write path. The generic pool API keeps its existing 65,536-byte default. Worker counts configure semaphore creation **and** shutdown/quiescence; no caller may assume two permits after reconfiguration. Settings are read before serving; applying changed concurrency/thresholds requires the normal drain/restart lifecycle.

Example server fields (forward through the deployment's explicit environment configuration):

```sh
GAMJA_CONFIG__STORAGE__SMALL_OBJECT_THRESHOLD_BYTES=65536
GAMJA_CONFIG__S3__STORAGE_WORKERS=2
GAMJA_CONFIG__S3__READ_WORKERS=2
GAMJA_CONFIG__MAX_BLOCKING_WORKERS=4
```

## Benchmark profile and environment precedence

The S3 client reads `GAMJA_BENCH_S3_*` defaults, then explicit CLI options win. Invalid unused env values do not override an explicit CLI value; unknown names and invalid active values fail without echoing values. Existing sample, object, corpus, concurrency, timeout and buffer safety bounds remain enforced. Effective settings are saved in each new output directory.

| Suffix after `GAMJA_BENCH_S3_` | Default | CLI |
| --- | --- | --- |
| `SIZES` | `4096,65536,1048576` | `--sizes` |
| `CONCURRENCY` | `1,4,16` | `--concurrency` |
| `CORPUS_BYTES` / `CORPUS_OBJECT_BYTES` | 134,217,728 / 1,048,576 | `--corpus-bytes` / `--corpus-object-bytes` |
| `SAMPLES` | 1,000 | `--operations` or `--samples` |
| `MIN_SECONDS` / `MAX_SECONDS` | 8 / 30 | `--min-seconds` / `--max-seconds` |
| `SEED` / `WRITE_GENERATION` | 1 / fresh timestamp | `--seed` / `--write-generation` |
| `HOTSET_OBJECTS` / `TIMEOUT_SECONDS` | 64 / 10 | `--hotset-objects` / `--timeout-seconds` |
| `PHASES` / `PATTERN` | `put,get,range` / `unique` | `--phases` / `--pattern` |
| `PREFIX` / `BUCKET` | `s3-load-v1` / `objects` | `--prefix` / `--bucket` |

The geometric size/concurrency matrix probes small, boundary and larger requests under increasing contention. It is a selected application profile. fio similarly exposes workload size, jobs, queue depth, runtime/ramp and percentile controls; those controls do not establish a universal worker count or eight-/thirty-second test standard. [fio workload/time options](https://fio.readthedocs.io/en/latest/fio_doc.html#time-related-parameters), [fio depth and achieved-depth caveats](https://fio.readthedocs.io/en/latest/fio_doc.html#i-o-depth).

A thousand observations give roughly ten samples in the upper one percent; this is a practical small-sample flag, not a confidence guarantee or sufficient condition for an SLO. The SNIA SSS PTS describes **device-level** test methodology, including workload history/preconditioning and steady-state requirements. Our short VM API profile is not a full compliant SSS PTS run and does not establish physical SSD steady state. [SNIA PTS standards](https://www.snia.org/tech_activities/standards/curr_standards/pts), [PTS methodology](https://www.snia.org/sites/default/files/technical-work/pts/release/SNIA-SSS-PTS-2.0.1.pdf).

## Allocator and VM settings

GNU libc documents a 131,072-byte initial mmap threshold with dynamic adjustment unless explicitly fixed, and a similarly adaptive trim threshold. Its arena limit is configurable. The diagnostic profile compared mmap thresholds128KiB/512KiB/1MiB while holding arena count2, trim128KiB, binary and recovered volume constant. The selected candidate for full read/write and60-second post-idle revalidation is mmap1MiB, arena2 and trim128KiB. A20-second diagnostic idle observation does not replace that full validation or establish a production default. None of these values is an RFC rule or portable allocator API. [GNU libc allocation tunables](https://sourceware.org/glibc/manual/latest/html_node/Memory-Allocation-Tunables.html).

Apply libc settings before process startup, for example through the deployment environment; a late native configuration field cannot retroactively configure earlier allocations:

```sh
# Optional candidate profile, not enabled by this document or the native defaults:
GLIBC_TUNABLES=glibc.malloc.arena_max=2:glibc.malloc.mmap_threshold=1048576:glibc.malloc.trim_threshold=131072
```

The [resource environment example](environment.example) selects a benchmark VM with four CPUs and six GiB memory. Its 100 GiB data disk follows the currently documented upstream Colima disk default; CPU/memory selections remain fixture controls. These are not NFS/S3/RPC standards. Existing VMs require an explicitly coordinated resize; never mutate a benchmark VM during timed cells. [Colima's official default configuration](https://github.com/abiosoft/colima/blob/main/embedded/defaults/colima.yaml).

A coordinator may consume those VM environment values explicitly outside measurement windows, for example:

```sh
# Explicit creation/start/resize action for a dedicated benchmark profile only:
colima start --profile gamja-benchmark \
  --cpu "${GAMJA_BENCH_VM_CPUS:-4}" \
  --memory "${GAMJA_BENCH_VM_MEMORY_GIB:-6}" \
  --disk "${GAMJA_BENCH_VM_DISK_GIB:-100}"
```

The Python clients read only their own benchmark namespace and do not execute this command. Hosting enough retained baseline/post image data, historical writes and scratch in the VM is an operator capacity requirement; logical image size alone does not reserve physical VM filesystem space.

Capacity planning includes retained images and historical writes, not just the current logical corpus. After evidence is archived and observation windows finish, test resources are cleaned by default using the [project-scoped cleanup procedure](README.md#default-end-of-test-cleanup); storage exhaustion rows remain invalid evidence rather than being hidden by cleanup.
