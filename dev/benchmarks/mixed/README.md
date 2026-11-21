# Native mixed I/O benchmark

The lab runs one native owner on one raw Pool. The same executable handles
real SigV4 S3, native Block HTTP RPC and Linux NFSv4.0 TCP. A and B use the
same container image and limits. A sets `storage.coordinated_io = false`.
B sets it to `true`. The default ABBA order repeats both variants with a
fresh Pool per trial.

| Workload | Each measured operation | Default concurrency |
| --- | --- | ---: |
| Block | 4 KiB write and explicit FLUSH over persistent loopback TCP | 2 |
| S3 | 1 MiB PUT of deterministic, unique bytes under a unique key | 4 |
| NFS read | 64 KiB verified Linux `O_DIRECT` read | 2 |
| NFS write | 64 KiB Linux `O_DIRECT` write and `fsync` | 2 |

Each trial covers Block alone, S3 alone, NFS reads and writes together, and
all protocols together. In a mixed cell both client processes start from a
shared gate. NFS reads cycle through a preloaded 4 MiB corpus. The Linux
fixture mounts with one TCP connection and uses `soft,timeo=30,retrans=2`
to bound failed calls. The NFS and S3 clients run in the separate Linux load VM. The
Block client runs outside the server container in its own process in the
server VM because the plaintext listener uses loopback. All trials keep that
CPU placement. The test intentionally uses an isolated plaintext S3
endpoint and an ephemeral local OIDC issuer. It measures native Block RPC
through the owner, before the Linux ublk or Kubernetes CSI layers.

## Run

Use a workspace mounted into both Linux Colima guests, a dedicated Docker
context, and a client guest with `nfs-common` and Python 3. The server VM
needs Python 3, `curl`, OpenSSL with Ed25519 support, and cgroup v2. Give the lab separate addresses for TCP
mounting. The guest network must permit the client to reach the S3 and NFS
listeners. Build the image with `deploy/docker/server/Dockerfile`.

```sh
python3 dev/benchmarks/mixed/lab.py \
  --directory .runtime/mixed-io-01 \
  --name gamja-mixed-io-01 \
  --image gamja:io-compare \
  --server-profile gamja --context colima-gamja \
  --client-profile gamja-mixed-load \
  --server-ip 192.168.5.3 --client-ip 192.168.5.38 \
  --order ABBA --seconds 5
```

Use a fresh directory and unique name each run. If another workload already
binds any fixture port in the server VM, use a clean server VM. To change
client pressure, set `--block-workers`, `--s3-workers`, `--nfs-read-workers`
and `--nfs-write-workers`. The native memory and transfer limits and the
container 256 MiB limit stay fixed. These timings use the driver closed-loop,
with payload generation/SigV4 calculations before a timed S3 attempt.
Goodput uses elapsed wall time including client preparation. They show
saturation at this concurrency, and do not constitute an independent
fixed-arrival-rate SLO. A failure or unknown outcome is recorded once.
Client application retries are zero. NFS transport resends and timeouts
are counted separately from Linux mountstats.

Use `--mixed-reads-only` to run Block READ, S3 PUT and NFS together directly
after corpus provisioning. This keeps prior writes from other measured
cells out of each trial's initial Pool state.

To measure Block approval sharing across volumes, use `--mixed-only`,
`--block-volume-per-worker` and `--block-write-and-flush` with two Block
workers and matching GJPIPE02 settings in both images. The fixture attaches
two volumes to one owner. Each worker writes its own volume's 4 MiB window,
and the recovery probe checks a distinct acknowledged marker on each volume.
Use `control.before.coordination.block_pipeline_transitions` and its
after value to count paired approvals. Keep the same two-volume fixture in
both arms and retain the single-volume comparison separately.

Use `--files-journal --mixed-only` for the same three protocols with NFS
writes restricted to pre-existing 64 KiB blocks. The first owner start seeds
one 4 MiB write file per worker and a separate activation file and sentinel.
After drain, the lab provisions the Files journal and approves one offline
overwrite to activate replay for dataset 1. It then starts the owner on the
same Pool, verifies that overwrite, and measures the normal mixed cell.
Every timed NFS write stays in the pre-seeded range and uses `O_DIRECT`
and `fsync`. The normal memory, request and transfer limits apply.

Add `--embedded-block-pool` for the single-daemon placement comparison.
Use the same image in both arms and enable the Block pipeline and journal
directory with `--server-env` in both. A shares one 32 MiB Store. B uses
a 24 MiB Files Store and an 8 MiB Block Store on the same guest filesystem.
The fixture verifies runtime Pool identities, budgets, node credits, cgroup
caps and Linux device queue. It skips local recovery administrator bootstrap
in both arms and still uses the same OIDC fixture and protocol sentinels.

Run `object_owners.py --mixed-only` with matching `--image` and
`--candidate-image` to compare one shared 32 MiB Store with a dedicated
16 MiB S3 Store plus a 16 MiB Block/NFS Store in the same daemon. Both arms
use ordinary COW for S3 and NFS and the same whole-bucket route. B resolves
that route to the embedded owner. The A/B includes the effect of dividing
Store memory and logical image capacity. The images share one Linux
filesystem and its device throughput.

For a same-image comparison with coordination enabled in both arms, pass
`--candidate-image` with the same image as `--image` and
`--candidate-env GAMJA_CONFIG__STORAGE__JOURNALED_FILE_WRITES=false`.
Both arms provision and verify the same Files role. The trial checks that
the publication file changed during the cell exactly when online journal
writes were expected. Run `--server-env GAMJA_IO_JOINT_COW_PROBE=1` separately
for per-cell journal logs. Cross-inode batching can be enabled in both
arms using `--server-env GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true`.

To compare Files checkpoint changes, use matching online images and enable
the same admission settings on both. `--nfs-repeat-percent 100` makes every
timed NFS write reuse the 64 KiB pseudorandom body already published by the
offline activation write. Values between 1 and 99 spread that share evenly
over every 100 attempts per worker and keep the other writes unique. The
default `0` keeps the existing unique corpus. The summary reports the
actual repeated-body attempt and success counts in positive-percentage runs.
They describe the input distribution. The number of repeated frames that
share a checkpoint depends on NFS grouping and scheduling.

Add `--nfs-hot-overwrites` to test the bytes already persisted at the same
inode and offset. Each worker has its own file and seed. Before timing, the
driver reads its first 64 KiB block with `O_DIRECT` after reopen and checks
the seed. With `--nfs-repeat-percent 100`, every write sends those same bytes
to offset zero. The `0` control writes unique bytes at the same offset. At
intermediate percentages, repeated writes target offset zero and unique
writes target offset 64 KiB, preserving the first block's seed. After
SIGKILL, the fixture verifies the exact bytes of each written block and
rejects an uncertain last unique write. The usual protocol sentinels are
also verified.

For actual cross-inode grouping under repeatable arrival timing, add
`--nfs-paired-writes` with two hot writers and set
`GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true` in both arms. One Linux
client sends two independent NFSv4.0 `FILE_SYNC` RPCs over one TCP stream to
the two worker files. The sender runs outside the daemon's cgroup on its
Linux guest, with the Block sender. The ordinary Linux read workers and
the recovery reads stay on the client guest. These write timings span raw
RPC send to each reply. At 100%
each pair repeats both blocks. At 50% each pair carries one identical block
and one unique body. The lab requires at least half of the successful
writes to have committed as cross-inode pairs. Use `--nfs-paired-observation`
to retain a sparse grouping diagnostic with the same recovery checks.
Add `--nfs-paired-remote` to put those writes on the separate Linux client
guest. For a paired observation, use `--nfs-only` in place of `--mixed-only`
to omit timed S3 and Block traffic while keeping both services configured
under the same node credits. Their recovery sentinels still run outside the
timed cell.

For a forced Block rollover comparison, build each image with
`journal-pipeline-experiment`. Use `--files-journal --mixed-only
--block-rollover-prefill` and set both environment values in each pipeline arm.

```text
GAMJA_CONFIG__BLOCK__JOURNAL_DIRECTORY=/var/lib/gamja/data/block-journal
GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL=true
```

For COW versus pipeline, pass the same image and supply both values with
`--candidate-env`. To compare two pipeline revisions, pass the baseline and
candidate images and supply both values with `--server-env`.
Each fresh arm acknowledges the same 16,255 singleton writes and FLUSHes
before measurement. This leaves 128 slots in each `GJPIPE02` arm. The cell
requires one observed reuse per pipeline arm and verifies an untouched
old-cycle block and the normal sentinels after SIGKILL and reopen. Prefill
activity falls outside the timed interval.

The trial writes three durable sentinels through the active protocol
endpoints, kills the owner with SIGKILL, reopens the same Pool, compares the
readback bytes after the fixture's five-second NFS restart grace, and checks
drain exit. This verifies process-crash recovery
and FLUSH/ACK semantics under this fixture. It does not exercise guest power
loss or an SSD controller losing volatile cache.

In Files journal mode, the last sentinel is a 64 KiB overwrite of the
pre-existing NFS file before SIGKILL. Reopen verifies that overwrite and
the Block and S3 sentinels. Determining whether the Files checkpoint
completed before SIGKILL requires separate evidence.

## Interpret and clean up

- `summary.json` records successes, attempts, rejections, unknown outcomes,
  all-attempt and successful p99, throughput, write and FLUSH timings, and
  the scope of Linux NFS retry counters. Raw per-attempt samples are in each
  cell directory.
- Server cgroup memory includes memory charged to the native container.
  Process RSS and cgroup memory are reported separately. The clients and
  OIDC fixture belong to separate processes/cgroups. The pre-load sample
  follows corpus provisioning and covers 1.5 seconds with no client load.
  Cells with a Block driver select device samples using that driver's
  monotonic interval on the server guest. All observer durations use
  guest monotonic time, including file-only cells selected by wall time.
- Control snapshots include commit phases with per-cell delta counts,
  total time and mean. Available coordination counters identify stage
  limits, peaks and combined waits. The raw cumulative control maxima
  describe the lifetime of each native process.
- Each device interval reports completed operation counts, wait and service
  time by I/O type. On supporting servers it also reports the durable
  operations by protocol class without enabling per-request tracing.
  Sum the service time of `flush` and `durable_write` once per device:
  both use its single durable slot. The reported ratio uses the interval
  bracket from both control calls. Operations in flight at either snapshot
  can cross the measurement boundary. The ratio measures software slot
  service time, which includes guest filesystem and scheduling costs.
- NFS cells also record deltas for successful and failed write groups and
  participating RPC counts. Compare multi-inode grouping with
  `--candidate-env GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true` and the
  same image in both arms. A low group count limits causal attribution even
  when a throughput or p99 sample differs.
- Guest IOPS and write bytes come from the existing Linux guest sampler and
  describe its data disk. Cgroup I/O counters remain in the raw samples.
  Guest disk write bytes per successful logical write byte are a sampled
  ratio and include metadata and guest filesystem writeback.
- Container and volume cleanup is restricted to the unique task label.
  Guest mount and secret cleanup is restricted to this run's paths.
  `cleanup.json` records cleanup errors. Remove the private fixture
  directory after archiving selected sanitized summaries or raw samples.
  Colima VM lifecycle and image cleanup are separate from the lab.
- Separate VM files, sparse images or logical Pools on one host SSD cannot
  establish physical device isolation. A device-isolation comparison needs
  independently identified, provisioned physical devices and repeated
  runs with the same caps and workload.

To measure independent commit owners on the same filesystem, run `split.py`
with the same arguments except `--order` and a fresh directory and name. It
runs one mixed cell and records both owners under one container cgroup.
Store memory is split 16 MiB each, and blocking workers are split three for
S3/NFS and one for Block. The file owner needs the third worker for journal
checkpointing. The diagnostic uses the same OIDC credentials and skips
recovery-admin bootstrap because its one-time reservation exceeds 16 MiB.
This comparison changes admission and cache partitioning alongside the
commit domain. Report it separately from the shared-owner ABBA results.

When comparing two software revisions with coordination on in both, pass the
before image via `--image` and the after image via `--candidate-image`.
`--candidate-write-and-flush` submits each Block write and its barrier in a
single owner RPC in B trials. A trials use separate WRITE and FLUSH requests.
Use the same storage configuration and explicit candidate image for this
comparison. The combined RPC reports end-to-end latency for the whole operation.
`--block-write-and-flush` uses the combined request in both variants when
measuring a storage change under the same Block RPC workload.

For a cross-protocol latency diagnostic, add `--stall-trace` to the standard
mixed cell. Each attempt records wall and guest-monotonic start and end times.
The lab brackets each guest's offset with the shortest of seven persistent SSH
round trips before and after the cell. A 20 ms sampler in each guest records
CPU ticks, PSI and data disk counters. A separate host timer records wake gaps.
The summary retains a bounded excerpt if two protocols overlap for at least
50 ms after applying the clock bounds. Run this separately from trace-off
comparisons because the samplers and clocks add work. The offset envelope uses
only the measured endpoints. Guest steal and host timer wake gaps cannot
attribute elapsed time to a specific macOS vCPU thread.

On Darwin, use `--stall-host-vm server=PID --stall-host-vm client=PID` to add
cumulative CPU from the two identified VM processes. Verify each PID against
its active VM backing file before the run. The gap records report the previous
collection time, bracketed wall and suspend clock changes, plus whole-VM CPU
when host samples fall inside the guest gap under the endpoint offset
envelope. Collect platform power transitions separately. For an awake
control, use `caffeinate -i` around the lab command only and record that
condition with the results.

For request attribution, make a separate `--mixed-only --order B` run with
`--server-env GAMJA_IO_REQUEST_TRACE=1`. The `requests.log` timeline starts
inside the server and includes only requests completed in the measured window.
Use `request_stages.py` to summarize residence and wait times. On the disposable
NFS client, `--nfs-wire` needs tcpdump and tshark. It saves reply statuses and
timing without retaining packet data. For a split memory-pressure diagnostic,
add `--server-env GAMJA_NFS_SPLIT_TRACE=1` to the traced split run.
The request trace records the last general Store reservation denied on that
request's traced thread, including the bytes requested and available.

Use `--s3-repeat-puts --mixed-only` to measure repeated 1 MiB S3 payloads
under distinct keys. The lab pre-seeds one pseudorandom body in the same
bucket, drains and reopens the daemon, and verifies the seed before timing.
With `--files-journal`, both seeds share the existing restart boundary.
Timed S3 workers use the seed for every PUT. After SIGKILL, the lab reads
back the last acknowledged fresh key from each worker and checks its full
body, along with the normal Block, S3 and NFS sentinels. The ordinary mixed
cell still uses unique S3 bodies.
For a same-image inline descriptor comparison, supply the same image to
`--image` and `--candidate-image`, then set
`--candidate-env GAMJA_CONFIG__STORAGE__INLINE_S3_REUSE_DESCRIPTORS=true`.

Use `--block-offered-rate 150` to schedule periodic bursts of Block writes
without increasing the number of workers. All Block workers use the same
burst times. A worker skips expired slots instead of queuing or sending a
catch-up burst. The Block role reports planned, sent and missed requests
and maximum launch lag under `block_pacing`. For load-matched comparisons
use sent requests divided by the measured role duration. NFS and S3
remain closed-loop workloads with this flag alone.

To pace all four operations, combine `--block-offered-rate 240`,
`--s3-offered-rate 135`, `--nfs-read-offered-rate 180`, and
`--nfs-write-offered-rate 95`. The driver assigns each operation's ticks
across its existing workers and skips expired ticks. Role JSON reports
planned, attempted and missed ticks, launch offsets and lag, and completions
after the deadline with their maximum overrun under `pacing`. Each paced
operation's rate uses `pacing_window_seconds`, and `seconds` still records
the actual role duration. A launch starts a logical generator attempt before
any payload preparation or signing. It does not fix TCP arrival times or
count RPC retries and auxiliary requests. Attempts already running at the
deadline can finish and their results stay in the output.

Use `--block-reads` to add verified 4 KiB Block READ alone and alongside S3 PUT
and NFS read/write. The fixture restores the Block read corpus before the read
cells because the original write cells update that address range.

For the current throughput baseline, add `--coverage`. In addition to S3 PUT
and NFS READ/WRITE at the original client counts, this runs verified 4 KiB
random Block READ, standalone Block FLUSH, verified 1 MiB S3 GET, and two NFS
clients renaming their own files. It preloads each Block worker's 4 MiB
window and uses seeded random overwrites with an explicit FLUSH in the
standalone and mixed write cells. The default matrix retains its sequential
Block offsets for compatibility with earlier measurements. Metadata-only
operations report success operations per second.
