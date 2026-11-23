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
and `--nfs-write-workers`. The container image's Gamja binary SHA-256 is
written to each comparison summary.
Use the hashes to verify that a code comparison exercised both builds.
The native memory and transfer limits and the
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
before measurement. This leaves 128 slots in a grouped pipeline. The cell
requires one observed reuse per pipeline arm and verifies an untouched
old-cycle block and the normal sentinels after SIGKILL and reopen. Prefill
activity falls outside the timed interval.
Add `--block-rollover-live-prefix 1024` to put 1,024 distinct early-cycle
payload pages outside the timed write range. These writes count toward the
same prefill total, and the fixture reads every one after reopen. This
exercises successive reuse grants while older payloads still need relocation.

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
  limits, peaks and combined waits. `coordination.block_sector_checkpoint`
  samples the durable and checkpointed Sector sequences together. Their
  difference is the number of approvals pending at the sample, and progress
  between samples counts retired approvals. A missing sample cannot establish
  a zero backlog. These sequences count journal approvals, which can precede
  client acknowledgement. The raw cumulative control maxima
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
- `host_clock_steps_ns` brackets wall and suspend-clock steps between
  workload start and finish, including in trace-off cells. A positive lower
  suspend bound indicates a host suspend-clock advance during the cell.
  Hosts without both clocks report `null` for that bound.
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

Use `--idle-group-members 2` to join two additional images to the same
Group before starting the three protocols. The fixture checks that the
members share the guest device and records their inode, allocated bytes
and mtime around the timed cells. It rejects changes to the additional
members during the observation window. Use the Volume FLUSH counters to
measure sync calls and the guest device counters to measure completions.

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
`--banked-baseline` uses Banked witnesses for A. Pass the same Packed-default
image in both arms to vary only the Pool layout.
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
its active VM backing file before the run. For Colima on VZ, use the PID
holding the VM's data disk instead of the Lima host-agent PID in `vz.pid`.
For example, use `lsof -t "$HOME/.colima/_lima/_disks/colima-gamja/datadisk"`
and check the executable with `ps` before passing the PID. A fixture with
both roles in one VM uses a single `server=PID` argument. The gap records
report the previous
collection time, bracketed wall and suspend clock changes, plus whole-VM CPU
when host samples fall inside the guest gap under the endpoint offset
envelope. Collect platform power transitions separately. For an awake
control on AC power, use `caffeinate -is` around the lab command and verify
the recorded host suspend-clock bounds. A run using `-i` alone can still
include maintenance sleep.

For guest checkpoint diagnostics, add `--proof-kernel-trace` to a
`--mixed-only --files-journal --stall-trace` run. With the journal phase
probe enabled, the PUT and commit timelines match retained ext4 events by
device, inode and thread for both the queued request and its largest durable
queue holders. JBD2 and device FLUSH times describe interval overlap. Keep this
trace separate from trace-off performance measurements.

For request attribution, make a separate `--mixed-only --order B` run with
`--server-env GAMJA_IO_REQUEST_TRACE=1`. The `requests.log` timeline starts
inside the server and includes only requests completed in the measured window.
Use `request_stages.py` to summarize residence and wait times. On the disposable
NFS client, `--nfs-wire` needs tcpdump and tshark. It saves reply statuses
and the first and last observed TCP bytes of each decoded call and reply
without retaining packet data. A missing completion timestamp means the
capture did not cover the full record. For a split memory-pressure diagnostic,
add `--server-env GAMJA_NFS_SPLIT_TRACE=1` to the traced split run.
The request trace records the last general Store reservation denied on that
request's traced thread, including the bytes requested and available.

Set `GAMJA_IO_REQUEST_TAIL_US=30000` instead of the live trace to keep up to
128 recent completed requests and retained peaks. A request lasting at least
30 ms schedules the window and its trigger ID for background output at most
once per second. While output is blocked, the recorder keeps the active window
and its per-class peaks without queuing more captures. A capture still being
written can be lost when the process is terminated.
Records can be skipped during simultaneous completion. Diagnostic S3 and
Block HTTP responses expose the same numeric trace ID. With
`--stall-trace`, the Block driver saves separate IDs for WRITE and FLUSH
when it sends separate RPCs. NFS carries the RPC XID in its trace record.
For a retained NFS write tail, the analyzer also joins sends made by the
triggering client thread to unique server XIDs using the client kernel trace.
Sends on other threads and ambiguous server matches remain unjoined.
With `--proof-kernel-trace`, `--block-flush-tail-ms 8` can freeze the
rolling scheduler and block trace when a successful Block FLUSH call reaches
8 ms of guest wall time. Enable `GAMJA_IO_JOURNAL_PHASE_PROBE=1` and set its
log threshold no higher than the trigger. The marker records the owner
request ID, I/O timestamps, inode and Linux thread. Queue wait is excluded
from the trigger. On Darwin, pass the Virtualization process that holds the Colima data disk to
`--stall-host-vm`. Identify its PID with `lsof -t` on the profile's `datadisk`.
For a verified server VM the Block FLUSH tail samples host process CPU every
2 ms and keeps at most 256 observations. The report uses only observations
whose entire collection interval fits inside the guest FLUSH for all clock
offsets. Positive CPU time proves some whole-VM execution during that span.
Individual vCPU, backend and host block-device timing require their own data.
Capture and ordinary timing runs use separate fixtures.

For staged S3 PUT, `ingress_wait_us` times the body gate and `bytes_wait_us`
times the subsequent shared byte reservation. `journal_queue_us` is
the separate shared append-slot wait, including a timed-out admission.
The `shard_writer_wait_us` field measures the shard-local writer mutex.
Compare it with `journal_queue_us` to separate shard serialization from
waiting for the shared append budget.
For COW, `commit_queue_us` covers writer admission and `group_mutex_wait_us`
covers the subsequent Group lock. `durable_device_queue_us` and
`durable_device_us` cover FLUSH and synchronous writes at the common device
boundary. These are subsets of `device_queue_us` and `device_us`, respectively.
Device service includes time spent descheduled during the call. Use the guest
scheduler trace and host samples to attribute that time.
Request tracing also keeps the two append-slot holders and the most recent
release per slot. A timeout or wait of at least 2 ms retains the initial and final holders, including
their request IDs and grant times. Its `eligible` field shows whether the
request had a free slot and the next turn when it noticed the deadline.

Use `--standalone s3`, `--standalone nfs`, or `--standalone block` to
measure one protocol with the same server and Pool configuration as the
mixed cell. The other protocol listeners can still handle recovery sentinels
outside the measured window.
An image-only A/B check rejects different tags that resolve to the same
image ID. Use the same image reference in both arms for an intentional A/A
run. Build distinct revisions in separate Cargo target directories and
check their executable hashes before the comparison.

For S3 PUT latency, add `--server-env GAMJA_S3_PUT_TRACE=1` to the request
and stall probes. The traced response carries a numeric request ID. The
driver records it with body-send and response-header times, and the lab
saves the corresponding shard wait, append and durable publication stages
in `s3-put.log`. Match it to `io_request id` and `journal_durable_phase request`.
Compare a Files checkpoint's writer interval with the matched request
before attributing time to shared storage.
With the joint checkpoint and journal phase probes together, the S3 timeline
matches `s3-checkpoints.log` to the actual Control writer leases. It reports
overlap before and after body readiness within the same owner process.

For a mixed Block READ or WRITE cell, add `--block-sched-trace` and
`--server-env GAMJA_IO_JOURNAL_PHASE_PROBE=1` to collect device, ext4 and JBD2
events in the same bounded guest ring. Run
`python3 dev/benchmarks/mixed/put_timeline.py CELL_DIRECTORY` to join S3 PUT
attempts, publication and device grants. The analyzer reports how many of the
slowest attempts still have detailed owner records and clips tracefs evidence
to the retained capture window. Device FLUSH overlap matches the phase's
backing device and JBD2 overlap matches its filesystem device. An ext4 sync
match also requires the inode and Linux worker thread. Captures without the
worker thread omit ext4 attribution.
The same-process software queue is tracked even when its physical backing
is unknown. The reported durable busy time counts overlapping grants once.
Grant service time includes time until the submitting thread observes completion.

The cell's device deltas include waits, wakeups and reparks by protocol class.
A repark records a condition-variable wake followed by another sleep before
the device grants a slot. The counters use the same before and after control
snapshots as the durable-service totals and are available with tracing off.

`GAMJA_IO_JOURNAL_PHASE_PROBE=1` also saves Store writer leases in
`commit-writers.log`. In a traced Block write cell use
`python3 dev/benchmarks/mixed/commit_timeline.py CELL_DIRECTORY` to join each
Block RPC to the earlier leases on its Store. The client operation retains
separate WRITE and FLUSH RPCs, and a combined RPC is joined once. IDs found
under more than one process in the cell are counted as ambiguous and left
unjoined. Adding
`GAMJA_IO_JOINT_COW_PROBE=1` supplies object checkpoint markers for identifying
the Control leases used by those checkpoints. The join uses the Store ID and
lease interval. A marker without a Store ID must match exactly one lease in
its process.
For the slowest Block operations, the same report identifies overlapping
non-Block durable grants from the same process and device queue. The busy
time is the union of those intervals within the Block grant's wait.
With `--nfs-wire`, the same analyzer includes the twelve slowest captured
NFS WRITE RPCs and joins unambiguous XIDs to the owner and its writer leases
and device grants. Ambiguous XIDs and missing retained records remain visible
without a server attribution. RPC RTT and server timings can overlap.
With the guest kernel capture, the writer timeline also reports time before
the matching ext4 sync and overlap with guest FLUSH and JBD2 intervals.
Durable operations are aggregated per request before calculating stage
percentiles.
For a pipeline owner the same report also shows the first job's ready-to-check
time, peer check to claim, and claim to proof submission. Only records
with both timestamps enter a stage's quantiles.
`block_pipeline_transitions` in the control snapshot counts successful paired
approvals. With per-request execution credits a worker claims the ready batch
when it runs. Shared execution credits use the existing bounded peer wait.

The same report joins the wire preparation lines by request ID. Socket time
includes body polling and verification in the HTTP path. Preparation service,
channel waits and hashing can overlap, so their totals cannot be added to get
request latency. The MD5 parallel-byte counter measures how much input actually
ran in a multi-request digest batch.

`--separate-s3-driver` starts S3 and NFS as separate Python processes
inside the same client guest. The common gate, offers, worker counts and
payloads stay the same. Use this when execution of the S3 load generator
can delay the NFS thread's return from an already completed syscall.
The NFS packet trace records logical offsets for matching an unambiguous
XID to the traced client attempt. TCP sequence ranges identify when the
complete reply arrived, even when the capture keeps only packet prefixes.

`--s3-body-pause-ms 120` delays the remainder of every other PUT after the
first 64 KiB per worker. It leaves the server and other protocol clients
running and keeps the normal pacing schedule. For a separate host control
on a disposable Colima fixture, use `--host-server-pause-ms 40` with
`--stall-trace` and the verified server VZ PID in `--stall-host-vm`. The
host controller suspends that VM process once per second during the cell,
resumes it in a cleanup handler, and records actual intervals in
`host-pauses.jsonl`. The mixed data disk and all protocol limits stay fixed.

For Block pipeline write attribution, add
`--server-env GAMJA_IO_JOURNAL_PHASE_PROBE=1` and
`--server-env GAMJA_IO_JOINT_COW_PROBE=1` to the rollover run. Feed
`journal-phases.log` to `journal_phases.py` for completed syscall bytes, device
queue wait and service time per phase. `block_checkpoint` covers writes of the
cursor and index, including fused fallback writes when present. `block_rollover`
covers materialization and the reuse marker. Use `block-checkpoints.log` for
rollover scan and writer timing. A `prepared=1` grant used verified pages
from the maintenance lane, so its body load is outside the request interval.
Files journal payload rows can cover only the
durability call because the body was already submitted. Underlying filesystem
writes and flushes appear in the guest disk counters.

With `--stall-trace` and the Block rollover fixture, add `--proof-kernel-trace`
to collect Linux monotonic tracefs events for the Block journal inode, the
guest data disk and Gamja workers. Align the Linux phase rows using
`guest_start_ns` and `guest_end_ns`, and join request rows by `request`.
Use the guest clock envelopes to compare those intervals with host VM CPU.
Rollover reads with the joint COW probe enabled also report the calling
thread ID and guest thread CPU time. The kernel diagnostic joins those IDs
to scheduling and journal page-cache events in the guest PID namespace.
Run `python3 dev/benchmarks/mixed/rollover_timeline.py CELL_DIRECTORY` to
compare proof and body reads by request. It attributes device completion
time only when the full request range and interval match.
Check the kernel ring's overrun counters before matching events. Guest block
completion time includes virtualization and does not isolate the physical SSD.

Use `--standalone nfs --stall-trace --proof-kernel-trace --nfs-wire` to match
NFS WRITE XIDs to guest durability calls. The trace uses the actual Pool
filesystem and backing disk. `commit_timeline.py` reports time before device
admission, guest call wall time, guest thread CPU, and runnable or sleeping
intervals when the retained trace covers them. It also reports the captured
durability syscalls and the observed ext4, JBD2, and guest FLUSH overlaps.

Files checkpoint device rows also include the enclosing COW commit stage.
The kernel capture includes ext4 sync events for the Pool image and JBD2
commits on its data partition. Use these with guest flush dispatch/completion
and the sync caller's scheduler events to separate queue wait, barriers in
flight and return from the syscall.
For the final fused Files witness, `commit_timeline.py` reports the
barrier already active at submission separately from barriers admitted
during its wait, including those submitted later.
The same analysis groups Files checkpoints by edit count and matches them
to the Store writer lease and the first observed payload barrier. Time
before that barrier includes metadata staging and any I/O in the writer.

Add `--nfs-write-tail-ms 60` to retain kernel events and recent host and
guest samples only after the first NFS WRITE+fsync taking at least 60 ms.
The server and client guests keep bounded overwrite rings for each CPU
until the client posts a trigger. Client NFS status and SUNRPC events
identify any retry by task and XID. With `GAMJA_NFS_SPLIT_TRACE=1`,
`commit_timeline.py` matches delay replies to server refusal markers for the
original XID and follows the client task to its new XID. With
`GAMJA_IO_JOURNAL_PHASE_PROBE=1`, set
`GAMJA_IO_JOURNAL_SLOW_US` to log device operations whose queue and service
time together exceed the chosen threshold. Run release comparisons
separately with these probes disabled.

Use `--s3-repeat-puts` with `--mixed-only` or `--standalone s3` to measure
repeated 1 MiB S3 payloads under distinct keys. The lab pre-seeds one
pseudorandom body in the same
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
For a READ-only comparison use `--standalone block --block-reads` and
`--mixed-reads-only` in separate runs. Both accept `--block-offered-rate`
and report the READ launch and missed-slot counts under `pacing.block_read`.

For a separate scheduler diagnostic use `--mixed-reads-only --stall-trace
--block-sched-trace --server-env GAMJA_IO_REQUEST_TAIL_US=500`. This uses the
dedicated server guest's PID namespace and a bounded tracefs instance. Run
`python3 dev/benchmarks/mixed/block_scheduler.py CELL_DIRECTORY` to join
retained request IDs to the selected worker. Before the request starts, that
worker can still be executing other work. Guest scheduler states also include
time during which the host may have stopped a vCPU. Use the host sampler and
keep this diagnostic outside the untraced comparison.

For the current throughput baseline, add `--coverage`. In addition to S3 PUT
and NFS READ/WRITE at the original client counts, this runs verified 4 KiB
random Block READ, standalone Block FLUSH, verified 1 MiB S3 GET, and two NFS
clients renaming their own files. It preloads each Block worker's 4 MiB
window and uses seeded random overwrites with an explicit FLUSH in the
standalone and mixed write cells. The default matrix retains its sequential
Block offsets for compatibility with earlier measurements. Metadata-only
operations report success operations per second.
