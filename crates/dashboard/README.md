# Dashboard

Embedded EN/KO UI built with React, TypeScript, Vite, Tailwind CSS, and Radix UI primitives. Prebuilt bundle HTML/JS/CSS (`ui/dist/`) and SVGs are compiled directly into the Rust binary via `include_bytes!`. No Node.js runtime is required in production.

```text
src/
  assets/       Exact asset-path and MIME allowlist (`ui/dist/`, `ui/brand/`, `ui/not-found.html`)
  model/        Bounded telemetry DTOs
  provider/     Native Store counters, geometry and listener probes
  history/      Fixed rings for 15m, 1h and 6h
  management/   Typed operations and bounded result history
  sampler/      Cached snapshots and actual-worker drain
ui/
  brand/        Potato SVG mark and outlined wordmarks
  dist/         Deterministic Vite production bundle (`index.html`, `assets/console.js`, `assets/console.css`)
  not-found.html Branded 404 document referencing `/console/assets/console.css`
web/
  src/
    components/ Layout shell (`ConsoleShell`, `QuickOpenDialog`), `PilotWidget`, `DetailSheet`, `PaginationBar`, `TelemetryCharts`, Radix UI primitives
    views/      Admin (`Overview`, `Topology`, `Data`, `Automation`, `Security`) and User (`Buckets`, `Tables & Vector`, `Files`, `Registry`, `Block Volumes`, `Webhooks & CDC`, `Credentials`)
    lib/        Typed console API client, i18n (`en`/`ko`), formatters, SHA-256 resumable upload chunker
    __tests__/  Vitest unit & component tests + strict CSP/style/i18n gates
examples/       Isolated temporary-image console
```

## Native daemon

The console is attached to the existing auth listener at `/console/`. It reuses external OIDC, the single local administrator, existing sessions, Origin validation and CSRF checks. Set `GAMJA_CONFIG__CONSOLE__ENABLED=false` to disable attachment and sampling.

```toml
[console]
enabled = true
interval_seconds = 5
history_samples = 120
join_candidates = ["/dev/gamja-extra"]
maintenance_timeout_seconds = 86400
copy_bytes_per_second = 67108864
```

Candidates are explicit operator-approved local paths, at most 32. Relative paths resolve beside the TOML file. `GAMJA_CONFIG__CONSOLE__JOIN_CANDIDATES` accepts a JSON array. The console never accepts a client-supplied filesystem path.

| Method | Route | Access |
| --- | --- | --- |
| GET / HEAD | `/console/` | Static login/shell |
| GET / HEAD | `/console/assets/*` | Exact static allowlist |
| GET | `/console/api/user/catalog` | User session; permitted bucket names or bounded listing |
| POST | `/console/api/user/catalog` | User session + Origin + CSRF; scoped listing/cursor |
| GET | `/console/api/snapshot` | Admin entry + RBAC status permission; filtered devices/jobs |
| POST | `/console/api/operations` | Console administrator + exact Origin + CSRF |

A mutation request has this shape:

```json
{"confirmation":"full-volume-group-id","command":{"operation":"grow","device":0,"capacity":null}}
```

Supported commands: `analyze`, `grow`, `join`, `drain`, `handoff`, `restart`, `replace`, `remove`. Only configured capabilities are displayed. `join` identifies an approved candidate by list index. A non-null capacity selects image geometry while `null` selects raw-device geometry. Image capacity is in bytes on the API and MiB in the UI. An existing target must pass a full blank check under exclusive ownership before initialization.

Expansion shares bounded writer admission, publishes membership/geometry through the existing witnessed root, and never relocates existing payload. Pinned readers keep their original bounds. Restart selects only approved candidates named by the authoritative membership; ordinary open still validates the exact device set, witnesses, activation and allocation banks. Do not remove a joined candidate from configuration unless its path is included in `devices`.

Drain and handoff **stop the owner** and disconnect the UI. Restart, replacement and removal drain, perform the bounded maintenance, release all ownership and automatically start a fresh owner. Physical replacement verifies a streamed sparse copy and fences the source; member removal evacuates indexed payload and metadata. Device0 requires replacement. [Lifecycle and recovery](LIFECYCLE.md) describes the transition format, authoritative raw intent, retries, limits and compatibility boundary. Single-owner maintenance pauses service I/O; automatic restart is not a zero-downtime guarantee.

All accounts land at Buckets on the same address. Authorized users can create and delete empty buckets and independent NFS shares without editing configuration; large uploads support durable multipart resume. Select an allowed bucket to open Objects; prefix searches have a shareable URL, with a breadcrumb back to Buckets. Data actions are scoped by the current policy. [User data interfaces](DATA.md) describes NFS, S3, registry operations, transfer budgets and limits. The Admin console button is server-permission gated, and API authorization remains independent of navigation. [OIDC RBAC](../auth/RBAC.md) defines claim selectors, role inheritance, resource actions and viewer ranges. Native configuration is the policy source; the console displays current claim scopes and mapped roles. Buttons use delegated hover/focus tooltips, and select menus use shared monochrome CSS, listbox semantics, arrow-key navigation, Escape, outside-click dismissal and filtering for longer lists.

## Lists and navigation

Use the search button or Control/Command+K to open pages and jump to buckets
or file shares loaded for the current session. Quick open also refreshes the
current view and copies links for the admin pages, buckets, and directories.
The user portal filters bucket and share lists as you type, and nested path
breadcrumbs link directly to ancestor locations. On the admin Activity page,
search by operation ID, name, or detail and filter by status.
Select multiple files in the ordinary upload picker to send them in order.
If one fails, the dialog reports its name and how many files already succeeded.
Replacing contents and resuming an upload each take one file.

Buckets/File shares use20 rows per page, Objects/directories/registry lists20 server-paged entries, Devices10 and Operations5. Registry platforms and layers use10 per page. Client pages clamp after a list shrinks; searches reset to page1. Overview shows up to five devices with a link to the full list. Small status/property lists remain unpaged. One-page client lists hide pagination.

Bucket and folder links occupy the entire row, including padding and the trailing arrow, with a minimum58px hit area and visible keyboard focus. They are real links, supporting Enter, modifier-click and browser navigation. Folder navigation uses S3-style common prefixes derived only from authorized keys. An exact inclusive UTF-8 key upper bound skips all children of an emitted folder without skipping its next sibling. A request processes at most256 backend rows in64-row batches and stores no folder-sized set. The existing4KiB key bound is part of this seek contract. Encrypted continuation tokens are additionally bound to flat/folder listing mode. Filtered pages can be empty with a continuation when the scan budget is exhausted.

Objects show the current page number with First/Previous/Next rather than inventing a total count. Previous keeps at most32 cursors; First always resets the listing. Changing bucket, prefix or session permissions clears continuation state.

## Measurements

- Store operation rates count snapshot `get`/payload reads and transaction commits, including internal metadata/auth operations. They are not NVMe IOPS or S3/NFS request rates.
- Latency is the read-call or commit duration, excluding writer admission wait and network handling. Percentiles are upper bounds from 64 fixed logarithmic nanosecond buckets. An interval with no observations has null latency.
- Read/write byte rates use returned read bytes and committed logical write bytes. They are not physical disk or wire throughput.
- Services are probed with bounded 100ms TCP connections. `Listening` means the listener is reachable, not that a complete protocol request succeeded.
- Linux RSS uses bounded `/proc/self/status` reads. Other platforms return unavailable RSS. Accounted memory is not RSS, and 30 MB is a goal rather than a guaranteed limit.
- Device capacity is re-probed without silently adopting growth. Shrink/probe failure is prominent. Committed ranges are high-water bounds, not live-user-data usage.

Capacity analysis is an explicit, cancellable background metadata walk at one protected generation. It streams the allocation inventory and Blob catalog, sleeps between record batches, and never decompresses payload. It reports allocated/reusable/unallocated extents, reserved control areas, referenced/unique logical bytes, stored payload and Blob metadata record bytes. Catalog totals include retained and pending records; compression/dedup ratios are catalog ratios. These are not exact live-user-data or potential-GC-reclamation measurements. Record-byte totals exclude tree/page overhead. Analysis is tagged with its source generation and timestamp.

## Bounds and recovery

There is one periodic sampler and at most one management worker. Operations keep at most 16 process-local results and never fabricate progress percentages. Analysis checks cancellation at record-batch boundaries; shutdown awaits actual blocking work and retains timed-out worker handles for a later drain attempt. Task cancellation does not release device ownership early.

Each chart range uses at most 60 aggregate buckets, capped further by `history_samples`. Rates are sample means; p99 and memory values are sampled maxima. Rings expire old buckets and reset on backwards timestamps. Data is process-local and starts empty after restart; selecting 6h does not invent prior history. Snapshots are capped at 60 KiB, devices 32, services 8, jobs 16, notices 8. HTTP reads use cached JSON and never initiate analysis.

Critical notices appear before metrics. Unknown measurements remain null, authentication-fetch failure remains Unknown, and stale samples are explicitly marked after connection loss. Unknown page routes return branded HTTP 404; missing assets/APIs keep their error responses. Credentials and CSRF tokens are excluded from exports and localStorage. Static responses use same-origin CSP and reject framing.

## Local read-only example

Set `GAMJA_CONSOLE_PASSWORD`, then run:

```sh
cargo run -p dashboard --example console -- --bind 127.0.0.1:9797
```

The example creates an isolated temporary image and uses real authentication/telemetry. Management requires a native daemon; example data is confined to test fixtures.

## Checks

```sh
npm --prefix crates/dashboard/web run typecheck
npm --prefix crates/dashboard/web run test
npm --prefix crates/dashboard/web run build
cargo nextest run --offline --locked -p dashboard -p gamja-console --profile fast
```

These checks exercise counters, bounded history, immutable readers during expansion, membership restart, auth/Origin/CSRF, manual analysis and private-token handoff. Data regressions additionally cover native file/object copy/move/replace, symlink confinement, ownership/mode preservation, cancellation and memory leases, authentication responsiveness with stalled transfers, real Distribution metadata/deletion revisions and registry-only session isolation. Linux raw-block and production tail-latency/RSS validation require the deployment environment.
