# Prometheus Alert Runbooks

Operational triage and safe remediation runbooks for all **11 Prometheus alerts** defined in [`deploy/observability/prometheus-alerts.yaml`](../../deploy/observability/prometheus-alerts.yaml).

> **Safety rule:** Never restart multiple storage agents or controllers simultaneously while quorum is degraded, and never bypass fail-closed write fencing without confirming zero dual-writer risk.

## Quick Reference

| Group | Alert | Severity | `for` | Component |
| --- | --- | --- | --- | --- |
| `gamja.quorum-and-replication` | [`GamjaQuorumLossRisk`](#gamjaquorumlossrisk) | `warning` | `1m` | `replication` |
| `gamja.quorum-and-replication` | [`GamjaSubQuorumFailClosed`](#gamjasubquorumfailclosed) | `critical` | `30s` | `replication` |
| `gamja.quorum-and-replication` | [`GamjaControllerFailoverTriggered`](#gamjacontrollerfailovertriggered) | `warning` | `0m` | `controller` |
| `gamja.storage-and-gc` | [`GamjaDiskHighUsage`](#gamjadiskhighusage) | `warning` | `5m` | `storage` |
| `gamja.storage-and-gc` | [`GamjaDiskCriticalUsage`](#gamjadiskcriticalusage) | `critical` | `2m` | `storage` |
| `gamja.storage-and-gc` | [`GamjaOnlineGcStalled`](#gamjaonlinegcstalled) | `warning` | `10m` | `gc` |
| `gamja.storage-and-gc` | [`GamjaWriteRejectionRate`](#gamjawriterejectionrate) | `critical` | `2m` | `storage` |
| `gamja.table-and-vector` | [`GamjaVectorColdCacheMissSpike`](#gamjavectorcoldcachemissspike) | `warning` | `5m` | `vector` |
| `gamja.table-and-vector` | [`GamjaSpfreshSplitRateHigh`](#gamjaspfreshsplitratehigh) | `warning` | `5m` | `vector` |
| `gamja.autopilot` | [`GamjaAutopilotAuditChainInvalid`](#gamjaautopilotauditchaininvalid) | `critical` | `0m` | `autopilot` |
| `gamja.autopilot` | [`GamjaAutopilotApprovalsBacklog`](#gamjaautopilotapprovalsbacklog) | `warning` | `15m` | `autopilot` |

---

## 1. Quorum and Replication (`gamja.quorum-and-replication`)

### `GamjaQuorumLossRisk`

- **Severity / Window:** `warning` (`for: 1m`, `component: replication`)
- **Expression Summary:**
  `(min by (instance) (gamja_repl_peer_reachable) == 0)` OR `(count(gamja_node_ready{job=~".*controller.*"} == 1) <= 1 and count(gamja_node_ready{job=~".*controller.*"}) >= 3)`
- **Likely Root Causes:**
  - A `gamja-agent` peer lost `:7000` (`GJRPC01` QUIC/TCP mTLS) connectivity, crashed, or suffered disk/NVMe failure.
  - Two of three HA `gamja-controller` replicas are unreachable or not ready (`:7443`), leaving Raft with no spare fault tolerance.
  - Expired workload SPIFFE mTLS certificate or Zone 2 `NetworkPolicy` regression blocking `:7000`/`:7443`.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja status`, `gamja nodes`, `gamja repl status`, and `gamja doctor` to pinpoint unreachable agents or controllers.
  2. In Gamja Console, inspect **Overview** (quorum health band) and **Topology** (node readiness and peer link status).
  3. Inspect pod/container health and `:9090/readyz` probes on degraded nodes (`kubectl -n storage get pods`, `kubectl -n gamja-control get pods`).
- **Safe Remediation:**
  1. Restore network connectivity or restart the failed replica **one node at a time** so `FetchLog` catch-up completes cleanly.
  2. Verify `gamja_repl_peer_reachable == 1` across all replicas and confirm controller quorum (`>= 2/3` ready) before performing any maintenance or upgrades.
  3. If a host is permanently lost, replace it cleanly with a newly enrolled node (`gamja join-token issue ...`) rather than lowering quorum thresholds.

---

### `GamjaSubQuorumFailClosed`

- **Severity / Window:** `critical` (`for: 30s`, `component: replication`)
- **Expression Summary:**
  `(gamja_repl_fenced == 1)` OR `(gamja_node_state{state="fenced"} == 4)` OR `(gamja_ec_reconcile_brake_active == 1)` OR `(gamja_ec_reconcile_stripes{state="unrecoverable"} > 0)`
- **Likely Root Causes:**
  - A storage replica lost Tier 1 quorum (`q = r/2 + 1`) or was superseded by a higher `AuthorityTerm` and entered fail-closed fenced state.
  - The cascading isolation brake (`max(1, healthy/10)`) tripped due to simultaneous multi-disk/node failures during Tier 2 EC reconciliation.
  - More parity shards than `m` (or local+global LRC budget) are missing/corrupt for a Tier 2 stripe (`unrecoverable > 0`).
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja repl status`, `gamja nodes`, `gamja events`, and `gamja diag` immediately to distinguish transient partition fencing from permanent shard loss.
  2. Check Console **Overview** and **Topology** for fenced nodes, EC reconciler brake status, and recent `CloudEvent` fault alerts.
  3. Inspect `gamja-agent` logs for `AuthorityTerm`, `BitRotScrubber` (`ScrubFinding`), or `ENOSPC`/I/O errors.
- **Safe Remediation:**
  1. **If caused by a network partition or downed peer:** Heal the partition or recover the downed peers; the fenced node will automatically step down and catch up monotonically once quorum returns.
  2. **If the EC reconciler brake tripped:** Stabilize the underlying disk/host outage first so healthy nodes return before re-enabling repair throughput.
  3. **If `unrecoverable > 0` stripes exist:** Do **not** run destructive GC. Quarantine affected buckets/volumes, collect a `gamja diag` bundle, and restore affected objects/datasets from verified backups or WORM snapshots (`gamja shield worm-list`, `gamja shield worm-restore`).
  4. Only invoke force-failover (`PromoteTerm` with `force_subquorum`) after verifying the previous leader is powered off / fenced (Redfish BMC or host isolation) to guarantee zero dual writers.

---

### `GamjaControllerFailoverTriggered`

- **Severity / Window:** `warning` (`for: 0m`, `component: controller`)
- **Expression Summary:**
  `(changes(gamja_repl_term[5m]) > 0)` OR `(changes(gamja_node_ready{job=~".*controller.*"}[5m]) > 1)`
- **Likely Root Causes:**
  - Expected Raft leader election or Tier 1 term advancement during a rolling restart, node drain, or transient packet loss.
  - Controller OOM, disk fsync stall on `controller.img`, or clock/network jitter causing repeated leader step-downs.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja status`, `gamja nodes`, `gamja audit`, and `gamja events` to confirm whether the failover was planned (e.g., `gamja upgrade`) or unexpected.
  2. Verify the BLAKE3 audit chain continuity (`gamja audit`) and check Console **Overview** for stability across the last 5 minutes.
  3. Inspect controller host CPU, memory, and Raft WAL disk latency (`controller.img` fsync latency).
- **Safe Remediation:**
  1. If a single planned election occurred and quorum is now stable (`gamja_node_ready == 1` on all replicas), acknowledge the alert.
  2. If flapping persists (`changes(...)` keeps incrementing), check for controller resource starvation, disk saturation on the controller PVC, or network packet drops on `:7443` and isolate the flapping controller replica.

---

## 2. Storage and Online GC (`gamja.storage-and-gc`)

### `GamjaDiskHighUsage`

- **Severity / Window:** `warning` (`for: 5m`, `component: storage`)
- **Expression Summary:**
  `(gamja_disk_bytes{kind="committed"} / clamp_min(gamja_disk_bytes{kind="capacity"}, 1)) > 0.80 and gamja_disk_bytes{kind="capacity"} > 0`
- **Likely Root Causes:**
  - Sustained ingest growth approaching pool capacity.
  - Online Epoch GC lagging behind delete/overwrite rate, or long-lived COW branches / WORM locks retaining historical segments.
  - Tenant quotas or ILM lifecycle policies missing or not yet expiring stale data.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja top`, `gamja gc`, `gamja quota`, `gamja ilm`, `gamja branch list`, and `gamja shield worm-list`.
  2. In Console **Overview** and **Data**, check per-bucket/share storage usage, active COW branches, and pending GC segments.
- **Safe Remediation:**
  1. Verify Online GC is advancing (`gamja_gc_runs_total` increasing) and check for stale COW branches (`gamja branch delete`) or overly long retention rules.
  2. Trigger or review ILM expiration policies (`gamja ilm`) and tenant soft/hard quotas (`gamja quota`).
  3. Plan pool capacity expansion (attach additional raw devices / scale `gamja-agent` replicas) well before hitting `90%`.

---

### `GamjaDiskCriticalUsage`

- **Severity / Window:** `critical` (`for: 2m`, `component: storage`)
- **Expression Summary:**
  `(gamja_disk_bytes{kind="committed"} / clamp_min(gamja_disk_bytes{kind="capacity"}, 1)) > 0.90 and gamja_disk_bytes{kind="capacity"} > 0`
- **Likely Root Causes:**
  - Pool nearing the emergency collection segment reserve; continued writes will trip fail-closed `ENOSPC` / `ResourceExhausted` rejections.
  - Blocked Online GC (pinned snapshot or stalled compaction) combined with high ingest burst.
- **Triage (`gamja` CLI & Console):**
  1. Immediately run `gamja status`, `gamja gc`, `gamja top`, and `gamja quota` to identify top space consumers and pinned generations.
  2. Inspect Console **Overview** (storage capacity & write error bands) and **Data** (branches, WORM locks, buckets).
- **Safe Remediation:**
  1. Enforce or tighten noisy-tenant quotas (`gamja quota`) immediately so healthy tenants are not starved.
  2. Clear any stale long-running reader pins or obsolete COW branches so Online GC can reclaim `pending_free_segments` under its `< 85%` aggressive disk-usage threshold.
  3. Add storage capacity (new device/node) promptly. Note: active WORM locks intentionally fail closed until `retain_until_ms` and cannot be bypassed.

---

### `GamjaOnlineGcStalled`

- **Severity / Window:** `warning` (`for: 10m`, `component: gc`)
- **Expression Summary:**
  `(gamja_gc_oldest_pinned_snapshot_age_seconds > 300)` OR `(gamja_gc_pending_free_segments > 64 and increase(gamja_gc_runs_total[15m]) == 0)`
- **Likely Root Causes:**
  - A stuck/leaked read snapshot, long-running scan/backup, or pinned branch/WORM generation is holding `min_active_reader_gen`, preventing epoch-deferred segment release (`G_retire`).
  - `P2` background GC I/O is starved by heavy `P0`/`P1` foreground traffic or a misconfigured GC bandwidth/rate limit.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja gc`, `gamja branch list`, `gamja shield worm-list`, and `gamja top`.
  2. Check `:9090/metrics` on the affected `gamja-agent` for `gamja_gc_oldest_pinned_snapshot_age_seconds`, `gamja_gc_pending_free_segments`, and `gamja_gc_runs_total`.
  3. Inspect `gamja-agent` logs for GC compaction errors or long-lived snapshot handles.
- **Safe Remediation:**
  1. Identify and terminate/complete any runaway full-table scan, stalled backup export, or stale reader session holding an old generation pin.
  2. Confirm `P2` GC scheduling is not paused and disk health is normal; once the stale pin releases, verify `gamja_gc_pending_free_segments` drains monotonically.
  3. If offline recovery is ever needed on an unmounted image, follow the maintenance procedure with `gamja storage gc-offline`.

---

### `GamjaWriteRejectionRate`

- **Severity / Window:** `critical` (`for: 2m`, `component: storage`)
- **Expression Summary:**
  Write error ratio (`gamja_store_ops_total{op="error"}` + `gamja_table_op_errors_total{op="write"}`) `> 5%` with error rate `> 0.1/s`, OR `rate(gamja_memory_denials_total[5m]) > 0`
- **Likely Root Causes:**
  - `volume::Budget` (`Limits::memory_bytes`) exhausted under write bursts, causing fail-closed admission denials (`gamja_memory_denials_total`).
  - Hard tenant quota exceeded, emergency segment reserve (`ENOSPC`) hit, fenced replica rejecting writes, or ransomware `QuarantineSet` blocking a compromised principal.
  - Underlying NVMe/SSD I/O failure or WAL `fsync` error.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja doctor`, `gamja status`, `gamja events`, `gamja quota`, and `gamja shield status`.
  2. Inspect Console **Overview** and **Security** (check if a principal was quarantined by Ransomware Shield).
  3. Check `:9090/metrics` for `gamja_memory_denials_total`, `gamja_disk_bytes`, and `gamja_repl_fenced`.
- **Safe Remediation:**
  1. **If `gamja_memory_denials_total > 0`:** Increase `agent.limits.memory_bytes` (or Pod memory limit when using cgroup auto-sizing) and check for oversized concurrent write batches or `CreditGate` pressure.
  2. **If disk/quota-driven:** Follow [`GamjaDiskCriticalUsage`](#gamjadiskcriticalusage) or adjust tenant quotas (`gamja quota`).
  3. **If quarantine-driven:** Verify whether the quarantined principal triggered legitimate ransomware protection before running `gamja shield unquarantine`.
  4. **If hardware/quorum-driven:** Follow [`GamjaSubQuorumFailClosed`](#gamjasubquorumfailclosed) and inspect host kernel `dmesg` / NVMe SMART health.

---

## 3. Table and Vector Engine (`gamja.table-and-vector`)

### `GamjaVectorColdCacheMissSpike`

- **Severity / Window:** `warning` (`for: 5m`, `component: vector`)
- **Expression Summary:**
  Cold Tier 2 vector cache miss ratio `> 40%` (`> 5 misses/s`), OR `S3-FIFO` page cache miss ratio `> 40%` (`> 10 misses/s`) while `rate(gamja_vector_queries_total[5m]) > 0`
- **Likely Root Causes:**
  - Active vector ANN working set (SPFresh posting lists + raw rerank vectors) outgrew the configured S3-FIFO / cold posting cache budget.
  - Sudden query distribution shift across cold Tier 2 `LRC(12,2,2)` segments (`GJSCV2`/`GJSCS2`), or excessively high `nprobe` / `oversample` query parameters.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja top` and `gamja table` diagnostics to check active vector query rates, `nprobe`, and `PostingListLoader` / S3-FIFO hit ratios.
  2. Inspect Console **Overview** (telemetry latency & cache bands) and `:9090/metrics` for `gamja_vector_cold_cache_misses_total` and `gamja_cache_s3fifo_events_total`.
- **Safe Remediation:**
  1. Increase `agent.limits.cache_bytes` / Pod memory allocation so hot SPFresh posting lists stay resident in the S3-FIFO cache.
  2. Review query parameters (`nprobe`, `oversample`, `include_item=false` pushdown) and payload pre-filters to reduce unnecessary cold posting fetches.
  3. Scale out horizontally across additional `gamja-agent` shards if the active vector corpus exceeds single-node RAM.

---

### `GamjaSpfreshSplitRateHigh`

- **Severity / Window:** `warning` (`for: 5m`, `component: vector`)
- **Expression Summary:**
  `rate(gamja_vector_spfresh_splits_total[5m]) > 1` OR `rate(gamja_vector_spfresh_merges_total[5m]) > 1` OR `rate(gamja_table_partition_splits_total[5m]) > 0.1` OR `rate(gamja_vector_compacted_delta_vectors_total[5m]) > 1000`
- **Likely Root Causes:**
  - Heavy bulk vector ingestion, Auto-RAG initial backfill, or skewed vector distribution triggering sustained SPFresh LIRE centroid splits/merges and `vec_delta` compaction.
  - Hot table partition growth triggering frequent `Table` partition splits.
- **Triage (`gamja` CLI & Console):**
  1. Run `gamja top`, `gamja rag list`, and `gamja events` to identify active bulk ingest jobs or Auto-RAG pipelines.
  2. Check Console **Data** (Tables & Vector / Auto-RAG status) and **Overview** (P1 query p99 latency vs P2 background compaction rate).
- **Safe Remediation:**
  1. Confirm `P0`/`P1` foreground query latency remains within SLO (QoS `P2` automatically yields to `P1`).
  2. If sustained split/merge churn degrades ingest throughput, pace bulk backfill concurrency or throttle Auto-RAG worker batch rates.
  3. Ensure sufficient disk headroom and shard count for the growing vector/table partition topology.

---

## 4. Autopilot AI Ops (`gamja.autopilot`)

### `GamjaAutopilotAuditChainInvalid`

- **Severity / Window:** `critical` (`for: 0m`, `component: autopilot`)
- **Expression Summary:**
  `gamja_autopilot_audit_chain_valid == 0`
- **Likely Root Causes:**
  - Tampering, truncation, or underlying storage corruption affecting the `gamja-autopilot` BLAKE3 hash-chained `AuditLog`.
  - Unclean manual edit or partial copy of the autopilot audit state volume.
- **Triage (`gamja` CLI & Console):**
  1. Treat as a **security & integrity incident** immediately. Do **not** wipe or overwrite the autopilot data volume before capturing forensic evidence.
  2. Run `gamja audit`, `gamja events`, and `gamja diag`, and query `GET /console/api/autopilot/status` (or Console **Automation** -> Audit tab) to inspect `audit_head_hash` and the first broken sequence entry.
  3. Inspect `gamja-autopilot` pod/container logs and Kubernetes/host access logs for unauthorized access.
- **Safe Remediation:**
  1. Switch Autopilot immediately to manual-only mode (`POST /console/api/autopilot/mode` with `{"tier2_approval_mode":"manual_only"}`) or pause `gamja-autopilot` so no autonomous Tier-2 actions execute while investigating.
  2. Archive the corrupted audit file and controller audit log (`gamja audit`) for forensic comparison.
  3. Verify underlying storage health (`gamja doctor`), rotate `GAMJA_AUTOPILOT_API_TOKEN` / `GAMJA_AI_API_KEY` if tampering is suspected, and re-initialize the autopilot audit store only after incident sign-off.

---

### `GamjaAutopilotApprovalsBacklog`

- **Severity / Window:** `warning` (`for: 15m`, `component: autopilot`)
- **Expression Summary:**
  `gamja_autopilot_approvals_pending > 10`
- **Likely Root Causes:**
  - `gamja-autopilot` is running in `manual_only` or `advisory` mode, or `auto_approve` fell back fail-closed to human approval (air-gapped without `GAMJA_AI_API_KEY`, low-confidence verdict, or `HourlyCircuitBreaker` tripped).
  - An ongoing cluster incident is generating repeated Tier-2 remediation proposals faster than operators review them.
- **Triage (`gamja` CLI & Console):**
  1. Open Console **Automation** / Admin `Pilot` drawer (`DecisionAiCardDrawer`) or run `gamja ask "summarize pending approvals"` to inspect pending `HumanApprovalCard`s and their `Tier2EvidenceDossier`s.
  2. Check `GET /console/api/autopilot/status` for `tier2_approval_mode`, `circuit_breaker`, and `pending_count`.
- **Safe Remediation:**
  1. Review each pending Tier-2 card's evidence dossier carefully; approve valid remediations (`POST /console/api/autopilot/approvals/{id}/approve`) or reject stale/superseded cards (`POST /console/api/autopilot/approvals/{id}/reject`).
  2. Resolve the underlying root-cause alert (e.g., disk failure or quorum degradation) so Autopilot stops emitting new Tier-2 cards.
  3. If `HourlyCircuitBreaker` tripped, verify cluster stability before allowing automated Tier-2 execution to resume.
