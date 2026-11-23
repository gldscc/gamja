#!/usr/bin/env python3
"""Join Block attempts to their individual WRITE and FLUSH RPCs."""
import argparse
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
import json
import re
from pathlib import Path

from block_scheduler import durations, retained_window, timeline, timestamp
from journal_phases import load, records
from put_timeline import (
    EVENT, UNKNOWN_DOMAIN, checkpoint_writers, durable_queue_wait, kernel_evidence,
    kernel_capture, overlap, stats,
)
from request_stages import STORAGE_DEVICE_FIELDS, requests


def preceding(waiter, leases):
    begin, end = waiter["queued_ns"], waiter["granted_ns"]
    return [(holder, duration) for holder in leases if (
        duration := min(end, holder["released_ns"]) - max(begin, holder["granted_ns"])) > 0]


NFS_TASK_XID = re.compile(r"task:([0-9a-f@]+) xid=(0x[0-9a-f]+)")
DURABLE_SYSCALL = re.compile(
    r"-(\d+)\s+\[\d+\].*? (\d+)\.(\d+): sys_(pwritev2|pwrite64|fdatasync|fsync)(\(|\s+->)"
)


def device_service(grant, scheduler, syscalls=None):
    start, end = grant.get("guest_start_ns", 0), grant.get("guest_end_ns", 0)
    service = grant["done_ns"] - grant["granted_ns"]
    if not 0 < start <= end:
        return {}
    elapsed = end - start
    result = {
        "guest_call_wall_ns": elapsed,
        "grant_outside_guest_call_ns": max(0, service - elapsed),
    }
    if cpu := grant.get("thread_cpu_ns"):
        result["guest_thread_cpu_ns"] = cpu
    if scheduler is not None and (tid := grant.get("tid")):
        states, window = scheduler
        result["guest_call_states_ns"] = durations(states.get(tid, ()), start, end, window)
    if syscalls is not None and (tid := grant.get("tid")):
        matched = [dict(call=call, wall_ns=finish-begin)
                   for begin, finish, call in syscalls.get(tid, ()) if start <= begin <= finish <= end]
        if matched:
            result["guest_durable_syscalls"] = matched
    return result


def durable_syscalls(lines, window):
    first, last = window
    pending, completed = {}, defaultdict(list)
    if first is None:
        return completed
    for line in lines:
        event = DURABLE_SYSCALL.search(line)
        if not event:
            continue
        tid, seconds, fraction, call, separator = event.groups()
        at = timestamp(seconds, fraction)
        if not first <= at <= last:
            continue
        tid = int(tid)
        if separator == "(":
            pending[tid, call] = at
        elif (begin := pending.pop((tid, call), None)) is not None and at >= begin:
            completed[tid].append((begin, at, call))
    return completed


def nfs_write_timeline(wire, owner, device_rows, stores, kernel, scheduler=None, syscalls=None):
    writes = [row for row in wire["attempts"] if row["operation"] == "WRITE" and "rtt_ns" in row]
    write_xids = {row["xid"] for row in writes}
    wire_xids = Counter(row["xid"] for row in wire["attempts"] if row["xid"] in write_xids)
    owners = defaultdict(dict)
    for row in owner:
        if row["class"] == "nfs" and row.get("xid"):
            owners[row["xid"]][row["pid"], row["id"]] = row
    unique = {xid: next(iter(records.values())) for xid, records in owners.items()
              if wire_xids[xid] == 1 and len(records) == 1}
    unique = {xid: row for xid, row in unique.items() if row.get("op") != "read"}
    grants, durable, leases = defaultdict(list), defaultdict(list), defaultdict(list)
    for row in device_rows:
        if row["class"] == "nfs" and row["request"]:
            grants[row["pid"], row["request"]].append(row)
        if row["op"] in ("flush", "durable_write"):
            durable[row["pid"], row["domain"]].append(row)
    for store_leases in stores.values():
        for row in store_leases:
            if row["class"] == "nfs" and row["request"]:
                leases[row["pid"], row["request"]].append(row)
    slowest = []
    for attempt in sorted(writes, key=lambda row: row["rtt_ns"], reverse=True)[:12]:
        result = dict(attempt)
        slowest.append(result)
        if not (row := unique.get(attempt["xid"])):
            continue
        identity = row["pid"], row["id"]
        result["owner"] = {key: row[key] for key in (
            "pid", "id", "wall_ns", "total_us", "body_ready_us", "reply_ready_us", "reply_sent_us",
            "receive_us", "storage_queue_us", "storage_us",
            "slot_wait_us", "nfs_state_wait_us", "commit_queue_us", "journal_queue_us",
            *STORAGE_DEVICE_FIELDS, "send_us",
        ) if key in row}
        result["device_grants"] = [
            dict(phase=grant["phase"], op=grant["op"], queue_ns=grant["granted_ns"]-grant["ready_ns"],
                 service_ns=grant["done_ns"]-grant["granted_ns"],
                 **device_service(grant, scheduler, syscalls),
                 **durable_queue_wait(grant, durable[grant["pid"], grant["domain"]], kernel),
                 **kernel_evidence(grant, kernel))
            for grant in grants[identity]
        ]
        result["store_writer_leases"] = [
            dict(wait_ns=lease["granted_ns"]-lease["queued_ns"],
                 hold_ns=lease["released_ns"]-lease["granted_ns"],
                 holders=[dict(source=holder["source"], request=holder["request"], overlap_ns=elapsed)
                          for holder, elapsed in preceding(lease, stores[lease["pid"], lease["store"]])])
            for lease in leases[identity]
        ]
    return dict(writes=len(writes), joined=len(unique),
                slowest=slowest,
                ambiguous_xids=sum(wire_xids[xid] > 1 or len(owners.get(xid, ())) > 1 for xid in wire_xids))


def nfs_delay_tail(folder):
    """Join client protocol DELAY and retry to bounded server refusal markers."""
    trigger = folder / "nfs-write-tail.json"
    kernel = folder / "client-kernel.log"
    if not trigger.is_file() or not kernel.is_file():
        return None
    attempt = json.loads(trigger.read_text())
    start, finish = attempt["start_monotonic_ns"], attempt["end_monotonic_ns"]
    tasks = defaultdict(list)
    client_tid = attempt.get("client_tid")
    sends = {}
    with kernel.open() as lines:
        for line in lines:
            event = EVENT.search(line)
            if not event:
                continue
            tid, seconds, fraction, kind, fields = event.groups()
            at = timestamp(seconds, fraction)
            if not start <= at <= finish:
                continue
            if kind == "xprt_transmit":
                state = "send"
            elif kind == "nfs4_xdr_status" and "(DELAY) operation=38" in fields:
                state = "delay"
            else:
                continue
            if match := NFS_TASK_XID.search(fields):
                task, xid = match[1], int(match[2], 16)
                tasks[task].append((at, state, xid))
                if state == "send" and int(tid) == client_tid:
                    sends.setdefault((task, xid), at - start)

    refusal_file = folder / "requests.log"
    reasons = defaultdict(list)
    requests_by_xid = defaultdict(dict)
    if refusal_file.is_file():
        for row in records(refusal_file, "nfs_backend_delay ", ("op", "reason")):
            if row["xid"]:
                reasons[row["xid"]].append(row)
        for row in requests(refusal_file):
            if row["class"] == "nfs" and row.get("xid"):
                requests_by_xid[row["xid"]][row["pid"], row["id"]] = {
                    field: row[field] for field in (
                        "pid", "id", "op", "status", "total_us", "storage_queue_us", "storage_us",
                        "journal_queue_us", "commit_queue_us", *STORAGE_DEVICE_FIELDS,
                        "slot_wait_us", "nfs_state_wait_us"
                    ) if field in row
                }
    chains = []
    for task, events in tasks.items():
        for initial, delay, retry in zip(events, events[1:], events[2:]):
            if (initial[1], delay[1], retry[1]) != ("send", "delay", "send"):
                continue
            if initial[2] != delay[2] or initial[2] == retry[2]:
                continue
            if client_tid is not None and (task, initial[2]) not in sends:
                continue
            chains.append({
                "task": task, "initial_xid": initial[2], "retry_xid": retry[2],
                "response_ns": delay[0] - initial[0],
                "retry_gap_ns": retry[0] - delay[0],
                "retry_to_completion_ns": finish - retry[0],
                "backend_refusals": reasons[initial[2]],
                "initial_server_stages": list(requests_by_xid[initial[2]].values()),
                "retry_server_stages": list(requests_by_xid[retry[2]].values()),
            })
    requests_from_caller = [
        {"task": task, "xid": xid, "send_after_start_ns": since_start,
         "server_matches": len(requests_by_xid[xid]),
         "server_stages": list(requests_by_xid[xid].values()) if len(requests_by_xid[xid]) == 1 else []}
        for (task, xid), since_start in sends.items()
    ]
    return {"request": attempt, "delay_chains": chains, "requests_from_caller": requests_from_caller}


def files_witness_admission(rows):
    """Separate in-flight barriers from durable grants made while WitnessB waited."""
    devices = defaultdict(list)
    for row in rows:
        if row["ok"] and row["domain"] != (1 << 64) - 1 and row["op"] in ("flush", "durable_write"):
            devices[row["pid"], row["domain"]].append(row)
    witnesses = []
    for durable in devices.values():
        durable.sort(key=lambda row: row["granted_ns"])
        for index, row in enumerate(durable):
            if (row["phase"], row.get("commit_stage"), row["op"]) != (
                "files_checkpoint", "Some(WitnessB)", "durable_write"
            ):
                continue
            ready, granted = row["ready_ns"], row["granted_ns"]
            first = bisect_left(durable, ready, hi=index, key=lambda other: other["granted_ns"])
            active = durable[first - 1] if first else None
            bypassed = durable[first:index]
            witnesses.append(dict(
                ready_ns=ready,
                granted_ns=granted,
                queue_ns=granted-ready,
                active_at_ready_ns=max(0, min(granted, active["done_ns"])-ready) if active else 0,
                other_grants=len(bypassed),
                newer_grants=sum(other["ready_ns"] > ready for other in bypassed),
                admitted_during_wait_ns=overlap((ready, granted), [
                    (other["granted_ns"], other["done_ns"]) for other in bypassed
                ]),
                admitted_classes=dict(Counter(other["class"] for other in bypassed)),
            ))
    return dict(
        count=len(witnesses),
        queue_ns=stats([row["queue_ns"] for row in witnesses]) if witnesses else {},
        other_grants=sum(row["other_grants"] for row in witnesses),
        newer_grants=sum(row["newer_grants"] for row in witnesses),
        active_at_ready_ns=sum(row["active_at_ready_ns"] for row in witnesses),
        admitted_during_wait_ns=sum(row["admitted_during_wait_ns"] for row in witnesses),
        slowest=sorted(witnesses, key=lambda row: row["queue_ns"], reverse=True)[:5],
    )


def files_checkpoint_holds(checkpoints, leases, device_rows):
    """Join each Files stage to its Store lease and first observed payload barrier."""
    writers = defaultdict(list)
    control = defaultdict(list)
    for row in leases:
        if row["class"] == "control":
            writers[row["pid"], row["store"]].append(row)
            control[row["pid"]].append(row)
    flushes = defaultdict(list)
    for row in device_rows:
        if (row["phase"], row.get("commit_stage"), row["op"]) == (
            "files_checkpoint", "Some(PayloadFlush)", "flush"
        ):
            flushes[row["pid"]].append(row["ready_ns"])
    for holds in writers.values():
        holds.sort(key=lambda row: row["granted_ns"])
    for times in flushes.values():
        times.sort()

    grouped = defaultdict(list)
    for row in checkpoints:
        holds = writers[row["pid"], row["pool"]]
        rank = bisect_right(holds, row["stage_at"], key=lambda holder: holder["granted_ns"])
        if rank == 0:
            continue
        holder = holds[rank - 1]
        if not row["stage_at"] <= holder["released_ns"] <= row["released_at"]:
            continue
        times = flushes[row["pid"]]
        barrier = bisect_left(times, row["stage_at"])
        if barrier == len(times) or times[barrier] >= holder["released_ns"]:
            continue
        first_flush = times[barrier]
        # Phase events carry the process identity, not the Store identity.
        if any(other is not holder and other["granted_ns"] <= first_flush < other["released_ns"]
               for other in control[row["pid"]]):
            continue
        grouped[row["edits"]].append({
            "stage_to_payload_flush_ns": first_flush - row["stage_at"],
            "writer_hold_ns": holder["released_ns"] - holder["granted_ns"],
        })
    return {str(edits): {name: stats([sample[name] for sample in samples])
                         for name in ("stage_to_payload_flush_ns", "writer_hold_ns")}
            for edits, samples in sorted(grouped.items())}


def block_rpc_roles(attempt):
    write = attempt.get("server_write_request")
    flush = attempt.get("server_flush_request")
    if write and (write == flush or (
        not flush and attempt.get("kind") == "block_write_flush" and "write_ns" not in attempt
    )):
        return [("write_flush", write)]
    return [(role, request) for role, request in (("write", write), ("flush", flush)) if request]


def block_writer_detail(candidates, by_store, phases):
    lease = max(candidates, key=lambda row: row["granted_ns"] - row["queued_ns"])
    wait = lease["queued_ns"], lease["granted_ns"]
    spans, active_spans = defaultdict(list), defaultdict(list)
    holders = []
    for holder, elapsed in preceding(lease, by_store[lease["pid"], lease["store"]]):
        source = holder["source"]
        interval = max(wait[0], holder["granted_ns"]), min(wait[1], holder["released_ns"])
        spans[source].append(interval)
        already_active = holder["granted_ns"] <= wait[0]
        if already_active:
            active_spans[source].append(interval)
        device = phases[holder["pid"], holder["class"], holder["request"]]
        holders.append(dict(source=source, request=holder["request"], overlap_ns=elapsed,
                            already_held_at_enqueue=already_active,
                            observed_durable_grant_overlap_ns=overlap(interval, device)))
    return dict(lease_count=len(candidates), writer_wait_ns=wait[1] - wait[0],
                waiter_hold_ns=lease["released_ns"] - lease["granted_ns"],
                covered_by_writer_ns=overlap(wait, [span for group in spans.values() for span in group]),
                writer_overlap_ns={source: overlap(wait, group) for source, group in spans.items()},
                already_active_holder_overlap_ns={source: overlap(wait, group)
                                                  for source, group in active_spans.items()},
                holders=sorted(holders, key=lambda holder: holder["overlap_ns"], reverse=True)[:4])


def block_phase_detail(rows):
    bounds = min(row["ready_ns"] for row in rows), max(row["done_ns"] for row in rows)
    return dict(operations=len(rows),
                queue_ns=overlap(bounds, [(row["ready_ns"], row["granted_ns"]) for row in rows]),
                service_ns=overlap(bounds, [(row["granted_ns"], row["done_ns"]) for row in rows]))


def analyze(folder):
    writer_log = folder/"commit-writers.log"
    leases = list(records(writer_log, "commit_writer ", ("store", "class"))) if writer_log.is_file() else []
    by_store, by_request = defaultdict(list), defaultdict(list)
    phases = defaultdict(list)
    competing_durable = defaultdict(list)
    block_device_phases = Counter()
    block_grants = defaultdict(list)
    block_pids = defaultdict(set)
    kernel = kernel_capture(folder)
    device_rows = list(load(folder/"journal-phases.log"))
    for row in device_rows:
        if row["class"] == "block":
            block_device_phases[f'{row["phase"]}/{row["op"]}'] += 1
            if row["request"]:
                block_pids[row["request"]].add(row["pid"])
                block_grants[row["pid"], row["request"]].append(row)
        if row["op"] in ("flush", "durable_write"):
            phases[row["pid"], row["class"], row["request"]].append((row["granted_ns"], row["done_ns"]))
            if row["class"] != "block" and row["domain"] != UNKNOWN_DOMAIN:
                competing_durable[row["pid"], row["domain"]].append(row)
    checkpoint_log = folder/"s3-checkpoints.log"
    checkpoints = list(records(checkpoint_log, "s3_checkpoint_probe ", ("store",))) if checkpoint_log.is_file() else []
    object_writers = checkpoint_writers(checkpoints, leases)
    files_log = folder/"files-journal.log"
    files_checkpoints = list(records(files_log, "files_checkpoint ", ("pool",))) if files_log.is_file() else []
    held_by_source = defaultdict(int)
    for row in leases:
        if not row["queued_ns"] <= row["granted_ns"] <= row["released_ns"]:
            raise ValueError("out-of-order writer lease")
        writer = row["pid"], row["store"], row["granted_ns"], row["released_ns"]
        row["source"] = ("object_checkpoint" if row["class"] == "control" and writer in object_writers
                         else row["class"])
        held_by_source[row["source"]] += row["released_ns"] - row["granted_ns"]
        by_store[row["pid"], row["store"]].append(row)
        if row["class"] == "block" and row["request"]:
            block_pids[row["request"]].add(row["pid"])
            by_request[row["pid"], row["request"]].append(row)
    block_log = folder/"block.jsonl"
    attempts = [json.loads(line) for line in block_log.read_text().splitlines()] if block_log.is_file() else []
    traced = list(requests(folder/"requests.log"))
    owner = {}
    for row in traced:
        if row["class"] == "block":
            block_pids[row["id"]].add(row["pid"])
            owner[row["pid"], row["id"]] = row
    wire_log = folder/"nfs-wire.json"
    proof = folder/"proof-kernel.log"
    flush_marker = folder / "block-flush-tail.json"
    flush = json.loads(flush_marker.read_text()) if flush_marker.is_file() else None
    have_wire = wire_log.is_file()
    scheduler = syscalls = None
    if (have_wire or flush) and proof.is_file():
        tids = set()
        if have_wire:
            tids.update(row["tid"] for row in device_rows if row["class"] == "nfs" and row.get("tid"))
        if flush:
            tids.add(flush["tid"])
        with proof.open() as stream:
            states, window = timeline(stream, tids)
        ring = json.loads(proof.with_suffix(".stats.json").read_text())
        scheduler = states, retained_window(window, ring)
        with proof.open() as stream:
            syscalls = durable_syscalls(stream, scheduler[1])
    nfs_writes = (nfs_write_timeline(json.loads(wire_log.read_text()), traced, device_rows, by_store, kernel,
                                    scheduler, syscalls)
                  if have_wire else None)
    flush_tail = None
    if flush:
        flush_tail = dict(grant=flush, service=device_service(flush, scheduler, syscalls),
                          kernel=kernel_evidence(flush, kernel),
                          scheduler_window_ns=scheduler[1] if scheduler is not None else None)
    joined, writer_rpcs = [], []
    ambiguous_rpcs = set()
    active_at_enqueue = defaultdict(int)
    by_holder = defaultdict(int)
    retained = [row for row in owner.values() if row["op"] in ("write", "flush")]
    by_phase = defaultdict(lambda: defaultdict(list))
    phase_totals = defaultdict(lambda: defaultdict(list))
    kernel_by_phase = defaultdict(lambda: defaultdict(list))
    slowest_block_grants = []
    for attempt in sorted(attempts, key=lambda row: row["ns"], reverse=True):
        if attempt["result"] != "ok":
            continue
        rpcs = []
        for role, request in block_rpc_roles(attempt):
            pids = block_pids.get(request, ())
            if len(pids) != 1:
                if len(pids) > 1:
                    ambiguous_rpcs.add(request)
                continue
            pid, = pids
            identity = pid, request
            rpc = dict(role=role, request=request, pid=pid)
            rpcs.append(rpc)
            if tail := owner.get(identity):
                rpc["owner_us"] = {key: tail[key] for key in (
                    "total_us", "storage_queue_us", "storage_us", "commit_queue_us",
                    *STORAGE_DEVICE_FIELDS,
                ) if key in tail}
            if candidates := by_request.get(identity):
                writer = block_writer_detail(candidates, by_store, phases)
                rpc["writer"] = writer
                writer_rpcs.append(dict(role=role, request=request, pid=pid, client_ns=attempt["ns"], **writer))
                for source, elapsed in writer["writer_overlap_ns"].items():
                    by_holder[source] += elapsed
                for source, elapsed in writer["already_active_holder_overlap_ns"].items():
                    active_at_enqueue[source] += elapsed
            phase_ops, stage_ops = defaultdict(list), defaultdict(list)
            for grant in block_grants.get(identity, ()):
                kind = f'{grant["phase"]}/{grant["op"]}'
                phase_ops[kind].append(grant)
                stage_ops[grant["phase"]].append(grant)
                for name, value in kernel_evidence(grant, kernel).items():
                    if name != "ext4_sync_count":
                        kernel_by_phase[kind][name.removeprefix("observed_")].append(value)
            if phase_ops:
                rpc["phases"] = {kind: block_phase_detail(rows) for kind, rows in phase_ops.items()}
                # Statistics are per RPC, not delays to add to the client operation.
                for kind, totals in rpc["phases"].items():
                    for field, value in totals.items():
                        by_phase[kind][field].append(value)
                for stage, rows in stage_ops.items():
                    for field, value in block_phase_detail(rows).items():
                        phase_totals[stage][field].append(value)
        if rpcs:
            logical = dict(client_ns=attempt["ns"], rpcs=rpcs)
            joined.append(logical)
            if len(slowest_block_grants) < 5 and any("phases" in rpc for rpc in rpcs):
                slowest_block_grants.append(logical)
                for rpc in rpcs:
                    rpc["device_queue_grants"] = [
                        dict(phase=grant["phase"], op=grant["op"], domain=grant["domain"],
                             ready_ns=grant["ready_ns"], granted_ns=grant["granted_ns"],
                             queue_ns=grant["granted_ns"] - grant["ready_ns"],
                             **durable_queue_wait(grant, competing_durable[rpc["pid"], grant["domain"]], kernel))
                        for grant in block_grants.get((rpc["pid"], rpc["request"]), ())
                        if grant["domain"] != UNKNOWN_DOMAIN and grant["granted_ns"] > grant["ready_ns"]
                    ]
    ready_spans = {}
    for begin, end in (
        ("block_ready_ns", "block_peer_check_ns"),
        ("block_peer_check_ns", "block_claimed_ns"),
        ("block_claimed_ns", "block_proof_submit_ns"),
    ):
        values = [row[end] - row[begin] for row in retained
                  if 0 < row.get(begin, 0) <= row.get(end, 0)]
        if values:
            ready_spans[f"{begin.removesuffix('_ns')}_to_{end.removesuffix('_ns')}"] = stats(values)
    return dict(joined=len(joined), block_successes=sum(row["result"] == "ok" for row in attempts),
                ambiguous_block_rpc_ids=sorted(ambiguous_rpcs),
                block_writer_leases=sum(row["class"] == "block" for row in leases),
                retained_owner_stage_us={
                    field: stats(values)
                    for field in ("commit_queue_us", *STORAGE_DEVICE_FIELDS)
                    if (values := [row[field] for row in retained if field in row])
                },
                block_device_phases=dict(block_device_phases),
                block_grants_by_phase={name:{k:stats(values) for k,values in stages.items()}
                                       for name,stages in by_phase.items()},
                block_total_by_phase={name:{k:stats(values) for k,values in stages.items()}
                                      for name,stages in phase_totals.items()},
                block_kernel_by_phase={name:{k:stats(values) for k,values in stages.items()}
                                       for name,stages in kernel_by_phase.items()},
                block_kernel_trace_window_ns=kernel[3],
                slowest_block_grants=slowest_block_grants,
                ready_spans_ns=ready_spans,
                files_witness_admission=files_witness_admission(device_rows),
                files_checkpoint_holds=files_checkpoint_holds(files_checkpoints, leases, device_rows),
                nfs_delay_tail=nfs_delay_tail(folder),
                block_flush_tail=flush_tail,
                nfs_writes=nfs_writes,
                raw_writer_leases=len(leases), checkpoint_markers=len(checkpoints),
                successful_checkpoints_by_objects=dict(Counter(row["objects"] for row in checkpoints if row["ok"])),
                observed_writer_hold_ns=dict(held_by_source),
                writer_wait_ns=stats([rpc["writer_wait_ns"] for rpc in writer_rpcs]) if writer_rpcs else {},
                observed_holder_overlap_ns=dict(by_holder),
                already_active_holder_overlap_ns=dict(active_at_enqueue),
                slowest_client=joined[:10],
                slowest_writer_wait=sorted(writer_rpcs, key=lambda rpc: rpc["writer_wait_ns"], reverse=True)[:10])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cell_directory",type=Path)
    args=parser.parse_args()
    print(json.dumps(analyze(args.cell_directory),indent=2))
