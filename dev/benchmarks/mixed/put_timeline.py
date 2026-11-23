#!/usr/bin/env python3
"""Join S3 client attempts to owner, journal and guest tracefs stages."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re

from block_scheduler import retained_window, timestamp
from journal_phases import load, records
from request_stages import STORAGE_DEVICE_FIELDS, percentile, requests

EVENT = re.compile(r"-(\d+)\s+\[\d+\].*? (\d+)\.(\d+): (\w+): (.*)")
SYNC = re.compile(r"dev (\d+,\d+) ino (\d+)")
BLOCK_REQUEST = re.compile(r"^(\d+,\d+) (\S+).*?\s(\d+) \+ (\d+) \[")
COMMIT = re.compile(r"dev (\d+,\d+) transaction (\d+)")
UNKNOWN_DOMAIN = (1 << 64) - 1


def kernel_intervals(path):
    sync_pending = {}
    flush_pending = {}
    commit_pending = {}
    syncs, flushes, commits = defaultdict(list), defaultdict(list), defaultdict(list)
    ring = json.loads(path.with_suffix(".stats.json").read_text())
    oldest, _ = retained_window((0, 0), ring)
    if oldest is None:
        return syncs, flushes, commits, (None, None)
    first = last = None
    with path.open() as source:
        for line in source:
            row = EVENT.search(line)
            if not row:
                continue
            tid, seconds, fraction, name, fields = row.groups()
            at = timestamp(seconds, fraction)
            if at < oldest:
                continue
            first = at if first is None else min(at, first)
            last = at if last is None else max(at, last)
            if name.startswith("ext4_sync_file_"):
                match = SYNC.match(fields)
                if not match:
                    continue
                device, ino = match.groups()
                key = tid, device, ino
                if name.endswith("_enter"):
                    sync_pending[key] = at
                elif key in sync_pending:
                    started = sync_pending.pop(key)
                    if re.search(r"\bret 0\b", fields):
                        syncs[device, int(ino), int(tid)].append((started, at))
            if name in ("jbd2_start_commit", "jbd2_end_commit"):
                match = COMMIT.match(fields)
                if match:
                    key = match.groups()
                    if name == "jbd2_start_commit":
                        commit_pending[key] = at
                    elif key in commit_pending:
                        commits[key[0]].append((commit_pending.pop(key), at))
            if name not in ("block_rq_issue", "block_rq_complete"):
                continue
            match = BLOCK_REQUEST.match(fields)
            if not match:
                continue
            device, flags, _, sectors = match.groups()
            if int(sectors) or "F" not in flags:
                continue
            # Linux reports sector 0 at issue and can report -1 at completion.
            key = device
            if name == "block_rq_issue":
                begins, active = flush_pending.get(key, (at, 0))
                flush_pending[key] = (begins, active + 1) if not active else (None, active + 1)
            elif key in flush_pending:
                begins, active = flush_pending[key]
                if active == 1:
                    del flush_pending[key]
                    if begins is not None and fields.endswith("[0]"):
                        flushes[device].append((begins, at))
                else:
                    flush_pending[key] = begins, active - 1
    capture = retained_window((first, last), ring)
    if capture[0] is None:
        return {}, {}, {}, capture
    for events in (syncs, flushes, commits):
        for key, spans in events.items():
            events[key] = [(a, b) for a, b in spans if capture[0] <= a <= b <= capture[1]]
    return syncs, flushes, commits, capture


def kernel_capture(directory):
    for name in ("proof-kernel.log", "block-scheduler.log"):
        path = directory / name
        if path.is_file():
            return kernel_intervals(path)
    return {}, {}, {}, (None, None)


def overlap(interval, others):
    """Duration covered by the union, clipped to interval."""
    start, end = interval
    point, total = start, 0
    for begin, finish in sorted(others):
        begin = max(point, begin, start)
        finish = min(end, finish)
        if finish > begin:
            total += finish - begin
            point = finish
    return total


def kernel_evidence(phase, kernel):
    syncs, flushes, commits, capture = kernel
    start, end = phase["guest_start_ns"], phase["guest_end_ns"]
    if not start or capture[0] is None or not capture[0] <= start <= end <= capture[1]:
        return {}
    interval = start, end
    evidence = {}
    if dev := phase["dev"]:
        # Decode the Linux stat(2) value even when analyzing on a macOS host.
        major = ((dev >> 8) & 0xfff) | ((dev >> 32) & 0xfffff000)
        minor = (dev & 0xff) | ((dev >> 12) & 0xffffff00)
        filesystem = f"{major},{minor}"
        evidence["observed_guest_jbd2_overlap_ns"] = overlap(interval, commits.get(filesystem, []))
        if phase["inode"] and (tid := phase.get("tid", 0)):
            sync = [(a, b) for a, b in syncs.get((filesystem, phase["inode"], tid), [])
                    if start <= a <= b <= end]
            evidence["ext4_sync_count"] = len(sync)
            if sync:
                evidence["before_ext4_sync_ns"] = min(a for a, _ in sync) - start
                evidence["ext4_sync_ns"] = overlap(interval, sync)
    if (domain := phase["domain"]) != UNKNOWN_DOMAIN:
        backing = f"{domain >> 32},{domain & 0xffffffff}"
        evidence["observed_guest_flush_overlap_ns"] = overlap(interval, flushes.get(backing, []))
    return evidence


def durable_queue_wait(phase, grants, kernel=None):
    queued = phase["ready_ns"], phase["granted_ns"]
    by_class = defaultdict(list)
    competing = []
    for holder in grants:
        begin = max(queued[0], holder["granted_ns"])
        end = min(queued[1], holder["done_ns"])
        if end > begin:
            by_class[holder["class"]].append((begin, end))
            competing.append((end - begin, holder))
    largest = []
    for duration, holder in sorted(competing, key=lambda row: row[0], reverse=True)[:4]:
        detail = dict(overlap_ns=duration, **{
            key: holder[key] for key in ("class", "phase", "op", "request")})
        if kernel is not None and (evidence := kernel_evidence(holder, kernel)):
            detail["kernel"] = evidence
        largest.append(detail)
    return dict(
        observed_durable_overlap_ns={kind: overlap(queued, spans) for kind, spans in by_class.items()},
        observed_durable_busy_ns=overlap(queued, [span for spans in by_class.values() for span in spans]),
        largest_durable_holders=largest,
    )


def stats(values):
    return {"count": len(values), **{name: percentile(values, p)
                                     for name, p in (("p50", .5), ("p95", .95), ("p99", .99), ("max", 1))}}


def checkpoint_writers(probes, leases):
    """Attribute each successful checkpoint to at most one Store writer."""
    by_process = defaultdict(lambda: defaultdict(list))
    for lease in leases:
        if lease["class"] == "control":
            by_process[lease["pid"]][lease.get("store")].append(lease)
    matched = set()
    for probe in probes:
        if not probe.get("ok", 1) or not 0 < probe["writer_ns"] <= probe["commit_ns"] <= probe["done_ns"]:
            continue
        stores = by_process.get(probe["pid"], {})
        rows = (stores.get(probe["store"], ()) if "store" in probe
                else (row for leases in stores.values() for row in leases))
        candidates = [row for row in rows
                      if row["granted_ns"] <= probe["writer_ns"] <= probe["commit_ns"]
                      <= row["released_ns"] <= probe["done_ns"]]
        if len(candidates) == 1:
            row, = candidates
            matched.add((row["pid"], row.get("store"), row["granted_ns"], row["released_ns"]))
    return matched


def checkpoint_writer_intervals(probes, leases):
    intervals = defaultdict(set)
    for pid, _, begin, end in checkpoint_writers(probes, leases):
        intervals[pid].add((begin, end))
    return intervals


def request_checkpoint_overlap(owner, holds):
    if not owner or not (start := owner.get("mono_start_ns", 0)):
        return None
    end = start + owner["total_us"] * 1000
    result = {"request_ns": overlap((start, end), holds)}
    if 0 < owner.get("body_ready_us", 0) <= owner["total_us"]:
        body = start + owner["body_ready_us"] * 1000
        result.update(before_body_ready_ns=overlap((start, body), holds),
                      after_body_ready_ns=overlap((body, end), holds))
    return result


def analyze(directory):
    attempts = []
    for name in ("s3.jsonl", "files.jsonl"):
        if (directory / name).is_file():
            with (directory / name).open() as source:
                attempts += [row for line in source if (row := json.loads(line))["kind"] == "s3_put"]
    successes = [row for row in attempts if row["result"] == "ok"]
    by_id = {row["id"]: row for row in requests(directory / "requests.log")
             if row["class"] == "s3" and row["op"] == "put"}
    publications, wire_prepared, wire_received = {}, {}, {}
    kinds = {"s3_journal put ": publications, "s3_wire prepared ": wire_prepared,
             "s3_wire receive ": wire_received}
    detail = directory / "s3-put.log"
    for line in detail.read_text().splitlines() if detail.is_file() else ():
        for prefix, detail_rows in kinds.items():
            if line.startswith(prefix):
                fields = dict(word.split("=", 1) for word in line[len(prefix):].split())
                request = int(fields.pop("request", "0"))
                if request:
                    detail_rows[request] = {name: int(number) for name, number in fields.items()}
                break
    phases, intervals = defaultdict(list), defaultdict(list)
    for row in load(directory / "journal-phases.log"):
        # The fallback domain also owns a shared software queue in each process.
        if row["op"] in ("flush", "durable_write"):
            intervals[row["pid"], row["domain"]].append(row)
        if row["class"] == "s3" and row["request"]:
            phases[row["request"]].append(row)
    kernel = kernel_capture(directory)
    checkpoint_log = directory / "s3-checkpoints.log"
    lease_log = directory / "commit-writers.log"
    holds = None
    if checkpoint_log.is_file() and lease_log.is_file():
        holds = checkpoint_writer_intervals(
            records(checkpoint_log, "s3_checkpoint_probe ", ("store",)),
            records(lease_log, "commit_writer ", ("class", "store")),
        )

    joined = []
    mark_names = ("total", "http_admitted", "bytes_admitted", "body_ready", "worker_start", "worker_done",
                  "reply_ready", "reply_sent", "receive", "ingress_wait", "bytes_wait", "slot_wait",
                  "storage_queue", "storage", "journal_queue", "commit_queue",
                  "shard_writer_wait", "put_hash_yield",
                  *(field.removesuffix("_us") for field in STORAGE_DEVICE_FIELDS))
    for attempt in successes:
        request = attempt.get("server_request")
        if request not in by_id and request not in publications and request not in phases and request not in wire_received:
            continue
        owner = by_id.get(request)
        rows = []
        for phase in phases[request]:
            queued = phase["ready_ns"], phase["granted_ns"]
            start, end = phase["guest_start_ns"], phase["guest_end_ns"]
            rows.append(dict(phase=phase["phase"], op=phase["op"], inode=phase["inode"],
                             queue_ns=queued[1] - queued[0],
                             grant_service_ns=phase["done_ns"] - phase["granted_ns"],
                             syscall_ns=end-start if start else None,
                             **durable_queue_wait(phase, intervals[phase["pid"], phase["domain"]], kernel),
                             **kernel_evidence(phase, kernel)))
        sent, headers = (attempt.get(name) for name in
                         ("body_sent_monotonic_ns", "response_headers_monotonic_ns"))
        client_stages = {}
        if sent is not None and headers is not None and attempt["start_monotonic_ns"] <= sent <= headers:
            client_stages = dict(before_body_sent=sent - attempt["start_monotonic_ns"],
                                 after_body_sent=headers - sent)
        joined.append(dict(request=request, client_ns=attempt["ns"], client_stages_ns=client_stages,
                           owner_us={name: owner[name + "_us"] for name in mark_names
                                     if name + "_us" in owner} if owner else None,
                           wire={**wire_prepared.get(request, {}), **wire_received.get(request, {})},
                           publication=publications.get(request), device_phases=rows,
                           s3_checkpoint_writer_overlap_ns=request_checkpoint_overlap(owner, holds[owner["pid"]])
                           if holds is not None and owner and owner["pid"] in holds else None))

    retained = [row["owner_us"] for row in joined if row["owner_us"] is not None]
    stages = {name: stats(values) for name in mark_names
              if (values := [row[name] for row in retained if name in row])}
    client_stages = defaultdict(list)
    for row in joined:
        for stage, elapsed in row["client_stages_ns"].items():
            client_stages[stage].append(elapsed)
    trace_ids = {row["request"] for row in joined}
    wire_metrics = defaultdict(list)
    for row in joined:
        for stage, value in row["wire"].items():
            wire_metrics[stage].append(value)
    selected = sorted(successes, key=lambda x: x["ns"], reverse=True)[:12]
    return dict(attempts=len(attempts), successful=len(successes), joined=len(joined),
                matched_s3_checkpoint_writer_intervals=sum(map(len, holds.values())) if holds is not None else None,
                joined_with_owner_tail=len(retained),
                joined_with_phase=sum(bool(row["device_phases"]) for row in joined),
                slowest_12_covered=sum(row.get("server_request") in trace_ids for row in selected),
                verified_guest_window_ns=kernel[3],
                guest_unambiguous_flushes=sum(map(len, kernel[1].values())),
                guest_jbd2_commits=sum(map(len, kernel[2].values())),
                client_ns=stats([row["ns"] for row in successes]) if successes else {},
                retained_owner_us=stages,
                wire_stats={name: stats(values) for name, values in wire_metrics.items()},
                client_stages_ns={name: stats(values) for name, values in client_stages.items()},
                slowest_joined=sorted(joined, key=lambda x: x["client_ns"], reverse=True)[:12])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cell_directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.cell_directory), indent=2))
