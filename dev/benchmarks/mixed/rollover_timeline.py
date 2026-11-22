#!/usr/bin/env python3
"""Join Block rollover reads to guest scheduler, filesystem and block I/O events."""
import argparse
import json
from bisect import bisect_left, bisect_right
from collections import defaultdict
from pathlib import Path

from block_scheduler import durations, retained_window, timeline, timestamp
from commit_timeline import records
from journal_phases import load
from put_timeline import BLOCK_REQUEST, EVENT, overlap

def kernel_reads(path, threads):
    with path.open() as source:
        states, trace_range = timeline(source, threads)
    ring = json.loads(path.with_suffix(".stats.json").read_text())
    span = retained_window(trace_range, ring)
    # Only unmerged requests with a unique sector/range and complete interval
    # get a device time. Filesystem readahead can finish outside a read call.
    bios, cache, submitted, complete = defaultdict(list), defaultdict(list), {}, defaultdict(list)
    with path.open() as source:
        for line in source:
            event = EVENT.search(line)
            if not event:
                continue
            tid, sec, frac, kind, fields = event.groups()
            at = timestamp(sec, frac)
            if span[0] is None or not span[0] <= at <= span[1]:
                continue
            if kind == "mm_filemap_add_to_page_cache":
                cache[int(tid)].append((at,))
                continue
            if kind not in ("block_bio_queue", "block_rq_issue", "block_rq_complete"):
                continue
            match = BLOCK_REQUEST.match(fields)
            if not match:
                continue
            device, flags, sector, count = match.groups()
            if not flags.startswith("R") or int(count) == 0:
                continue
            key = (device, int(sector), int(count))
            if kind == "block_bio_queue":
                bios[int(tid)].append((at, key, "A" in flags))
            elif kind == "block_rq_issue":
                inflight, _ = submitted.get(key, (0, None))
                submitted[key] = (inflight + 1, at if inflight == 0 else None)
            elif key in submitted:
                inflight, prior = submitted.pop(key)
                if inflight > 1:
                    submitted[key] = (inflight - 1, None)
                elif prior is not None and fields.endswith("[0]"):
                    complete[key].append((prior, at))
    return states, span, bios, cache, complete


def within(events, start, end):
    left = bisect_left(events, start, key=lambda event: event[0])
    right = bisect_right(events, end, key=lambda event: event[0])
    return events[left:right]


def analyze(cell):
    phases = defaultdict(list)
    for row in load(cell / "journal-phases.log"):
        if row["phase"] == "block_rollover" and row["op"] == "read":
            phases[row["request"]].append(row)
    if not phases or not all(row.get("tid") and row.get("thread_cpu_ns")
                             for rows in phases.values() for row in rows):
        raise ValueError("rollover read attribution requires the joint COW and kernel probes")
    grants = list(records(cell / "block-checkpoints.log", "block_pipeline_reuse ",
                          ("pool", "incarnation")))
    kernel = cell / "proof-kernel.log"
    tids = {row["tid"] for rows in phases.values() for row in rows}
    states, span, bios, cache, complete = kernel_reads(kernel, tids)
    parts, rows = defaultdict(list), defaultdict(list)
    for grant in grants:
        for row in phases[grant["request"]]:
            if not grant["scan_done_ns"] <= row["ready_ns"] < grant["loaded_ns"]:
                continue
            part = "proof_plan" if row["ready_ns"] < grant["planned_ns"] else (
                "root_match" if row["ready_ns"] < grant["matched_ns"] else "body")
            start, end, tid = row["guest_start_ns"], row["guest_end_ns"], row["tid"]
            submitted = within(bios[tid], start, end)
            added = within(cache[tid], start, end)
            matches = []
            for at, key, _ in submitted:
                matching = [(begin, finish) for begin, finish in complete[key] if at <= begin <= finish <= end]
                if len(matching) == 1:
                    matches.extend(matching)
            report = dict(request=row["request"], tid=tid, bytes=row["bytes"],
                          queue_ns=row["granted_ns"]-row["ready_ns"],
                          read_ns=end-start, thread_cpu_ns=row["thread_cpu_ns"],
                          scheduler=durations(states.get(tid, []), start, end, span),
                          journal_folios=len(added),
                          owner_bio_count=len(submitted),
                          readahead_bio_count=sum(is_readahead for _, _, is_readahead in submitted),
                          exact_completions=len(set(matches)),
                          exact_device_overlap_ns=overlap((start,end), matches))
            parts[part].append(report)
            rows[row["request"]].append((part, report))
    aggregate = {}
    for part, values in parts.items():
        aggregate[part] = {metric: sum(r[metric] for r in values)
                          for metric in ("bytes", "queue_ns", "read_ns", "thread_cpu_ns",
                                         "owner_bio_count", "readahead_bio_count", "journal_folios",
                                         "exact_completions", "exact_device_overlap_ns")}
        aggregate[part]["reads"] = len(values)
        aggregate[part]["reads_with_owner_bio"] = sum(r["owner_bio_count"] > 0 for r in values)
        aggregate[part]["scheduler"] = {k: sum(r["scheduler"][k] for r in values)
                                        for k in ("running", "runnable", "sleeping", "unknown")}
    clients = {row.get("server_write_request"): row for row in map(
        json.loads, (cell / "block.jsonl").read_text().splitlines())}
    body_ns = {request: sum(row["read_ns"] for part, row in reads if part == "body")
               for request, reads in rows.items()}
    slowest = max((request for request, duration in body_ns.items() if duration),
                  key=body_ns.__getitem__, default=None)
    slow_body = None
    if slowest is not None:
        client = clients.get(slowest, {})
        slow_body = {"id": slowest, "client_ns": client.get("ns"),
                     "client_result": client.get("result"),
                     "reads": [row for part, row in rows[slowest] if part == "body"]}
    return {"trace_window": span, "grant_count": len(grants),
            "prepared_grants": sum(grant.get("prepared", 0) for grant in grants),
            "moved_pages": sum(grant["moved_pages"] for grant in grants),
            "hint_entries": sorted({grant.get("hint_entries", 0) for grant in grants}),
            "aggregate": aggregate, "slow_body_request": slow_body}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cell_directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.cell_directory), indent=2))
