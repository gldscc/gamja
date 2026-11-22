#!/usr/bin/env python3
"""Join raw CSI writes to ublk kernel events, callbacks and owner replies."""
import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
import json
from pathlib import Path
import re

from block_scheduler import retained_window, timestamp
from put_timeline import BLOCK_REQUEST, EVENT, stats
from request_stages import requests


def within(times, start, end):
    return times[bisect_left(times, start):bisect_right(times, end)]


def kernel_timeline(path, device):
    wanted = ("block_bio_queue", "block_rq_issue", "block_rq_complete")
    sectors = defaultdict(lambda: defaultdict(list))
    trace_start = trace_end = None
    for line in path.read_text().splitlines():
        event = EVENT.search(line)
        if not event:
            continue
        _, seconds, fraction, kind, fields = event.groups()
        at = timestamp(seconds, fraction)
        trace_start = at if trace_start is None else min(at, trace_start)
        trace_end = at if trace_end is None else max(at, trace_end)
        if kind not in wanted:
            continue
        match = BLOCK_REQUEST.match(fields)
        if not match:
            continue
        disk, flags, sector, sectors_count = match.groups()
        if disk != device or not flags.startswith("W"):
            continue
        sectors[int(sector), int(sectors_count)][kind].append(at)
    raw = path.with_suffix(path.suffix + ".stats").read_text()
    per_cpu = re.split(r"(?m)^(cpu[0-9]+)\n", raw)[1:]
    capture = retained_window((trace_start, trace_end), dict(zip(per_cpu[::2], per_cpu[1::2])))
    for stages in sectors.values():
        for times in stages.values():
            times.sort()
    return sectors, capture


def analyze(folder):
    major, minor = (folder / "kernel-device-traced").read_text().split()
    sectors, capture = kernel_timeline(folder / "kernel-tail.log", f"{major},{minor}")
    callbacks = defaultdict(list)
    for row in requests(folder / "worker-trace.log"):
        if row["op"] == "write" and row.get("ublk_callback_ns") and not row["status"]:
            callbacks[row["ublk_sector"], row["ublk_sectors"]].append(row)
    owners = {}
    for path in sorted(folder.glob("owner-trace-*.log")):
        shard = int(path.stem.rsplit("-", 1)[1])
        for row in requests(path):
            owners[shard, row["id"]] = {
                key: row[key] for key in
                ("id", "status", "total_us", "storage_queue_us", "storage_us", "commit_queue_us", "device_us")
            }
    rows = [json.loads(line) for line in (folder / "sync-trace.jsonl").read_text().splitlines()]
    size = next(row["requested_bytes"] for row in reversed(rows) if "requested_bytes" in row)
    if size <= 0 or size % 512:
        raise ValueError("CSI workload request size must be sector aligned")
    eligible = exact_kernel = 0
    joined = []
    for attempt in rows:
        if "start_ns" not in attempt or attempt.get("kind") or attempt["status"]:
            continue
        start, end = attempt["start_ns"], attempt["end_ns"]
        if capture[0] is None or not capture[0] <= start <= end <= capture[1]:
            continue
        eligible += 1
        key = attempt["offset"] // 512, size // 512
        events = sectors.get(key, {})
        bios = within(events.get("block_bio_queue", []), start, end)
        issues = within(events.get("block_rq_issue", []), start, end)
        completed = within(events.get("block_rq_complete", []), start, end)
        if len(bios) != 1 or len(issues) != 1 or len(completed) != 1:
            continue
        bio, issue, done = bios[0], issues[0], completed[0]
        if not start <= bio <= issue <= done <= end:
            continue
        exact_kernel += 1
        matches = [row for row in callbacks.get(key, []) if issue <= row["ublk_callback_ns"] <= done]
        if len(matches) != 1:
            continue
        callback = matches[0]
        owner = owners.get((callback["first_owner_shard"],callback["first_owner_id"]))
        joined.append(dict(
            client_slot=attempt["slot"], frontend_id=callback["id"], owner_shard=callback["first_owner_shard"],
            owner=owner, client_ns=end-start, syscall_to_bio_ns=bio-start,
            bio_to_issue_ns=issue-bio, issue_to_callback_ns=callback["ublk_callback_ns"]-issue,
            callback_to_completion_ns=done-callback["ublk_callback_ns"], completion_to_return_ns=end-done,
            owner_rpc_ns=callback["owner_rpc_us"]*1000,
        ))
    timings = {key:stats([r[key] for r in joined]) for key in (
        "client_ns","bio_to_issue_ns","issue_to_callback_ns","callback_to_completion_ns",
        "completion_to_return_ns","owner_rpc_ns")} if joined else {}
    joined_owners = [row["owner"] for row in joined if row["owner"] is not None]
    return {
        "capture_window_ns": capture, "eligible": eligible, "exact_kernel": exact_kernel,
        "matched": len(joined), "owner_matched": len(joined_owners), "timings": timings,
        "owner_timings_us": {name: stats([row[name] for row in joined_owners]) for name in
                             ("total_us", "storage_queue_us", "storage_us", "commit_queue_us", "device_us")}
                            if joined_owners else {},
        "slowest": sorted(joined, key=lambda row: row["client_ns"], reverse=True)[:5],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.directory),indent=2))
