#!/usr/bin/env python3
"""Join Block READ tails to selected-worker states in a Linux tracefs capture."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import json
from pathlib import Path
import re

from request_stages import requests

EVENT = re.compile(r" (\d+)\.(\d+): (sched_switch|sched_wakeup): (.*)")
SWITCH = re.compile(r"prev_pid=(\d+).*?prev_state=(\S+).*?next_pid=(\d+)")
WAKE = re.compile(r"\bpid=(\d+)")


def timestamp(seconds, fraction):
    return int(seconds) * 10**9 + int(fraction[:9].ljust(9, "0"))


def timeline(lines, threads):
    states = defaultdict(list)
    first = last = None
    for line in lines:
        event = EVENT.search(line)
        if not event:
            continue
        seconds, fraction, name, fields = event.groups()
        stamp = timestamp(seconds, fraction)
        first = stamp if first is None else min(first, stamp)
        last = stamp if last is None else max(last, stamp)
        if name == "sched_switch":
            match = SWITCH.search(fields)
            if not match:
                raise ValueError("unrecognized sched_switch fields")
            previous, previous_state, following = match.groups()
            previous, following = int(previous), int(following)
            if previous in threads:
                states[previous].append((stamp, "runnable" if previous_state.startswith("R") else "sleeping"))
            if following in threads:
                states[following].append((stamp, "running"))
        else:
            match = WAKE.search(fields)
            if not match:
                raise ValueError("unrecognized sched_wakeup fields")
            tid = int(match[1])
            if tid in threads:
                states[tid].append((stamp, "wakeup"))
    for events in states.values():
        # Wake comes before switch-in when the rendering clock rounds them equally.
        order = {"sleeping": 0, "runnable": 0, "wakeup": 1, "running": 2}
        events.sort(key=lambda row: (row[0], order[row[1]]))
        for index, (stamp, state) in enumerate(events):
            if state == "wakeup":
                # A remote wake racing with a running thread can be observed before
                # that thread schedules out. Preserve confirmed running state.
                prior = events[index - 1][1] if index else "unknown"
                events[index] = stamp, "running" if prior == "running" else "runnable"
    return states, (first, last)


def retained_window(capture, stats):
    first, last = capture
    if first is None:
        return capture
    for text in stats.values():
        fields = dict(line.split(":", 1) for line in text.splitlines() if ":" in line)
        if int(fields["commit overrun"]) or int(fields["dropped events"]):
            return None, None
        if int(fields["overrun"]):
            first = max(first, timestamp(*fields["oldest event ts"].strip().split(".")))
    return first, last


def durations(events, start, finish, capture):
    result = dict(running=0, runnable=0, sleeping=0, unknown=0)
    first, last = capture
    if first is None or start < first or finish > last:
        result["unknown"] = finish - start
        return result
    index = bisect_right(events, start, key=lambda event: event[0])
    state = events[index - 1][1] if index else "unknown"
    point = start
    while index < len(events) and events[index][0] < finish:
        stamp, following = events[index]
        result[state] += stamp - point
        point, state = stamp, following
        index += 1
    result[state] += finish - point
    return result


def analyze(directory):
    retained = {row["id"]: row for row in requests(directory / "requests.log")
                if row["class"] == "block" and row["op"] == "read" and row.get("blocking_worker_tid")}
    attempts = {}
    with (directory / "block.jsonl").open() as source:
        for line in source:
            row = json.loads(line)
            if row.get("server_request") in retained:
                attempts[row["server_request"]] = row
    kernel = directory / "block-scheduler.log"
    with kernel.open() as source:
        states, capture = timeline(source, {r["blocking_worker_tid"] for r in retained.values()})
    capture = retained_window(capture, json.loads(kernel.with_suffix(".stats.json").read_text()))
    rows = []
    for request, attempt in attempts.items():
        row = retained[request]
        start, finish = row["blocking_submitted_ns"], row["blocking_started_ns"]
        if not 0 < start <= finish:
            continue
        tid = row["blocking_worker_tid"]
        states_ns = durations(states.get(tid, []), start, finish, capture)
        rows.append(dict(request=request, worker_tid=tid, client_ns=attempt["ns"],
                         submitted_ns=start, started_ns=finish, queue_ns=finish-start,
                         storage_us=row["storage_us"], device_us=row["device_us"],
                         slot_wait_us=row["slot_wait_us"], states_ns=states_ns))
    return dict(joined=len(rows), trace_window_ns=capture,
                fully_classified=sum(row["states_ns"]["unknown"] == 0 for row in rows),
                slowest_queue=sorted(rows, key=lambda x: x["queue_ns"], reverse=True)[:12],
                slowest_client=sorted(rows, key=lambda x: x["client_ns"], reverse=True)[:12])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cell_directory", type=Path)
    args = parser.parse_args()
    print(json.dumps(analyze(args.cell_directory), indent=2))
