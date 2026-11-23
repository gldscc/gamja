#!/usr/bin/env python3
"""Summarize the opt-in per-request stage records from a diagnostic cell."""

from collections import Counter, defaultdict
import json
import math
from pathlib import Path
import sys


def percentile(values, fraction):
    ordered = sorted(values)
    return ordered[math.ceil(len(ordered) * fraction) - 1]


def summary(values):
    return {
        "count": len(values),
        "mean_us": sum(values) / len(values),
        "p50_us": percentile(values, .5),
        "p95_us": percentile(values, .95),
        "p99_us": percentile(values, .99),
        "max_us": max(values),
    }


def compare_marks(row, before, after):
    start, end = row.get(before + "_us", 0), row.get(after + "_us", 0)
    if before == "bytes_admitted" and not start:
        start = row.get("admitted_us", 0)
    # Immediate admissions can occur in the same microsecond as request start.
    return end - start if end and (start or before.endswith("admitted")) and end >= start else None


def requests(path):
    for line in path.read_text().splitlines():
        if not line.startswith("io_request "):
            continue
        row = dict(field.split("=", 1) for field in line.split()[1:])
        yield {key: value if key in ("op", "class") else int(value)
               for key, value in row.items()}


STORAGE_DEVICE_FIELDS = (
    "group_mutex_wait_us", "device_queue_us", "device_us",
    "durable_device_queue_us", "durable_device_us",
)


def aggregate(rows):
    groups = defaultdict(list)
    for row in rows:
        groups[f'{row["class"]}/{row["op"]}'].append(row)
    result = {}
    for name, group in sorted(groups.items()):
        stages = defaultdict(list)
        memory_denials = Counter()
        for row in group:
            if requested := row.get("denied_memory_bytes", 0):
                memory_denials[requested, row["available_memory_bytes"], row["status"]] += 1
            for field in ("total_us", "admitted_us", "slot_wait_us", "storage_queue_us", "storage_us",
                          "receive_us", "send_us", "ingress_wait_us", "bytes_wait_us",
                          "commit_queue_us", "journal_queue_us", "approval_queue_us", "shard_writer_wait_us",
                          *STORAGE_DEVICE_FIELDS, "nfs_state_wait_us", "nfs_state_held_us",
                          "nfs_read_body_us"):
                if field in row:
                    stages[field.removesuffix("_us")].append(row[field])
            for first, last, stage in (
                ("admitted", "slot_released", "slot_hold"),
                ("bytes_admitted", "bytes_released", "byte_hold"),
                ("admitted", "body_ready", "admitted_to_body_ready"),
                ("body_ready", "worker_start", "body_ready_to_worker"),
                ("worker_start", "worker_done", "worker"),
                ("worker_done", "reply_ready", "worker_done_to_reply"),
                ("reply_ready", "slot_released", "reply_ready_to_slot_release"),
                ("reply_ready", "reply_sent", "reply_ready_to_sent"),
                ("reply_sent", "slot_released", "reply_sent_to_slot_release"),
            ):
                duration = compare_marks(row, first, last)
                if stage == "slot_hold":
                    duration = row.get("slot_held_us") or duration
                if duration is not None:
                    stages[stage].append(duration)
        slowest = sorted(group, key=lambda row: row["total_us"], reverse=True)[:5]
        result[name] = {
            "status_counts": dict(Counter(row["status"] for row in group)),
            "stages": {name: summary(values) for name, values in stages.items()},
            "observed_slot_us": sum(stages["slot_hold"]),
            "last_memory_denials": [
                dict(requested_bytes=requested, available_bytes=available, status=status, count=count)
                for (requested, available, status), count in memory_denials.most_common(10)
            ],
            "slowest": slowest,
        }
    return result


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: request_stages.py REQUESTS_LOG")
    print(json.dumps(aggregate(requests(Path(sys.argv[1]))), sort_keys=True, indent=2))
