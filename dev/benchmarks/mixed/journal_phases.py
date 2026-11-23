#!/usr/bin/env python3
"""Count already-ready Block/S3 journal phases at observed device grants."""

from collections import defaultdict
from heapq import heappop, heappush
import json
from pathlib import Path
import sys


def load(path):
    for row in records(path, "journal_durable_phase ", ("phase", "class", "op", "commit_stage")):
        if not row["ready_ns"] <= row["granted_ns"] <= row["done_ns"]:
            raise ValueError("journal phase timestamps are out of order")
        yield row


def records(path, prefix, labels=()):
    with path.open() as source:
        for line in source:
            if line.startswith(prefix):
                yield fields(line[len(prefix):], labels)


def fields(line, labels):
    pairs = (word.split("=", 1) for word in line.split())
    return {name: value if name in labels else int(value) for name, value in pairs}


def watch_block_flush(lines, start, marker, minimum_ns):
    """Publish one completed Block FLUSH, after the workload starts."""
    prefix = "journal_durable_phase "
    for line in lines:
        if not line.startswith(prefix) or not start.is_file():
            continue
        row = fields(line[len(prefix):], ("class", "phase", "op", "commit_stage"))
        if row["class"] != "block" or row["op"] != "flush" or not row["ok"] or not row["request"]:
            continue
        begin, end = row["guest_start_ns"], row["guest_end_ns"]
        if begin > 0 and end - begin >= minimum_ns:
            pending = marker.with_suffix(".tmp")
            pending.write_text(json.dumps(row) + "\n")
            pending.replace(marker)
            return


def ready_pairs(rows):
    ordered = sorted(rows, key=lambda row: row["granted_ns"])
    by_ready = sorted(range(len(ordered)), key=lambda i: ordered[i]["ready_ns"])
    offered = {"block": [], "s3": []}
    consumed = set()
    next_ready = 0
    pairs = same_file = shorter_service_ns = 0
    for index, row in enumerate(ordered):
        while (next_ready < len(by_ready)
               and ordered[by_ready[next_ready]]["ready_ns"] <= row["granted_ns"]):
            peer = by_ready[next_ready]
            heappush(offered[ordered[peer]["class"]], peer)
            next_ready += 1
        if index in consumed:
            continue
        peers = offered["s3" if row["class"] == "block" else "block"]
        while peers and (peers[0] <= index or peers[0] in consumed):
            heappop(peers)
        if not peers:
            continue
        peer = heappop(peers)
        consumed.add(peer)
        pairs += 1
        other = ordered[peer]
        same_file += (row["dev"], row["inode"]) == (other["dev"], other["inode"])
        shorter_service_ns += min(row["done_ns"] - row["granted_ns"],
                                  other["done_ns"] - other["granted_ns"])
    return pairs, same_file, shorter_service_ns


def summarize(rows):
    timings = defaultdict(lambda: {"ok": 0, "errors": 0, "queue_ns": 0, "service_ns": 0,
                                  "read_bytes": 0, "write_bytes": 0, "durable_operations": 0,
                                  "max_queue_ns": 0, "max_service_ns": 0})
    eligible = defaultdict(list)
    for row in rows:
        key = f'{row["class"]}/{row["phase"]}'
        count = timings[key]
        count["ok" if row["ok"] else "errors"] += 1
        count["queue_ns"] += row["granted_ns"] - row["ready_ns"]
        count["service_ns"] += row["done_ns"] - row["granted_ns"]
        count["max_queue_ns"] = max(count["max_queue_ns"], row["granted_ns"] - row["ready_ns"])
        count["max_service_ns"] = max(count["max_service_ns"], row["done_ns"] - row["granted_ns"])
        if row["ok"]:
            size = row.get("completed_bytes", row["bytes"])
            if row["op"] == "read":
                count["read_bytes"] += size
            if row["op"] in ("write", "durable_write"):
                count["write_bytes"] += size
            if row["op"] in ("flush", "durable_write"):
                count["durable_operations"] += 1
        if (row["ok"] and row["class"] in ("block", "s3")
                and row["op"] in ("flush", "durable_write") and row["inode"] != 0
                and row["domain"] != (1 << 64) - 1):
            eligible[row["pid"], row["domain"], "all"].append(row)
            if row["phase"] in ("payload", "proof"):
                eligible[row["pid"], row["domain"], row["phase"]].append(row)
    groups = []
    for (_, domain, phase), group in sorted(eligible.items()):
        pairs, same_file, shorter_service = ready_pairs(group)
        groups.append({"domain": domain, "phase": phase, "operations": len(group),
                       "observed_disjoint_ready_pairs": pairs, "pairs_on_same_inode": same_file,
                       "sum_of_shorter_service_ns": shorter_service})
    return {"timings": timings, "groups": groups}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: journal_phases.py JOURNAL_PHASES_LOG")
    print(json.dumps(summarize(load(Path(sys.argv[1]))), sort_keys=True, indent=2))
