#!/usr/bin/env python3
"""Capture a disposable guest tracefs instance around one mixed cell."""

import argparse
import json
from pathlib import Path
import re
import shutil


def record(root, event, predicate):
    event = root / "events" / event
    (event / "filter").write_text(predicate + "\n")
    (event / "enable").write_text("1\n")


def configure_ring(root, size_kb):
    (root / "tracing_on").write_text("0\n")
    (root / "trace_clock").write_text("mono\n")
    (root / "buffer_size_kb").write_text(f"{size_kb}\n")
    (root / "options" / "overwrite").write_text("1\n")


def start_block_scheduler(root, device):
    root.mkdir()
    try:
        configure_ring(root, 4096 if device is not None else 2048)
        record(root, "sched/sched_switch",
               'prev_comm == "gamja-rpc" || next_comm == "gamja-rpc"')
        record(root, "sched/sched_wakeup", 'comm == "gamja-rpc"')
        if device is not None:
            for event in ("block_rq_insert", "block_rq_issue", "block_rq_complete"):
                record(root, f"block/{event}", f"dev == {device}")
            for event in ("ext4_sync_file_enter", "ext4_sync_file_exit"):
                record(root, f"ext4/{event}", f"dev == {device + 1}")
            for event in ("jbd2_start_commit", "jbd2_end_commit"):
                record(root, f"jbd2/{event}", f"dev == {device + 1}")
        (root / "tracing_on").write_text("1\n")
    except OSError:
        root.rmdir()
        raise


def stop(root, output):
    (root / "tracing_on").write_text("0\n")
    try:
        with (root / "trace").open("rb") as source, output.open("wb") as destination:
            shutil.copyfileobj(source, destination)
        stats = {path.parent.name: path.read_text() for path in root.glob("per_cpu/*/stats")}
        output.with_suffix(".stats.json").write_text(json.dumps(stats, indent=2) + "\n")
    finally:
        root.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    sub = parser.add_subparsers(dest="action", required=True)
    scheduler = sub.add_parser("start-block-scheduler")
    scheduler.add_argument("device", type=int, nargs="?")
    end = sub.add_parser("stop")
    end.add_argument("output", type=Path)
    sub.add_parser("discard")
    args = parser.parse_args()
    if not re.fullmatch(r"gamja-mixed-[a-z0-9-]{1,32}", args.name):
        parser.error("provide the unique mixed fixture name")
    root = Path("/sys/kernel/tracing/instances") / args.name
    if args.action == "start-block-scheduler":
        start_block_scheduler(root, args.device)
    elif args.action == "stop":
        stop(root, args.output)
    elif root.exists():
        (root / "tracing_on").write_text("0\n")
        root.rmdir()


if __name__ == "__main__":
    main()
