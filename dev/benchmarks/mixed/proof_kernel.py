#!/usr/bin/env python3
"""Capture a disposable guest tracefs instance around one mixed cell."""

import argparse
import json
from pathlib import Path
import re
import shutil
import time
from stalls import triggered


def record(root, event, predicate):
    event = root / "events" / event
    (event / "filter").write_text(predicate + "\n")
    (event / "enable").write_text("1\n")


def configure_ring(root, size_kb, rolling):
    (root / "tracing_on").write_text("0\n")
    (root / "trace_clock").write_text("mono\n")
    (root / "buffer_size_kb").write_text(f"{size_kb}\n")
    if rolling:
        (root / "options" / "overwrite").write_text("1\n")


def start(root, inode, device, pool_inode, rolling):
    root.mkdir()
    try:
        configure_ring(root, 2048 if rolling else 8192, rolling)
        for event in ("iomap_dio_rw_begin", "iomap_dio_complete", "iomap_dio_invalidate_fail"):
            record(root, f"iomap/{event}", f"ino == {inode}")
        cache_add = "filemap/mm_filemap_add_to_page_cache"
        if (root / "events" / cache_add).is_dir():
            record(root, cache_add, f"i_ino == {inode} && s_dev == {device + 1}")
        inode_filter = f"ino == {inode}" + (f" || ino == {pool_inode}" if pool_inode is not None else "")
        for event in ("ext4_sync_file_enter", "ext4_sync_file_exit", "ext4_allocate_blocks"):
            record(root, f"ext4/{event}", inode_filter)
        if pool_inode is not None:
            for event in ("jbd2_start_commit", "jbd2_end_commit"):
                record(root, f"jbd2/{event}", f"dev == {device + 1}")
            if rolling:
                for event in ("ext4_writepages", "ext4_writepages_result"):
                    record(root, f"ext4/{event}", f"ino == {pool_inode}")
        record(root, "block/block_bio_queue", f"dev == {device} || dev == {device + 1}")
        for event in ("block_rq_insert", "block_rq_issue", "block_rq_complete"):
            record(root, f"block/{event}", f"dev == {device}")
        comms = ("gamja*", "tokio-rt-worker", "jbd2/vdb1*")
        record(root, "sched/sched_switch", " || ".join(
            f'{side}_comm ~ "{comm}"' for side in ("prev", "next") for comm in comms))
        record(root, "sched/sched_wakeup", " || ".join(f'comm ~ "{comm}"' for comm in comms))
        (root / "tracing_on").write_text("1\n")
    except OSError:
        root.rmdir()
        raise


def start_client(root):
    root.mkdir()
    try:
        configure_ring(root, 512, True)
        for event in ("nfs/nfs_initiate_write", "nfs/nfs_writeback_done",
                      "nfs/nfs_direct_write_complete", "nfs/nfs_commit_done",
                      "sunrpc/xprt_transmit", "sunrpc/xprt_retransmit"):
            (root / "events" / event / "enable").write_text("1\n")
        record(root, "nfs4/nfs4_xdr_status", "error != 0 && op == 38")
        (root / "tracing_on").write_text("1\n")
    except OSError:
        root.rmdir()
        raise


def start_block_scheduler(root, device):
    root.mkdir()
    try:
        configure_ring(root, 4096 if device is not None else 2048, True)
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


def watch(root, trigger):
    while root.exists():
        if triggered(trigger):
            (root / "tracing_on").write_text("0\n")
            print(json.dumps({"frozen_monotonic_ns": time.monotonic_ns()}), flush=True)
            return
        time.sleep(.005)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("name")
    sub = parser.add_subparsers(dest="action", required=True)
    begin = sub.add_parser("start")
    begin.add_argument("inode", type=int)
    begin.add_argument("device", type=int)
    begin.add_argument("pool_inode", type=int, nargs="?")
    begin.add_argument("--rolling", action="store_true")
    sub.add_parser("start-client")
    scheduler = sub.add_parser("start-block-scheduler")
    scheduler.add_argument("device", type=int, nargs="?")
    watcher = sub.add_parser("watch")
    watcher.add_argument("trigger", type=Path)
    end = sub.add_parser("stop")
    end.add_argument("output", type=Path)
    sub.add_parser("discard")
    args = parser.parse_args()
    if not re.fullmatch(r"gamja-mixed-[a-z0-9-]{1,32}", args.name):
        parser.error("provide the unique mixed fixture name")
    root = Path("/sys/kernel/tracing/instances") / args.name
    if args.action == "start":
        start(root, args.inode, args.device, args.pool_inode, args.rolling)
    elif args.action == "start-client":
        start_client(root)
    elif args.action == "start-block-scheduler":
        start_block_scheduler(root, args.device)
    elif args.action == "watch":
        watch(root, args.trigger)
    elif args.action == "stop":
        stop(root, args.output)
    elif root.exists():
        (root / "tracing_on").write_text("0\n")
        root.rmdir()


if __name__ == "__main__":
    main()
