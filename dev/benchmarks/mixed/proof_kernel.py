#!/usr/bin/env python3
"""Capture a disposable guest tracefs instance around one mixed cell."""

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import sys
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


def devices_at(path):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
    from observe import disk_for_data_path

    dev = path.stat().st_dev
    filesystem = os.major(dev) << 20 | os.minor(dev)
    name = (Path("/sys/dev/block") / f"{os.major(dev)}:{os.minor(dev)}").resolve(strict=True).name
    major, minor = map(int, (disk_for_data_path(path) / "dev").read_text().strip().split(":"))
    return major << 20 | minor, filesystem, name


def record_durable_syscalls(root, pid):
    tids = sorted(int(task.name) for task in (Path("/proc") / str(pid) / "task").iterdir())
    predicate = " || ".join(f"common_pid == {tid}" for tid in tids)
    for name in ("pwritev2", "pwrite64", "fdatasync", "fsync"):
        events = [f"syscalls/sys_{direction}_{name}" for direction in ("enter", "exit")]
        if all((root / "events" / event).is_dir() for event in events):
            for event in events:
                record(root, event, predicate)


def start(root, data_path, pool_inode, journal_inode, rolling, owner_pid):
    disk, filesystem, filesystem_name = devices_at(data_path)
    root.mkdir()
    try:
        configure_ring(root, 2048 if rolling else 8192, rolling)
        if journal_inode is not None:
            for event in ("iomap_dio_rw_begin", "iomap_dio_complete", "iomap_dio_invalidate_fail"):
                record(root, f"iomap/{event}", f"ino == {journal_inode}")
            cache_add = "filemap/mm_filemap_add_to_page_cache"
            if (root / "events" / cache_add).is_dir():
                record(root, cache_add, f"i_ino == {journal_inode} && s_dev == {filesystem}")
        fs_filter = f"dev == {filesystem}"
        inode_filter = (fs_filter if journal_inode is None else
                        f"{fs_filter} && (ino == {journal_inode} || ino == {pool_inode})")
        for event in ("ext4_sync_file_enter", "ext4_sync_file_exit", "ext4_allocate_blocks"):
            record(root, f"ext4/{event}", inode_filter)
        for event in ("jbd2_start_commit", "jbd2_end_commit"):
            record(root, f"jbd2/{event}", fs_filter)
        if rolling:
            for event in ("ext4_writepages", "ext4_writepages_result"):
                record(root, f"ext4/{event}", inode_filter)
        record(root, "block/block_bio_queue", f"dev == {disk} || dev == {filesystem}")
        for event in ("block_rq_insert", "block_rq_issue", "block_rq_complete"):
            record(root, f"block/{event}", f"dev == {disk}")
        comms = ("gamja*", "nfs-*", "tokio-rt-worker", f"jbd2/{filesystem_name}*")
        record(root, "sched/sched_switch", " || ".join(
            f'{side}_comm ~ "{comm}"' for side in ("prev", "next") for comm in comms))
        record(root, "sched/sched_wakeup", " || ".join(f'comm ~ "{comm}"' for comm in comms))
        if owner_pid is not None:
            record_durable_syscalls(root, owner_pid)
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


def start_block_scheduler(root, data_path):
    root.mkdir()
    try:
        configure_ring(root, 4096 if data_path is not None else 2048, True)
        record(root, "sched/sched_switch",
               'prev_comm == "gamja-rpc" || next_comm == "gamja-rpc"')
        record(root, "sched/sched_wakeup", 'comm == "gamja-rpc"')
        if data_path is not None:
            disk, filesystem, _ = devices_at(data_path)
            for event in ("block_rq_insert", "block_rq_issue", "block_rq_complete"):
                record(root, f"block/{event}", f"dev == {disk}")
            for event in ("ext4_sync_file_enter", "ext4_sync_file_exit"):
                record(root, f"ext4/{event}", f"dev == {filesystem}")
            for event in ("jbd2_start_commit", "jbd2_end_commit"):
                record(root, f"jbd2/{event}", f"dev == {filesystem}")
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
    begin.add_argument("data_path", type=Path)
    begin.add_argument("pool_inode", type=int)
    begin.add_argument("--journal-inode", type=int)
    begin.add_argument("--owner-pid", type=int)
    begin.add_argument("--rolling", action="store_true")
    sub.add_parser("start-client")
    scheduler = sub.add_parser("start-block-scheduler")
    scheduler.add_argument("data_path", type=Path, nargs="?")
    watcher = sub.add_parser("watch")
    watcher.add_argument("trigger", type=Path)
    end = sub.add_parser("stop")
    end.add_argument("output", type=Path)
    sub.add_parser("discard")
    args = parser.parse_args()
    if not re.fullmatch(r"gamja-mixed-[a-z0-9-]{1,32}(?:-client)?", args.name):
        parser.error("provide the unique mixed fixture name")
    root = Path("/sys/kernel/tracing/instances") / args.name
    if args.action == "start":
        start(root, args.data_path, args.pool_inode, args.journal_inode, args.rolling, args.owner_pid)
    elif args.action == "start-client":
        start_client(root)
    elif args.action == "start-block-scheduler":
        start_block_scheduler(root, args.data_path)
    elif args.action == "watch":
        watch(root, args.trigger)
    elif args.action == "stop":
        stop(root, args.output)
    elif root.exists():
        (root / "tracing_on").write_text("0\n")
        root.rmdir()


if __name__ == "__main__":
    main()
