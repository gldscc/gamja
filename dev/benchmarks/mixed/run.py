#!/usr/bin/env python3
"""Drive bounded, synchronized S3 HTTP, Block TCP RPC and Linux NFS client I/O."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
import errno
import hashlib
import http.client
import importlib.util
import json
import mmap
import os
import random
from pathlib import Path
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

from block import Block, RpcError


BENCH = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("gamja_s3_load", BENCH / "s3/run.py")
s3 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s3)
SEED = "gamja-mixed-v1"
NFS_SLOTS = 64
NFS_JOURNAL_BOOTSTRAP = "files-journal-bootstrap"
NFS_JOURNAL_INPUT = "activation-64k"
S3_REPEAT_SOURCE = "repeat-put-corpus-source"
BLOCK_ROLLOVER_PREFILL = 16_383 - 128  # Leave 128 GJPIPE02 singleton slots unused.
MAX_PER_THREAD = 65536
PACED_OPERATIONS = {"block_read", "block_write_flush", "nfs_read", "nfs_write_flush", "s3_put", "s3_get"}


def fixtures(config, volume=None):
    token = Path(config["block_token_file"]).read_text().strip()
    return Block(config["block_port"], token, bytes.fromhex(volume or config["volume"]),
                 config["shard"], config["epoch"], bytes.fromhex(config["writer"]),
                 config.get("stall_trace", False))


class TestHttpClient(s3.helper.Client):
    def __init__(self, origin):
        url = urllib.parse.urlsplit(origin)
        if url.scheme != "http" or url.username or not url.hostname or url.path or url.query or url.fragment:
            raise ValueError("expected the isolated HTTP S3 origin")
        self.settings = {"s3_url": origin}
        self.origin = url

    def connection(self, field):
        return http.client.HTTPConnection(self.origin.hostname, self.origin.port or 80, timeout=10)


def credentials(config, directory):
    form = urllib.parse.urlencode({
        "Action": "AssumeRoleWithWebIdentity", "Version": "2011-06-15",
        "RoleArn": s3.helper.ROLE, "RoleSessionName": "mixed-benchmark",
        "WebIdentityToken": (directory / "web-identity.jwt").read_text().strip(),
        "DurationSeconds": "900",
    }).encode()
    with_socket = http.client.HTTPConnection("127.0.0.1", 19445, timeout=15)
    try:
        with_socket.request("POST", "/sts", body=form,
                            headers={"Content-Type": "application/x-www-form-urlencoded"})
        response = with_socket.getresponse()
        data = response.read(16384)
        s3.require(response.status == 200, f"STS HTTP {response.status}")
    finally:
        with_socket.close()
    root = ET.fromstring(data)
    output = {key: root.findtext(".//{*}" + element) for key, element in
              [("access_key", "AccessKeyId"), ("secret_key", "SecretAccessKey"),
               ("session_token", "SessionToken")]}
    s3.require(all(output.values()), "incomplete STS result")
    raw = os.open(config["s3_credentials_file"], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(raw, "w") as stream:
        json.dump(output, stream)


def payload(work, worker, operation, size):
    return hashlib.shake_256(f"{SEED}:{work}:{worker}:{operation}".encode()).digest(size)


def files_activation_body(size):
    return payload("nfs-activate-journal", 0, 0, size)


def s3_repeat_body(size):
    return payload("s3-repeat-seeded-body", 0, 0, size)


def repeated_nfs_write(sequence, percent):
    return (sequence + 1) * percent // 100 > sequence * percent // 100


def request_http(connection, client, credentials, verb, key, data=b"", size=16384):
    path = "/objects/" + key
    headers = s3.signed(client, credentials, verb, path, data)
    connection.connect()
    return connection.call(verb, path, data, headers, size)


def xml_error(data):
    try:
        code = ET.fromstring(data).findtext(".//{*}Code")
    except ET.ParseError:
        return "invalid"
    return code if code in s3.helper.SAFE_S3_CODES else "other"


def summary(rows, seconds):
    result = {}
    names = sorted({row["kind"] for row in rows})
    for name in names:
        relevant = [row for row in rows if row["kind"] == name]
        successes = [row for row in relevant if row["result"] == "ok"]
        success_bytes = sum(row["bytes"] for row in successes)
        result[name] = {
            "attempts": len(relevant),
            "ok": len(successes),
            "outcomes": dict(Counter(row["result"] for row in relevant)),
            "details": dict(Counter(row["detail"] for row in relevant if "detail" in row)),
            "attempt_ops_s": len(relevant) / seconds,
            "success_ops_s": len(successes) / seconds,
            "goodput_mib_s": success_bytes / (1048576 * seconds),
            "success_bytes": success_bytes,
            "latency": s3.quantiles([row["ns"] for row in relevant]),
            "success_latency": s3.quantiles([row["ns"] for row in successes]),
            "write_latency": s3.quantiles([row["write_ns"] for row in relevant if "write_ns" in row]),
            "flush_latency": s3.quantiles([row["flush_ns"] for row in relevant if "flush_ns" in row]),
            "retries": 0,
        }
        if relevant and "repeated_body" in relevant[0]:
            result[name]["repeated_body_attempts"] = sum(row["repeated_body"] for row in relevant)
            result[name]["repeated_body_successes"] = sum(row["repeated_body"] for row in successes)
    return result


def prepare_nfs(config, seed_dir=None):
    mount = Path(config["nfs_mount"])
    s3.require(os.path.ismount(mount), "benchmark NFS mount is not mounted")
    size = config["nfs_bytes"]
    file = mount / "read-source"
    with file.open("xb") as out:
        for i in range(NFS_SLOTS):
            out.write(payload("nfs-read", 0, i, size))
        out.flush()
        os.fsync(out.fileno())
    if not config.get("files_journal"):
        return
    s3.require(seed_dir is not None and size == 65536, "Files journal needs a 64 KiB seed fixture")
    for worker in range(config["nfs_write_workers"]):
        with (mount / f"mixed-mixed-{worker}").open("xb") as out:
            for slot in range(NFS_SLOTS):
                out.write(payload("nfs-write-seed", worker, slot, size))
            out.flush()
            os.fsync(out.fileno())
    bootstrap = mount / NFS_JOURNAL_BOOTSTRAP
    for index, target in enumerate((bootstrap, mount / "durable-sentinel")):
        with target.open("xb") as out:
            out.write(payload("nfs-fixture-seed", index, 0, size))
            out.flush()
            os.fsync(out.fileno())
    attrs = bootstrap.stat()
    # Dataset 1 is the lab's legacy slot 0. A small wire file ID equals the Pool inode.
    s3.require(1 < attrs.st_ino < 2**32 and attrs.st_size == size,
               "unexpected NFS journal bootstrap inode or size")
    input_file = seed_dir / NFS_JOURNAL_INPUT
    with input_file.open("xb") as out:
        out.write(files_activation_body(size))
    input_file.chmod(0o644)
    print(json.dumps({"inode": attrs.st_ino, "bytes": size}))


def nfs_journal_block(path, size, data=None, *, offset=0, file_size=None):
    s3.require(size == 65536 and (data is None or len(data) == size),
               "Files journal fixture requires one 64 KiB block")
    file_size = size if file_size is None else file_size
    s3.require(0 <= offset <= file_size - size and offset % size == 0, "invalid Files fixture offset")
    flags = os.O_RDONLY if data is None else os.O_RDWR
    fd = os.open(path, flags | os.O_DIRECT)
    try:
        s3.require(os.fstat(fd).st_size == file_size, "Files journal fixture must already be sized")
        with mmap.mmap(-1, size) as buffer:
            if data is None:
                s3.require(os.preadv(fd, [buffer], offset) == size, "short Files journal read")
                return buffer[:]
            buffer[:] = data
            s3.require(os.pwritev(fd, [buffer], offset) == size, "short Files journal overwrite")
            os.fsync(fd)
    finally:
        os.close(fd)


def verify_files_seed(config):
    mount = Path(config["nfs_mount"])
    s3.require(config.get("files_journal") and os.path.ismount(mount),
               "Files seed verification requires the journal fixture mount")
    size = config["nfs_bytes"]
    actual = nfs_journal_block(mount / NFS_JOURNAL_BOOTSTRAP, size)
    s3.require(actual == files_activation_body(size),
               "offline Files journal approval differs after reopen")
    if config.get("nfs_hot_overwrites"):
        for worker in range(config["nfs_write_workers"]):
            path = mount / f"mixed-mixed-{worker}"
            actual = nfs_journal_block(path, size, file_size=NFS_SLOTS * size)
            s3.require(actual == payload("nfs-write-seed", worker, 0, size),
                       "hot NFS seed differs after reopen")


def verify_hot_overwrites(config, directory, name):
    s3.require(config.get("nfs_hot_overwrites"), "hot NFS recovery requires its own fixture")
    latest = {}
    acknowledged = set()
    role = "paired" if config.get("nfs_paired_writes") else "files"
    with (directory / f"{role}.jsonl").open() as rows:
        for line in rows:
            row = json.loads(line)
            if "hot_slot" not in row:
                continue
            key = row["worker"], row["hot_slot"]
            if row["result"] == "ok":
                acknowledged.add(key)
            if key not in latest or row["sequence"] > latest[key]["sequence"]:
                latest[key] = row
    size = config["nfs_bytes"]
    mount = Path(config["nfs_mount"])
    worker_slots = {(worker, 0) for worker in range(config["nfs_write_workers"])}
    s3.require(worker_slots <= acknowledged and acknowledged == latest.keys(),
               "missing acknowledged hot NFS writes")
    for (worker, slot), row in latest.items():
        # Each worker writes its own file serially. A failed last unique write has unknown bytes.
        s3.require(row["repeated_body"] or row["result"] == "ok",
                   "last unique hot overwrite has no verified acknowledgement")
        expected = (payload("nfs-write-seed", worker, 0, size) if row["repeated_body"]
                    else payload(name, worker, row["sequence"], size))
        path = mount / f"mixed-{name}-{worker}"
        actual = nfs_journal_block(path, size, offset=slot * size, file_size=NFS_SLOTS * size)
        s3.require(actual == expected, "hot NFS block differs after SIGKILL and reopen")
    print(json.dumps({"verified_blocks_after_reopen": len(latest)}))


def finish_attempt(row, started, trace):
    ended = time.monotonic_ns()
    row["ns"] = ended - started
    if trace:
        row.update(start_monotonic_ns=started, end_monotonic_ns=ended, end_wall_ns=time.time_ns())


def nfs_worker(config, name, worker, read, tail_trigger=None):
    mount = Path(config["nfs_mount"])
    size = config["nfs_bytes"]
    path = mount / ("read-source" if read else f"mixed-{name}-{worker}")
    mode = "nfs_read" if read else "nfs_write_flush"
    trace = config.get("stall_trace", False)
    if read:
        flags = os.O_RDONLY
    elif config.get("files_journal"):
        flags = os.O_RDWR
    else:
        flags = os.O_CREAT | os.O_EXCL | os.O_RDWR
    fd = os.open(path, flags | os.O_DIRECT, 0o600)
    buf = mmap.mmap(-1, size)
    view = memoryview(buf)
    try:
        if not read and config.get("files_journal"):
            s3.require(os.fstat(fd).st_size == NFS_SLOTS * size,
                       "NFS write corpus differs from the seeded journal fixture")
        repeat_percent = 0 if read else config.get("nfs_repeat_percent", 0)
        hot = not read and config.get("nfs_hot_overwrites", False)
        repeat_body = None
        if repeat_percent:
            repeat_body = payload("nfs-write-seed", worker, 0, size) if hot else files_activation_body(size)
        # Fault in the aligned client buffer before opening the measurement interval.
        view[:] = bytes(size)
        sequence = yield (mode, None)
        while True:
            offset = (sequence % NFS_SLOTS) * size
            if not read:
                repeated = repeat_body is not None and repeated_nfs_write(sequence, repeat_percent)
                view[:] = repeat_body if repeated else payload(name, worker, sequence, size)
            row = {"kind": mode, "now_ns": time.time_ns(), "bytes": size, "result": "ok"}
            if hot:
                # A mixed cell puts unique writes in the second slot so the first stays identical.
                slot = int(not repeated and repeat_percent != 0)
                offset = slot * size
                row.update(hot_slot=slot, worker=worker, sequence=sequence)
            if hot or repeat_body is not None:
                row["repeated_body"] = repeated
            if trace:
                row["nfs_offset"] = offset
            mark = time.monotonic_ns()
            try:
                if read:
                    count = os.preadv(fd, [view], offset)
                else:
                    count = os.pwritev(fd, [view], offset)
                    row["write_ns"] = time.monotonic_ns() - mark
                    flush = time.monotonic_ns()
                    os.fsync(fd)
                    row["flush_ns"] = time.monotonic_ns() - flush
                if count != size:
                    row.update(result="error", detail="short I/O")
            except OSError as e:
                row.update(result="backpressure" if e.errno in (errno.EAGAIN, errno.EBUSY) else "error",
                           detail=f"errno={e.errno}")
            finish_attempt(row, mark, trace)
            if (tail_trigger is not None and row["result"] == "ok"
                    and row["ns"] >= config["nfs_write_tail_ms"] * 1_000_000):
                try:
                    with tail_trigger.open("x") as output:
                        json.dump({"worker": worker, "sequence": sequence, "offset": offset,
                                   "client_tid": threading.get_native_id(),
                                   "start_monotonic_ns": mark, "end_monotonic_ns": mark + row["ns"],
                                   "end_wall_ns": row.get("end_wall_ns", time.time_ns()),
                                   "write_ns": row["write_ns"], "flush_ns": row["flush_ns"],
                                   "ns": row["ns"]}, output)
                except FileExistsError:
                    pass
            if read and row["result"] == "ok" and view != payload("nfs-read", 0, sequence % NFS_SLOTS, size):
                row.update(result="error", detail="read verification")
            sequence = yield (mode, row)
    finally:
        view.release()
        buf.close()
        os.close(fd)


def nfs_paired_writer(config, name):
    from nfs_group import Pairs

    size = config["nfs_bytes"]
    percent = config.get("nfs_repeat_percent", 0)
    trace = config.get("stall_trace", False)
    mode = "nfs_write_flush"
    conn = Pairs(config["nfs_server"], config["nfs_port"])
    try:
        handles = [conn.handle(f"mixed-{name}-{worker}") for worker in range(2)]
        s3.require(handles[0] != handles[1], "NFS pair requires distinct file handles")
        seeds = [payload("nfs-write-seed", worker, 0, size) for worker in range(2)]
        seq = yield (mode, None)
        while True:
            requests, rows = [], []
            for worker, handle in enumerate(handles):
                # At 50%, each pair carries one repeated and one unique edit.
                repeated = repeated_nfs_write(seq + worker, percent)
                slot = int(not repeated and percent != 0)
                requests.append((handle, slot * size, seeds[worker] if repeated else payload(name, worker, seq, size)))
                rows.append({"kind": mode, "bytes": size, "hot_slot": slot, "worker": worker,
                             "sequence": seq, "repeated_body": repeated})
            wall, started, results = conn.write_pair(requests, trace)
            for row, (acknowledged, ended, end_wall) in zip(rows, results):
                row.update(now_ns=wall, ns=ended - started, write_ns=ended - started,
                           result="ok" if acknowledged else "backpressure")
                if trace:
                    row.update(start_monotonic_ns=started, end_monotonic_ns=ended, end_wall_ns=end_wall)
            seq = yield (mode, rows)
    finally:
        conn.close()


def prepare_block(config):
    client = fixtures(config)
    try:
        for offset in range(0, BLOCK_READ_WINDOW * config["block_workers"], 65536):
            client.write(offset, payload("block-read", 0, offset, 65536))
        client.flush()
    finally:
        client.close()


BLOCK_READ_WINDOW = 4 * 1024**2


def block_read_worker(config, worker, corpus):
    client = fixtures(config)
    rng = random.Random(f"{SEED}:block-read:{worker}")
    size = config["block_bytes"]
    trace = config.get("stall_trace", False)
    try:
        yield ("block_read", None)
        while True:
            offset = rng.randrange(BLOCK_READ_WINDOW // size) * size
            start = time.monotonic_ns()
            row = {"kind": "block_read", "now_ns": time.time_ns(), "bytes": size, "result": "ok"}
            try:
                data = client.read(offset, size)
                finish_attempt(row, start, trace)
                if data != corpus[offset:offset + size]:
                    row.update(result="error", detail="read verification")
            except (RpcError, OSError, http.client.HTTPException, ValueError) as e:
                finish_attempt(row, start, trace)
                row.update(result="error", detail=type(e).__name__)
                client.close()
            if client.trace_id is not None:
                row["server_request"] = client.trace_id
            yield ("block_read", row)
    finally:
        client.close()


def nfs_rename_worker(config, worker):
    root = Path(config["nfs_mount"])
    source, target = (root / f"rename-{worker}-{suffix}" for suffix in ("a", "b"))
    source.touch(exist_ok=False)
    yield ("nfs_rename", None)
    while True:
        row = {"kind": "nfs_rename", "now_ns": time.time_ns(), "bytes": 0, "result": "ok"}
        start = time.perf_counter_ns()
        try:
            source.rename(target)
            source, target = target, source
        except OSError as e:
            row.update(result="error", detail=f"errno={e.errno}")
        row["ns"] = time.perf_counter_ns() - start
        yield ("nfs_rename", row)


def block_old_cycle_anchor(config):
    size = config["block_bytes"]
    return config["block_capacity"] - 2 * size, payload("block-old-cycle-anchor", 0, 0, size)


def block_rollover_live_prefix(config):
    size = config["block_bytes"]
    start = BLOCK_READ_WINDOW * config["block_workers"]
    for index in range(config.get("block_rollover_live_prefix", 0)):
        yield start + index * size, payload("block-rollover-live", 0, index, size)


def prefill_block_rollover(config):
    size = config["block_bytes"]
    window = BLOCK_READ_WINDOW * config["block_workers"]
    anchor_at, anchor = block_old_cycle_anchor(config)
    s3.require(config.get("block_rollover_prefill") and size == 4096 and window <= anchor_at,
               "rollover prefill requires disjoint 4 KiB Block fixture ranges")
    cold_pages = config.get("block_rollover_live_prefix", 0)
    s3.require(0 <= cold_pages < BLOCK_ROLLOVER_PREFILL - 1 and window + cold_pages * size <= anchor_at,
               "rollover live prefix overlaps the recovery sentinels")
    client = fixtures(config)
    acknowledged = 0
    try:
        client.write(anchor_at, anchor)
        client.flush()
        acknowledged += 1
        for offset, data in block_rollover_live_prefix(config):
            client.write(offset, data)
            client.flush()
            acknowledged += 1
        for sequence in range(BLOCK_ROLLOVER_PREFILL - acknowledged):
            if acknowledged % 2048 == 0:
                client.close()
            offset = sequence * size % window
            client.write(offset, payload("block-rollover-prefill", 0, sequence, size))
            client.flush()
            acknowledged += 1
    except (OSError, http.client.HTTPException, RpcError) as error:
        raise RuntimeError(f"Block prefill lost progress after {acknowledged} acknowledged writes") from error
    finally:
        client.close()
    print(json.dumps({"acknowledged_writes": acknowledged, "anchor_offset": anchor_at,
                      "live_prefix_pages": cold_pages}))


def block_worker(config, name, worker, random_offsets=False, flush_only=False):
    volumes = config.get("block_volumes")
    client = fixtures(config, volumes[worker] if volumes else None)
    size = config["block_bytes"]
    # 4 MiB per worker, distinct from the post-crash sentinel.
    window = BLOCK_READ_WINDOW
    kind = "block_flush" if flush_only else "block_write_flush"
    trace = config.get("stall_trace", False)
    rng = random.Random(f"{SEED}:block-write:{worker}")
    paced = bool(config.get("block_offered_rate", 0) or config.get("offered_rates", {}).get(kind))
    previous = -1
    try:
        sequence = yield (kind, None)
        while True:
            body = None if flush_only else payload(name, worker, sequence, size)
            if random_offsets:
                if paced:
                    # Missed ticks still belong to the same deterministic input sequence.
                    for _ in range(previous + 1, sequence):
                        rng.randrange(window // size)
                    previous = sequence
                slot = rng.randrange(window // size)
            else:
                slot = sequence % (window // size)
            offset = (0 if volumes else worker * window) + slot * size
            row = {"kind": kind, "now_ns": time.time_ns(), "bytes": 0 if flush_only else size, "result": "ok"}
            mark = time.monotonic_ns()
            stage = "write" if body is not None else "flush"
            try:
                if body is not None and config.get("block_write_and_flush", False):
                    client.write_and_flush(offset, body)
                else:
                    if body is not None:
                        client.write(offset, body)
                        if client.trace_id is not None:
                            row["server_write_request"] = client.trace_id
                        row["write_ns"] = time.monotonic_ns() - mark
                    flush = time.monotonic_ns()
                    stage = "flush"
                    client.flush()
                    row["flush_ns"] = time.monotonic_ns() - flush
            except RpcError as e:
                row.update(result="unknown" if "write_ns" in row or e.tag == 6
                           else "backpressure" if e.tag == 5 else "error", detail=str(e))
            except (OSError, http.client.HTTPException, ValueError) as e:
                row.update(result="unknown", detail=type(e).__name__)
                client.close()
            if client.trace_id is not None:
                row[f"server_{stage}_request"] = client.trace_id
            finish_attempt(row, mark, trace)
            sequence = yield (kind, row)
    finally:
        client.close()


def s3_worker(config, name, worker, read=False):
    client = TestHttpClient(config["s3_url"])
    credentials = json.loads(Path(config["s3_credentials_file"]).read_text())
    connection = s3.Persistent(client, 10)
    kind = "s3_get" if read else "s3_put"
    trace = config.get("stall_trace", False)
    size = config["s3_bytes"]
    repeat = not read and config.get("s3_repeat_puts", False)
    repeat_body = s3_repeat_body(size) if repeat else None
    try:
        connection.connect()
        expected = payload("s3-get", worker, 0, size) if read else None
        if read:
            status, _, _ = request_http(connection, client, credentials, "PUT", f"read-source/{worker}", expected)
            s3.require(status == 200, f"S3 GET preload HTTP {status}")
        sequence = yield (kind, None)
        while True:
            prepare_started = time.monotonic_ns() if trace else 0
            body = repeat_body
            if read:
                body = b""
            elif not repeat:
                body = payload(name, worker, sequence, size)
            key = f"/objects/mixed/{name}/{worker}/{sequence}"
            if config.get("s3_owner_ranges"):
                owner = config.get("s3_owner_range", "both")
                prefix = "z" if owner == "right" or (owner == "both" and worker % 2) else "a"
                key = f"/objects/{prefix}/{name}/{worker}/{sequence}"
            if read:
                key = f"/objects/read-source/{worker}"
            verb = "GET" if read else "PUT"
            headers = s3.signed(client, credentials, verb, key, body)
            # Stagger pauses over a fixed subset without changing the pacing schedule.
            body_pause_ms = config.get("s3_body_pause_ms", 0) if not read and sequence % 2 == 0 else 0
            row = {"kind": kind, "now_ns": time.time_ns(), "bytes": size, "result": "ok"}
            mark = time.monotonic_ns()
            if trace:
                row["client_prepare_start_ns"] = prepare_started
                row["client_prepare_end_ns"] = mark
            try:
                connection.connect()
                status, data, response_headers = connection.call(
                    verb, key, body, headers, size if read else 16384,
                    timing=row if trace or body_pause_ms else None, body_pause_ms=body_pause_ms)
                if trace and (request_id := response_headers.get("x-gamja-io-trace", "")).isdigit():
                    row["server_request"] = int(request_id)
                if status != 200:
                    code = xml_error(data)
                    row.update(result="backpressure" if code == "SlowDown" or status == 429 else "error",
                               detail=f"{status}/{code}")
                elif read and data != expected:
                    row.update(result="error", detail="read verification")
            except (OSError, http.client.HTTPException, s3.Failure) as e:
                row.update(result="unknown", detail=type(e).__name__)
                connection.close()
            finish_attempt(row, mark, trace)
            if repeat and row["result"] == "ok":
                row.update(s3_repeat_ack_key=key, s3_repeat_worker=worker, s3_repeat_sequence=sequence)
            sequence = yield (kind, row)
    finally:
        connection.close()


def block_slot_count(start, deadline, workers, rate):
    period_numerator = workers * 1_000_000_000
    return ((deadline - start) * rate + period_numerator - 1) // period_numerator


def paced_block_slots(start, deadline, workers, rate, count):
    # All existing Block workers get the same burst times. An expired slot is
    # discarded by the worker instead of queuing or chasing earlier bursts.
    period_numerator = workers * 1_000_000_000
    for slot in range(count):
        planned = start + slot * period_numerator // rate
        expires = min(deadline, start + (slot + 1) * period_numerator // rate)
        remaining = planned - time.monotonic_ns()
        if remaining > 0:
            time.sleep(remaining / 1e9)
        yield slot, planned, expires


def paced_slots(start, deadline, workers, rate, worker):
    """Assign distinct global ticks to workers; a tick expires before the next one opens."""
    ticks = range(worker, block_slot_count(start, deadline, 1, rate), workers)
    if len(ticks) > MAX_PER_THREAD:
        raise ValueError("paced load exceeds the per-worker sample guard")
    slots = (
        (sequence, tick, start + tick * 1_000_000_000 // rate,
         min(deadline, start + (tick + 1) * 1_000_000_000 // rate))
        for sequence, tick in enumerate(ticks)
    )
    return len(ticks), slots


def wait_for_slots(slots, deadline, clock=None, sleep=None):
    clock = time.monotonic_ns if clock is None else clock
    sleep = time.sleep if sleep is None else sleep
    for sequence, tick, planned, expires in slots:
        now = clock()
        while now < planned:
            sleep((planned - now) / 1e9)
            now = clock()
        if now >= deadline:
            return
        if now < expires:
            yield sequence, tick, planned, expires, now


def run(config, role, label, directory, protocols, seconds):
    offered = config.get("offered_rates", {})
    if (not isinstance(offered, dict) or not offered.keys() <= PACED_OPERATIONS
            or any(type(rate) is not int or rate <= 0 for rate in offered.values())):
        raise ValueError("invalid fixed offered rates")
    if role == "paired" and "nfs_write_flush" in offered:
        raise ValueError("fixed NFS WRITE pacing requires one WRITE per generator attempt")
    group = []
    if role == "paired":
        if "nfs" in protocols and config.get("nfs_paired_writes"):
            group.append(nfs_paired_writer(config, label))
    elif role == "block":
        if "block" in protocols or "block-random" in protocols:
            group += [block_worker(config, label, i, "block-random" in protocols)
                      for i in range(config["block_workers"])]
        if "block-flush" in protocols:
            group += [block_worker(config, label, i, flush_only=True)
                      for i in range(config["block_workers"])]
        if "block-read" in protocols:
            corpus = b"".join(payload("block-read", 0, offset, 65536)
                              for offset in range(0, BLOCK_READ_WINDOW, 65536))
            group += [block_read_worker(config, i, corpus) for i in range(config["block_workers"])]
    else:
        if "s3" in protocols:
            group += [s3_worker(config, label, i) for i in range(config["s3_workers"])]
        if "s3-get" in protocols:
            group += [s3_worker(config, label, i, True) for i in range(config["s3_workers"])]
        if "nfs-rename" in protocols:
            group += [nfs_rename_worker(config, i) for i in range(config["nfs_write_workers"])]
        if "nfs" in protocols:
            group += [nfs_worker(config, label, i, True) for i in range(config["nfs_read_workers"])]
            if not config.get("nfs_paired_writes"):
                trigger = directory / "nfs-write-tail.json" if config.get("nfs_write_tail_ms") else None
                group += [nfs_worker(config, label, i, False, trigger)
                          for i in range(config["nfs_write_workers"])]
    if not group:
        raise ValueError("empty benchmark group")

    barrier = threading.Barrier(len(group) + 1, timeout=45)
    ready = threading.Event()
    timing = {}
    kinds = [None] * len(group)
    phase = [0] * len(group)

    def worker(index, source):
        rows = []
        try:
            kind, _ = next(source)
            kinds[index] = kind
            barrier.wait()
            if not ready.wait(45):
                raise TimeoutError("group gate")
            started = time.time_ns()
            rate = offered.get(kind, 0)
            legacy_block = not rate and kind == "block_write_flush" and config.get("block_offered_rate", 0)
            pacing = None
            if rate:
                count, slots = paced_slots(timing["start"], timing["deadline"],
                                          timing["workers"][kind], rate, phase[index])
                schedule = wait_for_slots(slots, timing["deadline"])
                pacing = dict(kind=kind, offered_rate=rate, planned=count, attempted=0,
                              first_launch_offset_ns=None, last_launch_offset_ns=None, max_lag_ns=0,
                              completed_after_deadline=0, max_completion_overrun_ns=0)
            elif legacy_block:
                rate = config["block_offered_rate"]
                workers = config["block_workers"]
                count = block_slot_count(timing["start"], timing["deadline"], workers, rate)
                if count > MAX_PER_THREAD:
                    raise ValueError("paced Block load exceeds the sample guard")
                schedule = ((sequence, sequence, planned, expires, None)
                            for sequence, planned, expires in paced_block_slots(
                                timing["start"], timing["deadline"], workers, rate, count))
            else:
                schedule = ((sequence, None, None, None, None) for sequence in range(MAX_PER_THREAD))
            max_lag = 0
            for sequence, tick, planned, expires, launch in schedule:
                now = time.monotonic_ns() if launch is None else launch
                if now >= timing["deadline"]:
                    break
                if expires is not None and now >= expires:
                    continue
                if planned is not None:
                    max_lag = max(max_lag, now - planned)
                if pacing is not None:
                    offset = now - timing["start"]
                    if pacing["first_launch_offset_ns"] is None:
                        pacing["first_launch_offset_ns"] = offset
                    pacing["last_launch_offset_ns"] = offset
                    pacing["attempted"] += 1
                _, row = source.send(sequence)
                if pacing is not None:
                    if isinstance(row, list):
                        raise ValueError("fixed pacing requires exactly one logical attempt per slot")
                    row["offered_slot"] = tick
                    overrun = time.monotonic_ns() - timing["deadline"]
                    if overrun > 0:
                        pacing["completed_after_deadline"] += 1
                        pacing["max_completion_overrun_ns"] = max(pacing["max_completion_overrun_ns"], overrun)
                if isinstance(row, list):
                    rows.extend(row)
                else:
                    rows.append(row)
            else:
                if not rate:
                    raise RuntimeError("benchmark reached its sample guard")
            if pacing is not None:
                pacing["max_lag_ns"] = max_lag
            legacy = dict(planned=count, sent=len(rows), max_lag_ns=max_lag) if legacy_block else None
            return started, rows, pacing, legacy
        except BaseException:
            barrier.abort()
            raise
        finally:
            source.close()

    observe_mount = role == "files" and bool({"nfs", "nfs-rename"} & protocols)
    with ThreadPoolExecutor(max_workers=len(group)) as executor:
        tasks = [executor.submit(worker, index, source) for index, source in enumerate(group)]
        barrier.wait()
        workers = Counter()
        for index, kind in enumerate(kinds):
            phase[index] = workers[kind]
            workers[kind] += 1
        timing["workers"] = workers
        initial_nfs = mount_operations(config) if observe_mount else {}
        (directory / f"{role}.ready").touch()
        deadline = time.monotonic() + 45
        while not (directory / "go").exists():
            if time.monotonic() > deadline:
                raise TimeoutError("cross-VM gate")
            time.sleep(.001)
        started_wall = time.time_ns()
        start = time.monotonic_ns()
        cpu = time.process_time_ns()
        timing["start"] = start
        timing["deadline"] = start + int(seconds * 1e9)
        ready.set()
        outcome = [task.result() for task in tasks]
        pacing = [entry for _, _, entry, _ in outcome if entry is not None]
        legacy_pacing = [entry for _, _, _, entry in outcome if entry is not None]
        if pacing or legacy_pacing:
            remaining = timing["deadline"] - time.monotonic_ns()
            if remaining > 0:
                time.sleep(remaining / 1e9)
        finish = time.monotonic_ns()
        elapsed = (finish - start) / 1e9
        process_cpu = time.process_time_ns() - cpu
    rows = [row for _, result, _, _ in outcome for row in result]
    with (directory / f"{role}.jsonl").open("x") as output:
        for row in sorted(rows, key=lambda row: row["now_ns"]):
            output.write(json.dumps(row, separators=(",", ":")) + "\n")
    result = dict(role=role, cell=label, start_wall_ns=started_wall,
                  start_monotonic_ns=start, finish_monotonic_ns=finish,
                  worker_start_skew_ns=max(w for w, _, _, _ in outcome) - min(w for w, _, _, _ in outcome),
                  seconds=elapsed, client_cpu_ns=process_cpu, metrics=summary(rows, elapsed))
    if pacing:
        result["pacing_window_seconds"] = seconds
        result["deadline_monotonic_ns"] = timing["deadline"]
        result["pacing"] = {}
        for kind in sorted({entry["kind"] for entry in pacing}):
            entries = [entry for entry in pacing if entry["kind"] == kind]
            planned = sum(entry["planned"] for entry in entries)
            attempted = sum(entry["attempted"] for entry in entries)
            result["pacing"][kind] = dict(offered_rate=offered[kind], planned=planned,
                attempted=attempted, missed=planned - attempted,
                max_lag_ns=max(entry["max_lag_ns"] for entry in entries),
                first_launch_offset_ns=min((entry["first_launch_offset_ns"] for entry in entries if entry["attempted"]), default=None),
                last_launch_offset_ns=max((entry["last_launch_offset_ns"] for entry in entries if entry["attempted"]), default=None),
                completed_after_deadline=sum(entry["completed_after_deadline"] for entry in entries),
                max_completion_overrun_ns=max(entry["max_completion_overrun_ns"] for entry in entries))
        result["metrics"].update(summary([row for row in rows if row["kind"] in result["pacing"]], seconds))
    if legacy_pacing:
        planned = sum(entry["planned"] for entry in legacy_pacing)
        sent = sum(entry["sent"] for entry in legacy_pacing)
        result["block_pacing"] = dict(offered_rate=config["block_offered_rate"],
                                      planned=planned, sent=sent, missed=planned - sent,
                                      max_lag_ns=max(entry["max_lag_ns"] for entry in legacy_pacing))
    if observe_mount:
        result["nfs_mount"] = nfs_mount_info(config)
        result["nfs_rpc_delta"] = {
            op: {key: value - initial_nfs.get(op, {}).get(key, 0) for key, value in final.items()}
            for op, final in mount_operations(config).items()
        }
    (directory / f"{role}.json").write_text(json.dumps(result, indent=2) + "\n")


def nfs_mount_info(config):
    mount = str(Path(config["nfs_mount"]).resolve())
    for line in Path("/proc/mounts").read_text().splitlines():
        source, location, kind, options, *_ = line.split()
        if mount == location and kind == "nfs4":
            return {"source": source, "mode": "O_DIRECT", "options": options}
    raise ValueError("NFS fixture is not a Linux nfs4 mount")


def mount_operations(config):
    active = False
    result = {}
    for line in Path("/proc/self/mountstats").read_text().splitlines():
        if line.startswith("device "):
            active = " mounted on " + config["nfs_mount"] + " with fstype nfs4" in line
        if active:
            fields = line.split()
            if fields and fields[0] in {"READ:", "WRITE:", "COMMIT:", "RENAME:"} and len(fields) >= 9:
                values = [int(field) for field in fields[1:9]]
                keys = ("requests", "transmissions", "timeouts", "sent_bytes", "received_bytes",
                        "queue_ms", "rtt_ms", "execution_ms")
                result[fields[0][:-1]] = dict(zip(keys, values))
    return result


def nfs_sentinel(config, data, verify):
    s3.require(os.path.ismount(config["nfs_mount"]), "NFS fixture needs a mount")
    target = Path(config["nfs_mount"]) / "durable-sentinel"
    if config.get("files_journal"):
        actual = nfs_journal_block(target, len(data), None if verify else data)
        if verify:
            s3.require(actual == data, "journaled NFS sentinel differs")
    elif verify:
        assert target.read_bytes() == data, "NFS sentinel differs"
    else:
        with target.open("xb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())


def sentinel(config, role, verify):
    journaled = config.get("files_journal", False)
    writes = {"nfs": payload("sentinel", 0, 0, config["nfs_bytes"] if journaled else 4096),
              "s3": payload("sentinel", 1, 0, 65536)}
    verified_prefix_pages = 0
    if role == "block":
        for index, volume in enumerate(config.get("block_volumes", [config["volume"]])):
            conn = fixtures(config, volume)
            try:
                body = payload("sentinel", 2, index, 4096)
                at = config["block_capacity"] - len(body)
                if verify:
                    assert conn.read(at, len(body)) == body, f"Block sentinel {index} differs"
                    if config.get("block_rollover_prefill"):
                        anchor_at, anchor = block_old_cycle_anchor(config)
                        assert conn.read(anchor_at, len(anchor)) == anchor, "old-cycle Block anchor differs"
                        for offset, expected in block_rollover_live_prefix(config):
                            assert conn.read(offset, len(expected)) == expected, "old-cycle live prefix differs"
                            verified_prefix_pages += 1
                elif config.get("block_write_and_flush", False):
                    conn.write_and_flush(at, body)
                else:
                    conn.write(at, body)
                    conn.flush()
            finally:
                conn.close()
    else:
        if verify or not journaled:
            nfs_sentinel(config, writes["nfs"], verify)
        client = TestHttpClient(config["s3_url"])
        conn = s3.Persistent(client, 10)
        credentials = json.loads(Path(config["s3_credentials_file"]).read_text())
        try:
            objects = [("durable-sentinel", writes["s3"])]
            if config.get("s3_owner_ranges"):
                objects.append(("z-durable-sentinel", payload("sentinel", 3, 0, 65536)))
            for key, expected in objects:
                if verify:
                    status, body, _ = request_http(conn, client, credentials, "GET", key, size=len(expected))
                    assert status == 200, f"S3 recovery GET status={status}/{xml_error(body)}"
                    assert body == expected, f"S3 recovery GET payload differs (bytes={len(body)})"
                else:
                    status, body, _ = request_http(conn, client, credentials, "PUT", key, expected)
                    assert status == 200, f"S3 sentinel PUT status={status}/{xml_error(body)}"
        finally:
            conn.close()
        if journaled and not verify:
            nfs_sentinel(config, writes["nfs"], verify)
    result = {"role": role, "verified_after_reopen": verify, "acknowledged": not verify}
    if verified_prefix_pages:
        result["verified_rollover_live_prefix_pages"] = verified_prefix_pages
    if role == "block" and "block_volumes" in config:
        result["volume_count"] = len(config["block_volumes"])
    if role == "block" and verify and config.get("block_rollover_prefill"):
        result["old_cycle_anchor_verified"] = True
    print(json.dumps(result))


def repeated_put_samples(directory, workers):
    latest = {}
    sample_path = directory / "s3.jsonl"
    with (sample_path if sample_path.is_file() else directory / "files.jsonl").open() as rows:
        for line in rows:
            row = json.loads(line)
            if row["kind"] != "s3_put" or row["result"] != "ok":
                continue
            worker = row["s3_repeat_worker"]
            sequence = row["s3_repeat_sequence"]
            key = row["s3_repeat_ack_key"]
            s3.require(0 <= worker < workers and sequence >= 0
                       and key == f"/objects/mixed/mixed/{worker}/{sequence}", "invalid repeated PUT ACK sample")
            if worker not in latest or sequence > latest[worker][0]:
                latest[worker] = (sequence, key.removeprefix("/objects/"))
    s3.require(latest.keys() == set(range(workers)), "missing acknowledged repeated PUT for a worker")
    return [latest[worker][1] for worker in range(workers)]


def repeated_put_fixture(config, mode, directory):
    s3.require(config.get("s3_repeat_puts") and config["s3_bytes"] == 1 << 20,
               "repeat PUT fixture requires its 1 MiB corpus")
    client = TestHttpClient(config["s3_url"])
    creds = json.loads(Path(config["s3_credentials_file"]).read_text())
    conn = s3.Persistent(client, 10)
    expected = s3_repeat_body(config["s3_bytes"])
    try:
        if mode == "prepare-s3-repeat":
            status, _, _ = request_http(conn, client, creds, "PUT", S3_REPEAT_SOURCE, expected)
            s3.require(status == 200, f"S3 repeat seed PUT failed HTTP {status}")
            checked = {"seed_acknowledged": True}
        else:
            if mode == "verify-s3-repeat-seed":
                keys = [S3_REPEAT_SOURCE]
                checked = {"seed_verified_after_reopen": True}
            else:
                keys = repeated_put_samples(directory, config["s3_workers"])
                checked = {"verified_keys_after_reopen": keys}
            for key in keys:
                status, body, _ = request_http(conn, client, creds, "GET", key, size=len(expected))
                s3.require(status == 200 and body == expected, f"S3 repeated PUT readback failed HTTP {status}")
        print(json.dumps(dict(checked, bytes=len(expected), sha256=hashlib.sha256(expected).hexdigest())))
    finally:
        conn.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    repeat_modes = ("prepare-s3-repeat", "verify-s3-repeat-seed", "verify-s3-repeat-acks")
    parser.add_argument("mode", choices=["prepare", "prefill-block-rollover", "verify-files-seed", "verify-hot-overwrites",
                                        "cell", "credentials", "sentinel-write", "sentinel-verify", *repeat_modes])
    parser.add_argument("--config", required=True, type=Path)
    parser.add_argument("--role", choices=["files", "block", "paired", "s3"], default="files")
    parser.add_argument("--cell")
    parser.add_argument("--directory", type=Path)
    parser.add_argument("--oidc-fixture", type=Path)
    parser.add_argument("--protocols", default="block,s3,nfs")
    parser.add_argument("--seconds", type=float, default=5)
    args = parser.parse_args()
    cfg = json.loads(args.config.read_text())
    if args.mode == "prepare":
        if args.role == "block":
            prepare_block(cfg)
        else:
            prepare_nfs(cfg, args.directory)
    elif args.mode == "prefill-block-rollover":
        if args.role != "block":
            parser.error("rollover prefill requires the Block role")
        prefill_block_rollover(cfg)
    elif args.mode == "verify-files-seed":
        verify_files_seed(cfg)
    elif args.mode == "verify-hot-overwrites":
        if args.role != "files" or args.cell != "mixed" or args.directory is None:
            parser.error("hot NFS recovery requires the mixed Files cell and directory")
        verify_hot_overwrites(cfg, args.directory, args.cell)
    elif args.mode in repeat_modes:
        if args.role != "files" or (args.mode == "verify-s3-repeat-acks" and args.directory is None):
            parser.error("repeat PUT driver mode requires the Files role and a cell directory for ACK verification")
        repeated_put_fixture(cfg, args.mode, args.directory)
    elif args.mode == "credentials":
        if args.oidc_fixture is None:
            parser.error("credentials mode requires a disposable OIDC fixture")
        credentials(cfg, args.oidc_fixture)
    elif args.mode == "cell":
        if not (args.cell and args.cell.replace("-", "").isalnum() and args.directory and 1 <= args.seconds <= 30):
            parser.error("cell requires an isolated directory, safe label and bounded time")
        run(cfg, args.role, args.cell, args.directory, set(args.protocols.split(",")), args.seconds)
    else:
        sentinel(cfg, args.role, args.mode == "sentinel-verify")


if __name__ == "__main__":
    main()
