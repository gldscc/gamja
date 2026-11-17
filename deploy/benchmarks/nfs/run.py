#!/usr/bin/env python3
"""Explicit Linux-kernel NFS load generator; never mounts or changes server lifecycle."""
import argparse
from array import array
from collections import Counter
import errno
import hashlib
import json
import mmap
import os
from pathlib import Path
import platform
import random
import resource
import sys
import threading
import time

import corpus
from metrics import difference, mountstats, percentiles


def event(name, **fields):
    value = {"event": name, "time_ns": time.time_ns(), "monotonic_ns": time.monotonic_ns(), **fields}
    print(json.dumps(value, sort_keys=True), flush=True)
    return value


def direct_mode(path, requested):
    if requested == "buffered":
        return "buffered", {"requested": requested, "cache": "fadvise DONTNEED hint; not a cold-cache guarantee"}
    fd = None
    try:
        fd = os.open(path, os.O_RDWR | os.O_DIRECT)
        with mmap.mmap(-1, corpus.PAGE) as buffer:
            view = memoryview(buffer)
            try:
                if os.preadv(fd, [view], 0) != corpus.PAGE:
                    raise OSError("short direct-I/O probe")
                # Preserve the existing bytes while probing write alignment/support.
                if os.pwritev(fd, [view], 0) != corpus.PAGE:
                    raise OSError("short direct-I/O write probe")
                os.fsync(fd)
            finally:
                view.release()
        return "direct", {"requested": requested, "probe": "aligned O_DIRECT preadv+pwritev+fsync passed",
                           "cache": "bypasses NFS client data page cache; backend buffered cache remains"}
    except OSError as error:
        if requested == "direct" or error.errno not in {errno.EINVAL, errno.EOPNOTSUPP, errno.ENOTSUP}:
            raise
        return "buffered", {"requested": requested, "probe_errno": error.errno,
                            "cache": "fadvise DONTNEED fallback hint; not a cold-cache guarantee"}
    finally:
        if fd is not None:
            os.close(fd)


def calls_summary(counter):
    return dict(sorted(counter.items()))


def cell(args, folder, manifest, output, operation, size, concurrency, number, mode):
    path = folder / "corpus.bin"
    slots = manifest["bytes"] // size
    if slots < concurrency:
        raise ValueError("corpus has fewer I/O slots than concurrent workers")
    manifest["epoch"] += 1
    if manifest["epoch"] >= 2**32:
        raise ValueError("generation epoch exhausted")
    corpus.save_manifest(folder, manifest)
    generation_base = manifest["epoch"] << 32
    identifier = f"cell-{number:03d}-{operation}-{size}-c{concurrency}"
    raw = (output / (identifier + ".jsonl")).open("x", buffering=1024 * 1024)
    ready = threading.Barrier(concurrency + 1)
    start_gate = threading.Event()
    work_done = threading.Barrier(concurrency + 1)
    release_fds = threading.Event()
    lock = threading.Lock()
    attempts = errors = successes = bytes_ok = 0
    latency = array("Q")
    success_latency = array("Q")
    write_latency = array("Q")
    fsync_latency = array("Q")
    latest = {}
    error_types = Counter()
    api_calls = Counter()
    setup_errors = []
    close_errors = []
    start = 0.0
    selected_mode = "buffered" if operation == "fsync" else mode
    profile = f"{operation}:{size}:{concurrency}".encode()
    offset_seed = manifest["seed"] ^ int.from_bytes(hashlib.blake2b(profile,digest_size=8).digest(),"big")

    def worker(worker_id):
        nonlocal attempts, errors, successes, bytes_ok
        fd = None
        buffer = view = None
        try:
            flags = os.O_RDONLY if operation == "read" else os.O_RDWR
            if selected_mode == "direct":
                flags |= os.O_DIRECT
            fd = os.open(path, flags)
            buffer = mmap.mmap(-1, size)
            view = memoryview(buffer)
            view[:] = b"\0" * size  # Fault client buffer pages before the measurement starts.
        except Exception as error:
            with lock:
                setup_errors.append(repr(error))
        finally:
            ready.wait()
        start_gate.wait()
        if fd is None or view is None:
            work_done.wait()
            release_fds.wait()
            if fd is not None:
                os.close(fd)
            if view is not None:
                view.release()
            if buffer is not None:
                buffer.close()
            return
        generator = random.Random(offset_seed + worker_id)
        sequence = 0
        try:
            while True:
                with lock:
                    elapsed = time.monotonic() - start
                    if (attempts >= args.max_attempts or errors >= args.max_errors or elapsed >= args.seconds
                            or (len(latency) >= args.samples and elapsed >= args.min_seconds) or setup_errors):
                        break
                    sample = (worker_id + sequence * concurrency
                              if getattr(args, "work_assignment", "shared") == "strided" else attempts)
                    if sample >= args.max_attempts:
                        break
                    attempts += 1
                shard_slots = (slots - 1 - worker_id) // concurrency + 1
                offset = (worker_id + generator.randrange(shard_slots) * concurrency) * size
                sequence += 1
                generation = generation_base + sample + 1
                generated_ns = verify_ns = 0
                actual = 0
                write_ns = fsync_ns = None
                error_name = error_number = None
                calls = Counter()
                begun = time.perf_counter_ns()
                stage = "preparation"
                finished = None
                try:
                    if operation != "read":
                        before = time.perf_counter_ns()
                        view[:] = corpus.payload(manifest["seed"], offset, size, generation)
                        generated_ns = time.perf_counter_ns() - before
                    elif selected_mode == "buffered":
                        os.posix_fadvise(fd, offset, size, os.POSIX_FADV_DONTNEED)
                    begun = time.perf_counter_ns()
                    stage = "api"
                    if operation == "read":
                        calls["preadv"] += 1
                        actual = os.preadv(fd, [view], offset)
                        finished = time.perf_counter_ns()
                    else:
                        calls["pwritev"] += 1
                        write_start = time.perf_counter_ns()
                        actual = os.pwritev(fd, [view], offset)
                        write_ns = time.perf_counter_ns() - write_start
                        if actual != size:
                            raise OSError("short write")
                        if operation != "write_return":
                            calls["fsync"] += 1
                            flush_start = time.perf_counter_ns()
                            if operation == "fsync":
                                begun = flush_start
                            os.fsync(fd)
                            fsync_ns = time.perf_counter_ns() - flush_start
                        finished = time.perf_counter_ns()
                    if actual != size:
                        raise OSError("short read")
                    if operation == "read":
                        stage = "verification"
                        before = time.perf_counter_ns()
                        try:
                            corpus.verify(view, manifest["seed"], offset)
                        finally:
                            verify_ns = time.perf_counter_ns() - before
                except Exception as error:
                    if finished is None:
                        finished = time.perf_counter_ns()
                    error_name = stage + "/" + type(error).__name__ + ":" + str(error)[:160]
                    error_number = getattr(error, "errno", None)
                duration = finished - begun
                anchor_before = time.time_ns()
                anchor_mono = time.perf_counter_ns()
                anchor_after = time.time_ns()
                api_end = (anchor_before + anchor_after) // 2 - (anchor_mono - finished)
                record = {"sample": sample, "worker": worker_id, "worker_sequence": sequence,
                          "time_ns": time.time_ns(), "offset": offset, "requested_bytes": size,
                          "api_started_unix_ns": api_end - duration, "api_ended_unix_ns": api_end,
                          "clock_anchor_uncertainty_ns": (anchor_after - anchor_before + 1) // 2,
                          "actual_bytes": actual, "generation": generation if operation != "read" else None,
                          "latency_ns": duration, "write_return_ns": write_ns,
                          "fsync_ns": fsync_ns, "generation_ns": generated_ns,
                          "read_verification_ns": verify_ns, "error": error_name, "errno": error_number}
                with lock:
                    latency.append(duration)
                    api_calls.update(calls)
                    if actual == size and operation != "read":
                        latest[offset] = generation
                    if error_name:
                        errors += 1
                        error_types[error_name] += 1
                    else:
                        successes += 1
                        bytes_ok += actual
                        success_latency.append(duration)
                    if write_ns is not None:
                        write_latency.append(write_ns)
                    if fsync_ns is not None:
                        fsync_latency.append(fsync_ns)
                    raw.write(json.dumps(record, sort_keys=True) + "\n")
        except Exception as error:
            with lock:
                setup_errors.append("worker failed outside syscall: " + repr(error))
        finally:
            work_done.wait()
            release_fds.wait()
            try:
                view.release()
                buffer.close()
                os.close(fd)
            except Exception as error:
                with lock:
                    close_errors.append(repr(error))

    threads = [threading.Thread(target=worker, args=(index,), name=f"nfs-client-{index}")
               for index in range(concurrency)]
    for thread in threads:
        thread.start()
    ready.wait()
    before_rpc = mountstats(args.mount)
    before_cpu = resource.getrusage(resource.RUSAGE_SELF)
    start = time.monotonic()
    beginning = event("case_begin", case_id=identifier, operation=operation, io_bytes=size,
                      concurrency=concurrency, corpus_bytes=manifest["bytes"], io_mode=selected_mode)
    watchdog_done = threading.Event()
    def watchdog():
        if watchdog_done.wait(args.seconds + getattr(args,"inflight_timeout_seconds",15)):
            return
        locked=lock.acquire(timeout=1)
        try:
            if locked:
                raw.flush()
                os.fsync(raw.fileno())
            aborted={"case_id":identifier,"status":"ABORTED_INFLIGHT_TIMEOUT",
                     "valid_performance_row":False,"attempts":attempts,"completed":len(latency),
                     "pending":attempts-len(latency),"time_ns":time.time_ns(),
                     "reason":"An in-flight syscall outlasted submission cap plus tail; inspect capacity/network/server backpressure"}
            (output/(identifier+"-aborted.json")).write_text(json.dumps(aborted,indent=2)+"\n")
            event("case_aborted",**aborted)
        finally:
            if locked:
                lock.release()
            os._exit(124)
    watcher=threading.Thread(target=watchdog,name="nfs-cell-deadline",daemon=True)
    watcher.start()
    start_gate.set()
    work_done.wait()
    watchdog_done.set()
    watcher.join()
    elapsed = time.monotonic() - start
    after_cpu = resource.getrusage(resource.RUSAGE_SELF)
    after_rpc = mountstats(args.mount)
    end = event("case_end", case_id=identifier, attempts=attempts, errors=errors)
    close_start = time.monotonic()
    release_fds.set()
    for thread in threads:
        thread.join()
    close_seconds = time.monotonic() - close_start
    after_close_rpc = mountstats(args.mount)
    raw.flush()
    raw.close()
    if setup_errors:
        raise RuntimeError("worker setup failed: " + ";".join(setup_errors))
    cpu_seconds = (after_cpu.ru_utime + after_cpu.ru_stime) - (before_cpu.ru_utime + before_cpu.ru_stime)
    row = {"case_id": identifier, "operation": operation, "io_bytes": size, "concurrency": concurrency,
           "corpus_bytes": manifest["bytes"], "io_mode": selected_mode, "offset_seed": offset_seed,
           "work_assignment": getattr(args, "work_assignment", "shared"),
           "begin_time_ns": beginning["time_ns"], "end_time_ns": end["time_ns"],
           "begin_monotonic_ns": beginning["monotonic_ns"], "end_monotonic_ns": end["monotonic_ns"],
           "elapsed_seconds": elapsed, "attempts": attempts, "successes": successes, "errors": errors,
           "error_types": dict(error_types), "attempt_iops": attempts / elapsed,
           "successful_iops": successes / elapsed, "successful_bytes_per_second": bytes_ok / elapsed,
           "latency_all_attempts": percentiles(latency), "latency_successes": percentiles(success_latency),
           "write_return_latency": percentiles(write_latency), "fsync_latency": percentiles(fsync_latency),
           "python_api_calls": calls_summary(api_calls), "rpc_delta": difference(before_rpc, after_rpc),
           "mountstats_before": before_rpc, "mountstats_after": after_rpc,
           "close_seconds": close_seconds, "close_errors": close_errors,
           "close_rpc_delta": difference(after_rpc, after_close_rpc),
           "client_cpu_seconds": cpu_seconds, "client_cpu_percent": cpu_seconds / elapsed * 100,
           "small_n": attempts < 1000, "desired_samples_met": attempts >= args.samples, "minimum_duration_met": elapsed >= args.min_seconds,
           "attempt_cap_reached": attempts >= args.max_attempts,
           "time_cap_reached": elapsed >= args.seconds, "raw_samples": raw.name,
           "latency_scope": "fsync only; prerequisite pwrite outside timer" if operation == "fsync" else operation,
           "durability": "return only; end flush excluded" if operation == "write_return" else
                         "pwrite+fsync per attempt" if operation == "write_durable" else
                         "fsync after buffered pwrite" if operation == "fsync" else "read"}
    # Deferred writeback must not be mistaken for durable pwrite-return IOPS.
    event("verification_begin", case_id=identifier)
    post_start = time.monotonic()
    post_error = None
    try:
        if operation != "read":
            fd = os.open(path, os.O_RDWR)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
            fd = os.open(path, os.O_RDONLY)
            try:
                for offset, generation in sorted(latest.items()):
                    os.posix_fadvise(fd, offset, size, os.POSIX_FADV_DONTNEED)
                    data = os.pread(fd, size, offset)
                    if len(data) != size:
                        raise OSError("short post-write verification")
                    corpus.verify(data, manifest["seed"], offset, generation)
            finally:
                os.close(fd)
    except Exception as error:
        post_error = repr(error)
    final_rpc = mountstats(args.mount)
    row.update({"verification_latest_regions": len(latest), "verification_bytes": len(latest) * size,
                "postflush_and_verification_seconds": time.monotonic() - post_start,
                "postflush_and_verification_rpc_delta": difference(after_close_rpc, final_rpc),
                "verification_error": post_error})
    event("verification_end", case_id=identifier, error=post_error)
    return row


def comma_ints(value):
    if value.lstrip().startswith("["):
        parsed=json.loads(value)
        if not isinstance(parsed,list) or not all(type(item)is int for item in parsed):
            raise ValueError("integer array required")
        return parsed
    return [int(item) for item in value.split(",")]


def parse_settings(argv=None,environ=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["prepare", "run"])
    parser.add_argument("--mount", type=Path, default=None)
    parser.add_argument("--case", default=None)
    parser.add_argument("--report-dir", type=Path, default=None)
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--expect-nconnect", type=int)
    parser.add_argument("--bytes", type=int)
    parser.add_argument("--seed", type=int, default=None)
    parser.add_argument("--sizes", type=comma_ints, default=None)
    parser.add_argument("--concurrency", type=comma_ints, default=None)
    parser.add_argument("--operations", default=None)
    parser.add_argument("--samples", type=int, default=None)
    parser.add_argument("--min-seconds", type=float, default=None)
    parser.add_argument("--seconds","--max-seconds", type=float, default=None)
    parser.add_argument("--inflight-timeout-seconds",type=float,default=None)
    parser.add_argument("--max-attempts", type=int, default=None)
    parser.add_argument("--max-errors", type=int, default=None)
    parser.add_argument("--io-mode", choices=["auto", "direct", "buffered"], default=None)
    parser.add_argument("--work-assignment", choices=["shared", "strided"], default=None)
    args = parser.parse_args(argv)
    environ=os.environ if environ is None else environ
    fields={
        "mount":("MOUNT",Path,None),"case":("CASE",str,None),"report_dir":("REPORT_DIR",Path,None),
        "port":("PORT",int,12049),"expect_nconnect":("NCONNECT",int,None),
        "bytes":("CORPUS_BYTES",int,None),"seed":("SEED",int,20261114),
        "sizes":("SIZES",comma_ints,[4096,65536,1048576]),
        "concurrency":("CONCURRENCY",comma_ints,[1,4,16]),
        "operations":("OPERATIONS",str,"read,write_durable"),"samples":("SAMPLES",int,1000),
        "min_seconds":("MIN_SECONDS",float,8),"seconds":("MAX_SECONDS",float,30),
        "max_attempts":("MAX_ATTEMPTS",int,250000),"max_errors":("MAX_ERRORS",int,1000),
        "inflight_timeout_seconds":("INFLIGHT_TIMEOUT_SECONDS",float,15),"io_mode":("IO_MODE",str,"auto"),
        "work_assignment":("WORK_ASSIGNMENT",str,"shared")}
    prefix="GAMJA_BENCH_NFS_"
    known={prefix+suffix for suffix,_,_ in fields.values()}
    if any(name.startswith(prefix) and name not in known for name in environ):
        parser.error("unknown NFS benchmark environment option")
    for field,(suffix,convert,fallback) in fields.items():
        if getattr(args,field) is not None:
            continue # Explicit CLI overrides even an invalid corresponding environment value.
        name=prefix+suffix
        if name not in environ:
            setattr(args,field,fallback)
            continue
        try:
            raw=environ[name]
            if len(raw)>4096 or "\0" in raw:
                raise ValueError()
            setattr(args,field,convert(raw))
        except (ValueError,TypeError,OverflowError):
            parser.error("invalid "+name) # Never echo environment contents.
    if args.mount is None or args.case is None or args.report_dir is None:
        parser.error("mount, case and report-dir are required via CLI or environment")
    if args.command=="prepare" and (args.bytes is None or args.bytes<1048576 or args.bytes%corpus.PAGE):
        parser.error("prepare requires page-aligned corpus bytes >=1MiB")
    if args.work_assignment not in {"shared", "strided"}:
        parser.error("invalid work assignment")
    if args.command == "run" and args.work_assignment == "strided" and (args.min_seconds != 0 or args.samples != args.max_attempts):
        parser.error("strided work requires min-seconds0 and samples=max-attempts")
    if (args.io_mode not in {"auto","direct","buffered"} or not 0<=args.seed<2**64
        or not 1<=args.port<=65535 or (args.expect_nconnect is not None and not 1<=args.expect_nconnect<=16)
        or not 0<=args.min_seconds<=args.seconds<=300 or not 0.1<=args.inflight_timeout_seconds<=300
        or not 1<=args.samples<=args.max_attempts<=1000000 or not 1<=args.max_errors<=1000000
        or not args.sizes or not args.concurrency or not set(args.operations.split(",")).issubset({"read","write_return","write_durable","fsync"})
        or not all(4096<=value<=1048576 and value%corpus.PAGE==0 for value in args.sizes)
        or not all(1<=value<=64 for value in args.concurrency)):
        parser.error("invalid bounded NFS benchmark settings")
    corpus.directory(args.mount,args.case) # Pure name validation, no filesystem access.
    return args,parser


def main():
    args,parser=parse_settings()
    if platform.system() != "Linux":
        parser.error("run inside the dedicated Linux VM, not the host")
    args.mount = args.mount.resolve()
    mounted = corpus.mounted(args.mount, args.port)
    if args.expect_nconnect is not None and mounted["nconnect"] != args.expect_nconnect:
        parser.error("actual mount nconnect differs from requested comparison")
    output = args.report_dir.resolve()
    if output.is_relative_to(args.mount):
        parser.error("reports must be outside the NFS mount")
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    if args.command == "prepare":
        event("prepare_begin", corpus_bytes=args.bytes, mount=mounted)
        value = corpus.prepare(args.mount, args.case, args.bytes, args.seed)
        (output / "prepare.json").write_text(json.dumps(value, indent=2) + "\n")
        event("prepare_end", **value)
        return
    operations = args.operations.split(",")
    folder = corpus.directory(args.mount, args.case)
    manifest = corpus.load_manifest(folder)
    if args.bytes is not None and manifest["bytes"]!=args.bytes:
        parser.error("requested corpus bytes do not match the fully prepared case")
    mode, mode_info = direct_mode(folder / "corpus.bin", args.io_mode)
    workload={"sizes":args.sizes,"concurrency":args.concurrency,"operations":operations,
              "samples":args.samples,"min_seconds":args.min_seconds,"max_seconds":args.seconds,
              "max_attempts":args.max_attempts,"max_errors":args.max_errors,
              "inflight_timeout_seconds":args.inflight_timeout_seconds,
              "io_mode_requested":args.io_mode,"expected_nconnect":args.expect_nconnect}
    client_info={"kernel":platform.release(),"architecture":platform.machine(),
                 "python":sys.version.split()[0],"uid":os.getuid(),"gid":os.getgid(),
                 "cpu_count":os.cpu_count(),"page_bytes":mmap.PAGESIZE}
    event("run_begin", mount=mounted, corpus=manifest, io_mode=mode, cache=mode_info,
          output=str(output), client_pid=os.getpid(),client=client_info,workload=workload)
    summary = {"format": "gamja-nfs-load-v1", "mount": mounted, "corpus": manifest.copy(),
               "cache": mode_info, "client_pid": os.getpid(), "client":client_info,"workload":workload,"cells": []}
    for operation in operations:
        for size in args.sizes:
            for concurrency in args.concurrency:
                row = cell(args, folder, manifest, output, operation, size, concurrency,
                           len(summary["cells"]), mode)
                summary["cells"].append(row)
                (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
                event("case_summary", **row)
    if any(row["errors"] or row["close_errors"] or row["verification_error"] for row in summary["cells"]):
        raise SystemExit(1)
    event("run_end", output=str(output), cells=len(summary["cells"]))


if __name__ == "__main__":
    main()
