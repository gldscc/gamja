#!/usr/bin/env python3
"""Measure fixed-size TCP request/reply service before storage or protocol work."""

import argparse
from array import array
from concurrent.futures import ThreadPoolExecutor
import json
import socket
import threading
import time


REQUEST = bytes([0xA5]) * 4096
REPLY = b"GAMJAS01\x01\x00\x00"


def receive(connection, target):
    offset = 0
    while offset < len(target):
        read = connection.recv_into(target[offset:])
        if not read:
            if offset:
                raise EOFError("TCP frame ended with a partial body")
            return False
        offset += read
    return True


def configure(connection):
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    connection.settimeout(10)


def serve(listener, workers):
    def session(connection):
        with connection:
            configure(connection)
            target = memoryview(bytearray(len(REQUEST)))
            completed = 0
            while receive(connection, target):
                if target != REQUEST:
                    raise ValueError("unexpected TCP request")
                connection.sendall(REPLY)
                completed += 1
            return completed

    with ThreadPoolExecutor(max_workers=workers) as pool:
        accepted = [pool.submit(session, listener.accept()[0]) for _ in range(workers)]
        return {"received": [worker.result() for worker in accepted]}


def measure(address, workers, seconds):
    started = 0

    def start():
        nonlocal started
        started = time.monotonic_ns()

    participants = threading.Barrier(workers, action=start, timeout=10)

    def session():
        samples = array("Q")
        with socket.create_connection(address, timeout=10) as connection:
            configure(connection)
            target = memoryview(bytearray(len(REPLY)))
            participants.wait()
            deadline = started + int(seconds * 1e9)
            end = started
            while end < deadline:
                before = time.monotonic_ns()
                connection.sendall(REQUEST)
                if not receive(connection, target) or target != REPLY:
                    raise ValueError("unexpected TCP reply")
                end = time.monotonic_ns()
                samples.append(end - before)
        return end, samples

    cpu_before = time.process_time_ns()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(lambda _: session(), range(workers)))
    cpu = time.process_time_ns() - cpu_before
    duration = max(end for end, _ in results) - started
    ordered = sorted(sample for _, samples in results for sample in samples)
    count = len(ordered)
    return {
        "duration_ns": duration,
        "process_cpu_ns": cpu,
        "request_bytes": len(REQUEST),
        "reply_bytes": len(REPLY),
        "completed": [len(samples) for _, samples in results],
        "ops_s": count * 1e9 / duration,
        "mean_us": sum(ordered) / count / 1000,
        "p50_us": ordered[(count - 1) // 2] / 1000,
        "p99_us": ordered[(count * 99 - 1) // 100] / 1000,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("server", "client"))
    parser.add_argument("--address", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--workers", type=int, choices=(1, 2), default=2)
    parser.add_argument("--seconds", type=float, default=4)
    args = parser.parse_args()
    if not 0 < args.port < 65536 or not 1 <= args.seconds <= 10:
        parser.error("invalid socket port or probe duration")
    address = (args.address, args.port)
    if args.mode == "server":
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.settimeout(15)
            listener.bind(address)
            listener.listen(args.workers)
            print("ready", flush=True)
            cpu_before = time.process_time_ns()
            result = serve(listener, args.workers)
            result["process_cpu_ns"] = time.process_time_ns() - cpu_before
    else:
        result = measure(address, args.workers, args.seconds)
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
