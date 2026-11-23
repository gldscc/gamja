#!/usr/bin/env python3
"""Exercise shared kTLS channels with concurrent attachments on the Linux Block driver."""

import argparse
from concurrent.futures import ThreadPoolExecutor, TimeoutError
import ctypes
import errno
import fcntl
import http.server
import json
import mmap
import os
from pathlib import Path
import socket
import stat
import struct
import subprocess
from threading import Event, Lock, get_native_id
import time
from uuid import uuid4

from write_outcome import Owner, PAGE, REPLY, REQUEST, STRIPE, block_map, owner_fixture

VOLUMES = 9


class SharedServer(http.server.ThreadingHTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        endpoint = (self.server_port, address)
        with self.leader.lock:
            live = sum(port == self.server_port for port, _ in self.leader.live)
            if self.leader.cap and live == self.leader.cap:
                self.leader.refused += 1
                connection.close()
                raise OSError(errno.ECONNREFUSED, "fixture owner connection cap")
        try:
            connection = self.tls.wrap_socket(connection, server_side=True)
        except OSError:
            connection.close()
            raise
        with self.leader.lock:
            self.leader.sessions.add(endpoint)
            self.leader.live.add(endpoint)
        return connection, address

    def process_request_thread(self, request, address):
        try:
            super().process_request_thread(request, address)
        finally:
            with self.leader.lock:
                self.leader.live.discard((self.server_port, address))


class SharedOwner(Owner):
    def do_POST(self):
        request = self.rfile.read(int(self.headers["Content-Length"]))
        assert request.startswith(REQUEST)
        op = request[10]
        state = self.server.leader
        status = 200
        body = REPLY + b"\x00"
        stall = state.stalls.get(request[11:27]) if op in (31, 35) else None
        if stall:
            entered, unblock = stall
            entered.set()
            assert unblock.wait(4)
        with state.lock:
            if op == 34:
                body += struct.pack("<I", 2 * STRIPE)
            else:
                volume, shard = struct.unpack_from("<16sI", request, 11)
                if op == 33:
                    if volume == state.denied:
                        status = 401
                        body = REPLY + b"\x01" + struct.pack("<BI", 9, 0)
                else:
                    offset, length = struct.unpack_from("<QI", request, 63)
                    key = (volume, shard, offset)
                    if op in (31, 35):
                        state.writes.append(key)
                        if volume == state.drop_reply:
                            state.drop_reply = None
                            self.close_connection = True
                            self.connection.shutdown(socket.SHUT_RDWR)
                            return
                        state.data[key] = request[75:]
                    else:
                        assert op == 30
                        data = state.data[key]
                        assert len(data) == length
                        body = (b"GAMJAB01\x01\x00" + struct.pack("<BI", 1, length)
                                + data + struct.pack("<BI", 0, 0))
        self.send_response_only(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def reservation_reclaimed(map_path):
    image = ctypes.create_string_buffer(map_path.read_bytes())
    realm = bytes([121]) * 32
    command = (3 << 30) | (56 << 16) | (ord("G") << 8) | 14

    def reserve(control):
        args = bytearray(struct.pack("<QII32sII", ctypes.addressof(image),
                                     len(image) - 1, 0, realm, 0, 0))
        fd = fcntl.ioctl(control, command, args)
        return fd, struct.unpack_from("<I", args, 48)[0]

    control = os.open("/dev/gamja-block-control", os.O_RDWR)
    try:
        fd, initializer = reserve(control)
        try:
            assert initializer == 1
            try:
                second, _ = reserve(control)
            except OSError as error:
                assert error.errno == errno.EAGAIN
            else:
                os.close(second)
                raise AssertionError("two initializers reserved the same peer")
        finally:
            os.close(fd)
        successor, initializer = reserve(control)
        os.close(successor)
        assert initializer == 1
    finally:
        os.close(control)


def test(helper, root, server, mode, stress=False):
    server.lock = Lock()
    server.sessions = set()
    server.live = set()
    server.refused = 0
    server.cap = 1 if mode == "limited" else 16
    server.data = {}
    server.writes = []
    server.denied = None
    server.drop_reply = None
    server.stalls = {}

    writer = uuid4().bytes
    volume_count = 32 if stress else VOLUMES
    volumes = [uuid4().bytes for _ in range(volume_count)]
    maps = [root / f"map-{index}" for index in range(volume_count)]
    paths = [root / f"device-{index}" for index in range(volume_count)]
    for path, volume in zip(maps, volumes):
        path.write_bytes(block_map(server.server_port, volume, writer, 1, server.listeners[1].server_port))
    token, cert, key = (root / name for name in ("token", "cert.pem", "key.pem"))
    token.write_text("gamja-test-owner-token\n")
    credentials = (token, cert, cert, key)
    attached = set()
    results = {}

    def command(*args, status=0):
        result = subprocess.run((helper, *args), capture_output=True, text=True, timeout=45)
        assert result.returncode == status, (args, result.returncode, result.stderr)
        return result.stdout.strip()

    def attach(index):
        minor = int(command("open", maps[index], *credentials))
        attached.add(index)
        major, number = map(int, Path(f"/sys/block/gamja{minor}/dev").read_text().split(":"))
        os.mknod(paths[index], stat.S_IFBLK | 0o600, os.makedev(major, number))

    def io(index, offset=0, write=True, error=None, timing=None):
        flags = os.O_WRONLY if write else os.O_RDONLY
        fd = os.open(paths[index], flags | os.O_DIRECT)
        try:
            with mmap.mmap(-1, PAGE) as payload:
                expected = bytes([index + 1]) * PAGE
                try:
                    if write:
                        payload[:] = expected
                        if timing is not None:
                            timing["tid"] = get_native_id()
                            timing["submitted_ns"] = time.monotonic_ns()
                        assert os.pwrite(fd, payload, offset) == PAGE
                        if timing is not None:
                            timing["completed_ns"] = time.monotonic_ns()
                    else:
                        assert os.preadv(fd, [payload], offset) == PAGE
                        assert payload[:] == expected
                except OSError as failure:
                    assert failure.errno == error, failure
                else:
                    assert error is None
        finally:
            os.close(fd)

    def wait_for_live(count):
        deadline = time.monotonic() + 2
        while len(server.live) != count and time.monotonic() < deadline:
            time.sleep(0.005)
        assert len(server.live) == count, server.live

    expected = 4 if mode == "dual" else 2
    try:
        attach(0)
        assert len(server.sessions) == 2, server.sessions
        results["sessions_for_first_attachment"] = len(server.sessions)
        with ThreadPoolExecutor(max_workers=volume_count + 1) as workers:
            list(workers.map(attach, range(1, volume_count)))
            assert len(server.sessions) == expected, server.sessions
            results[f"sessions_for_{volume_count}_attachments"] = len(server.sessions)
            results["refused_spare_handshakes"] = server.refused
            if mode == "limited":
                assert server.refused >= 2
            list(workers.map(io, range(VOLUMES)))
            list(workers.map(lambda index: io(index, write=False), range(VOLUMES)))
            reservation_reclaimed(maps[0])

            if stress:
                entered = (Event(), Event())
                unblock = Event()
                for index in (0, 1):
                    server.stalls[volumes[index]] = entered[index], unblock
                holders = [workers.submit(io, index) for index in (0, 1)]
                try:
                    assert all(event.wait(2) for event in entered)
                    going = [Event() for _ in range(2, volume_count)]

                    def saturated(index, event):
                        event.set()
                        io(index)

                    waiting = [workers.submit(saturated, index, event)
                               for index, event in zip(range(2, volume_count), going)]
                    assert all(event.wait(2) for event in going)
                    time.sleep(0.1)
                    timing = {}
                    unrelated = workers.submit(io, volume_count - 1, STRIPE, timing=timing)
                    try:
                        unrelated.result(timeout=0.1)
                    except TimeoutError:
                        results["independent_owner_progress_before_release"] = False
                    else:
                        results["independent_owner_progress_before_release"] = True
                finally:
                    if "timing" in locals():
                        timing["held_owner_release_ns"] = time.monotonic_ns()
                    unblock.set()
                unrelated.result(timeout=2)
                results["independent_owner_elapsed_ms"] = (timing["completed_ns"] - timing["submitted_ns"]) / 1e6
                results["independent_owner_timing"] = timing
                for call in holders + waiting:
                    call.result(timeout=4)
                return results

            entered, unblock = Event(), Event()
            server.stalls[volumes[2]] = entered, unblock
            blocked = workers.submit(io, 2)
            try:
                assert entered.wait(2)
                started = Event()

                def timed_write(index, offset):
                    beginning = time.monotonic_ns()
                    started.set()
                    io(index, offset)
                    return (time.monotonic_ns() - beginning) / 1e6

                follower = workers.submit(timed_write, 3, PAGE)
                assert started.wait(2)
                if mode == "dual":
                    results["same_owner_follower_ms"] = follower.result(timeout=2)
                    entered_second, unblock_second = Event(), Event()
                    server.stalls[volumes[3]] = entered_second, unblock_second
                    second = workers.submit(io, 3, 2 * PAGE)
                    try:
                        assert entered_second.wait(2)
                        started.clear()
                        third = workers.submit(timed_write, 4, 3 * PAGE)
                        assert started.wait(2)
                        try:
                            third.result(timeout=0.060)
                        except TimeoutError:
                            pass
                        else:
                            raise AssertionError("third WRITE passed two held channels")
                        results["independent_owner_write_ms"] = timed_write(5, STRIPE)
                        unblock.set()
                        results["both_channels_occupied_follower_ms"] = third.result(timeout=2)
                    finally:
                        unblock_second.set()
                    second.result(timeout=2)
                else:
                    try:
                        follower.result(timeout=0.060)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("same channel completed while its first write was held")
                    results["independent_owner_write_ms"] = timed_write(5, STRIPE)
            finally:
                unblock.set()
            blocked.result(timeout=2)
            results["same_owner_follower_ms"] = follower.result(timeout=2)

        server.denied = volumes[0]
        command("hold-lane", maps[0], "0", status=1)
        io(1)
        command("hold-lane", maps[1], "0")
        command("resume-lane", maps[1], "0")
        command("resume-lane", maps[0], "0")
        server.denied = None
        assert len(server.sessions) == expected

        server.drop_reply = volumes[0]
        io(0, PAGE, error=errno.EIO)
        wait_for_live(expected - 1)
        if mode == "dual":
            io(1, write=False)
        command("recover", maps[1], *credentials)
        assert len(server.sessions) == expected + 1, server.sessions
        command("hold-lane", maps[0], "0", status=1)
        command("resume-lane", maps[0], "0")
        io(0, 2 * PAGE, error=errno.EIO)
        io(1, write=False)
        io(0, STRIPE)
        assert server.writes.count((volumes[0], 0, PAGE)) == 1
        assert (volumes[0], 0, 2 * PAGE) not in server.writes
        results["sessions_after_reconnect"] = len(server.sessions)

        other_token = root / "other-token"
        other_token.write_text("different-test-owner-token\n")
        command("recover", maps[1], other_token, cert, cert, key, status=1)
        command("detach-grant", maps[0])
        attached.remove(0)
        io(1)
        io(1, write=False)
        for index in range(2, VOLUMES):
            command("detach-grant", maps[index])
            attached.remove(index)
        wait_for_live(2)
        results["live_sessions_after_detach_to_one"] = len(server.live)
        results.update(initializer_reclaimed=True, stale_grant_isolated=True, grant_fence_survives_reconnect=True,
                       other_realm_rejected=True, sibling_io_after_detach=True)
    finally:
        for index in sorted(attached):
            command("detach-grant", maps[index])
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("helper", type=Path)
    parser.add_argument("--mode", choices=("single", "dual", "limited"), default="dual")
    parser.add_argument("--stress", action="store_true", help="stall one owner across 32 devices")
    args = parser.parse_args()
    with owner_fixture(SharedOwner, SharedServer, listeners=2, wrap_listener=False) as (root, server):
        print(json.dumps(test(args.helper.resolve(), root, server, args.mode, args.stress), sort_keys=True))


if __name__ == "__main__":
    main()
