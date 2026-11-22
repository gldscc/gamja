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
from threading import Event, Lock
import time
from uuid import uuid4

from write_outcome import Owner, PAGE, REPLY, REQUEST, STRIPE, block_map, owner_fixture

VOLUMES = 9


class SharedServer(http.server.ThreadingHTTPServer):
    def get_request(self):
        connection, address = super().get_request()
        connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with self.lock:
            self.sessions.add(address)
        return connection, address


class SharedOwner(Owner):
    def do_POST(self):
        request = self.rfile.read(int(self.headers["Content-Length"]))
        assert request.startswith(REQUEST)
        op = request[10]
        state = self.server
        status = 200
        body = REPLY + b"\x00"
        if op in (31, 35) and request[11:27] == state.stalled:
            state.entered.set()
            assert state.unblock.wait(4)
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


def test(helper, root, server, count_only=False):
    server.lock = Lock()
    server.sessions = set()
    server.data = {}
    server.writes = []
    server.denied = None
    server.drop_reply = None
    server.stalled = None
    server.entered = Event()
    server.unblock = Event()

    writer = uuid4().bytes
    volumes = [uuid4().bytes for _ in range(VOLUMES)]
    maps = [root / f"map-{index}" for index in range(VOLUMES)]
    paths = [root / f"device-{index}" for index in range(VOLUMES)]
    for path, volume in zip(maps, volumes):
        path.write_bytes(block_map(server.server_port, volume, writer, 1))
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

    def io(index, offset=0, write=True, error=None):
        flags = os.O_WRONLY if write else os.O_RDONLY
        fd = os.open(paths[index], flags | os.O_DIRECT)
        try:
            with mmap.mmap(-1, PAGE) as payload:
                expected = bytes([index + 1]) * PAGE
                try:
                    if write:
                        payload[:] = expected
                        assert os.pwrite(fd, payload, offset) == PAGE
                    else:
                        assert os.preadv(fd, [payload], offset) == PAGE
                        assert payload[:] == expected
                except OSError as failure:
                    assert failure.errno == error, failure
                else:
                    assert error is None
        finally:
            os.close(fd)

    try:
        with ThreadPoolExecutor(max_workers=VOLUMES) as workers:
            list(workers.map(attach, range(VOLUMES)))
            results["sessions_for_nine_attachments"] = len(server.sessions)
            list(workers.map(io, range(VOLUMES)))
            list(workers.map(lambda index: io(index, write=False), range(VOLUMES)))
            if not count_only:
                assert len(server.sessions) == 2, server.sessions
                reservation_reclaimed(maps[0])

            server.stalled = volumes[2]
            blocked = workers.submit(io, 2)
            try:
                assert server.entered.wait(2)
                submitted = Event()
                def follow():
                    submitted.set()
                    began = time.monotonic_ns()
                    io(3, PAGE)
                    return (time.monotonic_ns() - began) / 1e6

                follower = workers.submit(follow)
                assert submitted.wait(2)
                if count_only:
                    follower.result(timeout=2)
                else:
                    try:
                        follower.result(timeout=0.060)
                    except TimeoutError:
                        pass
                    else:
                        raise AssertionError("same channel completed while its first write was held")
                began = time.monotonic_ns()
                workers.submit(io, 4, STRIPE).result(timeout=2)
                results["independent_owner_write_ms"] = (time.monotonic_ns() - began) / 1e6
            finally:
                server.unblock.set()
            blocked.result(timeout=2)
            results["same_channel_delayed_write_ms"] = follower.result(timeout=2)

        if count_only:
            return results
        server.denied = volumes[0]
        command("hold-lane", maps[0], "0", status=1)
        io(1)
        command("hold-lane", maps[1], "0")
        command("resume-lane", maps[1], "0")
        command("resume-lane", maps[0], "0")
        server.denied = None
        assert len(server.sessions) == 2

        server.drop_reply = volumes[0]
        io(0, PAGE, error=errno.EIO)
        command("recover", maps[1], *credentials)
        assert len(server.sessions) == 3, server.sessions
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
        results.update(initializer_reclaimed=True, stale_grant_isolated=True, grant_fence_survives_reconnect=True,
                       other_realm_rejected=True, sibling_io_after_detach=True)
    finally:
        for index in sorted(attached):
            command("detach-grant", maps[index])
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("helper", type=Path)
    parser.add_argument("--count-only", action="store_true", help="compare sessions and I/O overlap with the earlier helper")
    args = parser.parse_args()
    with owner_fixture(SharedOwner, SharedServer) as (root, server):
        print(json.dumps(test(args.helper.resolve(), root, server, args.count_only), sort_keys=True))


if __name__ == "__main__":
    main()
