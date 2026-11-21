"""Minimal NFSv4.0 FILE_SYNC pair driver for the disposable mixed bench."""
import os
import socket
import struct
import time

MAX_REPLY = 128 * 1024
DELAY = 10008


def words(*values):
    return struct.pack(f">{len(values)}I", *values)


def opaque(data):
    return words(len(data)) + data + bytes(-len(data) % 4)


class Reply:
    def __init__(self, data):
        self.data = data
        self.at = 0

    def word(self):
        (value,) = struct.unpack_from(">I", self.data, self.at)
        self.at += 4
        return value

    def opaque(self, maximum):
        length = self.word()
        start = self.at
        self.at += length + (-length % 4)
        if length > maximum or self.at > len(self.data):
            raise ValueError("invalid NFS opaque reply")
        return self.data[start:start + length]

    def expect(self, *values):
        actual = tuple(self.word() for _ in values)
        if actual != values:
            raise ValueError(f"unexpected NFS reply fields {actual}")


class Pairs:
    def __init__(self, address, port):
        self.xid = 0x7F000001
        auth = words(1) + opaque(b"gamja-mixed-pair") + words(os.getuid(), os.getgid(), 0)
        self.header = words(0, 2, 100003, 4, 1, 1) + opaque(auth) + words(0, 0, 0, 0)
        self.socket = socket.create_connection((address, port), timeout=10)

    def close(self):
        self.socket.close()

    def packet(self, operations, count):
        xid = self.xid
        self.xid += 1
        rpc = words(xid) + self.header + words(count) + operations
        return xid, words((1 << 31) | len(rpc)) + rpc

    def exact(self, length):
        data = bytearray()
        while len(data) < length:
            part = self.socket.recv(length - len(data))
            if not part:
                raise EOFError("NFS pair socket closed before the reply")
            data.extend(part)
        return data

    def reply(self):
        data = bytearray()
        while True:
            (marker,) = struct.unpack(">I", self.exact(4))
            length = marker & ((1 << 31) - 1)
            if not 0 < length <= MAX_REPLY - len(data):
                raise ValueError("NFS reply outside the benchmark record bound")
            data.extend(self.exact(length))
            if marker >> 31:
                break
        reply = Reply(data)
        xid = reply.word()
        reply.expect(1, 0)
        reply.word()  # RPC verifier authentication flavor.
        reply.opaque(1024)
        reply.expect(0)
        return xid, reply

    def handle(self, name):
        xid, packet = self.packet(words(24, 15) + opaque(name.encode()) + words(10), 3)
        self.socket.sendall(packet)
        returned, reply = self.reply()
        if returned != xid:
            raise ValueError("NFS file handle reply XID differs")
        reply.expect(0)
        reply.opaque(1024)
        reply.expect(3, 24, 0, 15, 0, 10, 0)
        return bytes(reply.opaque(128))

    def write_pair(self, requests, trace):
        pending = {}
        packets = []
        for member, (handle, offset, body) in enumerate(requests):
            writes = words(22) + opaque(handle) + words(38, 0, 0, 0, 0)
            writes += struct.pack(">Q", offset) + words(2) + opaque(body)
            xid, packet = self.packet(writes, 2)
            pending[xid] = (member, len(body))
            packets.append(packet)
        wire = b"".join(packets)
        wall = time.time_ns()
        started = time.monotonic_ns()
        self.socket.sendall(wire)
        results = [None, None]
        for _ in range(2):
            xid, reply = self.reply()
            ended = time.monotonic_ns()
            end_wall = time.time_ns() if trace else None
            member, length = pending.pop(xid)
            status = reply.word()
            if status != DELAY:
                if status != 0:
                    raise ValueError(f"NFS FILE_SYNC compound failed with status {status}")
                reply.opaque(1024)
                reply.expect(2, 22, 0, 38, 0, length, 2)
                if len(reply.data) != reply.at + 8:
                    raise ValueError("missing NFS FILE_SYNC write verifier")
            results[member] = (status == 0, ended, end_wall)
        return wall, started, results
