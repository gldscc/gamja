"""Small client for the native block TCP RPC used by this lab."""
import http.client
import struct


VERSION = b"\x01\x00"
REQUEST = b"GAMJAR01" + VERSION
RESPONSE = b"GAMJAS01" + VERSION
STREAM = b"GAMJAB01" + VERSION


class RpcError(Exception):
    def __init__(self, tag, reason=None):
        self.tag = tag
        super().__init__(f"block error tag {tag}" + (f"/{reason}" if reason else ""))


def error(frame):
    if len(frame) < 5 or len(frame) != 5 + struct.unpack_from("<I", frame, 1)[0]:
        raise ValueError("invalid block error payload")
    # Preserve the known admission reason without archiving arbitrary server text.
    reason = "journal slots busy" if frame[0] == 5 and frame[5:] == b"shard append limit reached" else None
    return RpcError(frame[0], reason)


class Block:
    def __init__(self, port, token, volume, shard, epoch, writer, trace=False):
        if len(volume) != 16 or len(writer) != 16 or not 1 <= port <= 65535:
            raise ValueError("invalid block benchmark endpoint")
        self.http = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        self.access = struct.pack("<16sIQQ16s", volume, shard, epoch, 1, writer)
        self.headers = {"Authorization": "Bearer " + token, "Content-Type": "application/x-gamja-rpc"}
        self.trace = trace
        self.trace_id = None

    def close(self):
        self.http.close()

    def call(self, command, suffix=b"", read=0):
        self.trace_id = None
        path = "/v1/block/read" if read else "/v1/block"
        self.http.request("POST", path, REQUEST + bytes([command]) + self.access + suffix, self.headers)
        reply = self.http.getresponse()
        try:
            if self.trace and (value := reply.getheader("x-gamja-io-trace", "")).isdigit():
                self.trace_id = int(value)
            data = reply.read(read + 4097)
        finally:
            reply.close()
        if not 200 <= reply.status < 300:
            if data.startswith(RESPONSE + b"\x01"):
                raise error(data[11:])
            raise ValueError(f"invalid block HTTP status {reply.status}")
        if not read:
            if data != RESPONSE + b"\x00":
                raise ValueError("invalid block success payload")
            return None
        if not data.startswith(STREAM):
            raise ValueError("invalid block read prefix")
        remaining = memoryview(data)[len(STREAM):]
        output = bytearray()
        while len(remaining) >= 5:
            kind, length = struct.unpack_from("<BI", remaining)
            if length > len(remaining) - 5:
                raise ValueError("truncated block read frame")
            if kind == 0 and length == 0 and len(remaining) == 5 and len(output) == read:
                return bytes(output)
            if kind == 2:
                raise error(remaining[5:5 + length])
            if kind != 1 or length == 0 or len(output) + length > read:
                raise ValueError("invalid block read frame")
            output.extend(remaining[5:5 + length])
            remaining = remaining[5 + length:]
        raise ValueError("missing block read terminal")

    def write(self, offset, body):
        self.call(31, struct.pack("<QI", offset, len(body)) + body)

    def write_and_flush(self, offset, body):
        self.call(35, struct.pack("<QI", offset, len(body)) + body)

    def read(self, offset, size):
        return self.call(30, struct.pack("<QI", offset, size), read=size)

    def flush(self):
        self.call(33)
