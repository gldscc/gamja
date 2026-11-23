#!/usr/bin/env python3
"""Exercise Block WRITE outcome handling on a loaded Linux driver with a TLS test owner."""

import argparse
from contextlib import ExitStack, contextmanager
import errno
import http.server
import json
import mmap
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
import subprocess
import tempfile
from threading import Thread
from uuid import uuid4


PAGE = 4096
STRIPE = 64 * 1024
REQUEST = b"GAMJAR01\x01\x00"
REPLY = b"GAMJAS01\x01\x00"


class Owner(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self):
        request = self.rfile.read(int(self.headers["Content-Length"]))
        assert request.startswith(REQUEST)
        op = request[10]
        tag = 0
        body = b""
        if op == 34:
            body = struct.pack("<I", 2 * STRIPE)
        else:
            shard, _, generation = struct.unpack_from("<IQQ", request, 27)
            offset = struct.unpack_from("<Q", request, 63)[0] if op in (31, 35) else None
            self.server.events.append((generation, shard, op, offset))
            if generation != self.server.generation:
                tag = 9
            elif generation == 1 and shard == 0 and offset in (0, PAGE):
                tag = 5 if offset == 0 else 6
            elif generation == 2 and shard == 0 and offset == 3 * PAGE:
                self.close_connection = True
                self.connection.shutdown(socket.SHUT_RDWR)
                return

        if tag:
            body = REPLY + b"\x01" + struct.pack("<BI", tag, 0)
        else:
            body = REPLY + b"\x00" + body
        self.send_response_only(401 if tag == 9 else 503 if tag else 200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format, *_args):
        pass


def block_map(port, volume, writer, generation, second_port=None):
    header = struct.pack("<8sHHHHQQQQ16s16sII", b"GJBLKMAP", 1, 0, 2, 0, 2,
                         generation, 8 * STRIPE, STRIPE, volume, writer, 2 * STRIPE, 0)
    return header + b"".join(
        struct.pack("<IHBBQ16s16sII", shard, second_port if shard and second_port else port, 4, 0, 1,
                    socket.inet_aton("127.0.0.1"), bytes([shard + 1]) * 16, 0, 0)
        for shard in range(2)
    )


def test(helper, path, server):
    volume, writer = uuid4().bytes, uuid4().bytes
    old, new = path / "generation-1", path / "generation-2"
    for generation, target in enumerate((old, new), start=1):
        target.write_bytes(block_map(server.server_port, volume, writer, generation))

    token, cert, key = (path / name for name in ("token", "cert.pem", "key.pem"))
    token.write_text("gamja-test-owner-token\n")

    def command(*args, status=0):
        result = subprocess.run((helper, *args), capture_output=True, text=True, timeout=45)
        assert result.returncode == status, (args, result.returncode, result.stderr)
        return result.stdout.strip()

    credentials = (token, cert, cert, key)
    active = old
    index = int(command("open", old, *credentials))
    try:
        major, minor = map(int, Path(f"/sys/block/gamja{index}/dev").read_text().split(":"))
        device = path / "device"
        os.mknod(device, stat.S_IFBLK | 0o600, os.makedev(major, minor))

        def write(offset, error=None):
            fd = os.open(device, os.O_WRONLY | os.O_DIRECT)
            try:
                with mmap.mmap(-1, PAGE) as payload:
                    payload[:] = b"x" * PAGE
                    try:
                        assert os.pwrite(fd, payload, offset) == PAGE
                    except OSError as failure:
                        assert failure.errno == error, failure
                    else:
                        assert error is None
            finally:
                os.close(fd)

        # A known rejection allows FLUSH. A valid OutcomeUnknown must fence the lane
        # even though the TCP session is still usable.
        write(0, errno.EREMOTEIO)
        command("hold-lane", old, "0")
        command("resume-lane", old, "0")
        write(PAGE, errno.EREMOTEIO)
        before = len(server.events)
        command("hold-lane", old, "0", status=1)
        command("resume-lane", old, "0")
        write(2 * PAGE, errno.EIO)
        assert server.events[before:] == []
        write(STRIPE)
        command("hold", old, status=1)
        command("rebind", old, old, *credentials, status=1)

        # Reattach requires a newer, owner-authorized grant before it clears the lane.
        command("rebind", old, new, *credentials, status=1)
        server.generation = 2
        command("rebind", old, new, *credentials)
        active = new
        command("resume", new)
        command("find", old, status=1)
        write(2 * PAGE)
        command("hold", new)
        command("resume", new)

        write(3 * PAGE, errno.EIO)
        write(4 * PAGE, errno.EIO)
        assert server.events.count((2, 0, 31, 3 * PAGE)) == 1
        assert (2, 0, 31, 4 * PAGE) not in server.events
        write(STRIPE + PAGE)
        command("hold", new, status=1)
        command("resume", new)
    finally:
        command("detach-grant", active)


@contextmanager
def owner_fixture(handler, server_type=http.server.ThreadingHTTPServer, *, listeners=1,
                  wrap_listener=True):
    with tempfile.TemporaryDirectory(prefix="gamja-write-outcome-", dir="/var/tmp") as directory:
        path = Path(directory)
        cert, key = path / "cert.pem", path / "key.pem"
        subprocess.run(("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-subj", "/CN=Gamja test owner", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-days", "1", "-keyout", key, "-out", cert),
                       capture_output=True, check=True)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE-RSA-AES128-GCM-SHA256")
        context.load_cert_chain(cert, key)
        context.load_verify_locations(cert)
        context.verify_mode = ssl.CERT_REQUIRED
        with ExitStack() as stack:
            servers = [stack.enter_context(server_type(("127.0.0.1", 0), handler))
                       for _ in range(listeners)]
            leader = servers[0]
            leader.generation = 1
            leader.events = []
            leader.listeners = servers
            for server in servers:
                server.leader = leader
                server.tls = context
                if wrap_listener:
                    server.socket = context.wrap_socket(server.socket, server_side=True)
                worker = Thread(target=server.serve_forever)
                worker.start()
                stack.callback(worker.join)
                stack.callback(server.shutdown)
            yield path, leader


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("helper", type=Path, help="path to the built Gamja kernel attach helper")
    args = parser.parse_args()
    with owner_fixture(Owner) as (path, server):
        test(args.helper.resolve(), path, server)
    print(json.dumps({"known_rejection_flush": "passed", "unknown_write_fence": "passed",
                      "new_generation_owner_authorization": "passed",
                      "dropped_reply_no_retry": "passed", "unrelated_lane": "passed"}))


if __name__ == "__main__":
    main()
