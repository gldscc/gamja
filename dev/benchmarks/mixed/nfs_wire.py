#!/usr/bin/env python3
"""Extract NFSv4 status and Linux client retry intervals from a fixture capture."""

import argparse
from collections import Counter
from decimal import Decimal
import json
import struct
import subprocess


NFS_PORT = 12049
DELAY = 10008
OPERATIONS = {25: "READ", 38: "WRITE"}


def xdr_u32(data, offset):
    return struct.unpack_from("!I", data, offset)[0]


def xdr_opaque_end(data, offset):
    return offset + 4 + ((xdr_u32(data, offset) + 3) & ~3)


def headers(payload):
    """Yield TCP record prefixes. The snap length may omit only the tail of a record."""
    while len(payload) >= 32:
        marker, xid, kind = struct.unpack_from("!III", payload)
        size = marker & 0x7FFF_FFFF
        if marker >> 31 != 1 or not 28 <= size <= 4 * 1024**2 or kind > 1:
            break
        end = 4 + size
        yield xid, kind, payload[4:end]
        payload = payload[end:]


def call(data):
    try:
        if struct.unpack_from("!IIII", data, 8) != (2, 100003, 4, 1):
            return None
        verifier = xdr_opaque_end(data, 28)
        start = xdr_opaque_end(data, verifier + 4)
        compound = xdr_opaque_end(data, start)
        minor, operations, op = struct.unpack_from("!III", data, compound)
        if minor != 0 or operations < 2 or op != 22:
            return None
        handle_size = xdr_u32(data, compound + 12)
        after = xdr_opaque_end(data, compound + 12)
        op = xdr_u32(data, after)
        if op not in OPERATIONS or handle_size > 128:
            return None
    except struct.error:
        return None
    operation = OPERATIONS[op]
    try:
        offset = struct.unpack_from("!Q", data, after + 20)[0]
        count = xdr_u32(data, after + (32 if op == 38 else 28))
    except struct.error:
        return operation, None
    handle = data[compound + 16:compound + 16 + handle_size]
    return operation, (operation, handle, offset, count)


def reply(data):
    try:
        # The fixture uses accepted replies with the null RPC verifier.
        reply_status, flavor, verifier_size, accept_status, nfs_status = struct.unpack_from(
            "!IIIII", data, 8)
        if (reply_status, flavor, verifier_size, accept_status) == (0, 0, 0, 0):
            return nfs_status
    except struct.error:
        pass
    return None


def summarize(rows, start_ns, end_ns):
    subjects = {}
    pending = {}
    statuses = Counter()
    attempts = []
    delayed = {}
    for line in rows:
        fields = line.rstrip("\n").split("\t")
        if len(fields) != 4 or not all(fields):
            continue
        epoch, stream, source, encoded = fields
        stamp = int(Decimal(epoch) * 1_000_000_000)
        if not start_ns <= stamp <= end_ns:
            continue
        for xid, kind, data in headers(bytes.fromhex(encoded.replace(":", ""))):
            if kind == 0 and int(source) != NFS_PORT:
                request = call(data)
                if request is not None:
                    operation, identity = request
                    subject = None
                    if identity is not None:
                        subject = subjects.setdefault(identity, len(subjects) + 1)
                    pending.setdefault((stream, xid), (operation, subject, stamp))
            elif kind == 1 and int(source) == NFS_PORT:
                status = reply(data)
                if status is None:
                    continue
                entry = pending.pop((stream, xid), None)
                operation, subject, sent = entry or ("OTHER", None, None)
                statuses[operation, status] += 1
                if entry is None and status != DELAY:
                    continue
                event = {"xid": xid, "operation": operation, "status": status,
                         "wall_ns": stamp}
                if sent is not None:
                    event.update(call_ns=sent, rtt_ns=stamp - sent)
                if subject is not None:
                    event["subject"] = subject
                    last = delayed.get(subject)
                    if last is not None and sent >= last:
                        event["since_delay_ns"] = sent - last
                        delayed.pop(subject)
                    if status == DELAY:
                        delayed[subject] = stamp
                attempts.append(event)
    return {
        "statuses": {f"{operation}:{status}": count for (operation, status), count in statuses.items()},
        "attempts": attempts,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture")
    parser.add_argument("start_ns", type=int)
    parser.add_argument("end_ns", type=int)
    args = parser.parse_args()
    command = ["tshark", "-n", "-r", args.capture, "-Y",
               f"(tcp.dstport == {NFS_PORT} || tcp.srcport == {NFS_PORT}) && tcp.len >= 32",
               "-T", "fields", "-e", "frame.time_epoch", "-e", "tcp.stream",
               "-e", "tcp.srcport", "-e", "tcp.payload"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        result = summarize(process.stdout, args.start_ns, args.end_ns)
        if process.wait():
            raise SystemExit("tshark could not read NFS capture")
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
