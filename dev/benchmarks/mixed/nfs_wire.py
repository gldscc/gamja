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
    offset = 0
    while len(payload) >= 32:
        marker, xid, kind = struct.unpack_from("!III", payload)
        size = marker & 0x7FFF_FFFF
        if marker >> 31 != 1 or not 28 <= size <= 4 * 1024**2 or kind > 1:
            break
        end = 4 + size
        yield xid, kind, payload[4:end], offset, end
        payload = payload[end:]
        offset += end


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
    shape = {"operation_count": operations}
    # A WRITE's opaque body extends past the retained prefix at larger sizes.
    if op == 25 and operations > 2 and len(data) >= after + 36:
        shape["next_opcode"] = xdr_u32(data, after + 32)
    try:
        offset = struct.unpack_from("!Q", data, after + 20)[0]
        count = xdr_u32(data, after + (32 if op == 38 else 28))
    except struct.error:
        return operation, None, shape
    handle = data[compound + 16:compound + 16 + handle_size]
    return operation, (operation, handle, offset, count), shape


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
    finishing = {}
    for line in rows:
        fields = line.rstrip("\n").split("\t")
        if len(fields) != 6 or not all(fields[:5]):
            continue
        epoch, stream, source, seq, length, encoded = fields
        seq, length = int(seq), int(length)
        server = int(source) == NFS_PORT
        direction = stream, server
        stamp = int(Decimal(epoch) * 1_000_000_000)
        if not start_ns <= stamp <= end_ns:
            continue
        for xid, kind, data, record_offset, record_size in headers(bytes.fromhex(encoded.replace(":", ""))):
            span = seq + record_offset, seq + record_offset + record_size
            if kind == 0 and not server:
                request = call(data)
                if request is not None and (stream, xid) not in pending:
                    operation, identity, shape = request
                    event = dict(xid=xid, operation=operation, call_ns=stamp, **shape)
                    if identity is not None:
                        event["subject"] = subjects.setdefault(identity, len(subjects) + 1)
                        event["offset"] = identity[2]
                    pending[stream, xid] = event
                    finishing.setdefault(direction, []).append((event, *span, []))
            elif kind == 1 and server:
                status = reply(data)
                if status is None:
                    continue
                event = pending.pop((stream, xid), None)
                statuses[event["operation"] if event else "OTHER", status] += 1
                if event is None and status != DELAY:
                    continue
                if event is None:
                    event = dict(xid=xid, operation="OTHER")
                event.update(status=status, wall_ns=stamp)
                if "call_ns" in event:
                    event["rtt_ns"] = stamp - event["call_ns"]
                if (subject := event.get("subject")) is not None:
                    last = delayed.get(subject)
                    if last is not None and event["call_ns"] >= last:
                        event["since_delay_ns"] = event["call_ns"] - last
                        delayed.pop(subject)
                    if status == DELAY:
                        delayed[subject] = stamp
                attempts.append(event)
                finishing.setdefault(direction, []).append((event, *span, []))
        if direction in finishing:
            incomplete = []
            for event, start, end, spans in finishing[direction]:
                if seq < end and seq + length > start:
                    spans.append((seq, seq + length))
                covered = start
                for lo, hi in sorted(spans):
                    if lo > covered:
                        break
                    covered = max(covered, hi)
                if covered >= end:
                    field = "reply_complete_ns" if server else "call_complete_ns"
                    event[field] = stamp
                else:
                    incomplete.append((event, start, end, spans))
            finishing[direction] = incomplete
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
               f"(tcp.dstport == {NFS_PORT} || tcp.srcport == {NFS_PORT}) && tcp.len > 0",
               "-T", "fields", "-e", "frame.time_epoch", "-e", "tcp.stream",
               "-e", "tcp.srcport", "-e", "tcp.seq", "-e", "tcp.len", "-e", "tcp.payload"]
    with subprocess.Popen(command, stdout=subprocess.PIPE, text=True) as process:
        result = summarize(process.stdout, args.start_ns, args.end_ns)
        if process.wait():
            raise SystemExit("tshark could not read NFS capture")
    print(json.dumps(result, separators=(",", ":")))


if __name__ == "__main__":
    main()
