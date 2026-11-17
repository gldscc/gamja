"""Fully populated, deterministic page data with self-contained integrity/version headers."""
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import time

PAGE = 4096
MAGIC = b"GJNFSPG1"
HEADER = struct.Struct(">8sQQ")


def payload(seed, offset, size, generation):
    if offset % PAGE or size % PAGE:
        raise ValueError("page-aligned data required")
    output = bytearray(size)
    for at in range(0, size, PAGE):
        page = (offset + at) // PAGE
        output[at:at + HEADER.size] = HEADER.pack(MAGIC, page, generation)
        key = b"gamja/nfs-bench/page/v1\0" + struct.pack(">QQQ", seed, page, generation)
        output[at + HEADER.size:at + PAGE] = hashlib.shake_256(key).digest(PAGE - HEADER.size)
    return output


def verify(data, seed, offset, expected_generation=None):
    if len(data) % PAGE:
        raise ValueError("short or unaligned read")
    for at in range(0, len(data), PAGE):
        magic, page, generation = HEADER.unpack_from(data, at)
        if magic != MAGIC or page != (offset + at) // PAGE:
            raise ValueError("data page identity mismatch")
        if expected_generation is not None and generation != expected_generation:
            raise ValueError("data generation mismatch")
        if data[at:at + PAGE] != payload(seed, offset + at, PAGE, generation):
            raise ValueError("data integrity mismatch")


def mounted(root, port):
    root = root.resolve()
    row = next((line.split() for line in Path("/proc/mounts").read_text().splitlines()
                if line.split()[1] == str(root)), None)
    if not row or row[0] != "127.0.0.1:/" or row[2] != "nfs4":
        raise ValueError("requires an exact isolated loopback NFS mount, never a local directory")
    options = dict(item.split("=", 1) if "=" in item else (item, True)
                   for item in row[3].split(","))
    if options.get("vers") != "4.0" or options.get("port") != str(port):
        raise ValueError("unexpected NFS version/port")
    return {"source": row[0], "mount": str(root), "filesystem": row[2], "options": options,
            "nconnect": int(options.get("nconnect", 1))}


def directory(root, case):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}", case):
        raise ValueError("case must be a bounded name, not a path")
    return root / ("gamja-nfs-bench-" + case)


def save_manifest(folder, value):
    pending = folder / "manifest.pending"
    with pending.open("w") as output:
        json.dump(value, output, sort_keys=True)
        output.write("\n")
        output.flush()
        os.fsync(output.fileno())
    os.replace(pending, folder / "manifest.json")
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def load_manifest(folder):
    path = folder / "manifest.json"
    if path.stat().st_size > 4096:
        raise ValueError("oversized corpus manifest")
    value = json.loads(path.read_text())
    if value.get("format") != "gamja-nfs-bench-v1" or value["bytes"] % PAGE:
        raise ValueError("unknown corpus format")
    if (folder / "corpus.bin").stat().st_size != value["bytes"]:
        raise ValueError("corpus length changed")
    return value


def prepare(root, case, size, seed):
    if size < 1048576 or size % PAGE or not 0 <= seed < 2**64:
        raise ValueError("corpus must be page-aligned >=1MiB and seed uint64")
    folder = directory(root, case)
    folder.mkdir(mode=0o700)  # Existing cases are never overwritten.
    start = time.monotonic()
    expected = hashlib.sha256()
    fd = os.open(folder / "corpus.bin", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        for offset in range(0, size, 1048576):
            data = payload(seed, offset, min(1048576, size - offset), 0)
            expected.update(data)
            at = 0
            while at < len(data):
                count = os.pwrite(fd, memoryview(data)[at:], offset + at)
                if count == 0:
                    raise OSError("zero-length corpus write")
                at += count
        os.fsync(fd)
        assert os.fstat(fd).st_size == size
        os.posix_fadvise(fd, 0, size, os.POSIX_FADV_DONTNEED)
        actual = hashlib.sha256()
        for offset in range(0, size, 1048576):
            data = os.pread(fd, min(1048576, size - offset), offset)
            verify(data, seed, offset, 0)
            actual.update(data)
        if actual.digest() != expected.digest():
            raise ValueError("prepopulation SHA256 mismatch")
    finally:
        os.close(fd)
    value = {"format": "gamja-nfs-bench-v1", "bytes": size, "seed": seed, "epoch": 0,
             "page_bytes": PAGE, "random_bytes_per_page": PAGE - HEADER.size,
             "prepared_sha256": expected.hexdigest(), "prepare_seconds": time.monotonic() - start,
             "fully_written_and_fsynced": True, "full_readback_verified": True}
    save_manifest(folder, value)
    return value
