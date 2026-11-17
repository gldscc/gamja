#!/usr/bin/env python3
"""Explicit client-side checks on an already mounted isolated Linux NFSv4.0 export.

This does not mount, start containers, format storage, or change Docker contexts.
Use a fresh --case for prepare; later phases verify the same case after owner restart/drain.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import stat


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mount", type=Path)
    parser.add_argument("phase", choices=["prepare", "after-restart", "after-drain"])
    parser.add_argument("--case", required=True)
    args = parser.parse_args()
    if platform.system() != "Linux" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", args.case):
        raise SystemExit("requires Linux and a bounded non-path case name")
    root = args.mount.resolve()
    mounts = [line.split() for line in Path("/proc/mounts").read_text().splitlines()]
    mount = next((row for row in mounts if row[1] == str(root)), None)
    if not mount or mount[0] != "127.0.0.1:/" or mount[2] != "nfs4":
        raise SystemExit("target must be the isolated loopback NFS mount, not a local directory")
    options = set(mount[3].split(","))
    if not {"vers=4.0", "port=12049"}.issubset(options):
        raise SystemExit("expected explicit NFSv4.0 on test port12049")

    original = bytes((index * 37 + 11) % 256 for index in range(262157))
    boundary = b"NFS-cross-block-write!"
    appended = b"persisted-after-restart"
    expected = bytearray(original[:100007])
    expected.extend(b"\0" * (220123 - len(expected)))
    expected[65530:65530 + len(boundary)] = boundary
    folder = root / ("kernel-runtime-" + args.case)
    path = folder / "renamed.bin"
    if args.phase == "prepare":
        folder.mkdir(mode=0o750)
        fd = os.open(folder / "initial.bin", os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o640)
        try:
            for offset in range(0, len(original), 65536):
                data = original[offset:offset + 65536]
                at = 0
                while at < len(data):
                    at += os.write(fd, data[at:])
            os.fsync(fd)
            assert os.pread(fd, len(original), 0) == original
            os.ftruncate(fd, 100007)
            os.fsync(fd)
            os.ftruncate(fd, 220123)
            assert os.pwrite(fd, boundary, 65530) == len(boundary)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(folder / "initial.bin", path)
        fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    if args.phase == "after-restart":
        assert path.read_bytes() == expected
        fd = os.open(path, os.O_RDWR)
        try:
            assert os.pwrite(fd, appended, 220123) == len(appended)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.rename(path, folder / "after-restart.bin")
        path = folder / "after-restart.bin"
        expected.extend(appended)
    if args.phase == "after-drain":
        path = folder / "after-restart.bin"
        expected.extend(appended)
    fd = os.open(path, os.O_RDONLY)
    try:
        os.posix_fadvise(fd, 0, 0, os.POSIX_FADV_DONTNEED)
        actual = bytearray()
        while True:
            part = os.read(fd, 65536)
            if not part:
                break
            actual.extend(part)
    finally:
        os.close(fd)
    assert actual == expected
    attrs, root_attrs = path.stat(), root.stat()
    assert attrs.st_uid == os.getuid() and stat.S_IMODE(attrs.st_mode) == 0o640
    print(json.dumps({
        "phase": args.phase, "mount": str(root), "case": args.case,
        "uid": os.getuid(), "gid": os.getgid(), "root_uid": root_attrs.st_uid,
        "root_gid": root_attrs.st_gid, "inode": attrs.st_ino, "file_uid": attrs.st_uid,
        "file_gid": attrs.st_gid, "mode": oct(stat.S_IMODE(attrs.st_mode)),
        "bytes": len(actual), "sha256": hashlib.sha256(actual).hexdigest(),
        "file_fsync_performed": args.phase != "after-drain",
        "directory_fsync_performed": args.phase == "prepare",
    }))


if __name__ == "__main__":
    main()
