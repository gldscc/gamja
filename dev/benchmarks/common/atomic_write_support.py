#!/usr/bin/env python3
"""Probe atomic direct writes on the actual backing filesystem using a disposable file."""

import errno
import json
import mmap
import os
from pathlib import Path
import sys
import tempfile

RWF_ATOMIC = 0x40  # Linux UAPI include/uapi/linux/fs.h.


def probe(directory):
    results = {}
    with tempfile.TemporaryDirectory(prefix="gamja-atomic-", dir=directory) as fixture:
        fd = os.open(Path(fixture) / "data", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_DIRECT, 0o600)
        try:
            os.posix_fallocate(fd, 0, 65536)
            for length in (4096, 8192, 16384):
                with mmap.mmap(-1, length) as data, memoryview(data) as view:
                    view[:] = b"a" * length
                    control = os.pwritev(fd, [view], 0, os.RWF_DSYNC)
                    if control != length:
                        raise OSError("short direct-write control")
                    view[:] = b"b" * length
                    try:
                        written = os.pwritev(fd, [view], length, os.RWF_DSYNC | RWF_ATOMIC)
                        results[length] = {"direct_sync_bytes": control, "atomic_sync_bytes": written}
                    except OSError as error:
                        results[length] = {"direct_sync_bytes": control, "atomic_errno": errno.errorcode[error.errno]}
        finally:
            os.close(fd)
    return {"kernel": os.uname().release, "filesystem_device": os.stat(directory).st_dev, "writes": results}


if __name__ == "__main__":
    print(json.dumps(probe(Path(sys.argv[1])), sort_keys=True))
