import importlib.util
import json
from pathlib import Path
import sys
import unittest
import zlib

sys.path.insert(0, str(Path(__file__).parent))
import corpus
from metrics import difference, mountstats, percentiles


class DataTests(unittest.TestCase):
    def test_random_page_integrity_generation_offset_and_compressibility(self):
        first = corpus.payload(20261114, 0, 1048576, 0)
        self.assertEqual(first, corpus.payload(20261114, 0, 1048576, 0))
        self.assertNotEqual(first, corpus.payload(20261114, 0, 1048576, 1))
        self.assertGreater(len(zlib.compress(first)), len(first) * 0.99)
        corpus.verify(first, 20261114, 0, 0)
        with self.assertRaises(ValueError):
            corpus.verify(first, 20261114, 4096, 0)
        with self.assertRaises(ValueError):
            corpus.verify(first, 20261114, 0, 1)
        first[-1] ^= 1
        with self.assertRaises(ValueError):
            corpus.verify(first, 20261114, 0)

    def test_exact_nearest_rank_percentiles_keep_error_population_available(self):
        values = list(range(1, 1001))
        result = percentiles([value * 1000000 for value in values])
        self.assertEqual(result, {"count": 1000, "max_ms": 1000.0,
                                  "p50_ms": 500.0, "p95_ms": 950.0, "p99_ms": 990.0})
        self.assertIsNone(percentiles([])["p99_ms"])

    def test_mount_rpc_counts_are_separate_from_api_attempts(self):
        text = """device 127.0.0.1:/ mounted on /mnt/bench with fstype nfs4 statvers=1.1
 xprt: tcp 1234 1 2 3
 READ: 16 17 0 100 1049000 1 5 6 0
 WRITE: 3 3 0 200 300 0 2 3 0
device 127.0.0.1:/ mounted on /mnt/other with fstype nfs4 statvers=1.1
 READ: 999 999 0 0 0 0 0 0
"""
        before = mountstats("/mnt/bench", text)
        after = mountstats("/mnt/bench", text.replace("READ: 16 17", "READ: 32 33"))
        self.assertEqual(difference(before, after)["READ"]["requests"], 16)
        self.assertEqual(len(before["transports"]), 1)
        with self.assertRaises(ValueError):
            difference(after, before)

class WorkerTests(unittest.TestCase):
    def test_worker_population_errors_and_write_verification_without_server_io(self):
        # Exercise scheduling/accounting with mocked syscalls, never mount or load the server.
        import argparse
        from collections import Counter
        import contextlib
        import io
        import tempfile
        import threading
        from unittest.mock import patch
        import run
        for operation in ["read", "write_durable", "write_return", "fsync", "read-error", "strided"]:
            with tempfile.TemporaryDirectory() as directory:
                output = Path(directory)
                counters = Counter()
                data = {}
                data_lock = threading.Lock()
                args = argparse.Namespace(mount=Path("/fake-nfs"), max_attempts=8, max_errors=8,
                    seconds=1, min_seconds=0, samples=8,
                    work_assignment="strided" if operation == "strided" else "shared")
                manifest = {"bytes": 1048576, "seed": 42, "epoch": 0}
                def readv(fd, views, offset):
                    with data_lock:
                        counters["READ"] += 1
                        views[0][:] = data.get(offset, corpus.payload(42, offset, len(views[0]), 0))
                    return len(views[0])
                def writev(fd, views, offset):
                    with data_lock:
                        counters["WRITE"] += 1
                        data[offset] = bytes(views[0])
                    return len(views[0])
                def snapshot(_):
                    return {"operations": {key: {"requests": value} for key, value in counters.items()}, "transports": []}
                def advice(*_):
                    if operation == "read-error":
                        raise OSError(5, "test-only preparation failure")
                with contextlib.ExitStack() as stack:
                    for name, replacement in [("open", lambda *_: 101), ("close", lambda *_: None),
                        ("preadv", readv), ("pwritev", writev), ("pread", lambda _, size, offset: data[offset]),
                        ("fsync", lambda *_: None), ("posix_fadvise", advice)]:
                        stack.enter_context(patch.object(run.os, name, replacement, create=True))
                    stack.enter_context(patch.object(run.os,"POSIX_FADV_DONTNEED",4,create=True))
                    stack.enter_context(patch.object(run.corpus, "save_manifest", lambda *_: None))
                    stack.enter_context(patch.object(run, "mountstats", snapshot))
                    stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
                    selected = "read" if operation == "read-error" else "write_durable" if operation == "strided" else operation
                    row = run.cell(args, output, manifest, output, selected, 4096, 4, 0, "buffered")
                self.assertEqual(row["attempts"], 8)
                self.assertEqual(row["latency_all_attempts"]["count"], 8)
                self.assertEqual(len(Path(row["raw_samples"]).read_text().splitlines()), 8)
                for line in Path(row["raw_samples"]).read_text().splitlines():
                    sample = json.loads(line)
                    self.assertEqual(sample["api_ended_unix_ns"] - sample["api_started_unix_ns"], sample["latency_ns"])
                    self.assertGreaterEqual(sample["clock_anchor_uncertainty_ns"], 0)
                self.assertEqual(row["errors"], 8 if operation == "read-error" else 0, row["error_types"])
                self.assertIsNone(row["verification_error"])
                if operation == "strided":
                    records = [json.loads(line) for line in Path(row["raw_samples"]).read_text().splitlines()]
                    self.assertEqual(sorted(record["sample"] for record in records), list(range(8)))
                    self.assertEqual({worker: sum(record["worker"] == worker for record in records) for worker in range(4)}, dict.fromkeys(range(4), 2))


class DeadlineTests(unittest.TestCase):
    def test_stalled_syscall_exits_with_explicit_invalid_censored_cell(self):
        import json
        import subprocess
        import tempfile
        script = r"""
import argparse,sys,threading
from pathlib import Path
import run
run.corpus.save_manifest=lambda *_:None
run.mountstats=lambda *_:{"operations":{},"transports":[]}
run.os.open=lambda *_:101
run.os.close=lambda *_:None
run.os.fsync=lambda *_:None
run.os.POSIX_FADV_DONTNEED=4
run.os.posix_fadvise=lambda *_:None
run.os.preadv=lambda *_:threading.Event().wait(60)
args=argparse.Namespace(mount=Path("/fake-nfs"),max_attempts=1,max_errors=1,seconds=0.1,inflight_timeout_seconds=0.1,min_seconds=0,samples=1)
run.cell(args,Path(sys.argv[1]),{"bytes":1048576,"seed":1,"epoch":0},Path(sys.argv[1]),"read",4096,1,0,"buffered")
"""
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run([sys.executable,"-c",script,directory],cwd=Path(__file__).parent,
                                    text=True,capture_output=True,timeout=3)
            self.assertEqual(result.returncode,124,result.stderr)
            aborted=json.loads(next(Path(directory).glob("*-aborted.json")).read_text())
            self.assertFalse(aborted["valid_performance_row"])
            self.assertEqual(aborted["pending"],1)
            self.assertEqual(aborted["completed"],0)


class EnvironmentTests(unittest.TestCase):
    def base(self):
        return {"GAMJA_BENCH_NFS_MOUNT":"/mnt/bench","GAMJA_BENCH_NFS_CASE":"testcase",
                "GAMJA_BENCH_NFS_REPORT_DIR":"/var/tmp/gamja-bench-test"}
    def test_policy_defaults_and_typed_environment(self):
        import run
        value,_=run.parse_settings(["run"],self.base())
        self.assertEqual(value.sizes,[4096,65536,1048576]);self.assertEqual(value.concurrency,[1,4,16])
        self.assertEqual((value.samples,value.min_seconds,value.seconds),(1000,8,30))
        env=self.base()|{"GAMJA_BENCH_NFS_SIZES":"65536","GAMJA_BENCH_NFS_CONCURRENCY":"1,16",
             "GAMJA_BENCH_NFS_CORPUS_BYTES":"536870912","GAMJA_BENCH_NFS_IO_MODE":"buffered",
             "GAMJA_BENCH_NFS_NCONNECT":"4","GAMJA_BENCH_NFS_SEED":"77"}
        value,_=run.parse_settings(["prepare"],env)
        self.assertEqual((value.bytes,value.sizes,value.concurrency),(536870912,[65536],[1,16]))
        self.assertEqual((value.io_mode,value.expect_nconnect,value.seed),("buffered",4,77))
    def test_cli_wins_even_invalid_corresponding_environment(self):
        import run
        value,_=run.parse_settings(["run","--seed","88","--io-mode","direct","--seconds","2","--min-seconds","0"],
            self.base()|{"GAMJA_BENCH_NFS_SEED":"DO-NOT-PRINT-THIS","GAMJA_BENCH_NFS_IO_MODE":"invalid",
                         "GAMJA_BENCH_NFS_MAX_SECONDS":"invalid"})
        self.assertEqual((value.seed,value.io_mode,value.seconds),(88,"direct",2))
    def test_invalid_env_values_are_rejected_without_echoing_contents(self):
        import contextlib,io,run
        for key in ["SEED","SIZES","CONCURRENCY","IO_MODE","MIN_SECONDS","NCONNECT"]:
            error=io.StringIO()
            with contextlib.redirect_stderr(error),self.assertRaises(SystemExit):
                run.parse_settings(["run"],self.base()|{"GAMJA_BENCH_NFS_"+key:"DO-NOT-PRINT-THIS"})
            self.assertNotIn("DO-NOT-PRINT-THIS",error.getvalue())


if __name__ == "__main__":
    unittest.main()
