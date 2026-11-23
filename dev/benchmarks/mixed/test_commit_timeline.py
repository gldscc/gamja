import json
from pathlib import Path
import tempfile
import unittest

from journal_phases import watch_block_flush
from commit_timeline import (
    analyze,
    device_service,
    durable_syscalls,
    files_checkpoint_holds,
    files_witness_admission,
    nfs_delay_tail,
    nfs_write_timeline,
    preceding,
)


def block_grant(request, ready, granted, done, *, pid=1, phase="payload", op="durable_write"):
    return dict(pid=pid, request=request, domain=1, phase=phase, op=op, ok=1,
                ready_ns=ready, granted_ns=granted, done_ns=done,
                guest_start_ns=0, guest_end_ns=0, **{"class": "block"})


def block_lease(request, queued, granted, released, *, pid=1):
    return dict(pid=pid, request=request, store="pool", queued_ns=queued, granted_ns=granted,
                released_ns=released, **{"class": "block"})


def block_timeline(attempts, *, owners=(), grants=(), leases=(), checkpoints=()):
    with tempfile.TemporaryDirectory() as temporary:
        folder = Path(temporary)
        (folder / "block.jsonl").write_text("".join(json.dumps(row) + "\n" for row in attempts))
        for name, prefix, rows in (
            ("requests.log", "io_request", owners),
            ("journal-phases.log", "journal_durable_phase", grants),
            ("commit-writers.log", "commit_writer", leases),
            ("s3-checkpoints.log", "s3_checkpoint_probe", checkpoints),
        ):
            (folder / name).write_text("".join(
                prefix + " " + " ".join(f"{key}={value}" for key, value in row.items()) + "\n"
                for row in rows))
        return analyze(folder)


class CommitTimelineTests(unittest.TestCase):
    def test_analyze_accepts_nfs_wire_with_or_without_a_kernel_capture(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "journal-phases.log").touch()
            (folder / "requests.log").touch()
            (folder / "nfs-wire.json").write_text(json.dumps({
                "attempts": [{"operation": "WRITE", "xid": 20, "rtt_ns": 100}],
            }))
            self.assertEqual(analyze(folder)["nfs_writes"]["writes"], 1)
            (folder / "proof-kernel.log").write_text("")
            (folder / "proof-kernel.stats.json").write_text("{}")
            self.assertEqual(analyze(folder)["nfs_writes"]["writes"], 1)

    def test_retained_request_reports_the_store_lock_and_durable_device_times(self):
        owner = {"class": "block", "pid": 1, "id": 54, "op": "write", "total_us": 300,
                 "group_mutex_wait_us": 25, "device_queue_us": 100, "device_us": 120,
                 "durable_device_queue_us": 90, "durable_device_us": 110}
        timeline = block_timeline([dict(kind="block_write_flush", result="ok", ns=350000,
                                       server_request=54)], owners=[owner])
        self.assertEqual(timeline["retained_owner_stage_us"]["group_mutex_wait_us"]["max"], 25)
        self.assertEqual(timeline["retained_owner_stage_us"]["durable_device_queue_us"]["max"], 90)
        self.assertEqual(timeline["retained_owner_stage_us"]["durable_device_us"]["max"], 110)

    def test_block_flush_trigger_uses_service_time_and_the_first_qualifying_request(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            armed, marker = root / "go", root / "block-flush-tail.json"

            def event(request, kind, start, finish):
                return (f"journal_durable_phase class={kind} op=flush ok=1 request={request} "
                        f"guest_start_ns={start} guest_end_ns={finish} ready_ns=1\n")

            def lines():
                yield event(1, "block", 10, 500)
                armed.touch()
                yield event(2, "nfs", 10, 500)
                yield event(3, "block", 1000, 1049)
                yield event(4, "block", 1000, 1050)
                yield event(5, "block", 1000, 2000)

            watch_block_flush(lines(), armed, marker, 50)
            self.assertEqual(json.loads(marker.read_text())["request"], 4)
            self.assertFalse(marker.with_suffix(".tmp").exists())

    def test_durable_syscalls_join_the_guest_rendering_by_thread(self):
        lines = [
            "nfs-client-7 [002] ...1. 286.658756: sys_pwritev2(fd: 3, vlen: 2)",
            "nfs-client-8 [002] ...1. 286.659000: sys_pwritev2 -> 0x10000",
            "nfs-client-7 [002] ...1. 286.722375: sys_pwritev2 -> 0x10000",
        ]
        syscalls = durable_syscalls(lines, (286_000_000_000, 287_000_000_000))
        grant = dict(granted_ns=1, done_ns=64_000_001, guest_start_ns=286_658_700_000,
                     guest_end_ns=286_722_400_000, tid=7)
        self.assertEqual(device_service(grant, None, syscalls)["guest_durable_syscalls"],
                         [dict(call="pwritev2", wall_ns=63_619_000)])
        self.assertNotIn(8, syscalls)

    def test_durable_service_reports_guest_cpu_and_scheduler_only_inside_capture(self):
        grant = dict(granted_ns=20, done_ns=100, guest_start_ns=200, guest_end_ns=275,
                     thread_cpu_ns=26, tid=7)
        scheduler = ({7: [(195, "running"), (220, "sleeping"), (255, "runnable"),
                          (260, "running")]}, (195, 280))
        result = device_service(grant, scheduler)
        self.assertEqual(result["guest_call_wall_ns"], 75)
        self.assertEqual(result["grant_outside_guest_call_ns"], 5)
        self.assertEqual(result["guest_thread_cpu_ns"], 26)
        self.assertEqual(result["guest_call_states_ns"],
                         dict(running=35, sleeping=35, runnable=5, unknown=0))
        self.assertEqual(device_service(grant, ({}, (201, 280)))["guest_call_states_ns"]["unknown"], 75)

    def test_block_attempt_keeps_separate_write_and_flush_rpcs(self):
        # The RPC IDs and times reproduce the separate pair in the ingress trace.
        attempt = dict(kind="block_write_flush", result="ok", ns=18_883_728,
                       server_write_request=34304, server_flush_request=34309)
        owners = [
            dict(pid=1, id=request, op=role, total_us=total, commit_queue_us=0,
                 device_queue_us=0, device_us=0, **{"class": "block"})
            for request, role, total in ((34304, "write", 16334), (34309, "flush", 2094))
        ]
        result = block_timeline(
            [attempt],
            owners=owners,
            grants=[
                block_grant(34304, 10, 20, 40),
                block_grant(34304, 12, 30, 45),
                block_grant(34304, 8, 32, 44, op="flush"),
                block_grant(34309, 50, 53, 60, phase="barrier", op="flush"),
            ],
            leases=[block_lease(34304, 1, 11, 20), block_lease(34309, 30, 130, 140)],
        )
        logical, = result["slowest_client"]
        self.assertEqual(logical["client_ns"], 18_883_728)
        self.assertNotIn("writer_wait_ns", logical)
        self.assertEqual(result["slowest_block_grants"], [logical])
        write, flush = logical["rpcs"]
        self.assertEqual((write["role"], write["request"], write["owner_us"]["total_us"]), ("write", 34304, 16334))
        self.assertEqual((flush["role"], flush["request"], flush["owner_us"]["total_us"]), ("flush", 34309, 2094))
        self.assertEqual((write["writer"]["writer_wait_ns"], flush["writer"]["writer_wait_ns"]), (10, 100))
        self.assertEqual(write["phases"]["payload/durable_write"], dict(operations=2, queue_ns=20, service_ns=25))
        self.assertEqual(flush["phases"]["barrier/flush"], dict(operations=1, queue_ns=3, service_ns=7))
        self.assertEqual(result["block_total_by_phase"]["payload"]["queue_ns"]["p50"], 24)
        self.assertEqual(result["block_total_by_phase"]["payload"]["service_ns"]["p50"], 25)
        self.assertEqual(result["writer_wait_ns"]["count"], 2)
        self.assertEqual([rpc["role"] for rpc in result["slowest_writer_wait"]], ["flush", "write"])

    def test_slowest_block_grants_show_same_domain_competing_durable_coverage(self):
        attempts = [dict(kind="block_write_flush", result="ok", ns=100-request,
                         server_write_request=request) for request in range(1, 7)]
        unknown = (1 << 64) - 1
        s3 = dict(block_grant(40, 7, 8, 17), **{"class": "s3"})
        nfs = dict(block_grant(42, 12, 14, 24, op="flush"), **{"class": "nfs"})
        checkpoint = dict(block_grant(0, 16, 17, 19, phase="files_checkpoint"),
                          **{"class": "control"})
        result = block_timeline(attempts, grants=[
            *(block_grant(request, 10, 20, 30, op="flush") for request in range(1, 7)),
            dict(block_grant(1, 10, 20, 30), domain=unknown),
            block_grant(1, 20, 20, 30),
            block_grant(99, 7, 8, 22),
            s3, dict(s3, request=41, granted_ns=13, done_ns=18), nfs, checkpoint,
            dict(s3, request=80, pid=2, done_ns=21),
            dict(s3, request=81, domain=2, done_ns=21),
            dict(s3, request=82, domain=unknown, done_ns=21),
            dict(s3, request=83, op="write", done_ns=21),
        ])
        self.assertEqual(len(result["slowest_block_grants"]), 5)
        self.assertNotIn("device_queue_grants", result["slowest_client"][5]["rpcs"][0])
        grant, = result["slowest_block_grants"][0]["rpcs"][0]["device_queue_grants"]
        self.assertEqual((grant["queue_ns"], grant["observed_durable_busy_ns"]), (10, 10))
        self.assertEqual(grant["observed_durable_overlap_ns"], {"s3": 8, "nfs": 6, "control": 2})
        self.assertEqual([row["request"] for row in grant["largest_durable_holders"]], [40, 42, 41, 0])

    def test_combined_block_rpc_is_counted_once_with_one_or_two_id_fields(self):
        separate_fields = dict(kind="block_write_flush", result="ok", ns=11, server_write_request=7,
                               server_flush_request=7)
        single_field = dict(kind="block_write_flush", result="ok", ns=10, server_write_request=8)
        result = block_timeline(
            [separate_fields, single_field],
            grants=[block_grant(7, 1, 2, 3), block_grant(8, 2, 3, 4)],
            leases=[block_lease(7, 1, 2, 3), block_lease(8, 2, 3, 4)],
        )
        rpcs = [entry["rpcs"] for entry in result["slowest_client"]]
        self.assertEqual([[(rpc["role"], rpc["request"]) for rpc in group] for group in rpcs],
                         [[("write_flush", 7)], [("write_flush", 8)]])
        self.assertEqual(result["block_grants_by_phase"]["payload/durable_write"]["operations"]["count"], 2)
        self.assertEqual(result["writer_wait_ns"]["count"], 2)

    def test_ambiguous_block_pid_skips_only_the_colliding_rpc(self):
        attempt = dict(kind="block_write_flush", result="ok", ns=100, server_write_request=7,
                       server_flush_request=8)
        owner = dict(pid=1, id=7, op="write", total_us=50, commit_queue_us=0,
                     device_queue_us=0, device_us=0, **{"class": "block"})
        result = block_timeline(
            [attempt],
            owners=[owner],
            grants=[block_grant(7, 1, 2, 3, pid=2), block_grant(8, 2, 3, 4, phase="barrier")],
            leases=[block_lease(7, 1, 2, 3, pid=1)],
        )
        logical, = result["slowest_client"]
        rpc, = logical["rpcs"]
        self.assertEqual((rpc["role"], rpc["request"], rpc["pid"]), ("flush", 8, 1))
        self.assertEqual(result["ambiguous_block_rpc_ids"], [7])
        self.assertEqual(set(result["block_grants_by_phase"]), {"barrier/durable_write"})
        self.assertEqual(result["writer_wait_ns"], {})

    def test_nfs_write_joins_unique_xid_and_discounts_other_queues(self):
        attempt = dict(operation="WRITE", xid=20, status=0, rtt_ns=90)
        wire = {"attempts": [attempt, dict(attempt, xid=21), dict(attempt, xid=21, operation="READ")]}
        nfs = dict(pid=1, id=7, xid=20, total_us=1, **{"class": "nfs"})
        owners = [nfs, nfs, dict(nfs, id=8, xid=21)]
        grant = dict(pid=1, domain=3, request=7, ready_ns=20, granted_ns=30, done_ns=45,
                     guest_start_ns=0, guest_end_ns=0, phase="durable", op="flush", **{"class": "nfs"})
        block = dict(grant, request=8, ready_ns=5, granted_ns=10, done_ns=26, **{"class": "block"})
        result = nfs_write_timeline(wire, owners, [grant, block, dict(block, domain=4)], {}, ({}, {}, {}, (None, None)))
        self.assertEqual((result["writes"], result["joined"], result["ambiguous_xids"]), (2, 1, 1))
        first, second = result["slowest"]
        self.assertNotIn("owner", second)
        measured, = first["device_grants"]
        self.assertEqual((measured["queue_ns"], measured["service_ns"]), (10, 15))
        self.assertEqual(measured["observed_durable_overlap_ns"], {"block": 6})

    def test_clips_prior_leases_to_wait_interval(self):
        waiting = {"queued_ns": 20, "granted_ns": 50, "released_ns": 60}
        previous = {"granted_ns": 10, "released_ns": 30}
        interleaved = {"granted_ns": 34, "released_ns": 48}
        self.assertEqual(preceding(waiting, [previous, interleaved, waiting]),
                         [(previous, 10), (interleaved, 14)])

    def test_checkpoint_marker_must_match_one_store_and_process(self):
        holder = dict(pid=4, store="primary", queued_ns=25, granted_ns=30, released_ns=80,
                      request=0, **{"class": "control"})
        other = dict(holder, store="secondary", granted_ns=26, released_ns=82)
        mark = dict(ok=1, objects=1, pid=4, writer_ns=32, commit_ns=49, done_ns=83)
        def observed(checkpoint):
            return block_timeline([], leases=[holder, other], checkpoints=[checkpoint])["observed_writer_hold_ns"]
        self.assertEqual(observed(mark), {"control": 106})
        self.assertEqual(observed(dict(mark, store="primary")), {"object_checkpoint": 50, "control": 56})
        self.assertEqual(observed(dict(mark, store="primary", pid=8)), {"control": 106})


    def test_witness_distinguishes_inflight_from_later_grants(self):
        def operation(ready, grant, done, **extra):
            defaults = dict(pid=1, domain=2, ok=1, phase="proof",
                            op="durable_write", **{"class": "s3"})
            return {**defaults, "ready_ns": ready, "granted_ns": grant, "done_ns": done, **extra}

        summary = files_witness_admission([
            operation(1, 3, 12),
            operation(5, 12, 17),
            operation(11, 17, 20),
            operation(10, 20, 25, phase="files_checkpoint", commit_stage="Some(WitnessB)"),
            operation(11, 13, 19, **{"domain": 3}),
        ])
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["active_at_ready_ns"], 2)
        self.assertEqual(summary["admitted_during_wait_ns"], 8)
        self.assertEqual(summary["other_grants"], 2)
        self.assertEqual(summary["newer_grants"], 1)


    def test_files_payload_flush_cannot_be_assigned_to_overlapping_stores(self):
        checkpoint = dict(pid=1, pool="first", stage_at=12, released_at=31, edits=4)
        hold = dict(pid=1, store="first", granted_ns=10, released_ns=30, **{"class": "control"})
        barrier = dict(pid=1, phase="files_checkpoint", commit_stage="Some(PayloadFlush)",
                       op="flush", ready_ns=18)
        joined = files_checkpoint_holds([checkpoint], [hold], [barrier])
        self.assertEqual(joined["4"]["stage_to_payload_flush_ns"]["p50"], 6)
        self.assertEqual(joined["4"]["writer_hold_ns"]["p50"], 20)
        self.assertEqual(files_checkpoint_holds(
            [checkpoint], [hold, dict(hold, store="second")], [barrier]), {})

    def test_nfs_delay_links_the_retry_task_and_the_original_backend_xid(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "nfs-write-tail.json").write_text(json.dumps({
                "start_monotonic_ns": 1_000_000_000, "end_monotonic_ns": 1_110_000_000,
            }))
            (folder / "client-kernel.log").write_text(
                "worker-4 [001] ..... 1.001000: xprt_transmit: task:1b@01 xid=0x20 status=0\n"
                "worker-4 [001] ..... 1.002000: nfs4_xdr_status: task:1b@01 xid=0x20 error=-10008 (DELAY) operation=38\n"
                "worker-4 [001] ..... 1.103000: xprt_transmit: task:2a@01 xid=0x21 status=0\n"
                "worker-4 [001] ..... 1.104000: xprt_transmit: task:1b@01 xid=0x22 status=0\n"
            )
            (folder / "requests.log").write_text(
                "nfs_backend_delay id=13 xid=32 op=write_journal reason=journal_slots wall_ns=99\n"
            )
            chain, = nfs_delay_tail(folder)["delay_chains"]
            self.assertEqual(chain["retry_gap_ns"], 102_000_000)
            self.assertEqual(chain["retry_xid"], 34)
            self.assertEqual(chain["backend_refusals"][0]["reason"], "journal_slots")

    def test_nfs_tail_joins_the_trigger_thread_and_keeps_ambiguous_xids_unmatched(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "nfs-write-tail.json").write_text(json.dumps({
                "client_tid": 4, "start_monotonic_ns": 1_000_000_000,
                "end_monotonic_ns": 1_100_000_000,
            }))
            (folder / "client-kernel.log").write_text(
                "worker-5 [001] ..... 1.001000: xprt_transmit: task:1a@01 xid=0x20 status=0\n"
                "worker-4 [001] ..... 1.002000: xprt_transmit: task:1b@01 xid=0x21 status=0\n"
                "worker-4 [001] ..... 1.003000: xprt_transmit: task:1c@01 xid=0x22 status=0\n"
            )
            (folder / "requests.log").write_text(
                "io_request pid=7 id=10 class=nfs op=write xid=32 total_us=10\n"
                "io_request pid=7 id=11 class=nfs op=write xid=33 total_us=10\n"
                "io_request pid=7 id=12 class=nfs op=commit xid=34 total_us=10\n"
                "io_request pid=8 id=12 class=nfs op=commit xid=34 total_us=20\n"
            )
            joined, ambiguous = nfs_delay_tail(folder)["requests_from_caller"]
            self.assertEqual((joined["xid"], joined["send_after_start_ns"]), (33, 2_000_000))
            self.assertEqual(joined["server_stages"][0]["id"], 11)
            self.assertEqual((ambiguous["xid"], ambiguous["server_matches"]), (34, 2))
            self.assertEqual(ambiguous["server_stages"], [])
