import json
import unittest

from nfs_cow_pairs import CensusError, census


PREFIXES = (0x7D000000, 0x7E000000)


def record(kind, fields):
    return kind + " " + " ".join(f"{key}={value}" for key, value in fields.items())


def write(worker, sequence, received, claim, *, result="ok", cost=40):
    xid = PREFIXES[worker] + sequence
    trace = sequence * 2 + worker
    start = received - 1000
    reply_ready = (claim + 10000 - start) // 1000
    request = record("io_request", dict(
        pid=1, id=trace, class_="nfs", xid=xid, op="write", status=int(result == "backpressure"),
        mono_start_ns=start, admitted_us=0, nfs_body_ready_ns=received,
        nfs_replay_claim_ns=claim, nfs_write_auth_ns=claim + 2000 if claim else 0,
        reply_ready_us=reply_ready, reply_sent_us=reply_ready + 1, slot_released_us=reply_ready + 2,
    )).replace("class_=", "class=")
    probe = record("nfs_cow_probe", dict(
        pid=1, trace_id=trace, ok=1, ready_ns=claim + 5000, writer_ns=claim + 6000,
        commit_ns=claim + 7000, done_ns=claim + 9000, operations=cost, bytes=1024,
        max_operations=100, max_bytes=4096,
    ))
    return json.dumps(dict(xid=xid, worker=worker, result=result)), request, probe


class CensusTests(unittest.TestCase):
    def test_authorization_and_pre_writer_count_distinct_pairs_separately(self):
        arms = [write(0, 1, 20000, 30000, cost=70), write(1, 1, 29000, 60000),
                write(0, 2, 63000, 90000), write(1, 2, 93000, 120000)]
        # Probe completion precedes the request trace, and log ingestion need not be ordered.
        log = [line for _, request, probe in reversed(arms) for line in (probe, request)]
        result = census(log, [attempt for attempt, _, _ in arms], PREFIXES)
        cuts = result["receive_only_upper_bounds"]
        self.assertTrue(result["coverage_complete"])
        self.assertEqual(result["eligible_ack_denominator"], 4)
        self.assertEqual(cuts["at_authorization"]["offered_pairs"], 1)
        self.assertEqual(cuts["at_pre_writer"]["offered_pairs"], 2)
        self.assertEqual(cuts["at_pre_writer"]["offered_pairs_within_logical_limits"], 1)
        self.assertEqual(cuts["at_pre_writer"]["offered_member_fraction"], 1)
        self.assertNotIn("xid", json.dumps(result))

    def test_late_arrival_replay_unknown_and_missing_are_not_candidates(self):
        good = write(0, 1, 20000, 30000)
        too_late = write(1, 1, 36000, 60000)
        replay = write(0, 2, 70000, 0)
        unknown = write(1, 2, 80000, 90000, result="unknown")
        missing = write(0, 3, 110000, 120000)
        attempts = [arm[0] for arm in (good, too_late, replay, unknown, missing)]
        log = [*good[1:], *too_late[1:], replay[1], *unknown[1:]]
        result = census(log, attempts, PREFIXES)
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["eligible_ack_denominator"], 3)
        self.assertEqual(result["counts"]["joined_successful_cow"], 2)
        self.assertEqual(result["counts"]["ack_without_replay_claim"], 1)
        self.assertEqual(result["counts"]["missing_ack_trace"], 1)
        self.assertEqual(result["counts"]["unacknowledged_with_trace"], 1)
        self.assertEqual(result["receive_only_upper_bounds"]["at_pre_writer"]["offered_pairs"], 0)

    def test_refuses_ambiguous_join_bad_phases_and_wrong_worker_prefix(self):
        a = write(0, 1, 20000, 30000)
        b = write(1, 1, 29000, 60000)
        attempts = [a[0], b[0]]
        with self.assertRaisesRegex(CensusError, "ambiguous COW join"):
            census([*a[1:], a[2], *b[1:]], attempts, PREFIXES)
        with self.assertRaisesRegex(CensusError, "phase order"):
            census([a[1], a[2].replace("writer_ns=36000", "writer_ns=31000"), *b[1:]],
                   attempts, PREFIXES)
        with self.assertRaisesRegex(CensusError, "invalid attempt XID"):
            census([*a[1:], *b[1:]], attempts, PREFIXES[::-1])

    def test_rejects_overlapping_replay_or_two_outstanding_on_one_connection(self):
        a = write(0, 1, 20000, 30000)
        overlap = write(1, 1, 29000, 35000)
        b = write(1, 1, 29000, 60000)
        pipelined = write(0, 2, 25000, 90000)
        with self.assertRaisesRegex(CensusError, "replay claims overlap"):
            census([*a[1:], *overlap[1:]], [a[0], overlap[0]], PREFIXES)
        with self.assertRaisesRegex(CensusError, "outstanding WRITE"):
            census([*a[1:], *b[1:], *pipelined[1:]], [a[0], b[0], pipelined[0]], PREFIXES)


if __name__ == "__main__":
    unittest.main()
