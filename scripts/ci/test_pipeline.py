#!/usr/bin/env python3
"""Unit tests for scripts/ci/pipeline.py."""
from __future__ import annotations

import json
import pathlib
import sys
import argparse
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import pipeline  # noqa: E402

CI_YML = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


def _timings(units: dict[str, tuple[float, float, float]], **over: float) -> dict:
    t = {
        "job_setup_secs": 10.0,
        "job_deps_secs": 5.0,
        "compile_secs_per_kloc": 0.4,
        "msa_bins_secs": 50.0,
        "runner_cpus": 4,
        "fixed_units": {pipeline.DEPLOY_UNIT: 10.0, pipeline.METRICS_UNIT: 8.0},
        "units": {k: {"compile": c, "fast": f, "durability": d} for k, (c, f, d) in units.items()},
    }
    t.update(over)
    return t


class CrateGroupTests(unittest.TestCase):
    def test_crate_groups_cover_workspace_without_duplicates(self) -> None:
        self.assertEqual(pipeline.validate_crate_groups(pipeline.workspace_packages()), [])

    def test_crate_groups_detect_missing_extra_and_duplicate(self) -> None:
        joined = "\n".join(
            pipeline.validate_crate_groups({"a", "b", "c"}, {"g1": ("a", "d"), "g2": ("a",)})
        )
        for needle in ("duplicated", "missing", "unknown"):
            self.assertIn(needle, joined)


class PlanTests(unittest.TestCase):
    def test_real_manifest_packs_six_jobs_within_spread_and_partitions_workspace(self) -> None:
        timings = pipeline.load_timings()
        plan = pipeline.plan_test_jobs(timings)
        errors = pipeline.verify_partitions(plan, pipeline.workspace_packages(), timings)
        self.assertEqual(errors, [])
        self.assertEqual(len(plan["assignments"]), pipeline.TEST_JOBS)
        self.assertLessEqual(plan["spread"], pipeline.MAX_SPREAD)

    def test_msa_units_take_distinct_jobs_and_each_pays_the_binary_build(self) -> None:
        units = {"gamja": (1.0, 0.0, 0.0)} | {f"p{i}": (20.0, 0.0, 0.0) for i in range(12)}
        timings = _timings(units)
        plan = pipeline.plan_test_jobs(timings)
        owners = {u: i for i, a in enumerate(plan["assignments"]) for u in a}
        self.assertEqual(len({owners[u] for u in pipeline.MSA_UNITS}), len(pipeline.MSA_UNITS))
        self.assertEqual(pipeline.job_load([pipeline.DEPLOY_UNIT], timings), 10 + 5 + 10 + 50)
        self.assertEqual(pipeline.job_load(["gamja", "p0"], timings), 10 + 5 + 1 + 20 + 50)

    def test_unit_cost_divides_test_time_by_runner_cpus_bounded_by_longest_test(self) -> None:
        timings = _timings({"a": (3.0, 8.0, 4.0)})
        self.assertEqual(pipeline.unit_cost("a", timings), 3.0 + 2.0 + 1.0)
        timings["units"]["a"]["durability_max"] = 3.5
        self.assertEqual(pipeline.unit_cost("a", timings), 3.0 + 2.0 + 3.5)

    def test_units_over_threshold_split_into_partition_shards_on_distinct_jobs(self) -> None:
        units = {"big": (20.0, 4 * 150.0, 0.0)} | {f"p{i}": (30.0, 0.0, 0.0) for i in range(12)}
        timings = _timings(units)
        self.assertEqual(pipeline.split_count("big", timings), 3)
        self.assertEqual(pipeline.unit_partition("big:2/3"), "count:2/3")
        self.assertEqual(pipeline.unit_package("big:2/3"), "big")
        self.assertEqual(pipeline.unit_cost("big:1/3", timings), 20.0 + 50.0)
        plan = pipeline.plan_test_jobs(timings)
        shard_jobs = [i for i, a in enumerate(plan["assignments"]) for u in a if u.startswith("big:")]
        self.assertEqual(len(shard_jobs), 3)
        self.assertEqual(len(set(shard_jobs)), 3)
        packages = set(units)
        plan["spread"] = 0.0
        self.assertEqual(pipeline.verify_partitions(plan, packages, timings), [])

    def test_split_stops_when_one_test_dominates(self) -> None:
        timings = _timings({"slow": (10.0, 400.0, 0.0)})
        timings["units"]["slow"]["fast_max"] = 100.0
        self.assertEqual(pipeline.split_count("slow", timings), 1)

    def test_verify_partitions_rejects_incomplete_shards(self) -> None:
        timings = _timings({"a": (1.0, 0.0, 0.0)})
        plan = {
            "assignments": [["a:1/2", pipeline.DEPLOY_UNIT], [pipeline.METRICS_UNIT], [], [], [], []],
            "loads_secs": [1, 1, 1, 1, 1, 1],
            "spread": 0.0,
        }
        joined = "\n".join(pipeline.verify_partitions(plan, {"a"}, timings))
        self.assertIn("not covered exactly once", joined)
        plan["assignments"][0] = ["a:1/2", "a:2/2", pipeline.DEPLOY_UNIT]
        joined = "\n".join(pipeline.verify_partitions(plan, {"a"}, timings))
        self.assertIn("more than one `shards:a`", joined)

    def test_plan_is_deterministic_and_balances_heavy_units(self) -> None:
        units = {f"p{i}": (float(10 + i), float(i), 0.0) for i in range(30)}
        timings = _timings(units)
        a = pipeline.plan_test_jobs(timings)
        b = pipeline.plan_test_jobs(timings)
        self.assertEqual(a, b)
        self.assertLessEqual(a["spread"], 0.15)

    def test_verify_partitions_rejects_missing_duplicate_and_wide_spread(self) -> None:
        timings = _timings({"a": (1.0, 0.0, 0.0), "b": (1.0, 0.0, 0.0)})
        plan = {
            "assignments": [["a", pipeline.DEPLOY_UNIT], ["a"], [], [], [], []],  # no metrics unit
            "loads_secs": [100.0, 10.0, 1, 1, 1, 1],
            "spread": 0.9,
        }
        joined = "\n".join(pipeline.verify_partitions(plan, {"a", "b", "gamja"}, timings))
        self.assertIn("packed into both", joined)
        self.assertIn("not packed", joined)
        self.assertIn("seed-timings", joined)
        self.assertIn("exceeds", joined)
        self.assertIn("fixed units not packed", joined)

    def test_fast_and_metrics_filters_are_exact_complements(self) -> None:
        self.assertEqual(pipeline.fast_filter_expr(), f"default() - ({pipeline.METRICS_TEST_FILTER})")
        self.assertEqual(pipeline.metrics_filter_expr(), f"default() & ({pipeline.METRICS_TEST_FILTER})")


class WorkflowTests(unittest.TestCase):
    def test_real_ci_yml_passes_and_expands_to_twelve_checks(self) -> None:
        self.assertEqual(pipeline.validate_workflow_ssot(CI_YML), [])
        counts = pipeline.expanded_job_counts(CI_YML)
        self.assertEqual(counts["test"], pipeline.TEST_JOBS)
        self.assertEqual(sum(counts.values()), pipeline.PR_JOB_CAP)

    def test_extra_job_or_wider_matrix_breaks_the_cap(self) -> None:
        extra = CI_YML.replace(
            "\n  test-and-deploy:\n",
            "\n  extra:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: true\n\n  test-and-deploy:\n",
        )
        self.assertTrue(any("cap is 12" in e for e in pipeline.validate_workflow_ssot(extra)))
        wider = CI_YML.replace("job: [1, 2, 3, 4, 5, 6]", "job: [1, 2, 3, 4, 5, 6, 7]")
        self.assertTrue(any("cap is 12" in e for e in pipeline.validate_workflow_ssot(wider)))

    def test_rejects_archive_hops_retries_and_reusable_nesting(self) -> None:
        bad = CI_YML.replace("cargo fmt --all --check", "cargo fmt --all --check --retries 2")
        self.assertTrue(any("--retries" in e for e in pipeline.validate_workflow_ssot(bad)))
        nested = CI_YML.replace(
            "  fmt:\n    name: Format (cargo fmt)\n",
            "  fmt:\n    name: Format (cargo fmt)\n    uses: ./.github/workflows/x.yml\n",
        )
        self.assertTrue(any("reusable" in e for e in pipeline.validate_workflow_ssot(nested)))

    def test_required_names_and_stale_head_guard_are_pinned(self) -> None:
        renamed = CI_YML.replace("name: Lint (DAG + clippy)", "name: Lint")
        self.assertTrue(any("Lint (DAG + clippy)" in e for e in pipeline.validate_workflow_ssot(renamed)))
        unguarded = CI_YML.replace("EXPECTED_SHA", "EXPECTED")
        self.assertTrue(any("stale-head" in e for e in pipeline.validate_workflow_ssot(unguarded)))

    def test_report_artifact_is_attempt_scoped_with_one_producer(self) -> None:
        self.assertIn(f"name: {pipeline.REPORT_ARTIFACT_YML}\n", CI_YML)
        self.assertEqual(pipeline.report_artifact_name(2, 5), "test-report-2-5")
        unscoped = CI_YML.replace(pipeline.REPORT_ARTIFACT_YML, "test-report-${{ matrix.job }}")
        self.assertTrue(any("one per attempt" in e for e in pipeline.validate_workflow_ssot(unscoped)))

    def test_metrics_partition_rejects_dead_override_and_durability_overlap(self) -> None:
        errors = pipeline.validate_metrics_partition(
            f'filter = "{pipeline.METRICS_TEST_FILTER}"', "package(bench) & binary(ci_metrics)"
        )
        self.assertEqual(len(errors), 2)


class ExecutionTests(unittest.TestCase):
    def test_parse_junit_by_package_sums_per_package(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "junit.xml"
            path.write_text(
                '<testsuites><testsuite name="s">'
                '<testcase classname="pool::integration" name="a" time="1.5"/>'
                '<testcase classname="pool" name="b" time="0.5"/>'
                '<testcase classname="model" name="c" time="bad"/>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            self.assertEqual(pipeline.parse_junit_by_package(path), {"pool": 2.0, "model": 0.0})

    def test_count_listed_tests_counts_only_filter_matches(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = pathlib.Path(tmp) / "list.json"
            path.write_text(
                json.dumps(
                    {
                        "rust-suites": {
                            "pool": {
                                "testcases": {
                                    "a": {"filter-match": {"status": "matches"}},
                                    "b": {"filter-match": {"status": "mismatch"}},
                                }
                            }
                        }
                    }
                ),
                encoding="utf-8",
            )
            self.assertEqual(pipeline.count_listed_tests(path), 1)

    def test_run_parallel_runs_all_tasks_and_reports_failures(self) -> None:
        results = pipeline.run_parallel([("ok", lambda: 0), ("bad", lambda: 3), ("boom", lambda: 1 // 0)])
        self.assertEqual(results, {"ok": 0, "bad": 3, "boom": 1})

    def test_parallel_cli_fails_when_any_command_fails(self) -> None:
        self.assertEqual(pipeline.main(["parallel", "--cmd", "a=true", "--cmd", "b=true"]), 0)
        self.assertEqual(pipeline.main(["parallel", "--cmd", "a=true", "--cmd", "b=exit 7"]), 1)

    def test_partition_errors_prove_exactly_once(self) -> None:
        full = {"b t1", "b t2", "b t3"}
        self.assertEqual(pipeline.partition_errors(full, [{"b t1", "b t3"}, {"b t2"}]), [])
        joined = "\n".join(pipeline.partition_errors(full, [{"b t1", "b t2"}, {"b t2", "b t9"}]))
        for needle in ("partitions 1 and 2", "in no partition", "not in the unpartitioned list"):
            self.assertIn(needle, joined)

    def test_parse_job_log_reads_summary_and_overhead(self) -> None:
        pre = "test (2)\tBuild and run\t"
        log = "\n".join(
            [
                "test (2)\tSet up job\t2026-12-10T08:00:00.0000000Z Current runner version",
                pre + "2026-12-10T08:02:00.1Z [deploy: ci unittests] ### test (lint): a b",
                pre + "2026-12-10T08:03:00.1Z ### test (2): a b:1/2",
                pre + "2026-12-10T08:03:00.2Z - Wall **150.0s** (planned 1s incl. setup) | work CPU",
                pre + "2026-12-10T08:03:00.3Z | phase | secs | CPU % | iowait % | exit |",
                pre + "2026-12-10T08:03:00.4Z | nextest fast | 35.1 | 25.2 | 36.8 | 0 |",
                "test (2)\tComplete job\t2026-12-10T08:03:10.0000000Z done",
            ]
        )
        jobs = pipeline.parse_job_log(log)
        self.assertEqual(jobs[2]["units"], ["a", "b:1/2"])
        self.assertEqual(jobs[2]["phases"], [{"phase": "nextest fast", "secs": 35.1}])
        self.assertEqual(jobs[2]["overhead_secs"], 190.0 - 150.0)

    def test_measure_takes_slowest_attempt_per_unit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            rdir = root / pipeline.report_artifact_name(3, 1)
            rdir.mkdir()
            (rdir / "junit-fast-packages.xml").write_text(
                '<testsuites><testsuite name="s">'
                '<testcase classname="pool::integration" name="a" time="6"/>'
                '<testcase classname="pool" name="b" time="2"/>'
                "</testsuite></testsuites>",
                encoding="utf-8",
            )
            report = {
                "job": 1, "units": ["pool"], "packages": ["pool"], "runner_cpus": 4,
                "phases": [{"phase": "build+list fast packages", "secs": 25.0},
                           {"phase": "nextest fast packages", "secs": 10.0}],
            }
            (rdir / "job-report.json").write_text(json.dumps(report), encoding="utf-8")
            log = "\n".join(
                "test (1)\tRun\t2026-12-10T08:00:0%dZ %s" % (i, line)
                for i, line in enumerate(
                    ["### test (1): pool", "- Wall **5.0s**", "| nextest fast | 20.0 | 1 | 1 | 0 |",
                     "| build+list fast | 15.0 | 1 | 1 | 0 |"]
                )
            )
            out = pipeline.measure_timings(
                _timings({"pool": (1.0, 0.0, 0.0)}), [rdir / "job-report.json"], [log], {"pool": 2.0}
            )
            pool = out["units"]["pool"]
            self.assertEqual((pool["fast"], pool["fast_max"]), (16.0, 12.0))
            self.assertEqual(pool["compile"], 20.0)
            self.assertEqual(out["runner_cpus"], 4)


    def _run_job_with_fake_phases(self, compose_rc: int) -> tuple[int, list[str], list[tuple[str, str]], dict]:
        """Run cmd_run_job for a job holding a package, deploy and metrics with every phase faked;
        record phase order and every pair of phases that were in flight at the same time."""
        lock = threading.Lock()
        active: set[str] = set()
        order: list[str] = []
        overlaps: list[tuple[str, str]] = []

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None):  # noqa: ANN001
            with lock:
                overlaps.extend((name, other) for other in active)
                active.add(name)
                order.append(name)
            time.sleep(0.02)
            with lock:
                active.discard(name)
            return compose_rc if name == "deploy: compose smoke" else 0

        units = ["pool", pipeline.DEPLOY_UNIT, pipeline.METRICS_UNIT]
        plan = {"assignments": [units], "loads_secs": [1.0]}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(pipeline, "load_timings", return_value={}), \
                mock.patch.object(pipeline, "plan_test_jobs", return_value=plan), \
                mock.patch.object(pipeline, "runner_cpus", return_value=4), \
                mock.patch.object(pipeline.shutil, "copy2"), \
                mock.patch.object(pipeline.JobRunner, "phase", fake_phase), \
                mock.patch.dict(pipeline.os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            report_out = pathlib.Path(tmp) / "report.json"
            args = argparse.Namespace(
                timings="unused", job=1, workspace=tmp, temp_dir=str(pathlib.Path(tmp) / "t"),
                config_file="unused", compose_smoke=True, report_out=str(report_out),
            )
            rc = pipeline.cmd_run_job(args)
            report = json.loads(report_out.read_text(encoding="utf-8"))
        return rc, order, overlaps, report

    def test_compose_smoke_never_overlaps_host_cargo_steps(self) -> None:
        # smoke_edge.sh mounts $HOME/.cargo/registry into a root container cargo build: it must
        # run after every host Cargo/nextest step (msa-bins, tests, metrics), never beside one.
        rc, order, overlaps, report = self._run_job_with_fake_phases(compose_rc=0)
        self.assertEqual(rc, 0)
        self.assertEqual(order[-1], "deploy: compose smoke")
        self.assertEqual(order.count("deploy: compose smoke"), 1)
        for phase in ("msa-bins", "nextest fast packages", "nextest durability packages", "metrics: ci_metrics tests"):
            self.assertIn(phase, order)
        compose_overlaps = [pair for pair in overlaps if "deploy: compose smoke" in pair]
        self.assertEqual(compose_overlaps, [])
        self.assertEqual(report["failed"], [])

    def test_compose_smoke_failure_still_fails_the_job(self) -> None:
        rc, order, _, report = self._run_job_with_fake_phases(compose_rc=3)
        self.assertEqual(rc, 1)
        self.assertIn("compose", report["failed"])
        self.assertIn("metrics: collect", order)

if __name__ == "__main__":
    unittest.main()
