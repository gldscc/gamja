#!/usr/bin/env python3
"""Unit tests for scripts/ci/pipeline.py."""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import pipeline  # noqa: E402

CI_YML = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")


def _timings(units: dict[str, tuple[float, float, float]], **over: float) -> dict:
    t = {
        "job_setup_secs": 10.0,
        "job_deps_secs": 5.0,
        "compile_secs_per_kloc": 0.4,
        "msa_bins_secs": 50.0,
        "test_threads": 4,
        "durability_threads": 2,
        "fixed_units": {pipeline.DEPLOY_UNIT: 10.0},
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

    def test_msa_units_share_one_job_and_pay_the_binary_build_once(self) -> None:
        units = {"gamja": (1.0, 0.0, 0.0)} | {f"p{i}": (20.0, 0.0, 0.0) for i in range(12)}
        timings = _timings(units)
        plan = pipeline.plan_test_jobs(timings)
        owners = {u: i for i, a in enumerate(plan["assignments"]) for u in a}
        self.assertEqual(owners["gamja"], owners[pipeline.DEPLOY_UNIT])
        self.assertEqual(
            pipeline.job_load(["gamja", pipeline.DEPLOY_UNIT], timings), 10 + 5 + 1 + 10 + 50
        )

    def test_unit_cost_divides_test_time_by_profile_parallelism(self) -> None:
        timings = _timings({"a": (3.0, 8.0, 4.0)})
        self.assertEqual(pipeline.unit_cost("a", timings), 3.0 + 2.0 + 2.0)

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
            "assignments": [["a", pipeline.DEPLOY_UNIT], ["a"], [], [], [], []],
            "loads_secs": [100.0, 10.0, 1, 1, 1, 1],
            "spread": 0.9,
        }
        joined = "\n".join(pipeline.verify_partitions(plan, {"a", "b", "gamja"}, timings))
        self.assertIn("packed into both", joined)
        self.assertIn("not packed", joined)
        self.assertIn("seed-timings", joined)
        self.assertIn("exceeds", joined)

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

    def test_update_timings_merges_measured_package_sums(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tpath = pathlib.Path(tmp) / "timings.json"
            pipeline.write_timings(_timings({"pool": (1.0, 9.0, 9.0), "model": (1.0, 9.0, 9.0)}), tpath)
            rpath = pathlib.Path(tmp) / "r1.json"
            rpath.write_text(
                json.dumps({"packages": ["pool"], "tests_by_package": {"fast": {"pool": 2.5}, "durability": {}}}),
                encoding="utf-8",
            )
            pipeline.main(["update-timings", "--reports", str(pathlib.Path(tmp) / "r*.json"), "--timings", str(tpath)])
            units = pipeline.load_timings(tpath)["units"]
            self.assertEqual(units["pool"], {"compile": 1.0, "fast": 2.5, "durability": 0.0})
            self.assertEqual(units["model"], {"compile": 1.0, "fast": 9.0, "durability": 9.0})


if __name__ == "__main__":
    unittest.main()
