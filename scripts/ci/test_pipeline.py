#!/usr/bin/env python3
"""Unit tests for scripts/ci/pipeline.py."""
from __future__ import annotations

import pathlib
import tempfile
import unittest

import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import pipeline  # noqa: E402


class TestPipelineHelpers(unittest.TestCase):
    def test_clippy_groups_cover_workspace_without_duplicates(self) -> None:
        pkgs = pipeline.workspace_packages()
        errors = pipeline.validate_clippy_groups(pkgs)
        self.assertEqual(errors, [])

    def test_clippy_groups_detects_missing_extra_and_duplicate(self) -> None:
        errors = pipeline.validate_clippy_groups(
            {"a", "b", "c"},
            {"g1": ("a", "d"), "g2": ("a",)},
        )
        joined = "\n".join(errors)
        self.assertIn("duplicated", joined)
        self.assertIn("missing", joined)
        self.assertIn("unknown", joined)

    def test_parse_junit_xml_extracts_durations(self) -> None:
        xml = """<?xml version="1.0" encoding="UTF-8"?>
        <testsuites>
          <testsuite name="suite">
            <testcase classname="vol::int" name="fast_test" time="0.125" />
            <testcase classname="vol::int" name="slow_test" time="12.5" />
          </testsuite>
        </testsuites>
        """
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td) / "junit.xml"
            p.write_text(xml, encoding="utf-8")
            timings = pipeline.parse_junit_xml(p)
        self.assertEqual(
            timings,
            {"vol::int::fast_test": 0.125, "vol::int::slow_test": 12.5},
        )

    def test_plan_lpt_balances_heavy_units_and_defaults_unknown_to_median(self) -> None:
        timings = {"a": 10.0, "b": 8.0, "c": 4.0}
        plan = pipeline.plan_lpt_shards(["a", "b", "c", "unknown"], timings, 2)
        self.assertEqual(plan["default_duration_secs"], 8.0)
        # Sorted durations: a(10), b(8), unknown(8), c(4) -> shard 1: 10+4=14, shard 2: 8+8=16
        self.assertEqual(plan["shard_loads_secs"][1], 14.0)
        self.assertEqual(plan["shard_loads_secs"][2], 16.0)

    def test_validate_workflow_ssot_passes_on_real_ci_yml(self) -> None:
        ci_yml = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertEqual(pipeline.validate_workflow_ssot(ci_yml), [])

    def test_validate_workflow_ssot_rejects_attempt_scoped_artifacts_and_missing_overwrite(
        self,
    ) -> None:
        ci_yml = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        bad_attempt = ci_yml.replace(
            "name: nextest-archive",
            "name: nextest-archive-attempt-${{ github.run_attempt }}",
            1,
        )
        attempt_errors = "\n".join(pipeline.validate_workflow_ssot(bad_attempt))
        self.assertIn("attempt-scoped name", attempt_errors)

        bad_overwrite = ci_yml.replace("          overwrite: true\n", "", 1)
        overwrite_errors = "\n".join(pipeline.validate_workflow_ssot(bad_overwrite))
        self.assertIn("must set `overwrite: true`", overwrite_errors)

    def test_validate_workflow_ssot_enforces_metrics_only_archive(self) -> None:
        ci_yml = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        metrics_idx = ci_yml.index("\n  metrics:\n")
        bad_metrics = (
            ci_yml[:metrics_idx]
            + ci_yml[metrics_idx:].replace("name: nextest-archive-metrics", "name: nextest-archive", 1)
        )
        errors = "\n".join(pipeline.validate_workflow_ssot(bad_metrics))
        self.assertIn("must download `nextest-archive-metrics`", errors)
        self.assertIn("must not download full workspace `nextest-archive`", errors)

    def test_validate_workflow_ssot_keeps_msa_bins_off_test_shards(self) -> None:
        ci_yml = (pipeline.REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        coupled = ci_yml.replace(
            "  test-fast:\n    name: Nextest fast (${{ matrix.shard }}/12)\n    needs: [build-tests]",
            "  test-fast:\n    name: Nextest fast (${{ matrix.shard }}/12)\n    needs: [build-tests, build-msa-bins]",
        )
        self.assertNotEqual(coupled, ci_yml)
        errors = "\n".join(pipeline.validate_workflow_ssot(coupled))
        self.assertIn("must need only [build-tests]", errors)
        moved = ci_yml.replace("\n  build-msa-bins:\n", "\n  build-tests-bins:\n", 1)
        self.assertNotEqual(moved, ci_yml)
        errors = "\n".join(pipeline.validate_workflow_ssot(moved))
        self.assertIn("must be uploaded only by build-msa-bins", errors)

    def test_validate_metrics_partition_passes_on_real_configs(self) -> None:
        nextest_toml = (pipeline.REPO_ROOT / ".config/nextest.toml").read_text(encoding="utf-8")
        dur_filter = (pipeline.REPO_ROOT / ".config/nextest.durability.filter").read_text(
            encoding="utf-8"
        )
        self.assertEqual(pipeline.validate_metrics_partition(nextest_toml, dur_filter), [])

    def test_validate_metrics_partition_detects_dead_override_and_durability_overlap(self) -> None:
        errors = pipeline.validate_metrics_partition(
            f'filter = "{pipeline.METRICS_TEST_FILTER}"\n',
            f"| ({pipeline.METRICS_TEST_FILTER})\n",
        )
        joined = "\n".join(errors)
        self.assertIn("dead override", joined)
        self.assertIn("must not overlap", joined)

    def test_shard_and_metrics_filters_are_exact_complements(self) -> None:
        self.assertEqual(
            pipeline.shard_filter_expr("fast"),
            f"default() - ({pipeline.METRICS_TEST_FILTER})",
        )
        self.assertEqual(
            pipeline.metrics_filter_expr(),
            f"default() & ({pipeline.METRICS_TEST_FILTER})",
        )
        self.assertIsNone(pipeline.shard_filter_expr("durability"))

    def test_validate_archive_includes_covers_workspace_binaries(self) -> None:
        bins = pipeline.workspace_binaries()
        nextest_toml = (pipeline.REPO_ROOT / ".config/nextest.toml").read_text(encoding="utf-8")
        self.assertEqual(pipeline.validate_archive_includes(bins, nextest_toml), [])

    def test_validate_archive_includes_detects_missing_and_unknown(self) -> None:
        toml_text = (
            'archive.include = [\n'
            '  { path = "debug/a", relative-to = "target", on-missing = "error" },\n'
            '  { path = "debug/ghost", relative-to = "target", on-missing = "error" },\n'
            ']\n'
        )
        errors = pipeline.validate_archive_includes({"a", "b"}, toml_text)
        joined = "\n".join(errors)
        self.assertIn("missing workspace binaries: b", joined)
        self.assertIn("unknown binaries not in workspace: ghost", joined)

    def test_shard_test_threads_scales_with_vcpus(self) -> None:
        self.assertEqual(pipeline.shard_test_threads(1), 2)
        self.assertEqual(pipeline.shard_test_threads(2), 2)
        self.assertEqual(pipeline.shard_test_threads(4), 2)
        self.assertEqual(pipeline.shard_test_threads(8), 4)
        self.assertEqual(pipeline.shard_test_threads(16), 8)

    def test_run_shard_creates_extract_dir_and_reads_workspace_junit(self) -> None:
        import json
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            workspace = root / "ws"
            workspace.mkdir()
            extract_dir = root / "missing-parent" / "nextest-extract"
            report_out = root / "out" / "shard-timing.json"

            def fake_run(cmd: list[str]) -> mock.Mock:
                self.assertTrue(extract_dir.is_dir())
                self.assertIn("--extract-to", cmd)
                self.assertIn(str(extract_dir), cmd)
                self.assertIn("--extract-overwrite", cmd)
                self.assertIn("--test-threads", cmd)
                tt_idx = cmd.index("--test-threads")
                self.assertEqual(cmd[tt_idx + 1], str(pipeline.shard_test_threads()))
                self.assertIn("-E", cmd)
                e_idx = cmd.index("-E")
                self.assertEqual(cmd[e_idx + 1], pipeline.shard_filter_expr("fast"))
                junit = workspace / "target" / "nextest" / "fast" / "junit.xml"
                junit.parent.mkdir(parents=True, exist_ok=True)
                junit.write_text(
                    '<?xml version="1.0" encoding="UTF-8"?>'
                    '<testsuites><testsuite name="s">'
                    '<testcase classname="model::t" name="ok" time="0.25" />'
                    "</testsuite></testsuites>",
                    encoding="utf-8",
                )
                res = mock.Mock()
                res.returncode = 0
                return res

            with mock.patch.object(pipeline.subprocess, "run", side_effect=fake_run):
                rc = pipeline.main(
                    [
                        "run-shard",
                        "--archive",
                        str(root / "a.tar.zst"),
                        "--workspace",
                        str(workspace),
                        "--extract-dir",
                        str(extract_dir),
                        "--profile",
                        "fast",
                        "--shard",
                        "1",
                        "--total-shards",
                        "12",
                        "--report-out",
                        str(report_out),
                    ]
                )

            self.assertEqual(rc, 0)
            report = json.loads(report_out.read_text(encoding="utf-8"))
            self.assertEqual(report["test_count"], 1)
            self.assertEqual(report["test_threads"], pipeline.shard_test_threads())
            self.assertEqual(report["tests"], {"model::t::ok": 0.25})

    def test_run_metrics_tests_extracts_collects_and_runs_exact_complement(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            workspace = root / "ws"
            workspace.mkdir()
            extract_dir = root / "extract"
            hotpath_out = root / "hotpath.json"
            calls: list[list[str]] = []

            def fake_run(cmd: list[str], **kwargs: object) -> mock.Mock:
                calls.append(cmd)
                res = mock.Mock()
                res.returncode = 0
                res.stderr = ""
                if len(calls) == 1:
                    self.assertEqual(cmd[1:3], ["nextest", "list"])
                    self.assertIn("--archive-file", cmd)
                    self.assertIn("--extract-to", cmd)
                    self.assertIn(str(extract_dir), cmd)
                    self.assertEqual(cmd[cmd.index("-E") + 1], pipeline.metrics_filter_expr())
                    res.stdout = (
                        "bench::ci_metrics "
                        "consecutive_runs_are_deterministic_and_complete_under_three_seconds\n"
                    )
                elif len(calls) == 2:
                    self.assertEqual(
                        cmd,
                        [
                            str(extract_dir / "target" / "debug" / "gamja-ci-metrics"),
                            "--json-out",
                            str(hotpath_out),
                        ],
                    )
                elif len(calls) == 3:
                    self.assertEqual(cmd[1:3], ["nextest", "run"])
                    self.assertNotIn("--archive-file", cmd)
                    self.assertIn("--cargo-metadata", cmd)
                    self.assertIn("--binaries-metadata", cmd)
                    self.assertIn("--target-dir-remap", cmd)
                    self.assertEqual(cmd[cmd.index("-E") + 1], pipeline.metrics_filter_expr())
                return res

            with mock.patch.object(pipeline.subprocess, "run", side_effect=fake_run):
                rc = pipeline.main(
                    [
                        "run-metrics-tests",
                        "--archive",
                        str(root / "a.tar.zst"),
                        "--workspace",
                        str(workspace),
                        "--extract-dir",
                        str(extract_dir),
                        "--hotpath-out",
                        str(hotpath_out),
                    ]
                )

            self.assertEqual(rc, 0)
            self.assertEqual(len(calls), 3)

    def test_run_metrics_tests_fails_closed_when_filter_matches_zero_tests(self) -> None:
        from unittest import mock

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            res = mock.Mock(returncode=0, stdout="", stderr="")
            with mock.patch.object(pipeline.subprocess, "run", return_value=res):
                rc = pipeline.main(
                    [
                        "run-metrics-tests",
                        "--archive",
                        str(root / "a.tar.zst"),
                        "--workspace",
                        str(root),
                        "--extract-dir",
                        str(root),
                    ]
                )
            self.assertEqual(rc, 1)


if __name__ == "__main__":
    unittest.main()
