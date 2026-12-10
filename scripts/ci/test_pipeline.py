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


if __name__ == "__main__":
    unittest.main()
