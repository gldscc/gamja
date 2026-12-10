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

    def test_parse_nextest_list_json_only_counts_matched_tests(self) -> None:
        raw = """
        {
          "rust-suites": {
            "vol::integration": {
              "testcases": {
                "t_match": { "filter-match": { "status": "matches" } },
                "t_skip": { "filter-match": { "status": "mismatch" } }
              }
            }
          }
        }
        """
        self.assertEqual(
            pipeline.parse_nextest_list_json(raw),
            {"vol::integration::t_match"},
        )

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


if __name__ == "__main__":
    unittest.main()
