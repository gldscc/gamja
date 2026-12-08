#!/usr/bin/env python3
"""Unit tests for scripts/ci/metrics.py (pure Python 3 stdlib unittest)."""
from __future__ import annotations

import copy
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest
from unittest.mock import patch

_SCRIPT_DIR = Path(__file__).resolve().parent
if str(_SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPT_DIR))

import deploy  # noqa: E402
import metrics  # noqa: E402


def make_hotpath_doc(
    *,
    os_peak_rss_bytes: int | None = 64 * metrics.MIB,
    scale: float = 1.0,
) -> dict:
    """Build a realistic `gamja-ci-metrics` schema_version: 1 JSON payload."""
    base_scenarios = [
        ("codec", 1000, 1200, 262_144, 16_384, 32 * metrics.MIB),
        ("volume", 200, 2400, 1_048_576, 65_536, 40 * metrics.MIB),
        ("table", 200, 4800, 2_097_152, 131_072, 48 * metrics.MIB),
        ("s3", 100, 3200, 1_572_864, 98_304, 52 * metrics.MIB),
        ("sqs", 200, 1800, 524_288, 32_768, 58 * metrics.MIB),
        ("rdb", 100, 2600, 786_432, 49_152, 64 * metrics.MIB),
    ]
    scenarios = []
    for name, ops, alloc_count, alloc_bytes, peak_live, rss_after in base_scenarios:
        scenarios.append(
            {
                "name": name,
                "ops": ops,
                "alloc_count": int(round(alloc_count * scale)),
                "alloc_bytes": int(round(alloc_bytes * scale)),
                "peak_live_bytes": int(round(peak_live * scale)),
                "rss_after_bytes": rss_after,
            }
        )
    return {
        "schema_version": 1,
        "os": "linux",
        "arch": "x86_64",
        "build_profile": "debug",
        "process": {
            "os_peak_rss_bytes": os_peak_rss_bytes,
            "rss_method": "linux_proc_vmhwm",
        },
        "scenarios": scenarios,
    }


def populate_mock_binaries(
    bin_dir: Path,
    *,
    base_size: int = 2 * metrics.MIB,
    overrides: dict[str, int] | None = None,
    omit: set[str] | None = None,
) -> dict[str, int]:
    """Create mock binary files for deploy.REQUIRED_BINARIES and return expected sizes."""
    bin_dir.mkdir(parents=True, exist_ok=True)
    overrides = overrides or {}
    omit = omit or set()
    sizes: dict[str, int] = {}
    for idx, name in enumerate(deploy.REQUIRED_BINARIES):
        if name in omit:
            continue
        size = overrides.get(name, base_size + idx * 1024)
        path = bin_dir / name
        with path.open("wb") as handle:
            handle.truncate(size)
        sizes[name] = size
    return sizes


def write_mock_cargo_lock(path: Path, package_count: int = 42) -> None:
    chunks = ["# Auto-generated mock Cargo.lock\nversion = 4\n"]
    for idx in range(package_count):
        chunks.append(f'\n[[package]]\nname = "crate-{idx}"\nversion = "0.1.0"\n')
    path.write_text("".join(chunks), encoding="utf-8")


class CollectMetricsTests(unittest.TestCase):
    def test_ssot_required_binaries_imported_from_deploy(self) -> None:
        self.assertIs(metrics.REQUIRED_BINARIES, deploy.REQUIRED_BINARIES)
        self.assertGreaterEqual(len(metrics.REQUIRED_BINARIES), 14)

    def test_collect_merges_hotpath_binaries_and_cargo_lock_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            bin_dir = root / "bin"
            expected_sizes = populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock, package_count=123)
            out_path = root / "nested" / "metrics-current.json"

            start = time.monotonic()
            result = metrics.collect_metrics(
                hotpath_path=hotpath_path,
                bin_dir=bin_dir,
                cargo_lock_path=cargo_lock,
                commit="abcdef1234567890",
                out_path=out_path,
            )
            elapsed = time.monotonic() - start

            self.assertLess(elapsed, 0.5)
            self.assertTrue(out_path.is_file())
            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written, result)
            self.assertEqual(written["schema_version"], 1)
            self.assertEqual(written["commit"], "abcdef1234567890")
            self.assertEqual(written["os"], "linux")
            self.assertEqual(written["arch"], "x86_64")
            self.assertEqual(written["build_profile"], "debug")
            self.assertEqual(written["process"]["os_peak_rss_bytes"], 64 * metrics.MIB)
            self.assertEqual(len(written["scenarios"]), 6)
            self.assertEqual(written["workspace_dep_count"], 123)

            expected_total = sum(expected_sizes.values())
            self.assertEqual(written["binaries"]["total_binary_bytes"], expected_total)
            self.assertEqual(
                written["binaries"]["total_binary_mib"],
                round(expected_total / metrics.MIB, 2),
            )
            self.assertEqual(set(written["binaries"]["items"]), set(deploy.REQUIRED_BINARIES))
            for name, size in expected_sizes.items():
                self.assertEqual(written["binaries"]["items"][name]["bytes"], size)
                self.assertEqual(
                    written["binaries"]["items"][name]["mib"],
                    round(size / metrics.MIB, 2),
                )

    def test_collect_fails_closed_on_schema_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_doc = make_hotpath_doc()
            bad_doc["schema_version"] = 2
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock)

            with self.assertRaisesRegex(metrics.MetricsError, "unsupported schema_version"):
                metrics.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )

    def test_collect_fails_closed_on_missing_required_binary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir, omit={"gamja-gw-s3", "gamja"})
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock)

            with self.assertRaisesRegex(metrics.MetricsError, "gamja-gw-s3.*gamja"):
                metrics.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )

    def test_collect_fails_closed_on_missing_scenario_field_or_empty_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bad_doc = make_hotpath_doc()
            del bad_doc["scenarios"][0]["alloc_bytes"]
            hotpath_path = root / "hotpath.json"
            hotpath_path.write_text(json.dumps(bad_doc), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock)

            with self.assertRaisesRegex(metrics.MetricsError, "alloc_bytes"):
                metrics.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )

            # Now valid hotpath, but empty Cargo.lock.
            hotpath_path.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            cargo_lock.write_text("# empty lock\nversion = 4\n", encoding="utf-8")
            with self.assertRaisesRegex(metrics.MetricsError, "0 \\[\\[package\\]\\]"):
                metrics.collect_metrics(
                    hotpath_path=hotpath_path,
                    bin_dir=bin_dir,
                    cargo_lock_path=cargo_lock,
                    commit="abc123",
                    out_path=root / "out.json",
                )


class CompareMetricsTests(unittest.TestCase):
    def _collect_snapshot(
        self,
        root: Path,
        label: str,
        *,
        commit: str,
        os_peak_rss_bytes: int | None = 64 * metrics.MIB,
        alloc_scale: float = 1.0,
        bin_base_size: int = 2 * metrics.MIB,
        bin_overrides: dict[str, int] | None = None,
        dep_count: int = 100,
    ) -> Path:
        sub = root / label
        sub.mkdir(parents=True, exist_ok=True)
        hotpath = sub / "hotpath.json"
        hotpath.write_text(
            json.dumps(make_hotpath_doc(os_peak_rss_bytes=os_peak_rss_bytes, scale=alloc_scale)),
            encoding="utf-8",
        )
        bin_dir = sub / "bin"
        populate_mock_binaries(bin_dir, base_size=bin_base_size, overrides=bin_overrides)
        cargo_lock = sub / "Cargo.lock"
        write_mock_cargo_lock(cargo_lock, package_count=dep_count)
        out_path = sub / "metrics.json"
        metrics.collect_metrics(
            hotpath_path=hotpath,
            bin_dir=bin_dir,
            cargo_lock_path=cargo_lock,
            commit=commit,
            out_path=out_path,
        )
        return out_path

    def test_compare_without_or_empty_baseline_graceful(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            current_path = self._collect_snapshot(root, "cur", commit="1111222233334444")
            empty_baseline = root / "empty-baseline.json"
            empty_baseline.write_text("   \n", encoding="utf-8")
            missing_baseline = root / "does-not-exist.json"

            for baseline_arg in (None, missing_baseline, empty_baseline):
                md_out = root / f"report-{baseline_arg.name if baseline_arg else 'none'}.md"
                report, regressions = metrics.compare_metrics(
                    current_path=current_path,
                    baseline_path=baseline_arg,
                    thresholds=metrics.Thresholds(),
                    markdown_out=md_out,
                )
                self.assertEqual(regressions, [])
                self.assertTrue(report.startswith(f"{metrics.STICKY_MARKER}\n"))
                self.assertIn(metrics.NO_BASELINE_NOTE, report)
                self.assertIn("### Summary KPIs", report)
                self.assertIn("### Hot-Path Breakdown", report)
                self.assertIn("<details>", report)
                self.assertIn("</details>", report)
                for binary in deploy.REQUIRED_BINARIES:
                    self.assertIn(f"`{binary}`", report)
                self.assertEqual(md_out.read_text(encoding="utf-8"), report)

    def test_compare_detects_regressions_and_flags_warnings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_path = self._collect_snapshot(
                root,
                "base",
                commit="aaaa1111bbbb2222",
                os_peak_rss_bytes=64 * metrics.MIB,
                alloc_scale=1.0,
                bin_base_size=2 * metrics.MIB,
                dep_count=100,
            )
            current_path = self._collect_snapshot(
                root,
                "cur",
                commit="cccc3333dddd4444",
                os_peak_rss_bytes=72 * metrics.MIB,  # +12.5% (> 5%)
                alloc_scale=1.20,  # +20.0% (> 10%)
                bin_base_size=2 * metrics.MIB,
                bin_overrides={"gamja-gw-s3": int(2.5 * metrics.MIB)},  # ~+25% (> 5%)
                dep_count=103,
            )
            md_out = root / "report.md"

            # Default mode: exits 0 even with regressions.
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc_default = metrics.main(
                    [
                        "compare",
                        "--current",
                        str(current_path),
                        "--baseline",
                        str(baseline_path),
                        "--markdown-out",
                        str(md_out),
                    ]
                )
            self.assertEqual(rc_default, 0)
            report = buf.getvalue()
            self.assertEqual(md_out.read_text(encoding="utf-8"), report)
            self.assertTrue(report.startswith(f"{metrics.STICKY_MARKER}\n"))
            self.assertIn("⚠️", report)
            self.assertIn("+12.5%", report)
            self.assertIn("+20.0%", report)
            # Per-scenario cells must include signed absolute AND percentage deltas for all 3 metrics.
            self.assertIn(
                "| `codec` | 307.20 KiB (+51.20 KiB, +20.0% ⚠️) | 1,440 (+240, +20.0% ⚠️) | 19.20 KiB (+3.20 KiB, +20.0% ⚠️) |",
                report,
            )
            self.assertIn("`gamja-gw-s3`", report)
            self.assertIn("1 over +5.0%", report)
            self.assertIn("+3 (+3.0%)", report)

            # Strict mode: --fail-on-regression returns non-zero while still emitting report.
            buf_strict = io.StringIO()
            with patch("sys.stdout", buf_strict):
                rc_strict = metrics.main(
                    [
                        "compare",
                        "--current",
                        str(current_path),
                        "--baseline",
                        str(baseline_path),
                        "--fail-on-regression",
                    ]
                )
            self.assertEqual(rc_strict, 1)
            self.assertTrue(buf_strict.getvalue().startswith(f"{metrics.STICKY_MARKER}\n"))

    def test_compare_improvement_and_no_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            baseline_path = self._collect_snapshot(
                root,
                "base",
                commit="aaaa1111bbbb2222",
                os_peak_rss_bytes=80 * metrics.MIB,
                alloc_scale=1.0,
                bin_base_size=4 * metrics.MIB,
                dep_count=120,
            )
            improved_path = self._collect_snapshot(
                root,
                "improved",
                commit="eeee5555ffff6666",
                os_peak_rss_bytes=72 * metrics.MIB,  # -10.0%
                alloc_scale=0.85,  # -15.0%
                bin_base_size=3 * metrics.MIB,  # ~-25%
                dep_count=115,
            )

            report_imp, reg_imp = metrics.compare_metrics(
                current_path=improved_path,
                baseline_path=baseline_path,
                thresholds=metrics.Thresholds(),
                markdown_out=None,
            )
            self.assertEqual(reg_imp, [])
            self.assertNotIn("⚠️", report_imp)
            self.assertIn("✅", report_imp)
            self.assertIn("-10.0%", report_imp)
            self.assertIn("-15.0%", report_imp)
            self.assertIn(
                "| `codec` | 217.60 KiB (-38.40 KiB, -15.0% ✅) | 1,020 (-180, -15.0% ✅) | 13.60 KiB (-2.40 KiB, -15.0% ✅) |",
                report_imp,
            )

            report_same, reg_same = metrics.compare_metrics(
                current_path=baseline_path,
                baseline_path=baseline_path,
                thresholds=metrics.Thresholds(),
                markdown_out=None,
            )
            self.assertEqual(reg_same, [])
            self.assertNotIn("⚠️", report_same)
            self.assertIn("0.0%", report_same)
            self.assertIn(
                "| `codec` | 256.00 KiB (0 B, 0.0%) | 1,200 (0, 0.0%) | 16.00 KiB (0 B, 0.0%) |",
                report_same,
            )

    def test_compare_handles_null_rss_and_zero_baseline_and_new_scenario(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_path = self._collect_snapshot(
                root, "base", commit="00001111", os_peak_rss_bytes=None
            )
            cur_doc = json.loads(base_path.read_text(encoding="utf-8"))
            cur_doc["commit"] = "22223333"
            cur_doc["scenarios"].append(
                {
                    "name": "new_scenario",
                    "ops": 10,
                    "alloc_count": 5,
                    "alloc_bytes": 1024,
                    "peak_live_bytes": 512,
                    "rss_after_bytes": None,
                }
            )
            cur_path = root / "cur.json"
            cur_path.write_text(json.dumps(cur_doc), encoding="utf-8")

            report, regressions = metrics.compare_metrics(
                current_path=cur_path,
                baseline_path=base_path,
                thresholds=metrics.Thresholds(),
                markdown_out=None,
            )
            self.assertEqual(regressions, [])
            self.assertIn("N/A", report)
            self.assertIn("`new_scenario`", report)
            self.assertIn("(new)", report)

            # Verify zero-baseline regression detection directly.
            zero_same = metrics.compute_delta(0, 0, 5.0)
            self.assertFalse(zero_same.regressed)
            self.assertEqual(zero_same.pct, 0.0)
            zero_reg = metrics.compute_delta(10, 0, 5.0)
            self.assertTrue(zero_reg.regressed)

            # Exact threshold equality is not a regression; slightly above is.
            exact = metrics.compute_delta(105, 100, 5.0)
            self.assertFalse(exact.regressed)
            above = metrics.compute_delta(106, 100, 5.0)
            self.assertTrue(above.regressed)

    def test_compare_exact_threshold_boundary_107_vs_100_at_7_pct(self) -> None:
        # In IEEE-754 float: (107 - 100) / 100 * 100 == 7.000000000000001 > 7.0.
        # Exact arithmetic must treat 107 vs 100 at 7.0% as NOT regressed and 108 vs 100 as regressed.
        self.assertFalse(metrics.compute_delta(107, 100, "7.0").regressed)
        self.assertFalse(metrics.compute_delta(107, 100, 7.0).regressed)
        self.assertTrue(metrics.compute_delta(108, 100, "7.0").regressed)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_path = self._collect_snapshot(
                root, "base", commit="aaaa0000", os_peak_rss_bytes=100
            )
            exact_doc = json.loads(base_path.read_text(encoding="utf-8"))
            exact_doc["commit"] = "bbbb1111"
            exact_doc["process"]["os_peak_rss_bytes"] = 107
            exact_doc["scenarios"][0]["alloc_count"] = 100
            base_doc = json.loads(base_path.read_text(encoding="utf-8"))
            base_doc["scenarios"][0]["alloc_count"] = 100
            base_path.write_text(json.dumps(base_doc), encoding="utf-8")
            exact_doc["scenarios"][0]["alloc_count"] = 107
            exact_path = root / "exact.json"
            exact_path.write_text(json.dumps(exact_doc), encoding="utf-8")

            buf_exact = io.StringIO()
            with patch("sys.stdout", buf_exact):
                rc_exact = metrics.main(
                    [
                        "compare",
                        "--current",
                        str(exact_path),
                        "--baseline",
                        str(base_path),
                        "--rss-warn-pct",
                        "7.0",
                        "--alloc-warn-pct",
                        "7.0",
                        "--binary-warn-pct",
                        "7.0",
                        "--fail-on-regression",
                    ]
                )
            self.assertEqual(rc_exact, 0)
            self.assertNotIn("⚠️", buf_exact.getvalue())

            breach_doc = copy.deepcopy(exact_doc)
            breach_doc["process"]["os_peak_rss_bytes"] = 108
            breach_path = root / "breach.json"
            breach_path.write_text(json.dumps(breach_doc), encoding="utf-8")

            buf_breach = io.StringIO()
            with patch("sys.stdout", buf_breach):
                rc_breach = metrics.main(
                    [
                        "compare",
                        "--current",
                        str(breach_path),
                        "--baseline",
                        str(base_path),
                        "--rss-warn-pct",
                        "7.0",
                        "--alloc-warn-pct",
                        "7.0",
                        "--binary-warn-pct",
                        "7.0",
                        "--fail-on-regression",
                    ]
                )
            self.assertEqual(rc_breach, 1)
            self.assertIn("⚠️", buf_breach.getvalue())

    def test_compare_excludes_removed_and_ops_changed_scenarios_from_verdicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            base_path = self._collect_snapshot(root, "base", commit="1111aaaa")
            cur_doc = json.loads(base_path.read_text(encoding="utf-8"))
            cur_doc["commit"] = "2222bbbb"

            # Remove `rdb` scenario (previously would lower whole-suite total and falsely show ✅).
            cur_doc["scenarios"] = [s for s in cur_doc["scenarios"] if s["name"] != "rdb"]
            # Double `codec` ops and allocs (previously would falsely trigger ⚠️ regression).
            for scenario in cur_doc["scenarios"]:
                if scenario["name"] == "codec":
                    scenario["ops"] *= 2
                    scenario["alloc_bytes"] *= 2
                    scenario["alloc_count"] *= 2
                    scenario["peak_live_bytes"] *= 2
            cur_path = root / "cur.json"
            cur_path.write_text(json.dumps(cur_doc), encoding="utf-8")

            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = metrics.main(
                    [
                        "compare",
                        "--current",
                        str(cur_path),
                        "--baseline",
                        str(base_path),
                        "--fail-on-regression",
                    ]
                )
            self.assertEqual(rc, 0)
            report = buf.getvalue()
            # Neither removed scenario nor ops-changed scenario triggers ⚠️ or false improvement on totals.
            self.assertNotIn("⚠️", report)
            self.assertIn("removed: `rdb`", report)
            self.assertIn("ops changed: `codec` (1,000 → 2,000)", report)
            self.assertIn("Total Hot-Path Alloc Bytes (4 comparable)", report)
            self.assertIn("Total Hot-Path Alloc Count (4 comparable)", report)
            self.assertIn("| `rdb` (removed) | removed (was 768.00 KiB) | removed (was 2,600) | removed (was 48.00 KiB) |", report)
            self.assertIn("| `codec` (ops 1,000 → 2,000) |", report)
            self.assertIn("incomparable", report)
            # Comparable totals remain 0.0% (no false ✅ improvement from dropping rdb).
            for line in report.splitlines():
                if line.startswith("| Total Hot-Path Alloc "):
                    self.assertIn("(0.0%)", line)
                    self.assertNotIn("✅", line)

    def test_compare_fails_closed_on_corrupt_baseline_or_invalid_threshold(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cur_path = self._collect_snapshot(root, "cur", commit="11112222")
            bad_base = root / "bad-baseline.json"
            bad_doc = copy.deepcopy(json.loads(cur_path.read_text(encoding="utf-8")))
            bad_doc["schema_version"] = 99
            bad_base.write_text(json.dumps(bad_doc), encoding="utf-8")

            with self.assertRaisesRegex(metrics.MetricsError, "unsupported schema_version"):
                metrics.compare_metrics(
                    current_path=cur_path,
                    baseline_path=bad_base,
                    thresholds=metrics.Thresholds(),
                    markdown_out=None,
                )

            with self.assertRaisesRegex(metrics.MetricsError, "--rss-warn-pct"):
                metrics.compare_metrics(
                    current_path=cur_path,
                    baseline_path=None,
                    thresholds=metrics.Thresholds(rss_warn_pct=-1.0),
                    markdown_out=None,
                )

    def test_cli_rejects_out_of_range_and_extreme_exponent_thresholds(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cur_path = self._collect_snapshot(root, "cur", commit="11112222")
            for bad_value in ("1e999999", "1e-999999", "10000.1", "-1", "nan", "inf", "-inf"):
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(_SCRIPT_DIR / "metrics.py"),
                        "compare",
                        "--current",
                        str(cur_path),
                        "--rss-warn-pct",
                        bad_value,
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 2, f"expected argparse rejection for {bad_value}")
                self.assertIn("--rss-warn-pct", proc.stderr)

            # Verify huge baseline with exact Fraction comparison never overflows Decimal context.
            huge_base = 10**40
            self.assertFalse(metrics.compute_delta(huge_base + (huge_base * 7) // 100, huge_base, "7.0").regressed)
            self.assertTrue(metrics.compute_delta(huge_base + (huge_base * 7) // 100 + 1, huge_base, "7.0").regressed)

    def test_cli_subprocess_end_to_end(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            hotpath = root / "hotpath.json"
            hotpath.write_text(json.dumps(make_hotpath_doc()), encoding="utf-8")
            bin_dir = root / "bin"
            populate_mock_binaries(bin_dir)
            cargo_lock = root / "Cargo.lock"
            write_mock_cargo_lock(cargo_lock, package_count=77)
            current_json = root / "current.json"
            report_md = root / "report.md"

            collect_proc = subprocess.run(
                [
                    sys.executable,
                    str(_SCRIPT_DIR / "metrics.py"),
                    "collect",
                    "--hotpath",
                    str(hotpath),
                    "--bin-dir",
                    str(bin_dir),
                    "--cargo-lock",
                    str(cargo_lock),
                    "--commit",
                    "deadbeef01234567",
                    "--out",
                    str(current_json),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(collect_proc.returncode, 0, collect_proc.stderr)
            self.assertTrue(current_json.is_file())

            compare_proc = subprocess.run(
                [
                    sys.executable,
                    str(_SCRIPT_DIR / "metrics.py"),
                    "compare",
                    "--current",
                    str(current_json),
                    "--markdown-out",
                    str(report_md),
                ],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compare_proc.returncode, 0, compare_proc.stderr)
            self.assertTrue(compare_proc.stdout.startswith(f"{metrics.STICKY_MARKER}\n"))
            self.assertEqual(report_md.read_text(encoding="utf-8"), compare_proc.stdout)


class WorkflowStickyCommentTests(unittest.TestCase):
    @staticmethod
    def _extract_sticky_comment_script() -> str:
        ci_yml = _SCRIPT_DIR.parent.parent / ".github" / "workflows" / "ci.yml"
        lines = ci_yml.read_text(encoding="utf-8").splitlines()
        step_idx: int | None = None
        for idx, line in enumerate(lines):
            if line.strip() == "- name: Upsert sticky CI metrics PR comment":
                step_idx = idx
                break
        if step_idx is None:
            raise AssertionError("Upsert sticky CI metrics PR comment step not found in ci.yml")

        script_idx: int | None = None
        script_indent = 0
        for idx in range(step_idx + 1, len(lines)):
            stripped = lines[idx].strip()
            if stripped.startswith("- ") and (len(lines[idx]) - len(lines[idx].lstrip())) <= (
                len(lines[step_idx]) - len(lines[step_idx].lstrip())
            ):
                break
            if stripped == "script: |":
                script_idx = idx
                script_indent = len(lines[idx]) - len(lines[idx].lstrip())
                break
        if script_idx is None:
            raise AssertionError("script: | block not found in sticky comment step")

        body_lines: list[str] = []
        for line in lines[script_idx + 1 :]:
            if line.strip() == "":
                body_lines.append("")
                continue
            indent = len(line) - len(line.lstrip())
            if indent <= script_indent:
                break
            body_lines.append(line)
        return textwrap.dedent("\n".join(body_lines))

    def _run_sticky_script(self, comments: list[dict], report_body: str) -> dict:
        node = shutil.which("node")
        self.assertIsNotNone(node, "node is required to test the ci.yml sticky comment script")
        script_src = self._extract_sticky_comment_script()
        harness = """
const fs = require('fs');
const path = require('path');
const scriptSrc = fs.readFileSync(process.env.STICKY_SCRIPT_PATH, 'utf8');
const comments = JSON.parse(fs.readFileSync(process.env.MOCK_COMMENTS_PATH, 'utf8'));
const calls = { updated: [], created: [], listArgs: [] };
const listComments = Symbol('listComments');
const github = {
  rest: {
    issues: {
      listComments,
      updateComment: async (args) => { calls.updated.push(args); },
      createComment: async (args) => { calls.created.push(args); },
    },
  },
  paginate: async (fn, args) => {
    if (fn !== listComments) {
      throw new Error('unexpected paginate target');
    }
    calls.listArgs.push(args);
    return comments;
  },
};
const context = {
  repo: { owner: 'gldscc', repo: 'gamja' },
  issue: { number: 578 },
};
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
(async () => {
  await new AsyncFunction('github', 'context', 'require', scriptSrc)(github, context, require);
  process.stdout.write(JSON.stringify(calls));
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "metrics-report.md").write_text(report_body, encoding="utf-8")
            script_path = root / "sticky.js"
            script_path.write_text(script_src, encoding="utf-8")
            comments_path = root / "comments.json"
            comments_path.write_text(json.dumps(comments), encoding="utf-8")

            env = {
                "PATH": subprocess.os.environ.get("PATH", ""),
                "RUNNER_TEMP": str(root),
                "STICKY_SCRIPT_PATH": str(script_path),
                "MOCK_COMMENTS_PATH": str(comments_path),
            }
            proc = subprocess.run(
                [node, "-e", harness],
                env=env,
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

    def test_sticky_comment_selects_only_github_actions_bot_with_leading_marker(self) -> None:
        marker = metrics.STICKY_MARKER
        new_report = f"{marker}\n## Gamja CI Metrics Report\n\nUpdated body\n"

        non_matching_comments = [
            {
                "id": 101,
                "user": {"type": "Bot", "login": "other-ci-bot[bot]"},
                "body": f"Quoting metrics:\n{marker}\n## Gamja CI Metrics Report\n",
            },
            {
                "id": 102,
                "user": {"type": "Bot", "login": "other-ci-bot[bot]"},
                "body": f"{marker}\n## Gamja CI Metrics Report\n",
            },
            {
                "id": 103,
                "user": {"type": "User", "login": "reviewer"},
                "body": f"{marker}\n## Gamja CI Metrics Report\n",
            },
            {
                "id": 104,
                "user": {"type": "Bot", "login": "github-actions[bot]"},
                "body": f"Quoted report:\n{marker}\n## Gamja CI Metrics Report\n",
            },
            {
                "id": 105,
                "user": {"type": "Bot", "login": "github-actions[bot]"},
                "body": f"{marker} trailing text\n## Gamja CI Metrics Report\n",
            },
        ]

        # When only unrelated/quoted comments exist, create a new sticky comment.
        create_res = self._run_sticky_script(non_matching_comments, new_report)
        self.assertEqual(create_res["updated"], [])
        self.assertEqual(len(create_res["created"]), 1)
        self.assertEqual(create_res["created"][0]["issue_number"], 578)
        self.assertEqual(create_res["created"][0]["body"], new_report)

        # When the real github-actions[bot] sticky comment also exists, update it (not id 101-105).
        real_sticky = {
            "id": 500,
            "user": {"type": "Bot", "login": "github-actions[bot]"},
            "body": f"{marker}\n## Gamja CI Metrics Report\n\nOld body\n",
        }
        update_res = self._run_sticky_script(non_matching_comments + [real_sticky], new_report)
        self.assertEqual(update_res["created"], [])
        self.assertEqual(len(update_res["updated"]), 1)
        self.assertEqual(update_res["updated"][0]["comment_id"], 500)
        self.assertEqual(update_res["updated"][0]["body"], new_report)

        # CRLF leading marker line from github-actions[bot] is also matched.
        crlf_sticky = {
            "id": 501,
            "user": {"type": "Bot", "login": "github-actions[bot]"},
            "body": f"{marker}\r\n## Gamja CI Metrics Report\r\n",
        }
        crlf_res = self._run_sticky_script(non_matching_comments + [crlf_sticky], new_report)
        self.assertEqual(crlf_res["created"], [])
        self.assertEqual(len(crlf_res["updated"]), 1)
        self.assertEqual(crlf_res["updated"][0]["comment_id"], 501)


if __name__ == "__main__":
    unittest.main()
