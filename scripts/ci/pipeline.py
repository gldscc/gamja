#!/usr/bin/env python3
"""Single-source-of-truth helpers for the high-parallel Gamja CI pipeline (#884).

Subcommands:
  clippy-groups --group <name>   Print `-p <pkg>` args for a clippy crate group.
  check-workflow                 Verify workspace crate-group coverage and ci.yml matrix/env SSOT.
  verify-partitions              Prove sharded `nextest list` unions match unsharded lists exactly.
  run-shard                      Run a single nextest archive shard, sample CPU util, parse JUnit XML.
  plan-lpt                       Compute longest-processing-time (LPT) shard plan from a timing manifest.
"""
from __future__ import annotations

import argparse
import heapq
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from typing import Any

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]

# Canonical 6-group partition of all workspace members for parallel clippy.
# `ui-apps` isolates crates that embed `dashboard-ui-dist` so the other 5 groups
# start at t=0 without waiting on `ui-dist`.
CLIPPY_GROUPS: dict[str, tuple[str, ...]] = {
    "core-storage": (
        "model",
        "contracts",
        "branch",
        "erasure",
        "volume",
        "replication",
        "placement",
        "pool",
    ),
    "data-engines": (
        "metadata",
        "kv",
        "kvstore",
        "objects",
        "filesystem",
        "table",
        "vector",
        "streaming",
        "hooks",
    ),
    "protocols": (
        "auth",
        "pki",
        "transport",
        "gateway-kit",
        "s3",
        "sqs",
        "rdb",
        "nfs",
        "webdav",
        "registry",
        "function",
        "id-vault",
        "autopilot",
    ),
    "core-apps": (
        "gamja-controller",
        "gamja-agent",
        "gamja-autopilot",
        "gamja-id",
        "gamja-edge",
        "gamja-csi",
        "bench",
    ),
    "gateway-apps": (
        "gamja-gw-s3",
        "gamja-gw-sqs",
        "gamja-gw-function",
        "gamja-gw-rdb",
        "gamja-gw-table",
        "gamja-gw-nfs",
        "gamja-gw-registry",
        "gamja-gw-webdav",
    ),
    "ui-apps": (
        "dashboard",
        "gamja-console",
        "gamja",
    ),
}

UI_CLIPPY_GROUP = "ui-apps"

# Binaries staged from `build-tests` into `msa-bins` for metrics and deploy checks.
STAGED_BINARIES: tuple[str, ...] = (
    "gamja",
    "gamja-controller",
    "gamja-agent",
    "gamja-console",
    "gamja-autopilot",
    "gamja-gw-s3",
    "gamja-gw-nfs",
    "gamja-gw-registry",
    "gamja-gw-webdav",
    "gamja-gw-function",
    "gamja-gw-table",
    "gamja-gw-sqs",
    "gamja-gw-rdb",
    "gamja-id",
    "gamja-edge",
    "gamja-csi",
    "gamja-ci-metrics",
)


def workspace_packages(repo_root: pathlib.Path = REPO_ROOT) -> set[str]:
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=repo_root,
        text=True,
    )
    meta = json.loads(out)
    return {pkg["name"] for pkg in meta["packages"]}


def validate_clippy_groups(
    actual_packages: set[str],
    groups: dict[str, tuple[str, ...]] = CLIPPY_GROUPS,
) -> list[str]:
    errors: list[str] = []
    seen: dict[str, str] = {}
    for group_name, pkgs in groups.items():
        if not pkgs:
            errors.append(f"clippy group `{group_name}` is empty")
        for pkg in pkgs:
            if pkg in seen:
                errors.append(
                    f"package `{pkg}` duplicated in clippy groups `{seen[pkg]}` and `{group_name}`"
                )
            seen[pkg] = group_name

    assigned = set(seen.keys())
    missing = sorted(actual_packages - assigned)
    extra = sorted(assigned - actual_packages)
    if missing:
        errors.append(f"workspace members missing from CLIPPY_GROUPS: {', '.join(missing)}")
    if extra:
        errors.append(f"unknown packages in CLIPPY_GROUPS not in workspace: {', '.join(extra)}")
    return errors


def validate_workflow_ssot(
    ci_yml_text: str,
    groups: dict[str, tuple[str, ...]] = CLIPPY_GROUPS,
) -> list[str]:
    errors: list[str] = []

    def parse_env_int(name: str) -> int | None:
        m = re.search(rf"^\s+{re.escape(name)}:\s*\"?(\d+)\"?\s*$", ci_yml_text, re.MULTILINE)
        return int(m.group(1)) if m else None

    fast_shards = parse_env_int("FAST_SHARDS")
    dur_shards = parse_env_int("DURABILITY_SHARDS")
    if fast_shards is None or fast_shards < 1:
        errors.append("ci.yml missing positive env.FAST_SHARDS")
    if dur_shards is None or dur_shards < 1:
        errors.append("ci.yml missing positive env.DURABILITY_SHARDS")

    # Verify shard matrices match env constants.
    shard_lists = re.findall(r"^\s+shard:\s*\[([0-9,\s]+)\]\s*$", ci_yml_text, re.MULTILINE)
    if len(shard_lists) < 2:
        errors.append("ci.yml must define shard matrices for test-fast and test-durability")
    else:
        parsed_lists = [[int(x.strip()) for x in s.split(",") if x.strip()] for s in shard_lists]
        if fast_shards is not None and parsed_lists[0] != list(range(1, fast_shards + 1)):
            errors.append(
                f"test-fast shard matrix {parsed_lists[0]} != 1..{fast_shards} (env.FAST_SHARDS)"
            )
        if dur_shards is not None and parsed_lists[1] != list(range(1, dur_shards + 1)):
            errors.append(
                f"test-durability shard matrix {parsed_lists[1]} != 1..{dur_shards} (env.DURABILITY_SHARDS)"
            )

    # Verify clippy matrix covers all non-UI groups and clippy-ui runs UI_CLIPPY_GROUP.
    group_match = re.search(r"^\s+group:\s*\[([^\]]+)\]\s*$", ci_yml_text, re.MULTILINE)
    if not group_match:
        errors.append("ci.yml missing clippy strategy.matrix.group")
    else:
        yml_groups = [g.strip().strip("'\"") for g in group_match.group(1).split(",") if g.strip()]
        expected_non_ui = [g for g in groups if g != UI_CLIPPY_GROUP]
        if sorted(yml_groups) != sorted(expected_non_ui):
            errors.append(
                f"ci.yml clippy matrix groups {sorted(yml_groups)} != expected {sorted(expected_non_ui)}"
            )
    if f"--group {UI_CLIPPY_GROUP}" not in ci_yml_text:
        errors.append(f"ci.yml missing `--group {UI_CLIPPY_GROUP}` invocation for clippy-ui")

    return errors


def parse_nextest_list_json(raw_json: str) -> set[str]:
    data = json.loads(raw_json)
    tests: set[str] = set()
    for bin_id, suite in data.get("rust-suites", {}).items():
        for test_name, meta in suite.get("testcases", {}).items():
            filter_match = meta.get("filter-match", {})
            if filter_match.get("status") == "matches":
                tests.add(f"{bin_id}::{test_name}")
    return tests


def list_archive_tests(
    archive: pathlib.Path,
    config_file: pathlib.Path,
    profile: str,
    partition: str | None = None,
    nextest_bin: str = "cargo-nextest",
) -> set[str]:
    cmd = [
        nextest_bin,
        "nextest",
        "list",
        "--archive-file",
        str(archive),
        "--config-file",
        str(config_file),
        "--profile",
        profile,
        "--message-format",
        "json",
    ]
    if partition is not None:
        cmd.extend(["--partition", partition])
    out = subprocess.check_output(cmd, text=True)
    return parse_nextest_list_json(out)


def verify_profile_partitions(
    archive: pathlib.Path,
    config_file: pathlib.Path,
    profile: str,
    shard_count: int,
    nextest_bin: str = "cargo-nextest",
) -> dict[str, Any]:
    unsharded = list_archive_tests(archive, config_file, profile, None, nextest_bin)
    union: set[str] = set()
    duplicates: list[str] = []
    shard_counts: list[int] = []

    for shard in range(1, shard_count + 1):
        part = f"hash:{shard}/{shard_count}"
        shard_tests = list_archive_tests(archive, config_file, profile, part, nextest_bin)
        shard_counts.append(len(shard_tests))
        overlap = union & shard_tests
        if overlap:
            duplicates.extend(sorted(overlap))
        union |= shard_tests

    missing = sorted(unsharded - union)
    extra = sorted(union - unsharded)
    if missing or extra or duplicates:
        raise RuntimeError(
            f"Partition verification failed for profile `{profile}` ({shard_count} shards): "
            f"unsharded={len(unsharded)}, union={len(union)}, "
            f"missing={len(missing)}, extra={len(extra)}, duplicates={len(duplicates)}"
        )
    return {
        "profile": profile,
        "shards": shard_count,
        "total_tests": len(unsharded),
        "min_shard_tests": min(shard_counts) if shard_counts else 0,
        "max_shard_tests": max(shard_counts) if shard_counts else 0,
        "per_shard_tests": shard_counts,
    }


def read_proc_stat_cpu() -> tuple[int, int] | None:
    stat_path = pathlib.Path("/proc/stat")
    if not stat_path.is_file():
        return None
    first_line = stat_path.read_text(encoding="utf-8").splitlines()[0]
    parts = first_line.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    vals = [int(v) for v in parts[1:]]
    idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
    total = sum(vals)
    return total - idle, total


def read_loadavg() -> str:
    path = pathlib.Path("/proc/loadavg")
    if not path.is_file():
        return "n/a"
    return " ".join(path.read_text(encoding="utf-8").split()[:3])


def parse_junit_xml(junit_path: pathlib.Path) -> dict[str, float]:
    if not junit_path.is_file():
        return {}
    tree = ET.parse(junit_path)
    root = tree.getroot()
    timings: dict[str, float] = {}
    for tc in root.iter("testcase"):
        classname = tc.attrib.get("classname", "")
        name = tc.attrib.get("name", "")
        raw_time = tc.attrib.get("time", "0")
        try:
            dur = float(raw_time)
        except ValueError:
            dur = 0.0
        key = f"{classname}::{name}" if classname else name
        timings[key] = round(dur, 4)
    return timings


def plan_lpt_shards(
    units: list[str],
    timings: dict[str, float],
    shard_count: int,
) -> dict[str, Any]:
    if shard_count < 1:
        raise ValueError("shard_count must be >= 1")
    known_values = [v for v in timings.values() if v >= 0]
    default_dur = round(statistics.median(known_values), 4) if known_values else 1.0

    weighted = [(timings.get(u, default_dur), u) for u in units]
    weighted.sort(key=lambda pair: (-pair[0], pair[1]))

    heap: list[tuple[float, int]] = [(0.0, idx) for idx in range(1, shard_count + 1)]
    heapq.heapify(heap)
    assignments: dict[int, list[str]] = {idx: [] for idx in range(1, shard_count + 1)}
    loads: dict[int, float] = {idx: 0.0 for idx in range(1, shard_count + 1)}

    for dur, unit in weighted:
        cur_load, shard_idx = heapq.heappop(heap)
        assignments[shard_idx].append(unit)
        new_load = cur_load + dur
        loads[shard_idx] = round(new_load, 4)
        heapq.heappush(heap, (new_load, shard_idx))

    return {
        "shard_count": shard_count,
        "default_duration_secs": default_dur,
        "shard_loads_secs": loads,
        "assignments": assignments,
    }


def cmd_clippy_groups(args: argparse.Namespace) -> int:
    if args.group not in CLIPPY_GROUPS:
        print(f"ERROR: unknown clippy group `{args.group}`", file=sys.stderr)
        return 2
    out: list[str] = []
    for pkg in CLIPPY_GROUPS[args.group]:
        out.extend(["-p", pkg])
    print(" ".join(out))
    return 0


def cmd_check_workflow(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    errors: list[str] = []
    errors.extend(validate_clippy_groups(workspace_packages(repo_root)))
    ci_yml = (repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    errors.extend(validate_workflow_ssot(ci_yml))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    print(
        f"Workflow SSOT check PASSED ({len(CLIPPY_GROUPS)} clippy groups covering "
        f"{sum(len(v) for v in CLIPPY_GROUPS.values())} workspace members)."
    )
    return 0


def cmd_verify_partitions(args: argparse.Namespace) -> int:
    archive = pathlib.Path(args.archive)
    config_file = pathlib.Path(args.config_file)
    fast_summary = verify_profile_partitions(
        archive, config_file, "fast", args.fast_shards, args.nextest_bin
    )
    dur_summary = verify_profile_partitions(
        archive, config_file, "durability", args.durability_shards, args.nextest_bin
    )
    print(json.dumps({"fast": fast_summary, "durability": dur_summary}, indent=2))
    return 0


def cmd_run_shard(args: argparse.Namespace) -> int:
    extract_dir = pathlib.Path(args.extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    workspace_dir = pathlib.Path(args.workspace)
    junit_path = workspace_dir / "target" / "nextest" / args.profile / "junit.xml"
    cmd = [
        args.nextest_bin,
        "nextest",
        "run",
        "--archive-file",
        args.archive,
        "--workspace-remap",
        args.workspace,
        "--extract-to",
        str(extract_dir),
        "--extract-overwrite",
        "--config-file",
        args.config_file,
        "--profile",
        args.profile,
        "--partition",
        f"hash:{args.shard}/{args.total_shards}",
        "--no-fail-fast",
    ]
    cpu_start = read_proc_stat_cpu()
    t0 = time.monotonic()
    proc = subprocess.run(cmd)
    wall_secs = round(time.monotonic() - t0, 3)
    cpu_end = read_proc_stat_cpu()

    cpu_util_pct: float | None = None
    if cpu_start and cpu_end:
        d_busy = cpu_end[0] - cpu_start[0]
        d_total = cpu_end[1] - cpu_start[1]
        if d_total > 0:
            cpu_util_pct = round(100.0 * d_busy / d_total, 2)

    timings = parse_junit_xml(junit_path)
    sorted_tests = sorted(timings.items(), key=lambda kv: (-kv[1], kv[0]))
    sum_unit_secs = round(sum(timings.values()), 3)
    stragglers_90 = [[k, v] for k, v in sorted_tests if v > 90.0]
    stragglers_120 = [[k, v] for k, v in sorted_tests if v > 120.0]

    report = {
        "profile": args.profile,
        "shard": args.shard,
        "total_shards": args.total_shards,
        "exit_code": proc.returncode,
        "wall_secs": wall_secs,
        "cpu_util_pct": cpu_util_pct,
        "loadavg_end": read_loadavg(),
        "test_count": len(timings),
        "sum_unit_secs": sum_unit_secs,
        "top_10_slowest": [[k, v] for k, v in sorted_tests[:10]],
        "stragglers_over_90s": stragglers_90,
        "stragglers_over_120s": stragglers_120,
        "tests": timings,
    }
    report_path = pathlib.Path(args.report_out)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        lines = [
            f"### Nextest `{args.profile}` shard {args.shard}/{args.total_shards}",
            f"- Wall time: **{wall_secs:.2f}s** | Tests: **{len(timings)}** | "
            f"Sum unit time: **{sum_unit_secs:.2f}s** | CPU util: **{cpu_util_pct}%**",
        ]
        if sorted_tests:
            lines.append("- Slowest tests:")
            for name, dur in sorted_tests[:5]:
                lines.append(f"  - `{name}`: {dur:.2f}s")
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("\n".join(lines) + "\n")

    return proc.returncode


def cmd_plan_lpt(args: argparse.Namespace) -> int:
    manifest = json.loads(pathlib.Path(args.manifest).read_text(encoding="utf-8"))
    units = json.loads(pathlib.Path(args.units).read_text(encoding="utf-8"))
    plan = plan_lpt_shards(units, manifest, args.shards)
    print(json.dumps(plan, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gamja high-parallel CI pipeline helper")
    sub = p.add_subparsers(dest="command", required=True)

    p_cg = sub.add_parser("clippy-groups", help="Emit -p flags for a clippy group")
    p_cg.add_argument("--group", required=True)
    p_cg.set_defaults(func=cmd_clippy_groups)

    p_cw = sub.add_parser("check-workflow", help="Verify crate-group coverage and ci.yml SSOT")
    p_cw.add_argument("--repo-root", default=str(REPO_ROOT))
    p_cw.set_defaults(func=cmd_check_workflow)

    p_vp = sub.add_parser("verify-partitions", help="Verify nextest archive partition completeness")
    p_vp.add_argument("--archive", required=True)
    p_vp.add_argument("--config-file", default=".config/nextest.toml")
    p_vp.add_argument("--fast-shards", type=int, required=True)
    p_vp.add_argument("--durability-shards", type=int, required=True)
    p_vp.add_argument("--nextest-bin", default="cargo-nextest")
    p_vp.set_defaults(func=cmd_verify_partitions)

    p_rs = sub.add_parser("run-shard", help="Run a single nextest archive shard and emit timings")
    p_rs.add_argument("--archive", required=True)
    p_rs.add_argument("--workspace", required=True)
    p_rs.add_argument("--extract-dir", required=True)
    p_rs.add_argument("--config-file", default=".config/nextest.toml")
    p_rs.add_argument("--profile", required=True)
    p_rs.add_argument("--shard", type=int, required=True)
    p_rs.add_argument("--total-shards", type=int, required=True)
    p_rs.add_argument("--report-out", required=True)
    p_rs.add_argument("--nextest-bin", default="cargo-nextest")
    p_rs.set_defaults(func=cmd_run_shard)

    p_lpt = sub.add_parser("plan-lpt", help="Compute LPT shard plan from timing manifest")
    p_lpt.add_argument("--manifest", required=True)
    p_lpt.add_argument("--units", required=True)
    p_lpt.add_argument("--shards", type=int, required=True)
    p_lpt.set_defaults(func=cmd_plan_lpt)

    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
