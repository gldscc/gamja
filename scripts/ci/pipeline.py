#!/usr/bin/env python3
"""Single-source-of-truth helpers for the high-parallel Gamja CI pipeline (#884).

Subcommands:
  clippy-groups --group <name>   Print `-p <pkg>` args for a clippy crate group.
  check-workflow                 Verify workspace crate-group coverage and ci.yml matrix/env SSOT.
  run-shard                      Run a single nextest archive shard, sample CPU util, parse JUnit XML.
  run-metrics-tests              Extract archive, collect hotpath metrics, and run CI-metrics tests.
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

# Single Source of Truth (SSOT) for tests owned by the dedicated `metrics` job
# instead of `test-fast` shards.
#
# Partition Invariant (enforced by `check-workflow` + `sync_nextest_filters.sh --check`):
#   - `test-fast` shards run `profile.fast` with `-E "default() - (<METRICS_TEST_FILTER>)"`
#   - `metrics` job runs `profile.fast` with `-E "default() & (<METRICS_TEST_FILTER>)"`
#   - `test-durability` shards run `profile.durability` (`all() - profile.fast`)
# Thus `test-fast ⊔ metrics ⊔ test-durability == all()` with zero overlap and zero gaps.
METRICS_TEST_FILTER = "package(bench) & binary(ci_metrics)"


def shard_filter_expr(profile: str) -> str | None:
    """Return the explicit nextest `-E` filter for a CI shard profile, if any.

    `fast` shards exclude `METRICS_TEST_FILTER`, which is executed exclusively
    by the dedicated `metrics` job via `metrics_filter_expr()`.
    """
    if profile == "fast":
        return f"default() - ({METRICS_TEST_FILTER})"
    return None


def metrics_filter_expr() -> str:
    """Return the exact complement of `shard_filter_expr('fast')` inside `profile.fast`."""
    return f"default() & ({METRICS_TEST_FILTER})"

# Binaries staged by the dedicated `build-msa-bins` job into `msa-bins` for metrics and deploy checks.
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


def workspace_metadata(repo_root: pathlib.Path = REPO_ROOT) -> dict[str, Any]:
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"],
        cwd=repo_root,
        text=True,
    )
    return json.loads(out)


def workspace_packages(repo_root: pathlib.Path = REPO_ROOT) -> set[str]:
    meta = workspace_metadata(repo_root)
    return {pkg["name"] for pkg in meta["packages"]}


def workspace_binaries(repo_root: pathlib.Path = REPO_ROOT) -> set[str]:
    meta = workspace_metadata(repo_root)
    return {
        target["name"]
        for pkg in meta["packages"]
        for target in pkg.get("targets", [])
        if "bin" in target.get("kind", [])
    }


def validate_archive_includes(
    actual_binaries: set[str],
    nextest_toml_text: str,
) -> list[str]:
    errors: list[str] = []
    block_match = re.search(
        r"archive\.include\s*=\s*\[(.*?)\]",
        nextest_toml_text,
        re.DOTALL,
    )
    if not block_match:
        return [".config/nextest.toml missing archive.include list"]
    included = set(
        re.findall(
            r'path\s*=\s*"debug/([^"]+)"\s*,\s*relative-to\s*=\s*"target"',
            block_match.group(1),
        )
    )
    missing = sorted(actual_binaries - included)
    extra = sorted(included - actual_binaries)
    if missing:
        errors.append(
            f".config/nextest.toml archive.include missing workspace binaries: {', '.join(missing)}"
        )
    if extra:
        errors.append(
            f".config/nextest.toml archive.include has unknown binaries not in workspace: {', '.join(extra)}"
        )
    return errors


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

    # Verify shard and metrics jobs extract into $GITHUB_WORKSPACE (so compile-time
    # env!("CARGO_BIN_EXE_*") paths match the extracted target/debug/* binaries).
    extract_ws_count = ci_yml_text.count('--extract-dir "$GITHUB_WORKSPACE"')
    if extract_ws_count < 3:
        errors.append(
            "ci.yml must pass `--extract-dir \"$GITHUB_WORKSPACE\"` in test-fast, "
            f"test-durability, and metrics (found {extract_ws_count})"
        )

    # Verify the dedicated metrics job executes `pipeline.py run-metrics-tests`
    # so `METRICS_TEST_FILTER` excluded from `test-fast` is covered by exactly one job.
    if "scripts/ci/pipeline.py run-metrics-tests" not in ci_yml_text:
        errors.append(
            "ci.yml metrics job must invoke `scripts/ci/pipeline.py run-metrics-tests` "
            f"to cover `{METRICS_TEST_FILTER}` excluded from test-fast shards"
        )

    # Verify all artifact uploads/downloads use stable per-run names (no run_attempt
    # or `-attempt-` suffix) and every upload-artifact sets `overwrite: true` so
    # `gh run rerun --failed` resolves artifacts from earlier attempts and full
    # reruns replace them cleanly. Also track per-job downloads so the metrics job
    # consumes only `nextest-archive-metrics` (never the full workspace archive).
    lines = ci_yml_text.splitlines()
    current_job: str | None = None
    uploaded_artifacts: set[str] = set()
    metrics_downloads: list[str] = []
    msa_bins_uploaders: set[str | None] = set()
    shard_downloads: list[str] = []
    for idx, line in enumerate(lines):
        job_match = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if job_match:
            current_job = job_match.group(1)
        m = re.match(r"^(\s*)uses:\s*actions/(upload|download)-artifact@", line)
        if not m:
            continue
        action = m.group(2)
        uses_indent = len(m.group(1))
        block_lines: list[str] = []
        for follow in lines[idx + 1 :]:
            if follow.strip() == "":
                block_lines.append(follow)
                continue
            follow_indent = len(follow) - len(follow.lstrip(" "))
            if follow_indent < uses_indent or follow.lstrip().startswith("-"):
                break
            block_lines.append(follow)
        block = "\n".join(block_lines)
        name_match = re.search(r"^\s+name:\s*(.+?)\s*$", block, re.MULTILINE)
        artifact_name = name_match.group(1).strip().strip("'\"") if name_match else "<unnamed>"
        if "run_attempt" in artifact_name or "-attempt-" in artifact_name:
            errors.append(
                f"ci.yml line {idx + 1}: {action}-artifact uses attempt-scoped name "
                f"`{artifact_name}`; use one stable per-run artifact name"
            )
        if action == "upload":
            uploaded_artifacts.add(artifact_name)
            if artifact_name == "msa-bins":
                msa_bins_uploaders.add(current_job)
            if not re.search(r"^\s+overwrite:\s*true\s*$", block, re.MULTILINE):
                errors.append(
                    f"ci.yml line {idx + 1}: upload-artifact `{artifact_name}` must set `overwrite: true`"
                )
        elif action == "download" and current_job == "metrics":
            metrics_downloads.append(artifact_name)
        elif action == "download" and current_job in ("test-fast", "test-durability"):
            shard_downloads.append(artifact_name)

    if "nextest-archive-metrics" not in uploaded_artifacts:
        errors.append("ci.yml build-tests must upload `nextest-archive-metrics`")
    if "nextest-archive-metrics" not in metrics_downloads:
        errors.append("ci.yml metrics job must download `nextest-archive-metrics`")
    if "nextest-archive" in metrics_downloads:
        errors.append(
            "ci.yml metrics job must not download full workspace `nextest-archive`; "
            "use `nextest-archive-metrics` only"
        )

    # MSA binaries build in their own job so test shards gate only on test archives.
    if msa_bins_uploaders != {"build-msa-bins"}:
        errors.append(f"ci.yml `msa-bins` must be uploaded only by build-msa-bins (got {sorted(map(str, msa_bins_uploaders))})")
    if "msa-bins" in shard_downloads:
        errors.append("ci.yml test-fast/test-durability must not download `msa-bins`")
    shard_needs = re.findall(r"^  test-(?:fast|durability):\n(?:    .*\n)*?    needs:\s*(\[[^\]]*\])", ci_yml_text, re.MULTILINE)
    if shard_needs != ["[build-tests]", "[build-tests]"]:
        errors.append(f"ci.yml test-fast/test-durability must need only [build-tests] (got {shard_needs})")

    return errors


def validate_metrics_partition(
    nextest_toml_text: str,
    durability_filter_text: str,
) -> list[str]:
    """Verify the `test-fast ⊔ metrics ⊔ test-durability == all()` partition invariants."""
    errors: list[str] = []
    fast_expr = shard_filter_expr("fast")
    metrics_expr = metrics_filter_expr()
    expected_fast = f"default() - ({METRICS_TEST_FILTER})"
    expected_metrics = f"default() & ({METRICS_TEST_FILTER})"
    if fast_expr != expected_fast or metrics_expr != expected_metrics:
        errors.append(
            f"fast/metrics filters are not exact complements: fast={fast_expr!r}, metrics={metrics_expr!r}"
        )
    if METRICS_TEST_FILTER in durability_filter_text or "binary(ci_metrics)" in durability_filter_text:
        errors.append(
            f".config/nextest.durability.filter must not overlap METRICS_TEST_FILTER (`{METRICS_TEST_FILTER}`)"
        )
    if METRICS_TEST_FILTER in nextest_toml_text:
        errors.append(
            f".config/nextest.toml must not keep a dead override for `{METRICS_TEST_FILTER}` "
            "(owned exclusively by the dedicated metrics job)"
        )
    return errors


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
    nextest_toml = (repo_root / ".config/nextest.toml").read_text(encoding="utf-8")
    durability_filter = (repo_root / ".config/nextest.durability.filter").read_text(encoding="utf-8")
    errors.extend(validate_archive_includes(workspace_binaries(repo_root), nextest_toml))
    errors.extend(validate_metrics_partition(nextest_toml, durability_filter))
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


def shard_test_threads(cpu_count: int | None = None) -> int:
    """Derive bounded per-shard nextest concurrency from runner vCPUs.

    Nextest's `test-threads = "num-cpus"` runs 4 test processes simultaneously
    on 4-vCPU CI shard runners while multi-threaded Tokio tests spawn their own
    worker pools and cold extracted binaries page-fault from disk. Capping
    shards to `max(2, cpus // 2)` gives each concurrent test >= 2 vCPUs
    (matching durability's `threads-required = 2` headroom) without blanket
    serialization.
    """
    cpus = cpu_count if cpu_count is not None else (os.cpu_count() or 4)
    return max(2, cpus // 2)


def cmd_run_shard(args: argparse.Namespace) -> int:
    extract_dir = pathlib.Path(args.extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    workspace_dir = pathlib.Path(args.workspace)
    junit_path = workspace_dir / "target" / "nextest" / args.profile / "junit.xml"
    test_threads = args.test_threads if args.test_threads is not None else shard_test_threads()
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
        "--test-threads",
        str(test_threads),
        "--partition",
        f"hash:{args.shard}/{args.total_shards}",
        "--no-fail-fast",
    ]
    filter_expr = shard_filter_expr(args.profile)
    if filter_expr is not None:
        cmd.extend(["-E", filter_expr])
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
        "test_threads": test_threads,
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
            f"Test threads: **{test_threads}** | "
            f"Sum unit time: **{sum_unit_secs:.2f}s** | CPU util: **{cpu_util_pct}%**",
        ]
        if sorted_tests:
            lines.append("- Slowest tests:")
            for name, dur in sorted_tests[:5]:
                lines.append(f"  - `{name}`: {dur:.2f}s")
        with open(summary_path, "a", encoding="utf-8") as sf:
            sf.write("\n".join(lines) + "\n")

    return proc.returncode


def cmd_run_metrics_tests(args: argparse.Namespace) -> int:
    """Extract the nextest archive once, collect hotpath metrics, and run `METRICS_TEST_FILTER`.

    Extracting once via `cargo nextest list`, running the extracted `gamja-ci-metrics`
    binary for CI metrics collection (mirroring the pre-shard pipeline order), and then
    running `bench::ci_metrics` against the extracted metadata ensures the `< 3s` budget
    test executes on a quiet dedicated runner without cold-archive extraction churn.
    """
    extract_dir = pathlib.Path(args.extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)
    filter_expr = metrics_filter_expr()

    list_cmd = [
        args.nextest_bin,
        "nextest",
        "list",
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
        "fast",
        "-E",
        filter_expr,
    ]
    list_proc = subprocess.run(list_cmd, capture_output=True, text=True)
    if list_proc.returncode != 0:
        if list_proc.stdout:
            sys.stdout.write(list_proc.stdout)
        if list_proc.stderr:
            sys.stderr.write(list_proc.stderr)
        return list_proc.returncode

    matched_tests = [line.strip() for line in list_proc.stdout.splitlines() if line.strip()]
    if not matched_tests:
        print(
            f"ERROR: metrics filter `{filter_expr}` matched 0 tests in archive `{args.archive}`",
            file=sys.stderr,
        )
        return 1

    if args.hotpath_out:
        ci_metrics_bin = extract_dir / "target" / "debug" / "gamja-ci-metrics"
        collect_proc = subprocess.run([str(ci_metrics_bin), "--json-out", args.hotpath_out])
        if collect_proc.returncode != 0:
            return collect_proc.returncode

    target_dir = extract_dir / "target"
    run_cmd = [
        args.nextest_bin,
        "nextest",
        "run",
        "--cargo-metadata",
        str(target_dir / "nextest" / "cargo-metadata.json"),
        "--binaries-metadata",
        str(target_dir / "nextest" / "binaries-metadata.json"),
        "--workspace-remap",
        args.workspace,
        "--target-dir-remap",
        str(target_dir),
        "--config-file",
        args.config_file,
        "--profile",
        "fast",
        "-E",
        filter_expr,
        "--no-fail-fast",
    ]
    run_proc = subprocess.run(run_cmd)
    return run_proc.returncode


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

    p_rs = sub.add_parser("run-shard", help="Run a single nextest archive shard and emit timings")
    p_rs.add_argument("--archive", required=True)
    p_rs.add_argument("--workspace", required=True)
    p_rs.add_argument("--extract-dir", required=True)
    p_rs.add_argument("--config-file", default=".config/nextest.toml")
    p_rs.add_argument("--profile", required=True)
    p_rs.add_argument("--shard", type=int, required=True)
    p_rs.add_argument("--total-shards", type=int, required=True)
    p_rs.add_argument("--report-out", required=True)
    p_rs.add_argument("--test-threads", type=int, default=None)
    p_rs.add_argument("--nextest-bin", default="cargo-nextest")
    p_rs.set_defaults(func=cmd_run_shard)

    p_rm = sub.add_parser(
        "run-metrics-tests",
        help="Extract archive once, collect hotpath metrics, and run CI-metrics tests",
    )
    p_rm.add_argument("--archive", required=True)
    p_rm.add_argument("--workspace", required=True)
    p_rm.add_argument("--extract-dir", required=True)
    p_rm.add_argument("--config-file", default=".config/nextest.toml")
    p_rm.add_argument("--hotpath-out", default=None)
    p_rm.add_argument("--nextest-bin", default="cargo-nextest")
    p_rm.set_defaults(func=cmd_run_metrics_tests)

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
