#!/usr/bin/env python3
"""Single-source-of-truth helpers for the 12-job Gamja CI pipeline (#884).

Subcommands:
  check-workflow   Verify crate-group coverage, the LPT plan (spread, partitions) and the ci.yml
                   job topology (expanded PR job count <= 12, required names, no archive hops).
  plan             Print the LPT plan for the six `test (N)` jobs, or one job with --job.
  run-job          Build and run one `test (N)` job: its crate units (whole packages or nextest
                   partition shards) under both the fast and the durability profiles, plus the
                   deploy and metrics units when the plan assigns them.
  parallel         Run independent commands concurrently and fail if any of them fails.
  measure          Rewrite the manifest from CI run-job reports, JUnit and raw job logs, taking the
                   per-unit maximum over every attempt given.
  seed-timings     Add a locally measured seed for workspace packages missing from the manifest.
"""
from __future__ import annotations

import argparse
import glob
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from typing import Any, Callable

REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
TIMINGS_PATH = REPO_ROOT / "scripts" / "ci" / "timings.json"

# Canonical crate groups: every workspace member belongs to exactly one group. The groups
# label the LPT units (one unit per package) and are the only hand-kept package list.
CRATE_GROUPS: dict[str, tuple[str, ...]] = {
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

# Fixed topology of a pull_request run. Every job GitHub reports as a check counts, including
# matrix expansions and jobs skipped by `if:` (they still appear as skipped checks).
TEST_JOBS = 6
PR_JOB_CAP = 12
MAX_SPREAD = 0.15
CPU_TARGET_PCT = 85.0
PR_JOBS: dict[str, str | None] = {
    "review-signal-reset": "Review signal (reset)",
    "fmt": "Format (cargo fmt)",
    "web": "Console Web (typecheck, build, test)",
    "lint": "Lint (DAG + clippy)",
    "test": None,  # matrix job: GitHub names the checks `test (1)` .. `test (6)`
    "test-and-deploy": "Test & Deploy (fast, durability, helm, compose)",
    "review-signal": "Review signal (ready-for-review)",
}
REQUIRED_GATES = ("fmt", "web", "lint", "test-and-deploy")

# Fixed (non-package) units. `deploy`: deploy render, Helm and script smoke, Compose smoke.
# `metrics`: CI metrics hotpath, ci_metrics tests, collect/compare and the sticky comment.
# Both consume every MSA binary, and `gamja` integration tests spawn them from `target/debug`,
# so each job holding one of MSA_UNITS pays one `cargo build --workspace --bins`. The planner
# keeps MSA units in distinct jobs: each is a long serial tail behind that build, and running
# the three tails in parallel beats co-locating them on one critical-path job.
DEPLOY_UNIT = "deploy"
METRICS_UNIT = "metrics"
FIXED_UNITS = (DEPLOY_UNIT, METRICS_UNIT)
MSA_UNITS = frozenset({"gamja", DEPLOY_UNIT, METRICS_UNIT})

# A package unit whose modeled cost exceeds this is split into nextest `count:k/N` partition
# shards placed on distinct jobs (smallest N that brings each shard under the threshold).
# Every shard compiles the whole package and lists all N partitions before running its own,
# proving in-job that the shards are pairwise disjoint and their union is the unsharded list.
SPLIT_THRESHOLD_SECS = 90.0

# run-job report artifact. Producer (ci.yml upload) and consumer (`measure --reports`) share
# this name so every attempt keeps its own JUnit, timing and CPU report.
REPORT_ARTIFACT = "test-report"
REPORT_ARTIFACT_YML = REPORT_ARTIFACT + "-${{ github.run_attempt }}-${{ matrix.job }}"

# Tests owned by the metrics unit instead of the bench package's fast run.
# Partition invariant (checked by `verify_partitions` and `sync_nextest_filters.sh --check`):
#   fast runs use `-E "default() - (<METRICS_TEST_FILTER>)"`, the metrics unit runs
#   `-E "default() & (<METRICS_TEST_FILTER>)"` under profile.fast, and durability runs
#   profile.durability (`all() - profile.fast`), each over a disjoint package set (or the
#   disjoint `count:k/N` shards of one package) whose union is the workspace. Hence the
#   union of all six jobs equals the unsharded run.
METRICS_TEST_FILTER = "package(bench) & binary(ci_metrics)"

# Binaries staged by the MSA units for deploy.py and metrics.py.
STAGED_BINARIES: tuple[str, ...] = (
    "gamja",
    "gamja-controller",
    "gamja-agent",
    "gamja-console-user",
    "gamja-console-admin",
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


def report_artifact_name(attempt: int | str, job: int | str) -> str:
    return f"{REPORT_ARTIFACT}-{attempt}-{job}"


def runner_cpus() -> int:
    """CPUs this process may run on (cgroup/affinity aware), used for nextest and Cargo jobs."""
    try:
        return max(1, len(os.sched_getaffinity(0)))
    except AttributeError:  # macOS
        return max(1, os.cpu_count() or 1)


def fast_filter_expr() -> str:
    return f"default() - ({METRICS_TEST_FILTER})"


def metrics_filter_expr() -> str:
    return f"default() & ({METRICS_TEST_FILTER})"


# --------------------------------------------------------------------------- workspace


def workspace_packages(repo_root: pathlib.Path = REPO_ROOT) -> set[str]:
    out = subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=repo_root, text=True
    )
    return {pkg["name"] for pkg in json.loads(out)["packages"]}


def validate_crate_groups(
    actual_packages: set[str],
    groups: dict[str, tuple[str, ...]] = CRATE_GROUPS,
) -> list[str]:
    errors: list[str] = []
    seen: dict[str, str] = {}
    for group_name, pkgs in groups.items():
        if not pkgs:
            errors.append(f"crate group `{group_name}` is empty")
        for pkg in pkgs:
            if pkg in seen:
                errors.append(
                    f"package `{pkg}` duplicated in crate groups `{seen[pkg]}` and `{group_name}`"
                )
            seen[pkg] = group_name
    missing = sorted(actual_packages - set(seen))
    extra = sorted(set(seen) - actual_packages)
    if missing:
        errors.append(f"workspace members missing from CRATE_GROUPS: {', '.join(missing)}")
    if extra:
        errors.append(f"unknown packages in CRATE_GROUPS not in workspace: {', '.join(extra)}")
    return errors


# --------------------------------------------------------------------------- LPT plan


def load_timings(path: pathlib.Path = TIMINGS_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


PROFILES = ("fast", "durability")


def unit_package(unit: str) -> str | None:
    """The package a unit tests (`pool`, or `contracts` for shard `contracts:1/2`)."""
    return None if unit in FIXED_UNITS else unit.split(":", 1)[0]


def unit_partition(unit: str) -> str | None:
    """The nextest `--partition` of a shard unit (`contracts:1/2` -> `count:1/2`)."""
    return f"count:{unit.split(':', 1)[1]}" if ":" in unit else None


def _shard_cost(pkg: str, shards: int, timings: dict[str, Any]) -> float:
    """Compile of the whole package plus its test wall: serial seconds over the runner CPUs,
    bounded below by the longest single test of each profile."""
    u = timings["units"][pkg]
    cpus = float(timings["runner_cpus"])
    return float(u["compile"]) + sum(
        max(float(u[p]) / shards / cpus, float(u.get(f"{p}_max", 0.0))) for p in PROFILES
    )


def split_count(pkg: str, timings: dict[str, Any]) -> int:
    """Smallest shard count that brings each shard under SPLIT_THRESHOLD_SECS, stopping where
    another shard no longer helps (one test dominates) or at one shard per job."""
    best = _shard_cost(pkg, 1, timings)
    for n in range(2, TEST_JOBS + 1):
        if best <= SPLIT_THRESHOLD_SECS:
            return n - 1
        cost = _shard_cost(pkg, n, timings)
        if cost >= best - 1e-9:
            return n - 1
        best = cost
    return TEST_JOBS


def plan_units(timings: dict[str, Any]) -> list[str]:
    units: list[str] = list(timings.get("fixed_units", {}))
    for pkg in timings["units"]:
        n = split_count(pkg, timings)
        units.extend([pkg] if n == 1 else [f"{pkg}:{k}/{n}" for k in range(1, n + 1)])
    return sorted(units)


def unit_cost(name: str, timings: dict[str, Any]) -> float:
    """Wall seconds a unit adds to its job, including its own test-target compile."""
    fixed = timings.get("fixed_units", {})
    if name in fixed:
        return float(fixed[name])
    pkg = unit_package(name)
    assert pkg is not None
    shards = int(name.rsplit("/", 1)[1]) if ":" in name else 1
    return _shard_cost(pkg, shards, timings)


def job_load(units: list[str], timings: dict[str, Any]) -> float:
    """Job wall seconds: setup + external-deps compile prefix + units + the MSA build if needed.

    `job_deps_secs` is the measured external-dependency compile prefix every job pays;
    `msa_bins_secs` is the measured `cargo build --workspace --bins` cost beyond that prefix.
    """
    load = (
        float(timings["job_setup_secs"])
        + float(timings["job_deps_secs"])
        + sum(unit_cost(u, timings) for u in units)
    )
    if MSA_UNITS & set(units):
        load += float(timings["msa_bins_secs"])
    return load


def _exclusive_group(unit: str) -> str | None:
    """Units of one group never share a job: the MSA units, and the shards of one package."""
    if unit in MSA_UNITS:
        return "msa"
    return f"shards:{unit_package(unit)}" if ":" in unit else None


def _fits(job: list[str], unit: str) -> bool:
    group = _exclusive_group(unit)
    return group is None or all(_exclusive_group(u) != group for u in job)


def _spread(loads: list[float]) -> float:
    return (max(loads) - min(loads)) / max(loads) if loads and max(loads) > 0 else 0.0


def plan_test_jobs(timings: dict[str, Any], jobs: int = TEST_JOBS) -> dict[str, Any]:
    """Pack units into `jobs` by longest-processing-time, then refine with single moves/swaps.

    Each MSA unit seeds its own job (they pay the binary build per job and run their tails in
    parallel). Every other unit is placed largest-first on the job whose resulting load is
    smallest, never next to a sibling shard; a deterministic local search then moves or swaps
    single units out of the heaviest / into the lightest job while the max-min spread shrinks.
    """
    units = plan_units(timings)
    msa = sorted(u for u in units if u in MSA_UNITS)
    if jobs < max(1, len(msa)):
        raise ValueError(f"jobs must be >= {max(1, len(msa))}")
    assignments: list[list[str]] = [[] for _ in range(jobs)]
    for i, unit in enumerate(msa):
        assignments[i].append(unit)
    rest = sorted((u for u in units if u not in MSA_UNITS), key=lambda u: (-unit_cost(u, timings), u))
    for unit in rest:
        best = min(
            (j for j in range(jobs) if _fits(assignments[j], unit)),
            key=lambda j: (job_load(assignments[j] + [unit], timings), j),
        )
        assignments[best].append(unit)

    def spread_abs(a: list[list[str]]) -> float:
        loads = [job_load(x, timings) for x in a]
        return max(loads) - min(loads)

    for _ in range(1000):
        current = spread_abs(assignments)
        loads = [job_load(x, timings) for x in assignments]
        hi = loads.index(max(loads))
        lo = loads.index(min(loads))
        best_cand: list[list[str]] | None = None
        best_val = current - 1e-6
        pairs = [(hi, j) for j in range(jobs) if j != hi] + [(i, lo) for i in range(jobs) if i not in (lo, hi)]
        for i, j in pairs:
            for u in sorted(assignments[i]):
                if u in MSA_UNITS:
                    continue
                cand = [list(x) for x in assignments]
                cand[i].remove(u)
                if _fits(cand[j], u):
                    cand[j].append(u)
                    val = spread_abs(cand)
                    if val < best_val:
                        best_cand, best_val = cand, val
                for v in sorted(assignments[j]):
                    if v in MSA_UNITS:
                        continue
                    cand = [list(x) for x in assignments]
                    cand[i].remove(u)
                    cand[j].remove(v)
                    if not (_fits(cand[i], v) and _fits(cand[j], u)):
                        continue
                    cand[i].append(v)
                    cand[j].append(u)
                    val = spread_abs(cand)
                    if val < best_val:
                        best_cand, best_val = cand, val
        if best_cand is None:
            break
        assignments = best_cand

    assignments = sorted((sorted(a) for a in assignments), key=lambda a: (-job_load(a, timings), a))
    loads = [round(job_load(a, timings), 1) for a in assignments]
    return {
        "jobs": jobs,
        "assignments": assignments,
        "loads_secs": loads,
        "spread": round(_spread(loads), 4),
    }


def verify_partitions(
    plan: dict[str, Any],
    packages: set[str],
    timings: dict[str, Any],
    max_spread: float = MAX_SPREAD,
) -> list[str]:
    """Prove that the six jobs together run exactly the unsharded workspace test set.

    Every job runs `cargo nextest run -p <its packages>` under profile.fast (minus the metrics
    filter) and profile.durability, and each shard runs `-p <pkg> --partition count:k/N` under
    the same profiles. The union equals `--workspace` iff every package is covered by exactly
    one whole unit or by exactly the shards 1..N of one N (nextest assigns every listed test to
    exactly one `count:k/N`; run-job re-proves that on the built list), and the metrics
    complement runs exactly once in the metrics unit.
    """
    errors: list[str] = []
    missing_timing = sorted(packages - set(timings["units"]))
    if missing_timing:
        errors.append(
            "timing manifest lacks packages (run `python3 scripts/ci/pipeline.py seed-timings`): "
            + ", ".join(missing_timing)
        )
    unknown = sorted(set(timings["units"]) - packages)
    if unknown:
        errors.append(f"timing manifest has packages not in workspace: {', '.join(unknown)}")
    if len(plan["assignments"]) != TEST_JOBS:
        errors.append(f"plan has {len(plan['assignments'])} test jobs, expected {TEST_JOBS}")
    owner: dict[str, int] = {}
    covers: dict[str, list[str]] = {}
    for idx, units in enumerate(plan["assignments"], start=1):
        for u in units:
            if u in owner:
                errors.append(f"unit `{u}` packed into both test ({owner[u]}) and test ({idx})")
            owner[u] = idx
            pkg = unit_package(u)
            if pkg is not None:
                covers.setdefault(pkg, []).append(u)
        groups = [g for g in (_exclusive_group(u) for u in units) if g is not None]
        for g in sorted({g for g in groups if groups.count(g) > 1}):
            errors.append(f"test ({idx}) holds more than one `{g}` unit")
    for pkg in sorted(packages):
        got = sorted(covers.get(pkg, []))
        if got == [pkg]:
            continue
        n = int(got[0].rsplit("/", 1)[1]) if got and ":" in got[0] else 0
        if not got:
            errors.append(f"package `{pkg}` not packed into any test job")
        elif n < 2 or got != sorted(f"{pkg}:{k}/{n}" for k in range(1, n + 1)):
            errors.append(f"package `{pkg}` is not covered exactly once (units {got})")
    uncovered = sorted(set(FIXED_UNITS) - set(owner))
    if uncovered:
        errors.append(f"fixed units not packed into any test job: {', '.join(uncovered)}")
    if plan["spread"] > max_spread:
        errors.append(
            f"LPT spread {plan['spread']:.1%} exceeds {max_spread:.0%} (loads {plan['loads_secs']})"
        )
    if fast_filter_expr() != f"default() - ({METRICS_TEST_FILTER})" or metrics_filter_expr() != (
        f"default() & ({METRICS_TEST_FILTER})"
    ):
        errors.append("fast and metrics filters are not exact complements")
    return errors


def validate_metrics_partition(nextest_toml_text: str, durability_filter_text: str) -> list[str]:
    errors: list[str] = []
    if METRICS_TEST_FILTER in durability_filter_text or "binary(ci_metrics)" in durability_filter_text:
        errors.append(
            f".config/nextest.durability.filter must not overlap METRICS_TEST_FILTER (`{METRICS_TEST_FILTER}`)"
        )
    if METRICS_TEST_FILTER in nextest_toml_text:
        errors.append(
            f".config/nextest.toml must not keep a dead override for `{METRICS_TEST_FILTER}` "
            "(owned exclusively by the metrics unit)"
        )
    return errors


# --------------------------------------------------------------------------- workflow topology


def job_blocks(ci_yml_text: str) -> dict[str, str]:
    """Split the top-level `jobs:` mapping of a workflow into `{job_id: block_text}`."""
    lines = ci_yml_text.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if re.match(r"^jobs:\s*$", line))
    except StopIteration:
        return {}
    blocks: dict[str, list[str]] = {}
    current: str | None = None
    for line in lines[start + 1 :]:
        if line and not line.startswith(" ") and not line.startswith("#"):
            break
        m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
        if m:
            current = m.group(1)
            blocks[current] = []
            continue
        if current is not None:
            blocks[current].append(line)
    return {k: "\n".join(v) for k, v in blocks.items()}


def expanded_job_counts(ci_yml_text: str) -> dict[str, int]:
    """Count the checks each job contributes on a PR run (matrix values expand, reusable nest)."""
    counts: dict[str, int] = {}
    for job_id, block in job_blocks(ci_yml_text).items():
        n = 1
        matrix = re.search(r"^      matrix:\s*\n((?:        .*\n?)+)", block + "\n", re.MULTILINE)
        if matrix:
            n = 1
            for values in re.findall(r"^        [A-Za-z0-9_-]+:\s*\[([^\]]*)\]\s*$", matrix.group(1), re.MULTILINE):
                n *= max(1, len([v for v in values.split(",") if v.strip()]))
        if re.search(r"^    uses:\s*", block, re.MULTILINE):
            n = -1  # reusable workflow: nested job count unknown here, rejected below
        counts[job_id] = n
    return counts


def validate_workflow_ssot(ci_yml_text: str) -> list[str]:
    errors: list[str] = []
    blocks = job_blocks(ci_yml_text)
    counts = expanded_job_counts(ci_yml_text)

    if set(blocks) != set(PR_JOBS):
        errors.append(
            f"ci.yml jobs {sorted(blocks)} != the fixed 12-check topology {sorted(PR_JOBS)}"
        )
    nested = sorted(j for j, n in counts.items() if n < 0)
    if nested:
        errors.append(f"ci.yml jobs must not call reusable workflows (nested checks): {', '.join(nested)}")
    total = sum(n for n in counts.values() if n > 0)
    if total > PR_JOB_CAP:
        errors.append(f"ci.yml expands to {total} checks on a PR run, cap is {PR_JOB_CAP}")

    for job_id, name in PR_JOBS.items():
        block = blocks.get(job_id, "")
        if name is not None and not re.search(rf"^    name:\s*{re.escape(name)}\s*$", block, re.MULTILINE):
            errors.append(f"ci.yml job `{job_id}` must keep check name `{name}`")

    test = blocks.get("test", "")
    if re.search(r"^    name:", test, re.MULTILINE):
        errors.append("ci.yml `test` must stay unnamed so its checks read `test (1)`..`test (6)`")
    matrix_vals = re.search(r"^        job:\s*\[([0-9,\s]+)\]\s*$", test, re.MULTILINE)
    if not matrix_vals or [int(x) for x in matrix_vals.group(1).split(",") if x.strip()] != list(
        range(1, TEST_JOBS + 1)
    ):
        errors.append(f"ci.yml `test` matrix must be `job: [1..{TEST_JOBS}]`")
    if "scripts/ci/pipeline.py run-job" not in test:
        errors.append("ci.yml `test` must run `scripts/ci/pipeline.py run-job`")
    if counts.get("test") != TEST_JOBS:
        errors.append(f"ci.yml `test` must expand to exactly {TEST_JOBS} checks")
    if re.search(r"^    needs:", test, re.MULTILINE):
        errors.append("ci.yml `test` jobs must start at t=0 (no `needs:`)")

    for token, why in (
        ("nextest archive", "archive builds are retired"),
        ("download-artifact", "jobs must not hand artifacts to each other"),
        ("--archive-file", "archive runs are retired"),
        ("--retries", "retries weaken gates"),
        ("heavy-nightly", "the nightly soak runs off PRs in nightly.yml"),
    ):
        if token in ci_yml_text:
            errors.append(f"ci.yml must not contain `{token}`: {why}")
    if re.search(r"^\s+schedule:", ci_yml_text, re.MULTILINE):
        errors.append("ci.yml must not run on schedule (nightly soak lives in nightly.yml)")

    agg = blocks.get("test-and-deploy", "")
    if not re.search(r"^    needs:\s*\[test\]\s*$", agg, re.MULTILINE):
        errors.append("ci.yml `test-and-deploy` must aggregate exactly `needs: [test]`")
    if "actions/checkout" in agg:
        errors.append("ci.yml `test-and-deploy` aggregate must stay zero-checkout")

    signal = blocks.get("review-signal", "")
    if not re.search(r"^    needs:\s*\[fmt, web, lint, test-and-deploy\]\s*$", signal, re.MULTILINE):
        errors.append("ci.yml `review-signal` must need [fmt, web, lint, test-and-deploy]")
    for gate in REQUIRED_GATES:
        if f"needs.{gate}.result == 'success'" not in signal:
            errors.append(f"ci.yml `review-signal` must require `{gate}` success")
    if "headRefOid" not in signal or "EXPECTED_SHA" not in signal:
        errors.append("ci.yml `review-signal` must keep its stale-head guard")

    fmt = blocks.get("fmt", "")
    if "cargo fmt --all --check" not in fmt:
        errors.append("ci.yml `fmt` must run `cargo fmt --all --check`")
    lint = blocks.get("lint", "")
    for needle in (
        "scripts/ci/pipeline.py parallel",
        "cargo clippy --locked --workspace --all-targets -- -D warnings",
        "bash scripts/ci/dag.sh",
        "python3 scripts/ci/pipeline.py check-workflow",
        "bash scripts/ci/sync_nextest_filters.sh --check",
        "cargo audit",
        "cargo deny check advisories licenses bans sources",
    ):
        if needle not in lint:
            errors.append(f"ci.yml `lint` must run `{needle}`")
    if lint.count("cargo clippy") != 1:
        errors.append("ci.yml `lint` must run exactly one workspace-wide clippy")

    report_uploads = 0
    for idx, line in enumerate(ci_yml_text.splitlines()):
        if re.match(r"^\s*uses:\s*actions/upload-artifact@", line):
            tail = "\n".join(ci_yml_text.splitlines()[idx + 1 : idx + 10])
            name = re.search(r"^\s+name:\s*(.+?)\s*$", tail, re.MULTILINE)
            if name and name.group(1).startswith(REPORT_ARTIFACT):
                report_uploads += 1
                if name.group(1) != REPORT_ARTIFACT_YML:
                    errors.append(
                        f"ci.yml line {idx + 1}: run-job report artifact must be named "
                        f"`{REPORT_ARTIFACT_YML}` (one per attempt, read by `measure`), got `{name.group(1)}`"
                    )
            if not re.search(r"^\s+overwrite:\s*true\s*$", tail, re.MULTILINE):
                errors.append(f"ci.yml line {idx + 1}: upload-artifact must set `overwrite: true`")
    if report_uploads != 1 or REPORT_ARTIFACT_YML not in test:
        errors.append(f"ci.yml `test` must upload exactly one `{REPORT_ARTIFACT_YML}` artifact")
    return errors


def cmd_check_workflow(args: argparse.Namespace) -> int:
    repo_root = pathlib.Path(args.repo_root).resolve()
    packages = workspace_packages(repo_root)
    timings = load_timings(repo_root / "scripts" / "ci" / "timings.json")
    plan = plan_test_jobs(timings)
    errors: list[str] = []
    errors.extend(validate_crate_groups(packages))
    errors.extend(verify_partitions(plan, packages, timings))
    errors.extend(
        validate_metrics_partition(
            (repo_root / ".config/nextest.toml").read_text(encoding="utf-8"),
            (repo_root / ".config/nextest.durability.filter").read_text(encoding="utf-8"),
        )
    )
    ci_yml = (repo_root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    errors.extend(validate_workflow_ssot(ci_yml))
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1
    total = sum(expanded_job_counts(ci_yml).values())
    print(
        f"Workflow SSOT check PASSED: {total}/{PR_JOB_CAP} PR checks, {len(packages)} packages in "
        f"{len(CRATE_GROUPS)} crate groups packed into {TEST_JOBS} test jobs, "
        f"LPT spread {plan['spread']:.1%} (loads {plan['loads_secs']})."
    )
    return 0


def cmd_plan(args: argparse.Namespace) -> int:
    timings = load_timings(pathlib.Path(args.timings))
    plan = plan_test_jobs(timings)
    if args.job is None:
        print(json.dumps(plan, indent=2))
        return 0
    units = plan["assignments"][args.job - 1]
    out = {
        "units": " ".join(units),
        "has_deploy": str(DEPLOY_UNIT in units).lower(),
        "has_metrics": str(METRICS_UNIT in units).lower(),
        "load_secs": str(plan["loads_secs"][args.job - 1]),
    }
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if args.github_output and gh_out:
        with open(gh_out, "a", encoding="utf-8") as fh:
            for k, v in out.items():
                fh.write(f"{k}={v}\n")
    print(json.dumps(out))
    return 0


# --------------------------------------------------------------------------- execution


def read_proc_stat() -> tuple[int, int, int] | None:
    """Return (busy, iowait, total) jiffies from the aggregate `cpu` line of /proc/stat."""
    stat_path = pathlib.Path("/proc/stat")
    if not stat_path.is_file():
        return None
    parts = stat_path.read_text(encoding="utf-8").splitlines()[0].split()
    if len(parts) < 6 or parts[0] != "cpu":
        return None
    vals = [int(v) for v in parts[1:]]
    idle, iowait = vals[3], vals[4]
    total = sum(vals[:8])  # guest time is already included in user/nice
    return total - idle - iowait, iowait, total


def cpu_delta(start: tuple[int, int, int] | None, end: tuple[int, int, int] | None) -> tuple[float | None, float | None]:
    if not start or not end or end[2] <= start[2]:
        return None, None
    d_total = end[2] - start[2]
    return round(100.0 * (end[0] - start[0]) / d_total, 1), round(100.0 * (end[1] - start[1]) / d_total, 1)


_PRINT_LOCK = threading.Lock()


def _run_prefixed(label: str, cmd: list[str], env: dict[str, str] | None, cwd: str | None, stdout_path: str | None) -> int:
    proc = subprocess.Popen(
        cmd,
        env=env,
        cwd=cwd,
        stdout=open(stdout_path, "w", encoding="utf-8") if stdout_path else subprocess.PIPE,
        stderr=subprocess.STDOUT if not stdout_path else subprocess.PIPE,
        text=True,
        errors="replace",
    )
    stream = proc.stderr if stdout_path else proc.stdout
    assert stream is not None
    for line in stream:
        with _PRINT_LOCK:
            sys.stdout.write(f"[{label}] {line}")
            sys.stdout.flush()
    return proc.wait()


def run_parallel(tasks: list[tuple[str, Callable[[], int]]]) -> dict[str, int]:
    """Run independent task chains concurrently; each is a thread waiting on its subprocesses."""
    results: dict[str, int] = {}

    def wrap(name: str, fn: Callable[[], int]) -> None:
        try:
            results[name] = fn()
        except Exception as exc:  # noqa: BLE001 - report and fail closed
            with _PRINT_LOCK:
                print(f"[{name}] ERROR: {exc}", file=sys.stderr)
            results[name] = 1

    threads = [threading.Thread(target=wrap, args=(n, f), name=n) for n, f in tasks]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    return results


class JobRunner:
    """Run labelled phases, recording wall time and /proc/stat CPU and iowait for each."""

    def __init__(self) -> None:
        self.phases: list[dict[str, Any]] = []
        self._lock = threading.Lock()

    def phase(
        self,
        name: str,
        cmd: list[str],
        env: dict[str, str] | None = None,
        cwd: str | None = None,
        stdout_path: str | None = None,
    ) -> int:
        cpu0, t0 = read_proc_stat(), time.monotonic()
        rc = _run_prefixed(name, cmd, env, cwd, stdout_path)
        cpu, iowait = cpu_delta(cpu0, read_proc_stat())
        rec = {"phase": name, "secs": round(time.monotonic() - t0, 1), "cpu_pct": cpu, "iowait_pct": iowait, "exit_code": rc}
        with self._lock:
            self.phases.append(rec)
        return rc


def parse_junit_by_package(junit_path: pathlib.Path) -> dict[str, float]:
    if not junit_path.is_file():
        return {}
    sums: dict[str, float] = {}
    for tc in ET.parse(junit_path).getroot().iter("testcase"):
        pkg = tc.attrib.get("classname", "").split("::")[0]
        try:
            dur = float(tc.attrib.get("time", "0"))
        except ValueError:
            dur = 0.0
        sums[pkg] = round(sums.get(pkg, 0.0) + dur, 3)
    return sums


def listed_test_ids(list_json_path: pathlib.Path) -> set[str]:
    """Test IDs (`<binary-id> <test name>`) that match the filters in a `nextest list` JSON."""
    if not list_json_path.is_file():
        return set()
    data = json.loads(list_json_path.read_text(encoding="utf-8") or "{}")
    return {
        f"{binary_id} {name}"
        for binary_id, suite in data.get("rust-suites", {}).items()
        for name, case in suite.get("testcases", {}).items()
        if case.get("filter-match", {}).get("status") == "matches"
    }


def count_listed_tests(list_json_path: pathlib.Path) -> int:
    return len(listed_test_ids(list_json_path))


def partition_errors(full: set[str], shards: list[set[str]]) -> list[str]:
    """Exactly-once proof for `count:k/N`: shards pairwise disjoint and their union is `full`."""
    errors: list[str] = []
    seen: dict[str, int] = {}
    for k, ids in enumerate(shards, start=1):
        for t in sorted(ids):
            if t in seen:
                errors.append(f"`{t}` listed in partitions {seen[t]} and {k}")
            seen[t] = k
    missing = sorted(full - set(seen))
    extra = sorted(set(seen) - full)
    if missing:
        errors.append(f"{len(missing)} tests in no partition, e.g. `{missing[0]}`")
    if extra:
        errors.append(f"{len(extra)} partitioned tests not in the unpartitioned list, e.g. `{extra[0]}`")
    return errors


def _unit_tag(unit: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]+", "-", unit)


def cmd_run_job(args: argparse.Namespace) -> int:
    timings = load_timings(pathlib.Path(args.timings))
    plan = plan_test_jobs(timings)
    units = plan["assignments"][args.job - 1]
    packages = sorted(u for u in units if unit_package(u) is not None and unit_partition(u) is None)
    shards = sorted(u for u in units if unit_partition(u) is not None)
    workspace = pathlib.Path(args.workspace).resolve()
    temp = pathlib.Path(args.temp_dir).resolve()
    temp.mkdir(parents=True, exist_ok=True)
    bin_dir = temp / "msa-bins"
    cfg = args.config_file
    cpus = runner_cpus()
    runner = JobRunner()
    print(
        f"test ({args.job}): units={units} planned_load={plan['loads_secs'][args.job - 1]}s "
        f"runner_cpus={cpus}"
    )

    # Size Cargo and nextest to the runner instead of inherited defaults.
    base_env = {**os.environ, "CARGO_BUILD_JOBS": str(cpus)}
    cpu_start, wall_start = read_proc_stat(), time.monotonic()
    failed: list[str] = []

    if MSA_UNITS & set(units):
        if runner.phase("msa-bins", ["cargo", "build", "--locked", "--workspace", "--bins"], env=base_env) != 0:
            failed.append("msa-bins")
        else:
            bin_dir.mkdir(parents=True, exist_ok=True)
            for b in STAGED_BINARIES:
                shutil.copy2(workspace / "target" / "debug" / b, bin_dir / b)

    # One nextest invocation for the whole packages, one per partition shard.
    invocations: list[tuple[str, list[str], str | None]] = []
    if packages:
        invocations.append(("packages", [x for p in packages for x in ("-p", p)], None))
    for shard in shards:
        invocations.append((shard, ["-p", str(unit_package(shard))], unit_partition(shard)))

    def nextest_list(profile: str, label: str, pkg_args: list[str], partition: str | None, out: pathlib.Path) -> int:
        expr = ["-E", fast_filter_expr()] if profile == "fast" else []
        part = ["--partition", partition] if partition else []
        return runner.phase(
            label,
            ["cargo", "nextest", "list", "--locked", "--config-file", cfg, "--profile", profile,
             "--message-format", "json", *expr, *part, *pkg_args],
            env=base_env,
            stdout_path=str(out),
        )

    def tests_chain() -> int:
        listing: dict[str, int] = {}
        proofs: dict[str, dict[str, Any]] = {}
        for name, pkg_args, partition in invocations:
            tag = _unit_tag(name)
            for profile in PROFILES:
                out = temp / f"nextest-list-{profile}-{tag}.json"
                if nextest_list(profile, f"build+list {profile} {name}", pkg_args, partition, out) != 0:
                    return 1
                listing[f"{profile} {name}"] = count_listed_tests(out)
                if partition is None:
                    continue
                # Exactly-once proof on the built list: every `count:k/N` of this package.
                n = int(partition.rsplit("/", 1)[1])
                full_out = temp / f"proof-{profile}-{tag}-all.json"
                if nextest_list(profile, f"proof {profile} {name}", pkg_args, None, full_out) != 0:
                    return 1
                parts: list[set[str]] = []
                for k in range(1, n + 1):
                    k_out = temp / f"proof-{profile}-{tag}-{k}.json"
                    if nextest_list(profile, f"proof {profile} {name} {k}/{n}", pkg_args, f"count:{k}/{n}", k_out) != 0:
                        return 1
                    parts.append(listed_test_ids(k_out))
                full = listed_test_ids(full_out)
                errs = partition_errors(full, parts)
                if listed_test_ids(out) != parts[int(partition.split(":")[1].split("/")[0]) - 1]:
                    errs.append("own shard list differs from its proof list")
                proofs[f"{profile} {name}"] = {"tests": len(full), "per_partition": [len(x) for x in parts], "errors": errs}
                if errs:
                    for e in errs:
                        print(f"[{name}] PARTITION PROOF FAILED ({profile}): {e}", file=sys.stderr)
                    return 1
        report["listed_tests"] = listing
        report["partition_proofs"] = proofs
        rc_all = 0
        for name, pkg_args, partition in invocations:
            tag = _unit_tag(name)
            for profile, sync in (("fast", "1"), ("durability", "0")):
                tmpdir = temp / f"gamja-{profile}"
                shutil.rmtree(tmpdir, ignore_errors=True)
                tmpdir.mkdir(parents=True)
                expr = ["-E", fast_filter_expr()] if profile == "fast" else []
                part = ["--partition", partition] if partition else []
                rc = runner.phase(
                    f"nextest {profile} {name}",
                    ["cargo", "nextest", "run", "--locked", "--config-file", cfg, "--profile", profile,
                     "--test-threads", str(cpus), "--no-fail-fast", "--no-tests=warn", *expr, *part, *pkg_args],
                    env={**base_env, "GAMJA_TEST_FAST_SYNC": sync, "TMPDIR": str(tmpdir)},
                )
                shutil.rmtree(tmpdir, ignore_errors=True)
                # Keep a copy per invocation: the next run of this profile overwrites the JUnit.
                junit = workspace / "target" / "nextest" / profile / "junit.xml"
                if junit.is_file():
                    shutil.copy2(junit, temp / f"junit-{profile}-{tag}.xml")
                    junit.unlink()
                rc_all = rc_all or rc
        return rc_all

    def deploy_chain() -> int:
        env = {**base_env, "GAMJA_BIN_DIR": str(bin_dir)}
        for name, cmd in (
            ("run.sh --help", ["bash", "scripts/ci/run.sh", "--help"]),
            ("affected list", ["python3", "scripts/ci/affected.py", "list", "--json"]),
            ("ci unittests", ["python3", "-m", "unittest", "scripts/ci/test_metrics.py", "scripts/ci/test_pipeline.py"]),
            ("seccomp check", ["python3", "scripts/ci/seccomp_profile.py", "--check"]),
            ("deploy render", ["python3", "scripts/ci/deploy.py"]),
        ):
            rc = runner.phase(f"deploy: {name}", cmd, env=env, stdout_path=os.devnull if name == "affected list" else None)
            if rc != 0:
                return rc
        return 0

    def compose_chain() -> int:
        return runner.phase("deploy: compose smoke", ["bash", "scripts/ci/smoke_edge.sh"], env=base_env)

    report: dict[str, Any] = {"job": args.job, "units": units, "packages": packages, "shards": shards, "runner_cpus": cpus}
    tasks: list[tuple[str, Callable[[], int]]] = []
    if not failed:
        if invocations:
            tasks.append(("tests", tests_chain))
        if DEPLOY_UNIT in units:
            tasks.append(("deploy", deploy_chain))
    results = run_parallel(tasks)
    failed.extend(name for name, rc in results.items() if rc != 0)

    # The metrics tail runs alone: ci_metrics asserts wall-clock bounds.
    if METRICS_UNIT in units and "msa-bins" not in failed:
        hotpath = temp / "hotpath-metrics.json"
        rc = runner.phase("metrics: hotpath", [str(bin_dir / "gamja-ci-metrics"), "--json-out", str(hotpath)], env=base_env)
        if rc == 0:
            rc = runner.phase(
                "metrics: ci_metrics tests",
                ["cargo", "nextest", "run", "--locked", "--config-file", cfg, "--profile", "fast",
                 "--test-threads", str(cpus), "--no-fail-fast", "-p", "bench", "-E", metrics_filter_expr()],
                env=base_env,
            )
            junit = workspace / "target" / "nextest" / "fast" / "junit.xml"
            if junit.is_file():
                shutil.copy2(junit, temp / "junit-metrics.xml")
        if rc == 0:
            rc = runner.phase(
                "metrics: collect",
                ["python3", "scripts/ci/metrics.py", "collect", "--hotpath", str(hotpath), "--bin-dir", str(bin_dir),
                 "--cargo-lock", "Cargo.lock", "--commit", os.environ.get("GITHUB_SHA", "local"),
                 "--out", str(temp / "metrics-current.json")],
                env=base_env,
            )
        if rc != 0:
            failed.append("metrics")

    # Compose smoke runs last and alone: smoke_edge.sh mounts $HOME/.cargo/registry into a root
    # container `cargo build`, so it must never overlap a host Cargo/nextest step sharing that
    # registry (msa-bins, tests, metrics), nor compete with them for the runner's CPUs.
    if DEPLOY_UNIT in units and args.compose_smoke and "msa-bins" not in failed:
        if compose_chain() != 0:
            failed.append("compose")

    work_cpu, work_iowait = cpu_delta(cpu_start, read_proc_stat())
    tests_by_package: dict[str, dict[str, float]] = {}
    for profile in PROFILES:
        sums: dict[str, float] = {}
        for path in sorted(temp.glob(f"junit-{profile}-*.xml")):
            for pkg, secs in parse_junit_by_package(path).items():
                sums[pkg] = round(sums.get(pkg, 0.0) + secs, 3)
        tests_by_package[profile] = sums
    report.update(
        {
            "wall_secs": round(time.monotonic() - wall_start, 1),
            "planned_load_secs": plan["loads_secs"][args.job - 1],
            "work_cpu_pct": work_cpu,
            "work_iowait_pct": work_iowait,
            "phases": runner.phases,
            "tests_by_package": tests_by_package,
            "failed": failed,
        }
    )
    pathlib.Path(args.report_out).write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    write_job_summary(report)
    return 1 if failed else 0


def write_job_summary(report: dict[str, Any]) -> None:
    lines = [
        f"### test ({report['job']}): {' '.join(report['units'])}",
        f"- Wall **{report['wall_secs']}s** (planned {report['planned_load_secs']}s incl. setup) | "
        f"work CPU **{report['work_cpu_pct']}%** | iowait **{report['work_iowait_pct']}%** | "
        f"listed tests {report.get('listed_tests', {})}",
        "",
        "| phase | secs | CPU % | iowait % | exit |",
        "|---|---|---|---|---|",
    ]
    for p in report["phases"]:
        lines.append(f"| {p['phase']} | {p['secs']} | {p['cpu_pct']} | {p['iowait_pct']} | {p['exit_code']} |")
    cpu = report["work_cpu_pct"]
    if cpu is not None and cpu < CPU_TARGET_PCT:
        below = [p["phase"] for p in report["phases"] if (p["cpu_pct"] or 0) < CPU_TARGET_PCT]
        lines.append(
            f"\nWork CPU {cpu}% < {CPU_TARGET_PCT:.0f}%: phases below target: {', '.join(below)} "
            "(iowait column is the measured I/O share; nextest runs are bounded by test sleeps, fsync and child processes)."
        )
    text = "\n".join(lines) + "\n"
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(text)


def cmd_parallel(args: argparse.Namespace) -> int:
    runner = JobRunner()
    cpu0, t0 = read_proc_stat(), time.monotonic()
    tasks = [
        (label, (lambda label=label, cmd=cmd: runner.phase(label, ["bash", "-euo", "pipefail", "-c", cmd])))
        for label, cmd in (item.split("=", 1) for item in args.cmd)
    ]
    results = run_parallel(tasks)
    cpu, iowait = cpu_delta(cpu0, read_proc_stat())
    write_job_summary(
        {"job": "lint", "units": [t[0] for t in tasks], "wall_secs": round(time.monotonic() - t0, 1),
         "planned_load_secs": "n/a", "work_cpu_pct": cpu, "work_iowait_pct": iowait, "phases": runner.phases}
    )
    bad = sorted(n for n, rc in results.items() if rc != 0)
    if bad:
        print(f"ERROR: failed: {', '.join(bad)}", file=sys.stderr)
        return 1
    return 0


# --------------------------------------------------------------------------- manifest upkeep


def write_timings(timings: dict[str, Any], path: pathlib.Path) -> None:
    head = {k: v for k, v in timings.items() if k != "units"}
    lines = ["{"] + [f" {json.dumps(k)}: {json.dumps(v)}," for k, v in head.items()] + [' "units": {']
    items = sorted(timings["units"].items())
    for i, (k, v) in enumerate(items):
        lines.append(f"  {json.dumps(k)}: {json.dumps(v)}" + ("," if i < len(items) - 1 else ""))
    lines += [" }", "}"]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


_LOG_LINE = re.compile(r"^(test \((\d+)\))\t[^\t]*\t(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.\d+)?Z ?(.*)$")
_SUMMARY_HEAD = re.compile(r"^### test \((\d+)\): (.*)$")
_SUMMARY_WALL = re.compile(r"^- Wall \*\*([\d.]+)s\*\*")
_SUMMARY_ROW = re.compile(r"^\| (.+?) \| ([\d.]+) \| [^|]* \| [^|]* \| -?\d+ \|$")


def parse_job_log(text: str) -> dict[int, dict[str, Any]]:
    """Per `test (N)` job of a raw `gh run view --log` dump: its step-summary units, wall,
    phases, and the setup/teardown overhead (job span from log timestamps minus work wall)."""
    jobs: dict[int, dict[str, Any]] = {}
    span: dict[int, list[float]] = {}
    for raw in text.splitlines():
        m = _LOG_LINE.match(raw.lstrip("\ufeff"))
        if not m:
            continue
        job = int(m.group(2))
        ts = time.mktime(time.strptime(m.group(3), "%Y-%m-%dT%H:%M:%S"))
        span.setdefault(job, [ts, ts])
        span[job] = [min(span[job][0], ts), max(span[job][1], ts)]
        content = m.group(4)
        head = _SUMMARY_HEAD.match(content)
        if head and int(head.group(1)) == job:
            jobs[job] = {"units": head.group(2).split(), "wall_secs": None, "phases": []}
            continue
        block = jobs.get(job)
        if block is None:
            continue
        wall = _SUMMARY_WALL.match(content)
        if wall and block["wall_secs"] is None:
            block["wall_secs"] = float(wall.group(1))
        row = _SUMMARY_ROW.match(content)
        if row and row.group(1) != "phase":
            block["phases"].append({"phase": row.group(1), "secs": float(row.group(2))})
    for job, block in jobs.items():
        if block["wall_secs"] is not None and job in span:
            block["overhead_secs"] = round(span[job][1] - span[job][0] - block["wall_secs"], 1)
    return jobs


def _phase_sum(phases: list[dict[str, Any]], *prefixes: str) -> float:
    return sum(float(p["secs"]) for p in phases if any(p["phase"].startswith(x) for x in prefixes))


def parse_junit_stats(junit_path: pathlib.Path) -> dict[str, tuple[float, float]]:
    """Per package: (serial sum, longest single test) in seconds."""
    stats: dict[str, tuple[float, float]] = {}
    if not junit_path.is_file():
        return stats
    for tc in ET.parse(junit_path).getroot().iter("testcase"):
        pkg = tc.attrib.get("classname", "").split("::")[0]
        try:
            dur = float(tc.attrib.get("time", "0"))
        except ValueError:
            dur = 0.0
        total, longest = stats.get(pkg, (0.0, 0.0))
        stats[pkg] = (total + dur, max(longest, dur))
    return stats


_REPORT_DIR = re.compile(rf"^{REPORT_ARTIFACT}-(?:(\d+)-)?(\d+)$")


def package_loc(manifest_dir: pathlib.Path) -> int:
    n = 0
    for p in manifest_dir.rglob("*.rs"):
        if any(part in ("target", "node_modules") for part in p.parts):
            continue
        with open(p, "rb") as fh:
            n += fh.read().count(b"\n")
    return n


def package_compile_base(timings: dict[str, Any], repo_root: pathlib.Path = REPO_ROOT) -> dict[str, float]:
    """LOC-apportioned compile seconds per package (`compile_secs_per_kloc`)."""
    meta = json.loads(
        subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=repo_root, text=True)
    )
    return {
        pkg["name"]: package_loc(pathlib.Path(pkg["manifest_path"]).parent) / 1000.0 * float(timings["compile_secs_per_kloc"])
        for pkg in meta["packages"]
    }


def measure_timings(
    timings: dict[str, Any],
    reports: list[pathlib.Path],
    logs: list[str],
    compile_base: dict[str, float],
) -> dict[str, Any]:
    """Rewrite the manifest from run-job reports (with their JUnit next to them) and raw logs.

    Reports come from `test-report-<attempt>-<job>` artifact directories. A raw log of any
    attempt of the same plan contributes its per-job phase walls: each report's JUnit sums are
    scaled by max(phase wall over every source with the same job and units) / its own phase
    wall, so a package keeps the slowest attempt observed. Compile is the LOC split of the
    slowest measured `build+list` wall beyond `job_deps_secs`. Shards of one package in one
    attempt add up; attempts combine by maximum.
    """
    out = json.loads(json.dumps(timings))
    deps = float(out["job_deps_secs"])
    log_jobs = [parse_job_log(text) for text in logs]
    per_attempt: dict[str, dict[str, dict[str, float]]] = {}
    compile_max: dict[str, float] = {}
    msa_bins: list[float] = []
    fixed: dict[str, list[float]] = {u: [] for u in FIXED_UNITS}
    overhead: list[float] = []
    cpus: list[int] = []
    for blocks in log_jobs:
        overhead.extend(b["overhead_secs"] for b in blocks.values() if "overhead_secs" in b)
    for path in reports:
        m = _REPORT_DIR.match(path.parent.name)
        attempt = (m.group(1) or "0") if m else path.parent.name
        report = json.loads(path.read_text(encoding="utf-8"))
        job, units = int(report["job"]), list(report["units"])
        if report.get("runner_cpus"):
            cpus.append(int(report["runner_cpus"]))
        sources = [report["phases"]] + [
            b["phases"] for blocks in log_jobs for j, b in blocks.items() if j == job and b["units"] == units
        ]
        if _phase_sum(report["phases"], "msa-bins"):
            msa_bins.append(max(_phase_sum(src, "msa-bins") for src in sources) - deps)
        for unit, prefix in ((DEPLOY_UNIT, "deploy: "), (METRICS_UNIT, "metrics: ")):
            if _phase_sum(report["phases"], prefix):
                fixed[unit].append(max(_phase_sum(src, prefix) for src in sources))
        pkgs = sorted({unit_package(u) or u for u in units} & set(compile_base))
        base = sum(compile_base[p] for p in pkgs)
        built = max(_phase_sum(src, "build+list", "proof") for src in sources)
        factor = max(built - deps, 0.0) / base if base > 0 else 0.0
        for p in pkgs:
            compile_max[p] = max(compile_max.get(p, 0.0), compile_base[p] * factor)
        acc = per_attempt.setdefault(attempt, {})
        for p in pkgs:
            acc.setdefault(p, {k: 0.0 for k in ("fast", "fast_max", "durability", "durability_max")})
        for profile in PROFILES:
            own = _phase_sum(report["phases"], f"nextest {profile}")
            scale = max(_phase_sum(src, f"nextest {profile}") for src in sources) / own if own > 0 else 1.0
            files = [path.parent / f"junit-{profile}.xml", *sorted(path.parent.glob(f"junit-{profile}-*.xml"))]
            for junit in files:
                for p, (total, longest) in parse_junit_stats(junit).items():
                    if p in acc:
                        acc[p][profile] += total * scale
                        acc[p][f"{profile}_max"] = max(acc[p][f"{profile}_max"], longest * scale)
    measured: dict[str, dict[str, float]] = {}
    for vals in per_attempt.values():
        for p, v in vals.items():
            best = measured.setdefault(p, dict(v))
            for k, val in v.items():
                best[k] = max(best[k], val)
    for p, v in measured.items():
        out["units"].setdefault(p, {"compile": 0.0}).update(v)
    for p, unit in out["units"].items():
        if p in compile_max:
            unit["compile"] = compile_max[p]
        for k in list(unit):
            unit[k] = round(float(unit[k]), 1)
    if msa_bins:
        out["msa_bins_secs"] = round(max(msa_bins), 1)
    out["fixed_units"] = {
        u: round(max(v), 1) if v else float(out.get("fixed_units", {}).get(u, 0.0)) for u, v in fixed.items()
    }
    if overhead:
        out["job_setup_secs"] = round(max(overhead), 1)
    if cpus:
        out["runner_cpus"] = max(cpus)
    return out


def cmd_measure(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    reports = sorted(pathlib.Path(p) for p in glob.glob(args.reports, recursive=True))
    if not reports:
        print(f"ERROR: no run-job reports match {args.reports}", file=sys.stderr)
        return 1
    logs = [pathlib.Path(p).read_text(encoding="utf-8", errors="replace") for p in args.log]
    measured = measure_timings(timings, reports, logs, package_compile_base(timings))
    if args.doc:
        measured["_doc"] = args.doc
    write_timings(measured, path)
    print(f"measured {len(reports)} reports and {len(logs)} logs into {path}")
    return 0


def cmd_seed_timings(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    added = []
    for pkg, secs in package_compile_base(timings).items():
        if pkg in timings["units"]:
            continue
        timings["units"][pkg] = {"compile": round(secs, 1), "fast": 0.0, "durability": 0.0}
        added.append(pkg)
    write_timings(timings, path)
    print(f"seeded: {', '.join(added) or 'nothing'}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Gamja 12-job CI pipeline helper")
    sub = p.add_subparsers(dest="command", required=True)

    p_cw = sub.add_parser("check-workflow", help="Verify crate groups, LPT plan, partitions, ci.yml topology")
    p_cw.add_argument("--repo-root", default=str(REPO_ROOT))
    p_cw.set_defaults(func=cmd_check_workflow)

    p_pl = sub.add_parser("plan", help="Print the LPT plan for the test jobs")
    p_pl.add_argument("--job", type=int, choices=range(1, TEST_JOBS + 1), default=None)
    p_pl.add_argument("--github-output", action="store_true")
    p_pl.add_argument("--timings", default=str(TIMINGS_PATH))
    p_pl.set_defaults(func=cmd_plan)

    p_rj = sub.add_parser("run-job", help="Build and run one test job's units")
    p_rj.add_argument("--job", type=int, required=True, choices=range(1, TEST_JOBS + 1))
    p_rj.add_argument("--workspace", required=True)
    p_rj.add_argument("--temp-dir", required=True)
    p_rj.add_argument("--report-out", required=True)
    p_rj.add_argument("--config-file", default=".config/nextest.toml")
    p_rj.add_argument("--compose-smoke", action="store_true")
    p_rj.add_argument("--timings", default=str(TIMINGS_PATH))
    p_rj.set_defaults(func=cmd_run_job)

    p_par = sub.add_parser("parallel", help="Run independent commands concurrently")
    p_par.add_argument("--cmd", action="append", required=True, help="label=shell command")
    p_par.set_defaults(func=cmd_parallel)

    p_me = sub.add_parser("measure", help="Rewrite the manifest from run-job reports, JUnit and raw logs")
    p_me.add_argument(
        "--reports", required=True,
        help=f"glob of job-report.json inside downloaded `{REPORT_ARTIFACT}-<attempt>-<job>` directories",
    )
    p_me.add_argument("--log", action="append", default=[], help="raw `gh run view --log` dump of an attempt")
    p_me.add_argument("--doc", default=None, help="replace the manifest `_doc` provenance note")
    p_me.add_argument("--timings", default=str(TIMINGS_PATH))
    p_me.set_defaults(func=cmd_measure)

    p_st = sub.add_parser("seed-timings", help="Seed manifest entries for new workspace packages")
    p_st.add_argument("--timings", default=str(TIMINGS_PATH))
    p_st.set_defaults(func=cmd_seed_timings)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
