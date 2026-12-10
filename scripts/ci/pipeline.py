#!/usr/bin/env python3
"""Single-source-of-truth helpers for the 12-job Gamja CI pipeline (#884).

Subcommands:
  check-workflow   Verify crate-group coverage, the LPT plan (spread, partitions) and the ci.yml
                   job topology (expanded PR job count <= 12, required names, no archive hops).
  plan             Print the LPT plan for the six `test (N)` jobs, or one job with --job.
  run-job          Build and run one `test (N)` job: its crate units under both the fast and the
                   durability profiles, plus the deploy+metrics unit when the plan assigns it.
  parallel         Run independent commands concurrently and fail if any of them fails.
  update-timings   Merge measured per-package nextest timings from run-job reports into the manifest.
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

# The deploy+metrics unit: MSA binary build, deploy render, Helm and script smoke, Compose
# smoke, CI metrics collect/compare. `gamja` integration tests spawn every MSA binary from
# `target/debug`, so both units share one `cargo build --workspace --bins` in the same job.
DEPLOY_UNIT = "deploy-metrics"
MSA_UNITS = frozenset({"gamja", DEPLOY_UNIT})

# Tests owned by the deploy+metrics unit instead of the bench package's fast run.
# Partition invariant (checked by `verify_partitions` and `sync_nextest_filters.sh --check`):
#   fast runs use `-E "default() - (<METRICS_TEST_FILTER>)"`, the deploy+metrics unit runs
#   `-E "default() & (<METRICS_TEST_FILTER>)"` under profile.fast, and durability runs
#   profile.durability (`all() - profile.fast`), each over a disjoint package set whose
#   union is the workspace. Hence the union of all six jobs equals the unsharded run.
METRICS_TEST_FILTER = "package(bench) & binary(ci_metrics)"

# Binaries staged by the deploy+metrics unit for deploy.py and metrics.py.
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


def unit_cost(name: str, timings: dict[str, Any]) -> float:
    """Wall seconds a unit adds to its job, including its own test-target compile."""
    fixed = timings.get("fixed_units", {})
    if name in fixed:
        return float(fixed[name])
    u = timings["units"][name]
    return (
        float(u["compile"])
        + float(u["fast"]) / float(timings["test_threads"])
        + float(u["durability"]) / float(timings["durability_threads"])
    )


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


def _spread(loads: list[float]) -> float:
    return (max(loads) - min(loads)) / max(loads) if loads and max(loads) > 0 else 0.0


def plan_test_jobs(timings: dict[str, Any], jobs: int = TEST_JOBS) -> dict[str, Any]:
    """Pack units into `jobs` by longest-processing-time, then refine with single moves/swaps.

    The MSA units are co-located (they share one binary build). Every other unit is placed
    largest-first on the job whose resulting load is smallest; a deterministic local search
    then moves or swaps single units out of the heaviest / into the lightest job while the
    max-min spread shrinks.
    """
    if jobs < 1:
        raise ValueError("jobs must be >= 1")
    units = sorted(set(timings["units"]) | set(timings.get("fixed_units", {})))
    assignments: list[list[str]] = [[] for _ in range(jobs)]
    assignments[0].extend(u for u in units if u in MSA_UNITS)
    rest = sorted((u for u in units if u not in MSA_UNITS), key=lambda u: (-unit_cost(u, timings), u))
    for unit in rest:
        best = min(range(jobs), key=lambda j: (job_load(assignments[j] + [unit], timings), j))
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
    filter) and profile.durability, so the union equals `--workspace` iff the package sets are a
    partition of the workspace; the metrics complement runs exactly once in the deploy+metrics unit.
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
    for idx, units in enumerate(plan["assignments"], start=1):
        for u in units:
            if u in owner:
                errors.append(f"unit `{u}` packed into both test ({owner[u]}) and test ({idx})")
            owner[u] = idx
    uncovered = sorted((packages | {DEPLOY_UNIT}) - set(owner))
    if uncovered:
        errors.append(f"units not packed into any test job: {', '.join(uncovered)}")
    if len({owner.get(u) for u in MSA_UNITS}) != 1:
        errors.append(f"MSA units {sorted(MSA_UNITS)} must share one test job")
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
            "(owned exclusively by the deploy+metrics unit)"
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

    for idx, line in enumerate(ci_yml_text.splitlines()):
        if re.match(r"^\s*uses:\s*actions/upload-artifact@", line):
            tail = "\n".join(ci_yml_text.splitlines()[idx + 1 : idx + 10])
            name = re.search(r"^\s+name:\s*(.+?)\s*$", tail, re.MULTILINE)
            if name and ("run_attempt" in name.group(1) or "-attempt-" in name.group(1)):
                errors.append(f"ci.yml line {idx + 1}: attempt-scoped artifact name `{name.group(1)}`")
            if not re.search(r"^\s+overwrite:\s*true\s*$", tail, re.MULTILINE):
                errors.append(f"ci.yml line {idx + 1}: upload-artifact must set `overwrite: true`")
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


def count_listed_tests(list_json_path: pathlib.Path) -> int:
    if not list_json_path.is_file():
        return 0
    data = json.loads(list_json_path.read_text(encoding="utf-8") or "{}")
    n = 0
    for suite in data.get("rust-suites", {}).values():
        for case in suite.get("testcases", {}).values():
            if case.get("filter-match", {}).get("status") == "matches":
                n += 1
    return n


def cmd_run_job(args: argparse.Namespace) -> int:
    timings = load_timings(pathlib.Path(args.timings))
    plan = plan_test_jobs(timings)
    units = plan["assignments"][args.job - 1]
    packages = sorted(u for u in units if u in timings["units"])
    has_deploy = DEPLOY_UNIT in units
    workspace = pathlib.Path(args.workspace).resolve()
    temp = pathlib.Path(args.temp_dir).resolve()
    temp.mkdir(parents=True, exist_ok=True)
    bin_dir = temp / "msa-bins"
    cfg = args.config_file
    runner = JobRunner()
    print(f"test ({args.job}): units={units} planned_load={plan['loads_secs'][args.job - 1]}s")

    cpu_start, wall_start = read_proc_stat(), time.monotonic()
    failed: list[str] = []

    if MSA_UNITS & set(units):
        if runner.phase("msa-bins", ["cargo", "build", "--locked", "--workspace", "--bins"]) != 0:
            failed.append("msa-bins")
        else:
            bin_dir.mkdir(parents=True, exist_ok=True)
            for b in STAGED_BINARIES:
                shutil.copy2(workspace / "target" / "debug" / b, bin_dir / b)

    pkg_args = [x for p in packages for x in ("-p", p)]
    base_env = dict(os.environ)

    def tests_chain() -> int:
        listing = {}
        for profile in ("fast", "durability"):
            out = temp / f"nextest-list-{profile}.json"
            expr = ["-E", fast_filter_expr()] if profile == "fast" else []
            rc = runner.phase(
                f"build+list {profile}",
                ["cargo", "nextest", "list", "--locked", "--config-file", cfg, "--profile", profile,
                 "--message-format", "json", *expr, *pkg_args],
                stdout_path=str(out),
            )
            if rc != 0:
                return rc
            listing[profile] = count_listed_tests(out)
        rc_all = 0
        for profile, sync in (("fast", "1"), ("durability", "0")):
            tmpdir = temp / f"gamja-{profile}"
            shutil.rmtree(tmpdir, ignore_errors=True)
            tmpdir.mkdir(parents=True)
            expr = ["-E", fast_filter_expr()] if profile == "fast" else []
            rc = runner.phase(
                f"nextest {profile}",
                ["cargo", "nextest", "run", "--locked", "--config-file", cfg, "--profile", profile,
                 "--no-fail-fast", "--no-tests=warn", *expr, *pkg_args],
                env={**base_env, "GAMJA_TEST_FAST_SYNC": sync, "TMPDIR": str(tmpdir)},
            )
            shutil.rmtree(tmpdir, ignore_errors=True)
            # Keep a copy: the metrics unit reruns profile.fast and would overwrite its JUnit.
            junit = workspace / "target" / "nextest" / profile / "junit.xml"
            if junit.is_file():
                shutil.copy2(junit, temp / f"junit-{profile}.xml")
            rc_all = rc_all or rc
        report["listed_tests"] = listing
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
        return runner.phase("deploy: compose smoke", ["bash", "scripts/ci/smoke_edge.sh"])

    report: dict[str, Any] = {"job": args.job, "units": units, "packages": packages}
    tasks: list[tuple[str, Callable[[], int]]] = []
    if not failed:
        tasks.append(("tests", tests_chain))
        if has_deploy:
            tasks.append(("deploy", deploy_chain))
            if args.compose_smoke:
                tasks.append(("compose", compose_chain))
    results = run_parallel(tasks)
    failed.extend(name for name, rc in results.items() if rc != 0)

    if has_deploy and "msa-bins" not in failed:
        hotpath = temp / "hotpath-metrics.json"
        rc = runner.phase("metrics: hotpath", [str(bin_dir / "gamja-ci-metrics"), "--json-out", str(hotpath)])
        if rc == 0:
            rc = runner.phase(
                "metrics: ci_metrics tests",
                ["cargo", "nextest", "run", "--locked", "--config-file", cfg, "--profile", "fast",
                 "--no-fail-fast", "-p", "bench", "-E", metrics_filter_expr()],
            )
        if rc == 0:
            rc = runner.phase(
                "metrics: collect",
                ["python3", "scripts/ci/metrics.py", "collect", "--hotpath", str(hotpath), "--bin-dir", str(bin_dir),
                 "--cargo-lock", "Cargo.lock", "--commit", os.environ.get("GITHUB_SHA", "local"),
                 "--out", str(temp / "metrics-current.json")],
            )
        if rc != 0:
            failed.append("metrics")

    work_cpu, work_iowait = cpu_delta(cpu_start, read_proc_stat())
    report.update(
        {
            "wall_secs": round(time.monotonic() - wall_start, 1),
            "planned_load_secs": plan["loads_secs"][args.job - 1],
            "work_cpu_pct": work_cpu,
            "work_iowait_pct": work_iowait,
            "phases": runner.phases,
            "tests_by_package": {
                p: parse_junit_by_package(temp / f"junit-{p}.xml") for p in ("fast", "durability")
            },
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


def cmd_update_timings(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    measured: dict[str, dict[str, float]] = {}
    for report_path in sorted(glob.glob(args.reports, recursive=True)):
        report = json.loads(pathlib.Path(report_path).read_text(encoding="utf-8"))
        for profile, sums in report.get("tests_by_package", {}).items():
            for pkg, secs in sums.items():
                measured.setdefault(pkg, {})[profile] = round(measured.get(pkg, {}).get(profile, 0.0) + secs, 1)
        for pkg in report.get("packages", []):
            for profile in ("fast", "durability"):
                measured.setdefault(pkg, {}).setdefault(profile, 0.0)
    for pkg, vals in measured.items():
        if pkg in timings["units"]:
            timings["units"][pkg].update(vals)
    write_timings(timings, path)
    print(f"updated {len(measured)} packages from {args.reports}")
    return 0


def package_loc(manifest_dir: pathlib.Path) -> int:
    n = 0
    for p in manifest_dir.rglob("*.rs"):
        if any(part in ("target", "node_modules") for part in p.parts):
            continue
        with open(p, "rb") as fh:
            n += fh.read().count(b"\n")
    return n


def cmd_seed_timings(args: argparse.Namespace) -> int:
    path = pathlib.Path(args.timings)
    timings = load_timings(path)
    meta = json.loads(
        subprocess.check_output(["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=REPO_ROOT, text=True)
    )
    added = []
    for pkg in meta["packages"]:
        if pkg["name"] in timings["units"]:
            continue
        loc = package_loc(pathlib.Path(pkg["manifest_path"]).parent)
        timings["units"][pkg["name"]] = {
            "compile": round(loc / 1000.0 * float(timings["compile_secs_per_kloc"]), 1),
            "fast": 0.0,
            "durability": 0.0,
        }
        added.append(pkg["name"])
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

    p_ut = sub.add_parser("update-timings", help="Merge measured run-job reports into the manifest")
    p_ut.add_argument("--reports", required=True, help="glob of run-job report JSON files")
    p_ut.add_argument("--timings", default=str(TIMINGS_PATH))
    p_ut.set_defaults(func=cmd_update_timings)

    p_st = sub.add_parser("seed-timings", help="Seed manifest entries for new workspace packages")
    p_st.add_argument("--timings", default=str(TIMINGS_PATH))
    p_st.set_defaults(func=cmd_seed_timings)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
