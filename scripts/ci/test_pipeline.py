#!/usr/bin/env python3
"""Unit tests for scripts/ci/pipeline.py."""
from __future__ import annotations

import json
import pathlib
import subprocess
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
SMOKE_EDGE = (pipeline.REPO_ROOT / "scripts/ci/smoke_edge.sh").read_text(encoding="utf-8")
CARGO_TOML = (pipeline.REPO_ROOT / "Cargo.toml").read_text(encoding="utf-8")


def _timings(units: dict[str, tuple[float, float]], **over: float) -> dict:
    t = {
        "job_setup_secs": 10.0,
        "archive_extract_secs": 5.0,
        "runner_cpus": 4,
        "fixed_units": {pipeline.DEPLOY_UNIT: 10.0, pipeline.METRICS_UNIT: 8.0},
        "units": {k: {"fast": f, "durability": d} for k, (f, d) in units.items()},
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
    def test_real_manifest_packs_five_jobs_within_spread_and_partitions_workspace(self) -> None:
        timings = pipeline.load_timings()
        plan = pipeline.plan_test_jobs(timings)
        errors = pipeline.verify_partitions(plan, pipeline.workspace_packages(), timings)
        self.assertEqual(errors, [])
        self.assertEqual(len(plan["assignments"]), pipeline.TEST_JOBS)
        self.assertLessEqual(plan["spread"], pipeline.MAX_SPREAD)

    def test_job_load_has_no_compile_term(self) -> None:
        # Test jobs run from the shared archive: setup + extraction + measured execution only.
        timings = _timings({"gamja": (4.0, 0.0), "p0": (80.0, 0.0)})
        self.assertEqual(pipeline.job_load([pipeline.DEPLOY_UNIT], timings), 10 + 5 + 10)
        self.assertEqual(pipeline.job_load(["gamja", "p0"], timings), 10 + 5 + 1 + 20)
        self.assertEqual(pipeline.job_load([], timings), 15)

    def test_unit_cost_divides_test_time_by_runner_cpus_bounded_by_longest_test(self) -> None:
        timings = _timings({"a": (8.0, 4.0)})
        self.assertEqual(pipeline.unit_cost("a", timings), 2.0 + 1.0)
        timings["units"]["a"]["durability_max"] = 3.5
        self.assertEqual(pipeline.unit_cost("a", timings), 2.0 + 3.5)

    def test_units_over_threshold_split_into_partition_shards_on_distinct_jobs(self) -> None:
        units = {"big": (4 * 240.0, 0.0)} | {f"p{i}": (4 * 30.0, 0.0) for i in range(12)}
        timings = _timings(units)
        self.assertEqual(pipeline.split_count("big", timings), 3)
        self.assertEqual(pipeline.unit_partition("big:2/3"), "count:2/3")
        self.assertEqual(pipeline.unit_package("big:2/3"), "big")
        self.assertEqual(pipeline.unit_cost("big:1/3", timings), 80.0)
        plan = pipeline.plan_test_jobs(timings)
        shard_jobs = [i for i, a in enumerate(plan["assignments"]) for u in a if u.startswith("big:")]
        self.assertEqual(len(shard_jobs), 3)
        self.assertEqual(len(set(shard_jobs)), 3)
        packages = set(units)
        plan["spread"] = 0.0
        self.assertEqual(pipeline.verify_partitions(plan, packages, timings), [])

    def test_split_stops_when_one_test_dominates(self) -> None:
        timings = _timings({"slow": (400.0, 0.0)})
        timings["units"]["slow"]["fast_max"] = 100.0
        self.assertEqual(pipeline.split_count("slow", timings), 1)

    def test_verify_partitions_rejects_incomplete_shards(self) -> None:
        timings = _timings({"a": (1.0, 0.0)})
        plan = {
            "assignments": [["a:1/2", pipeline.DEPLOY_UNIT], [pipeline.METRICS_UNIT], [], [], []],
            "loads_secs": [1, 1, 1, 1, 1],
            "spread": 0.0,
        }
        joined = "\n".join(pipeline.verify_partitions(plan, {"a"}, timings))
        self.assertIn("not covered exactly once", joined)
        plan["assignments"][0] = ["a:1/2", "a:2/2", pipeline.DEPLOY_UNIT]
        joined = "\n".join(pipeline.verify_partitions(plan, {"a"}, timings))
        self.assertIn("more than one `shards:a`", joined)

    def test_plan_is_deterministic_and_balances_heavy_units(self) -> None:
        units = {f"p{i}": (float(40 + 4 * i), 0.0) for i in range(30)}
        timings = _timings(units)
        a = pipeline.plan_test_jobs(timings)
        b = pipeline.plan_test_jobs(timings)
        self.assertEqual(a, b)
        self.assertLessEqual(a["spread"], 0.15)

    def test_lpt_balances_skewed_heavy_tail_and_real_work_only_spread(self) -> None:
        # Skewed heavy-tail workload (one ~85s dominant unit + medium + tiny units, with a large
        # constant setup term that must not mask unit imbalance): LPT places heavy units first and
        # keeps work-only spread <= MAX_SPREAD across all 5 shards.
        skewed_units = {
            "heavy": (4 * 85.0, 0.0),
            "med_a": (4 * 52.0, 0.0),
            "med_b": (4 * 46.0, 0.0),
            "med_c": (4 * 39.0, 0.0),
            "med_d": (4 * 34.0, 0.0),
            "med_e": (4 * 28.0, 0.0),
            "med_f": (4 * 24.0, 0.0),
        } | {f"tiny_{i:02d}": (4 * (2.0 + 0.5 * i), 0.0) for i in range(20)}
        timings = _timings(skewed_units, job_setup_secs=400.0, archive_extract_secs=55.0)
        plan = pipeline.plan_test_jobs(timings)
        work_loads = [sum(pipeline.unit_cost(u, timings) for u in a) for a in plan["assignments"]]
        self.assertLessEqual(plan["spread"], pipeline.MAX_SPREAD)
        self.assertLessEqual(pipeline._spread(work_loads), pipeline.MAX_SPREAD)
        # The dominant heavy unit must not share a shard with any medium unit.
        heavy_shard = next(a for a in plan["assignments"] if "heavy" in a)
        self.assertTrue(all(not u.startswith("med_") for u in heavy_shard), heavy_shard)

        # Real manifest must also stay balanced on work-only unit sums (independent of setup).
        real_timings = pipeline.load_timings()
        real_plan = pipeline.plan_test_jobs(real_timings)
        real_work = [sum(pipeline.unit_cost(u, real_timings) for u in a) for a in real_plan["assignments"]]
        self.assertLessEqual(pipeline._spread(real_work), pipeline.MAX_SPREAD)

    def test_verify_partitions_rejects_missing_duplicate_and_wide_spread(self) -> None:
        timings = _timings({"a": (1.0, 0.0), "b": (1.0, 0.0)})
        plan = {
            "assignments": [["a", pipeline.DEPLOY_UNIT], ["a"], [], [], []],  # no metrics unit
            "loads_secs": [100.0, 10.0, 1, 1, 1],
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

    def test_profile_expr_scopes_archive_runs_to_exact_packages(self) -> None:
        self.assertEqual(pipeline.package_filter_expr(["pool", "kv"]), "package(=kv) | package(=pool)")
        self.assertEqual(
            pipeline.profile_expr("fast", ["pool"]),
            f"(default() - ({pipeline.METRICS_TEST_FILTER})) & (package(=pool))",
        )
        self.assertEqual(pipeline.profile_expr("durability", ["pool"]), "default() & (package(=pool))")
        with self.assertRaises(ValueError):
            pipeline.package_filter_expr([])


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
        wider = CI_YML.replace("job: [1, 2, 3, 4, 5]", "job: [1, 2, 3, 4, 5, 6]")
        self.assertTrue(any("cap is 12" in e for e in pipeline.validate_workflow_ssot(wider)))

    def test_test_jobs_never_compile_rust(self) -> None:
        marker = "      - name: Run test (${{ matrix.job }}) units"
        self.assertIn(marker, CI_YML)
        for token in pipeline.COMPILE_TOKENS:
            bad = CI_YML.replace(marker, f"      - run: {token} --workspace\n{marker}")
            self.assertTrue(
                any("must not compile Rust" in e for e in pipeline.validate_workflow_ssot(bad)), token
            )
        unshared = CI_YML.replace("    needs: [build]\n", "")
        self.assertTrue(any("exactly `[build]`" in e for e in pipeline.validate_workflow_ssot(unshared)))
        no_archive = CI_YML.replace("pipeline.py build-archive", "pipeline.py plan")
        self.assertTrue(any("build-archive" in e for e in pipeline.validate_workflow_ssot(no_archive)))

    def test_archive_hand_off_is_single_and_carries_ui_dist(self) -> None:
        moved = CI_YML.replace("          name: test-archive\n          path: ${{ github.workspace }}", "          name: other\n          path: x")
        self.assertTrue(any("download artifacts exactly once" in e for e in pipeline.validate_workflow_ssot(moved)))
        no_dist = CI_YML.replace("            crates/dashboard/ui/dist-admin\n          if-no-files-found: error", "          if-no-files-found: error")
        self.assertTrue(any("dist-admin" in e for e in pipeline.validate_workflow_ssot(no_dist)))
        recompressed = CI_YML.replace("          compression-level: 0\n", "          compression-level: 6\n", 1)
        self.assertIn("compression-level: 0", self._errors(recompressed))
        omitted = CI_YML.replace("          compression-level: 0\n", "", 1)
        self.assertIn("compression-level: 0", self._errors(omitted))

    def test_archive_profile_enforces_line_tables_only(self) -> None:
        self.assertEqual(pipeline.validate_archive_profile(CARGO_TOML), [])
        zero_dbg = CARGO_TOML.replace('debug = "line-tables-only"', "debug = 0", 1)
        self.assertIn('debug = "line-tables-only"', "\n".join(pipeline.validate_archive_profile(zero_dbg)))
        full_dbg = CARGO_TOML.replace('debug = "line-tables-only"', "debug = true", 1)
        self.assertIn('debug = "line-tables-only"', "\n".join(pipeline.validate_archive_profile(full_dbg)))
        deps_dbg = CARGO_TOML.replace("debug = false", "debug = true", 1)
        self.assertIn("debug = false", "\n".join(pipeline.validate_archive_profile(deps_dbg)))
        test_override = CARGO_TOML + '\n[profile.test]\ndebug = 2\n'
        self.assertIn("[profile.test]", "\n".join(pipeline.validate_archive_profile(test_override)))

    def test_rejects_retries_and_reusable_nesting(self) -> None:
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
        self.assertIn(f"name: {pipeline.BUILD_REPORT_ARTIFACT_YML}\n", CI_YML)

    def test_report_artifacts_outlive_reruns(self) -> None:
        short = CI_YML.replace("retention-days: 30", "retention-days: 7")
        errors = pipeline.validate_workflow_ssot(short)
        self.assertTrue(any(pipeline.REPORT_ARTIFACT_YML in e and "retention-days" in e for e in errors))
        self.assertTrue(any(pipeline.BUILD_REPORT_ARTIFACT_YML in e and "retention-days" in e for e in errors))

    def _errors(self, text: str) -> str:
        return "\n".join(pipeline.validate_workflow_ssot(text))

    def test_pr_event_cannot_save_a_compiler_cache(self) -> None:
        # (a) #976: only a `main` push writes compiler caches (sccache, incl. the smoke build's).
        guard = f"&& {pipeline.CACHE_WRITE_GUARD} && steps.sccache-cache"
        self.assertEqual(CI_YML.count(guard), 2)
        ungated = CI_YML.replace(guard, "&& steps.sccache-cache", 1)
        self.assertIn("actions/cache/save must be gated", self._errors(ungated))
        combined = CI_YML.replace(
            "        uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n"
            "        with:\n          path: ${{ env.SCCACHE_DIR }}",
            "        uses: actions/cache@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0\n"
            "        with:\n          path: ${{ env.SCCACHE_DIR }}",
            1,
        )
        self.assertNotEqual(combined, CI_YML)
        self.assertIn("not a combined actions/cache step", self._errors(combined))
        # #976 hard cut: compiler output is shared only through sccache, never a cached target dir.
        self.assertNotIn("smoke-bookworm", CI_YML)
        smoke_dirs = "            ${{ env.GAMJA_SMOKE_SCCACHE_DIR }}\n          key: sccache-"
        for mutated in (
            CI_YML.replace(smoke_dirs, "            target/smoke-bookworm\n          key: sccache-", 1),
            CI_YML.replace(smoke_dirs, smoke_dirs.replace("\n", "\n            target/console-audit\n", 1), 1),
        ):
            self.assertNotEqual(mutated, CI_YML)
            self.assertIn("a cargo `target/` dir must not be cached", self._errors(mutated))
        gha = CI_YML.replace("      RUSTC_WRAPPER: sccache\n", '      RUSTC_WRAPPER: sccache\n      SCCACHE_GHA_ENABLED: "true"\n', 1)
        self.assertIn("SCCACHE_GHA_ENABLED", self._errors(gha))
        widened = CI_YML.replace(pipeline.CACHE_WRITE_EXPR, "${{ true }}")
        self.assertIn(f"must define `{pipeline.CACHE_WRITE_ENV}", self._errors(widened))
        rederived = CI_YML.replace(
            f"steps.metrics-ready.outputs.ready == 'true' && {pipeline.CACHE_WRITE_GUARD}",
            "steps.metrics-ready.outputs.ready == 'true' && github.ref == 'refs/heads/main'",
        )
        self.assertNotEqual(rederived, CI_YML)
        self.assertIn("instead of redefining it", self._errors(rederived))

    def test_compiling_jobs_share_one_compile_fingerprint(self) -> None:
        # (b) #976: lint and build must hash identically in sccache.
        wrapper = "      RUSTC_WRAPPER: sccache\n"
        self.assertEqual(CI_YML.count(wrapper), len(pipeline.COMPILE_JOBS))
        for override in (
            '      RUSTFLAGS: "-C target-cpu=native"\n',
            '      CARGO_INCREMENTAL: "1"\n',
            "      CARGO_PROFILE_DEV_DEBUG: \"0\"\n",
        ):
            diverged = CI_YML.replace(wrapper, wrapper + override, 1)
            self.assertIn("compile fingerprint lives only in the workflow `env`", self._errors(diverged), override)
        inline = CI_YML.replace("cargo fetch --locked", "export RUSTFLAGS=-g\n          cargo fetch --locked")
        self.assertIn("must not set `RUSTFLAGS`", self._errors(inline))
        dropped = CI_YML.replace('  CARGO_INCREMENTAL: "0"\n', "", 1)
        self.assertIn("compile fingerprint `CARGO_INCREMENTAL", self._errors(dropped))
        toolchain = CI_YML.replace(
            "dtolnay/rust-toolchain@263313d2989f864a2b8613f97277288638e7d8f8 # 1.99.1\n        with:\n          components: clippy",
            "dtolnay/rust-toolchain@0000000000000000000000000000000000000000 # 1.98.0\n        with:\n          components: clippy",
        )
        self.assertIn("exactly one Rust toolchain", self._errors(toolchain))
        unwrapped = CI_YML.replace(wrapper, "", 1)
        self.assertIn("must set `RUSTC_WRAPPER: sccache`", self._errors(unwrapped))

    def test_lint_has_no_serial_compile_tail(self) -> None:
        # #976: the console audit and Compose smoke run inside the one lint fan-out.
        tail = CI_YML.replace(
            "      - name: Show sccache statistics",
            "      - name: Console audit\n        run: bash scripts/ci/console_binary_audit.sh\n\n"
            "      - name: Show sccache statistics",
            1,
        )
        self.assertIn("console_binary_audit.sh` exactly once, inside", self._errors(tail))
        serial = CI_YML.replace("            cmds+=(--cmd 'console=bash scripts/ci/console_binary_audit.sh')\n", "")
        self.assertIn("console=bash scripts/ci/console_binary_audit.sh", self._errors(serial))

    def test_lint_clippy_and_console_follow_the_affected_scope(self) -> None:
        # #976: clippy and the console audit are gated by `affected.py ci-scope`.
        self.assertEqual(self._errors(CI_YML), "")
        for needle in (pipeline.LINT_SCOPE_PR, pipeline.LINT_SCOPE_FULL, pipeline.LINT_CLIPPY_CMD):
            self.assertIn(needle, self._errors(CI_YML.replace(needle, "true", 1)), needle)
        unscoped = CI_YML.replace("cargo clippy --locked ${CLIPPY_SCOPE}", "cargo clippy --locked --workspace", 1)
        self.assertNotEqual(unscoped, CI_YML)
        self.assertIn(pipeline.LINT_CLIPPY_CMD, self._errors(unscoped))
        twice = CI_YML.replace(
            "            --cmd 'dag=bash scripts/ci/dag.sh'\n",
            "            --cmd 'dag=bash scripts/ci/dag.sh'\n            --cmd 'all=cargo clippy --workspace'\n",
            1,
        )
        self.assertIn("exactly one clippy", self._errors(twice))

    def test_smoke_container_isolates_cargo_registry_from_host(self) -> None:
        self.assertEqual(pipeline.validate_smoke_isolation(CI_YML, SMOKE_EDGE), [])
        for bad_mount in (
            '-v "${HOME}/.cargo/registry:/usr/local/cargo/registry"',
            '-v "$HOME/.cargo/registry:/cargo-home"',
            '-v ~/.cargo/registry:/cargo-home',
            '--mount type=bind,src=${HOME}/.cargo/registry,dst=/cargo-home',
        ):
            mutated = SMOKE_EDGE.replace('-v "${CARGO_HOME_DIR}:/cargo-home"', bad_mount, 1)
            self.assertNotEqual(mutated, SMOKE_EDGE)
            errs = "\n".join(pipeline.validate_smoke_isolation(CI_YML, mutated))
            self.assertIn("must not mount host $HOME/.cargo", errs, bad_mount)
        legacy_target = SMOKE_EDGE.replace('-v "${CARGO_HOME_DIR}:/cargo-home"', '-v "${CARGO_HOME_DIR}:/usr/local/cargo/registry"', 1)
        self.assertIn("/usr/local/cargo/registry", "\n".join(pipeline.validate_smoke_isolation(CI_YML, legacy_target)))
        as_root = SMOKE_EDGE.replace('--user "$(id -u):$(id -g)" ', "", 1)
        self.assertNotEqual(as_root, SMOKE_EDGE)
        self.assertIn("must pass `--user`", "\n".join(pipeline.validate_smoke_isolation(CI_YML, as_root)))
        no_env = SMOKE_EDGE.replace("-e CARGO_HOME=/cargo-home ", "", 1)
        self.assertIn("isolated CARGO_HOME at /cargo-home", "\n".join(pipeline.validate_smoke_isolation(CI_YML, no_env)))
        missing_ci_env = CI_YML.replace("          GAMJA_SMOKE_CARGO_HOME: ${{ runner.temp }}/smoke-cargo-home\n", "", 1)
        self.assertIn("must set `GAMJA_SMOKE_CARGO_HOME`", "\n".join(pipeline.validate_smoke_isolation(missing_ci_env, SMOKE_EDGE)))
        host_ci_env = CI_YML.replace("${{ runner.temp }}/smoke-cargo-home", "$HOME/.cargo/registry", 1)
        self.assertIn("must not point inside `$HOME/.cargo`", "\n".join(pipeline.validate_smoke_isolation(host_ci_env, SMOKE_EDGE)))
        chown_reg = CI_YML.replace(
            "      - name: Show sccache statistics",
            '      - name: Fix perms\n        run: sudo chown -R "$(id -u):$(id -g)" "$HOME/.cargo/registry"\n\n'
            "      - name: Show sccache statistics",
            1,
        )
        self.assertNotEqual(chown_reg, CI_YML)
        self.assertIn("must not `chown` `$HOME/.cargo/registry`", "\n".join(pipeline.validate_smoke_isolation(chown_reg, SMOKE_EDGE)))

    def test_metrics_partition_rejects_dead_override_and_durability_overlap(self) -> None:
        errors = pipeline.validate_metrics_partition(
            f'filter = "{pipeline.METRICS_TEST_FILTER}"', "package(bench) & binary(ci_metrics)"
        )
        self.assertEqual(len(errors), 2)


class ReviewLabelTests(unittest.TestCase):
    VERDICT_YML = (pipeline.REPO_ROOT / pipeline.VERDICT_WORKFLOW).read_text(encoding="utf-8")

    def _errors(self, ci: str = CI_YML, verdict: str | None = None) -> str:
        return "\n".join(pipeline.validate_review_labels(ci, self.VERDICT_YML if verdict is None else verdict))

    def _mutate(self, old: str, new: str, ci: bool = False) -> str:
        src = CI_YML if ci else self.VERDICT_YML
        self.assertEqual(src.count(old), 1, old)
        return src.replace(old, new)

    def test_real_workflows_share_one_label_set(self) -> None:
        self.assertEqual(pipeline.validate_review_labels(CI_YML, self.VERDICT_YML), [])
        self.assertEqual(pipeline.REVIEW_RESET_LABELS, ("ready-for-review", "lgtm-ready", "changes-requested"))
        self.assertEqual(pipeline.VERDICT_LABELS, ("lgtm-ready", "changes-requested"))

    def test_reset_must_drop_exactly_the_three_labels(self) -> None:
        full = '--remove-label "ready-for-review,lgtm-ready,changes-requested"'
        for bad in ('--remove-label "ready-for-review"', '--remove-label "ready-for-review,lgtm-ready"',
                    '--remove-label "ready-for-review,lgtm-ready,changes-requested,extra"'):
            self.assertIn("review-signal-reset", self._errors(ci=self._mutate(full, bad, ci=True)), bad)

    def test_verdict_label_names_are_pinned(self) -> None:
        for old, new in (("'lgtm-ready';", "'lgtm';"), ("'changes-requested';", "'changes';")):
            self.assertIn("must declare", self._errors(verdict=self._mutate(old, new)))

    def test_trigger_permissions_and_guards_are_pinned(self) -> None:
        cases = (
            ("    types: [submitted]\n", "    types: [submitted]\n  pull_request_target:\n", "trigger only"),
            ("permissions: {}\n", "permissions:\n  contents: read\n", "top-level"),
            ("      pull-requests: write\n", "      pull-requests: write\n      issues: write\n", "only `pull-requests"),
            ("github.event.review.commit_id == github.event.pull_request.head.sha", "true", "commit_id"),
            ("github.event.pull_request.head.repo.full_name == github.repository", "true", "full_name"),
            ('["sigee-min","nAhYUN22"]', '["sigee-min","someone"]', "user.login"),
            ("cancel-in-progress: false", "cancel-in-progress: true", "serialize per PR"),
            ("@3a2844b7e9c422d3c10d287c895573f7108da1b3", "@v9", "SHA-pinned"),
        )
        for old, new, needle in cases:
            self.assertIn(needle, self._errors(verdict=self._mutate(old, new)), needle)

    def test_review_text_never_reaches_a_shell_or_expression(self) -> None:
        step = "      - name: Apply verdict label\n"
        shell = self._mutate(step, '      - run: echo "${{ github.event.review.body }}"\n' + step)
        errors = self._errors(verdict=shell)
        self.assertIn("must not run shell steps", errors)
        self.assertIn("only from `context.payload`", errors)
        created = self._mutate("await github.rest.issues.addLabels", "await github.rest.issues.createLabel")
        self.assertIn("must not create labels", self._errors(verdict=created))

    def test_changes_requested_marker_matches_both_spellings_in_any_case(self) -> None:
        for body in (
            "[Reviewer: Changes Requested]",
            "[Reviewer: CHANGES_REQUESTED]",
            "[reviewer: changes_requested]",
            "Blocking issues below.\n[REVIEWER:Changes  Requested]\nDetails.",
            "[Reviewer: changes_ requested]",
        ):
            self.assertEqual(pipeline.review_verdict(body), "changes-requested", body)

    def test_changes_requested_wins_over_lgtm(self) -> None:
        for body in ("[Reviewer: LGTM]\n[Reviewer: CHANGES_REQUESTED]", "[Reviewer: Changes Requested] [Reviewer: LGTM]"):
            self.assertEqual(pipeline.review_verdict(body), "changes-requested", body)

    def test_lgtm_marker_is_exact_and_unmarked_reviews_are_no_ops(self) -> None:
        self.assertEqual(pipeline.review_verdict("Looks good.\n[Reviewer: LGTM]"), "lgtm-ready")
        for body in (
            "",
            "[Reviewer: Changes]",
            "[Reviewer: ChangesRequested]",
            "[Reviewer: Changes-Requested]",
            "Reviewer: Changes Requested",
            "[Reviewer: LGTM!]",
            "[reviewer: lgtm]",
            "[Reviewer:LGTM]",
        ):
            self.assertIsNone(pipeline.review_verdict(body), body)

    def test_verdict_markers_and_precedence_are_pinned(self) -> None:
        regex = r"/\[Reviewer:\s*Changes[\s_]+Requested\]/i;"
        cases = (
            (regex, r"/\[Reviewer:\s*Changes[\s_]+Requested\]/;"),  # case-sensitive
            (regex, "'[Reviewer: Changes Requested]';"),  # literal: misses CHANGES_REQUESTED
            ("'[Reviewer: LGTM]';", "/\\[Reviewer: LGTM\\]/i;"),  # LGTM must stay exact
            ("CHANGES_MARKER.test(body)", "body.includes(CHANGES_MARKER)"),
            ("body.includes(LGTM_MARKER)", "LGTM_MARKER.length"),
        )
        for old, new in cases:
            self.assertIn("test CHANGES_MARKER before LGTM_MARKER", self._errors(verdict=self._mutate(old, new)), new)
        lgtm_first = self._mutate("if (CHANGES_MARKER.test(body)) {", "if (body.includes(LGTM_MARKER)) {")
        self.assertIn("test CHANGES_MARKER before LGTM_MARKER", self._errors(verdict=lgtm_first))
        self.assertEqual(pipeline.CHANGES_MARKER_RE, r"\[Reviewer:\s*Changes[\s_]+Requested\]")
        self.assertEqual(pipeline.LGTM_MARKER, "[Reviewer: LGTM]")

    def test_present_verdict_label_is_removed_then_readded(self) -> None:
        remove_add = "await github.rest.issues.removeLabel({ owner, repo, issue_number, name: add });\n"
        check = "if (current.some((l) => l.name === add)) {\n"
        add = "await github.rest.issues.addLabels({ owner, repo, issue_number, labels: [add] });\n"
        for old, new in (
            (remove_add, ""),  # no re-fire: a duplicate verdict emits no `labeled` event
            (check, "if (current.some((l) => l.name === remove)) {\n"),  # wrong label checked
            ("listLabelsOnIssue", "listLabelsForRepo"),  # stale/global label set
            (remove_add, "try { " + remove_add.rstrip() + " } catch (err) {}\n"),  # 404-tolerant re-fire
            (add, add + "            " + add),  # double add
        ):
            self.assertIn("re-fires `labeled`", self._errors(verdict=self._mutate(old, new)), new)
        moved = self._mutate(remove_add, "").replace(add, add + "            " + remove_add, 1)
        self.assertIn("re-fires `labeled`", self._errors(verdict=moved))  # remove after add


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
                "phases": [{"phase": "archive extract", "secs": 7.0},
                           {"phase": "nextest fast packages", "secs": 10.0}],
            }
            (rdir / "job-report.json").write_text(json.dumps(report), encoding="utf-8")
            log = "\n".join(
                "test (1)\tRun\t2026-12-10T08:00:0%dZ %s" % (i, line)
                for i, line in enumerate(
                    ["### test (1): pool", "- Wall **5.0s**", "| nextest fast | 20.0 | 1 | 1 | 0 |",
                     "| archive extract | 9.0 | 1 | 1 | 0 |"]
                )
            )
            out = pipeline.measure_timings(
                _timings({"pool": (0.0, 0.0)}), [rdir / "job-report.json"], [log]
            )
            pool = out["units"]["pool"]
            self.assertEqual((pool["fast"], pool["fast_max"]), (16.0, 12.0))
            self.assertNotIn("compile", pool)
            self.assertEqual(out["archive_extract_secs"], 9.0)
            self.assertEqual(out["runner_cpus"], 4)


    def _run_job_with_fake_phases(self, fail_phase: str | None = None) -> tuple[int, list[tuple[str, list[str], dict]], list[tuple[str, str]], dict]:
        """Run cmd_run_job for a job holding a package, a shard, deploy and metrics with every
        phase faked; record each phase's command and env and every pair of overlapping phases."""
        lock = threading.Lock()
        active: set[str] = set()
        calls: list[tuple[str, list[str], dict]] = []
        overlaps: list[tuple[str, str]] = []

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None):  # noqa: ANN001
            with lock:
                overlaps.extend((name, other) for other in active)
                active.add(name)
                calls.append((name, list(cmd), dict(env or {})))
            time.sleep(0.01)
            with lock:
                active.discard(name)
            return 3 if name == fail_phase else 0

        units = ["pool", "big:1/2", pipeline.DEPLOY_UNIT, pipeline.METRICS_UNIT]
        plan = {"assignments": [units], "loads_secs": [1.0]}
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.object(pipeline, "load_timings", return_value={}), \
                mock.patch.object(pipeline, "plan_test_jobs", return_value=plan), \
                mock.patch.object(pipeline, "runner_cpus", return_value=4), \
                mock.patch.object(pipeline, "partition_errors", return_value=[]), \
                mock.patch.object(pipeline, "listed_test_ids", return_value=set()), \
                mock.patch.object(pipeline.JobRunner, "phase", fake_phase), \
                mock.patch.dict(pipeline.os.environ, {"GITHUB_STEP_SUMMARY": "", "RUSTC_WRAPPER": "sccache"}):
            report_out = pathlib.Path(tmp) / "report.json"
            args = argparse.Namespace(
                timings="unused", job=1, workspace=tmp, temp_dir=str(pathlib.Path(tmp) / "t"),
                config_file="unused", report_out=str(report_out),
            )
            rc = pipeline.cmd_run_job(args)
            report = json.loads(report_out.read_text(encoding="utf-8"))
        return rc, calls, overlaps, report

    def test_run_job_runs_only_from_the_archive_under_the_rustc_guard(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases()
        self.assertEqual(rc, 0)
        self.assertEqual(report["failed"], [])
        names = [c[0] for c in calls]
        self.assertEqual(names[0], "archive extract")
        for phase in ("nextest fast packages", "nextest durability big:1/2", "deploy: deploy render", "metrics: ci_metrics tests"):
            self.assertIn(phase, names)
        for name, cmd, env in calls:
            joined = " ".join(cmd)
            for token in pipeline.COMPILE_TOKENS:
                self.assertNotIn(token, joined, name)
            self.assertNotEqual(cmd[0], "cargo", name)
            self.assertTrue(env["RUSTC"].endswith("rustc-guard/rustc"), name)
            self.assertNotIn("RUSTC_WRAPPER", env, name)
            if cmd[0] == "cargo-nextest":
                self.assertIn("--binaries-metadata", cmd, name)
                self.assertNotIn("-p", cmd, name)
        self.assertEqual(names[-1], "metrics: collect")

    def test_archive_extract_failure_fails_the_job_without_running_tests(self) -> None:
        rc, calls, _, report = self._run_job_with_fake_phases(fail_phase="archive extract")
        self.assertEqual(rc, 1)
        self.assertIn("archive extract", report["failed"])
        self.assertEqual([c[0] for c in calls], ["archive extract"])

    def test_build_archive_passes_zstd_tuning_flags(self) -> None:
        calls: list[tuple[str, list[str]]] = []

        def fake_phase(_self, name, cmd, env=None, cwd=None, stdout_path=None):  # noqa: ANN001
            calls.append((name, list(cmd)))
            return 0

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            debug_dir = root / "target" / "debug"
            debug_dir.mkdir(parents=True)
            for b in pipeline.STAGED_BINARIES:
                (debug_dir / b).write_bytes(b"bin")
            report_out = root / "build-report.json"
            args = argparse.Namespace(workspace=str(root), config_file=".config/nextest.toml", report_out=str(report_out))
            with mock.patch.object(pipeline.JobRunner, "phase", fake_phase), \
                    mock.patch.dict(pipeline.os.environ, {"GITHUB_STEP_SUMMARY": ""}):
                rc = pipeline.cmd_build_archive(args)
        self.assertEqual(rc, 0)
        self.assertEqual([c[0] for c in calls], ["build bins", "build+archive tests"])
        archive_cmd = calls[1][1]
        for flag in pipeline.ARCHIVE_ZSTD_ARGS:
            self.assertIn(flag, archive_cmd)

    def test_rustc_guard_fails_any_compile_attempt(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            env = pipeline.rustc_guard_env({"RUSTC_WRAPPER": "sccache", "PATH": "/usr/bin:/bin"}, pathlib.Path(tmp))
            self.assertNotIn("RUSTC_WRAPPER", env)
            self.assertEqual(env["RUSTC"], env["CARGO_BUILD_RUSTC"])
            proc = subprocess.run([env["RUSTC"], "-vV"], capture_output=True, text=True, env=env, check=False)
            self.assertEqual(proc.returncode, 1)
            self.assertIn(pipeline.RUSTC_GUARD_MESSAGE, proc.stderr)


if __name__ == "__main__":
    unittest.main()
