#!/usr/bin/env python3
"""Unit tests for the shared CI scope in scripts/ci/affected.py."""
from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import affected  # noqa: E402

ROOT = "/ws"
# core <- mid <- leaf (including a dev edge); MSA packages have independent spawn edges.
GRAPH = {
    "core": ("crates/core", []),
    "mid": ("crates/mid", ["core", "serde"]),
    "leaf": ("apps/leaf", ["mid"]),
    "gamja-console": ("apps/console", ["dashboard"]),
    "gamja-agent": ("apps/agent", []),
    "gamja": ("apps/cli", []),
    "bench": ("apps/bench", []),
    "dashboard": ("crates/dashboard", []),
    "tool": ("crates/tool", []),
}


def _metadata() -> dict:
    packages = [
        {
            "id": f"{name} 0.1.0",
            "name": name,
            "manifest_path": f"{ROOT}/{path}/Cargo.toml",
            "dependencies": [{"name": dep, "kind": "dev"} for dep in deps],
        }
        for name, (path, deps) in GRAPH.items()
    ]
    return {"workspace_root": ROOT, "workspace_members": [p["id"] for p in packages], "packages": packages}


class CiScopeTest(unittest.TestCase):
    def scope(self, *files: str) -> dict:
        return affected.ci_scope(sorted(files), _metadata())

    def test_leaf_crate_selects_only_itself(self) -> None:
        scope = self.scope("apps/leaf/src/main.rs")
        self.assertEqual(scope["packages"], ["leaf"])
        self.assertEqual(scope["build_packages"], ["leaf"])
        self.assertEqual(scope["fixed_units"], [])
        self.assertFalse(scope["console"])
        self.assertIn("clippy_scope=-p leaf", affected.format_ci_scope(scope))

    def test_core_crate_selects_its_reverse_dependency_closure(self) -> None:
        scope = self.scope("crates/core/src/lib.rs")
        self.assertEqual(scope["packages"], ["core", "leaf", "mid"])
        self.assertFalse(scope["full"])

    def test_msa_binary_spawn_edges_select_consumers_and_compile_inputs(self) -> None:
        scope = self.scope("apps/agent/src/main.rs")
        self.assertEqual(scope["packages"], ["gamja-agent"])
        self.assertEqual(scope["test_packages"], ["gamja", "gamja-agent"])
        self.assertIn("clippy_scope=-p gamja-agent", affected.format_ci_scope(scope))
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertEqual(scope["build_packages"], ["gamja", "gamja-agent", "gamja-console"])
        self.assertIn("metrics=true", affected.format_ci_scope(scope))
        # A bench change runs the metrics unit, but does not invent a Rust/E2E edge.
        metrics = self.scope("apps/bench/src/main.rs")
        self.assertEqual(metrics["packages"], ["bench"])
        self.assertEqual(metrics["fixed_units"], ["metrics"])
        self.assertTrue(metrics["metrics_hotpath"])
        self.assertEqual(metrics["metrics_binaries"], [])

    def test_msa_spawn_edges_follow_transitive_cargo_reverse_closure(self) -> None:
        metadata = _metadata()
        next(p for p in metadata["packages"] if p["name"] == "gamja-agent")["dependencies"] = [{"name": "mid"}]
        scope = affected.ci_scope(["crates/core/src/lib.rs"], metadata)
        self.assertEqual(scope["packages"], ["core", "gamja-agent", "leaf", "mid"])
        self.assertEqual(scope["test_packages"], ["core", "gamja", "gamja-agent", "leaf", "mid"])
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])

    def test_workspace_wide_inputs_select_the_full_workspace(self) -> None:
        for path in (*affected.WORKSPACE_TRIGGER_FILES, "deploy/helm/values.yaml", "deploy/docker/compose.yaml"):
            scope = self.scope("apps/leaf/src/main.rs", path)
            self.assertTrue(scope["full"], path)
            self.assertEqual(scope["packages"], sorted(GRAPH), path)
            self.assertEqual(scope["fixed_units"], ["deploy", "metrics"], path)
            self.assertIn("clippy_scope=--workspace", affected.format_ci_scope(scope))
        self.assertTrue(affected.ci_scope([], _metadata(), full=True)["full"])
        self.assertEqual(self.scope("crates/tool/Cargo.toml")["packages"], ["tool"])

    def test_fixed_unit_own_inputs_select_only_their_consumers(self) -> None:
        for paths in affected.FIXED_UNIT_INPUTS.values():
            for path in paths:
                scope = self.scope(path)
                self.assertFalse(scope["full"], path)
                self.assertEqual(scope["packages"], [])
                self.assertEqual(scope["test_packages"], [])
                self.assertEqual(scope["build_packages"], [])
                self.assertEqual(scope["fixed_units"], sorted(
                    owner for owner, inputs in affected.FIXED_UNIT_INPUTS.items() if path in inputs
                ))
                self.assertEqual(scope["deploy_binaries"], [])
                self.assertEqual(scope["metrics_binaries"], [])
                self.assertFalse(scope["metrics_hotpath"])
                self.assertIn("build=true", affected.format_ci_scope(scope))

    def test_unknown_path_selects_full_scope(self) -> None:
        self.assertTrue(self.scope("mystery/new_input.json")["full"])
        # Deleted or moved crates no longer in metadata must fail safe.
        self.assertTrue(self.scope("crates/removed/src/lib.rs")["full"])

    def test_docs_only_has_empty_scope(self) -> None:
        scope = self.scope("README.md", "docs/README.md", "scripts/ci/README.md")
        self.assertFalse(scope["full"])
        self.assertEqual(scope["packages"], [])
        self.assertEqual(scope["build_packages"], [])
        self.assertEqual(scope["fixed_units"], [])
        outputs = affected.format_ci_scope(scope)
        for line in ("clippy_scope=", "active=false", "lint=false", "build=false", "web=false", "metrics=false",
                     "console=false", "smoke=false"):
            self.assertIn(line, outputs)

    def test_console_audit_script_change_runs_the_audit(self) -> None:
        scope = self.scope(affected.CONSOLE_AUDIT_SCRIPT)
        self.assertEqual(scope["packages"], [])
        self.assertTrue(scope["console"])
        self.assertTrue(scope["lint"])
        self.assertIn("active=true", affected.format_ci_scope(scope))
        self.assertIn("lint=true", affected.format_ci_scope(scope))
        mapped = self.scope("docs/openapi/gamja-console.yaml")
        self.assertIn("gamja-console", mapped["packages"])

    def test_console_web_only_diff_narrows_to_web_and_dashboard_tests(self) -> None:
        scope = self.scope("crates/dashboard/web/src/views/user/BucketsView.tsx")
        self.assertFalse(scope["full"])
        self.assertEqual(scope["packages"], ["dashboard"])
        self.assertEqual(scope["clippy_packages"], [])
        self.assertEqual(scope["build_packages"], ["dashboard"])
        self.assertEqual(scope["fixed_units"], [])
        self.assertFalse(scope["lint"])
        self.assertFalse(scope["console"])
        self.assertTrue(scope["web"])
        self.assertFalse(scope["smoke"])
        outputs = affected.format_ci_scope(scope)
        for line in (
            "clippy_scope=",
            "active=true",
            "lint=false",
            "build=true",
            "metrics=false",
            "console=false",
            "web=true",
            "smoke=false",
        ):
            self.assertIn(line, outputs)

    def test_console_web_plus_dashboard_rust_diff_keeps_full_closure(self) -> None:
        for rust_path in (
            "crates/dashboard/src/lib.rs",
            "crates/dashboard/build.rs",
            "crates/dashboard/ui/favicon.svg",
        ):
            scope = self.scope("crates/dashboard/web/src/App.tsx", rust_path)
            self.assertFalse(scope["full"], rust_path)
            self.assertEqual(scope["packages"], ["dashboard", "gamja-console"], rust_path)
            self.assertEqual(scope["test_packages"], ["dashboard", "gamja", "gamja-console"], rust_path)
            self.assertEqual(scope["clippy_packages"], ["dashboard", "gamja-console"], rust_path)
            self.assertEqual(
                scope["build_packages"],
                ["dashboard", "gamja", "gamja-agent", "gamja-console"],
                rust_path,
            )
            self.assertEqual(scope["fixed_units"], ["deploy", "metrics"], rust_path)
            self.assertTrue(scope["lint"], rust_path)
            self.assertTrue(scope["console"], rust_path)
            self.assertTrue(scope["web"], rust_path)
            outputs = affected.format_ci_scope(scope)
            self.assertIn("clippy_scope=-p dashboard -p gamja-console", outputs, rust_path)
            self.assertIn("lint=true", outputs, rust_path)
            self.assertIn("metrics=true", outputs, rust_path)

    def test_local_non_ci_web_only_diff_preserves_dashboard_selection(self) -> None:
        changed = ["crates/dashboard/web/src/views/user/BucketsView.tsx"]
        fallback, direct, affected_pkgs, _all_names = affected.compute_affected(
            changed, _metadata(), changed_only=False, ci=False,
        )
        self.assertFalse(fallback)
        self.assertEqual(direct, ["dashboard"])
        self.assertEqual(affected_pkgs, ["dashboard", "gamja-console"])

        fallback_only, direct_only, affected_only, _all_names = affected.compute_affected(
            changed, _metadata(), changed_only=True, ci=False,
        )
        self.assertFalse(fallback_only)
        self.assertEqual(direct_only, ["dashboard"])
        self.assertEqual(affected_only, ["dashboard"])


class RealWorkspaceScopeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.metadata = affected.load_workspace_metadata()

    def cargo_closure(self, package: str) -> set[str]:
        # Independent fixed-point proof using the actual Cargo dependency declarations.
        result = {package}
        while True:
            expanded = result | {
                pkg["name"] for pkg in self.metadata["packages"]
                if any(dep["name"] in result for dep in pkg["dependencies"])
            }
            if expanded == result:
                return result
            result = expanded

    def assert_exact_closure_and_build(self, path: str, package: str) -> dict:
        scope = affected.ci_scope([path], self.metadata)
        closure = self.cargo_closure(package)
        self.assertFalse(scope["full"])
        self.assertEqual(set(scope["packages"]), closure)
        self.assertEqual(set(scope["clippy_packages"]), closure)
        binaries = sorted(b for b, owner in affected.BINARY_PACKAGES.items() if owner in closure)
        self.assertEqual(scope["deploy_binaries"], binaries)
        self.assertEqual(scope["metrics_binaries"], binaries)
        self.assertEqual(scope["metrics_hotpath"], "bench" in closure)
        selected = set(scope["test_packages"])
        extra = {
            affected.BINARY_PACKAGES[binary]
            for consumer in selected for binary in affected.SPAWN_BINARIES.get(consumer, ())
        }
        self.assertEqual(set(scope["build_packages"]), selected | extra)
        self.assertIn(
            "clippy_scope=" + " ".join(f"-p {name}" for name in sorted(closure)),
            affected.format_ci_scope(scope),
        )
        return scope

    def test_leaf_sqs_gateway_neither_spawns_cli_nor_builds_bench(self) -> None:
        scope = self.assert_exact_closure_and_build("apps/gw-sqs/src/main.rs", "gamja-gw-sqs")
        for key in ("packages", "test_packages", "build_packages", "deploy_binaries", "metrics_binaries"):
            self.assertEqual(scope[key], ["gamja-gw-sqs"], key)
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertFalse(scope["metrics_hotpath"])

    def test_sqs_engine_reaches_agent_and_bench_then_spawns_cli_tests_only(self) -> None:
        scope = self.assert_exact_closure_and_build("crates/sqs/src/lib.rs", "sqs")
        self.assertTrue({"sqs", "gamja-agent", "bench"} <= set(scope["packages"]))
        self.assertNotIn("gamja", scope["packages"])
        self.assertNotIn("gamja-gw-sqs", scope["build_packages"])
        self.assertEqual(set(scope["test_packages"]), set(scope["packages"]) | {"gamja"})
        self.assertTrue(scope["metrics_hotpath"])

    def test_s3_reaches_cli_tests_and_exact_spawn_inputs(self) -> None:
        scope = self.assert_exact_closure_and_build("crates/s3/src/lib.rs", "s3")
        self.assertIn("gamja", scope["test_packages"])
        self.assertTrue(set(affected.spawn_build_packages({"gamja"})) <= set(scope["build_packages"]))
        self.assertNotIn("gamja", scope["clippy_packages"])

    def test_contracts_reaches_every_real_reverse_dependent(self) -> None:
        self.assert_exact_closure_and_build("crates/contracts/src/lib.rs", "contracts")

    def test_main_keeps_full_scope(self) -> None:
        scope = affected.ci_scope([], self.metadata, full=True)
        packages = sorted(p["name"] for p in self.metadata["packages"])
        for key in ("packages", "clippy_packages", "test_packages", "build_packages"):
            self.assertEqual(scope[key], packages, key)
        self.assertEqual(scope["deploy_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["metrics_binaries"], sorted(affected.REQUIRED_BINARIES))
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertTrue(scope["metrics_hotpath"])
        self.assertIn("clippy_scope=--workspace", affected.format_ci_scope(scope))


# These are the only dynamic forwarding helpers. Each accepts the binary name in its
# first parameter and forwards that very parameter; its callers are scanned too.
FORWARDS = {"run_bin_ok": "sibling_bin", "spawn_svc": "sibling_bin", "spawn_console": "spawn_svc"}
SPAWN_CALL = re.compile(r"\b(fn\s+)?(" + "|".join(("sibling_bin", *FORWARDS)) + r")\s*\(\s*([^,)]+)")
FUNCTION = re.compile(r"\bfn\s+(\w+)\s*\(")


def assert_spawn_declarations(package: str, sources: dict[pathlib.Path, str]) -> None:
    found: set[str] = set()
    forwarded: set[str] = set()
    declared = set(affected.SPAWN_BINARIES[package])
    for path, source in sources.items():
        for match in SPAWN_CALL.finditer(source):
            definition, callee, argument = match.groups()
            if definition:
                continue
            argument = argument.strip()
            literal = re.fullmatch(r'"([a-z0-9-]+)"', argument)
            line = source.count("\n", 0, match.start()) + 1
            location = f"{path}:{line}"
            if literal:
                binary = literal[1]
                if binary not in declared:
                    raise AssertionError(f"{location}: undeclared spawn {binary}; declare it in affected.SPAWN_BINARIES[{package!r}]")
                found.add(binary)
                continue
            enclosing = list(FUNCTION.finditer(source, 0, match.start()))
            caller = enclosing[-1] if enclosing else None
            if (caller and FORWARDS.get(caller[1]) == callee and argument == "bin"
                    and re.match(r"\s*bin\s*:\s*&str\b", source[caller.end():])
                    and caller[1] not in forwarded):
                forwarded.add(caller[1])
                continue
            raise AssertionError(f"{location}: unresolved spawn {callee}({argument}); declare its binary and use a literal or resolve its forwarding helper")
    if declared != found:
        raise AssertionError(f"{package}: stale spawn declarations: {sorted(declared - found)}")
    if forwarded != set(FORWARDS):
        raise AssertionError(f"{package}: stale forwarding helpers: {sorted(set(FORWARDS) - forwarded)}")


class SpawnDeclarationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        metadata = affected.load_workspace_metadata()
        cls.sources = {}
        for pkg in metadata["packages"]:
            if pkg["name"] in affected.SPAWN_BINARIES:
                tests = pathlib.Path(pkg["manifest_path"]).parent / "tests"
                cls.sources[pkg["name"]] = {p: p.read_text() for p in tests.rglob("*.rs")}

    def test_spawn_table_matches_test_sources_exactly(self) -> None:
        self.assertEqual(set(self.sources), set(affected.SPAWN_BINARIES))
        for package, sources in self.sources.items():
            assert_spawn_declarations(package, sources)

    def test_guard_rejects_undeclared_literal_and_unresolved_argument(self) -> None:
        for expression, reason in (
            ('sibling_bin("gamja-gw-sqs")', "undeclared spawn gamja-gw-sqs"),
            ('Command::new(sibling_bin(name))', "unresolved spawn"),
            ('spawn_svc(dynamic_name, "svc", &[], "", addr, logs)', "unresolved spawn"),
        ):
            with self.subTest(expression=expression):
                sources = self.sources["gamja"] | {pathlib.Path("mutation.rs"): f"fn added_test() {{ {expression}; }}"}
                with self.assertRaisesRegex(AssertionError, reason):
                    assert_spawn_declarations("gamja", sources)


class ConsoleDistAuditTest(unittest.TestCase):
    SCRIPT = pathlib.Path(__file__).resolve().parent / "console_binary_audit.sh"

    def _run_dist(self, dist_root: pathlib.Path) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["bash", str(self.SCRIPT), "--dist", str(dist_root)],
            text=True,
            capture_output=True,
        )

    def test_clean_dist_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user" / "assets").mkdir(parents=True)
            (root / "dist-admin" / "assets").mkdir(parents=True)
            (root / "dist-user" / "assets" / "app.js").write_text(
                'export const routes = ["/console/api/user/objects/", "BucketsView"];\n',
                encoding="utf-8",
            )
            (root / "dist-admin" / "assets" / "app.js").write_text(
                'export const routes = ["/console/api/admin/", "OverviewView", "TableOverviewView"];\n',
                encoding="utf-8",
            )
            res = self._run_dist(root)
            self.assertEqual(res.returncode, 0, res.stderr)
            self.assertIn("Console dist 0-byte cross-leak audit PASSED.", res.stdout)

    def test_admin_string_in_user_dist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            (root / "dist-user" / "index.js").write_text('const p = "/console/api/admin/overview";\n', encoding="utf-8")
            (root / "dist-admin" / "index.js").write_text('const p = "/console/api/admin/overview";\n', encoding="utf-8")
            res = self._run_dist(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("dist-user dist", res.stderr)
            self.assertIn("/console/api/admin/", res.stderr)

    def test_user_string_in_admin_dist_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            (root / "dist-user" / "index.js").write_text('const v = "BucketsView";\n', encoding="utf-8")
            (root / "dist-admin" / "index.js").write_text('const v = "BucketsView";\n', encoding="utf-8")
            res = self._run_dist(root)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn("dist-admin dist", res.stderr)
            self.assertIn("BucketsView", res.stderr)

    def test_missing_or_empty_dist_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            res_missing = self._run_dist(root)
            self.assertNotEqual(res_missing.returncode, 0)
            self.assertIn("dist directory missing", res_missing.stderr)

            (root / "dist-user").mkdir()
            (root / "dist-admin").mkdir()
            res_empty = self._run_dist(root)
            self.assertNotEqual(res_empty.returncode, 0)
            self.assertIn("is empty", res_empty.stderr)

    @unittest.skipIf(os.geteuid() == 0, "root bypasses chmod 000 permission checks")
    def test_unreadable_file_or_subdir_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            user_dir = root / "dist-user"
            admin_dir = root / "dist-admin"
            user_dir.mkdir()
            admin_dir.mkdir()
            (admin_dir / "index.js").write_text('export const ok = true;\n', encoding="utf-8")

            unreadable_file = user_dir / "secret.js"
            unreadable_file.write_text('export const ok = true;\n', encoding="utf-8")
            unreadable_file.chmod(0o000)
            try:
                res_file = self._run_dist(root)
            finally:
                unreadable_file.chmod(0o644)
            self.assertNotEqual(res_file.returncode, 0)
            self.assertIn("scan failed", res_file.stderr)

            unreadable_subdir = user_dir / "locked"
            unreadable_subdir.mkdir()
            (unreadable_subdir / "chunk.js").write_text('export const ok = true;\n', encoding="utf-8")
            unreadable_subdir.chmod(0o000)
            try:
                res_dir = self._run_dist(root)
            finally:
                unreadable_subdir.chmod(0o755)
            self.assertNotEqual(res_dir.returncode, 0)
            self.assertIn("failed to enumerate files", res_dir.stderr)



if __name__ == "__main__":
    unittest.main()
