#!/usr/bin/env python3
"""Unit tests for the shared CI scope in scripts/ci/affected.py."""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import affected  # noqa: E402

ROOT = "/ws"
# core <- mid <- leaf (including a dev edge); MSA packages have independent spawn edges.
GRAPH = {
    "core": ("crates/core", []),
    "mid": ("crates/mid", ["core", "serde"]),
    "leaf": ("apps/leaf", ["mid"]),
    "gamja-console": ("apps/console", []),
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
        self.assertEqual(scope["packages"], ["gamja", "gamja-agent"])
        self.assertEqual(scope["fixed_units"], ["deploy", "metrics"])
        self.assertEqual(scope["build_packages"], ["bench", "gamja", "gamja-agent", "gamja-console"])
        self.assertIn("metrics=true", affected.format_ci_scope(scope))
        # A bench change runs the metrics unit, but does not invent a Rust/E2E edge.
        metrics = self.scope("apps/bench/src/main.rs")
        self.assertEqual(metrics["packages"], ["bench"])
        self.assertEqual(metrics["fixed_units"], ["metrics"])

    def test_msa_spawn_edges_follow_transitive_cargo_reverse_closure(self) -> None:
        metadata = _metadata()
        next(p for p in metadata["packages"] if p["name"] == "gamja-agent")["dependencies"] = [{"name": "mid"}]
        scope = affected.ci_scope(["crates/core/src/lib.rs"], metadata)
        self.assertEqual(scope["packages"], ["core", "gamja", "gamja-agent", "leaf", "mid"])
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
        for line in ("clippy_scope=", "active=false", "build=false", "web=false", "metrics=false",
                     "console=false", "smoke=false"):
            self.assertIn(line, outputs)

    def test_console_audit_script_change_runs_the_audit(self) -> None:
        scope = self.scope(affected.CONSOLE_AUDIT_SCRIPT)
        self.assertEqual(scope["packages"], [])
        self.assertTrue(scope["console"])
        self.assertIn("active=true", affected.format_ci_scope(scope))
        mapped = self.scope("docs/openapi/gamja-console.yaml")
        self.assertIn("gamja-console", mapped["packages"])



if __name__ == "__main__":
    unittest.main()
