#!/usr/bin/env python3
"""Unit tests for the CI lint scope in scripts/ci/affected.py (#976)."""
from __future__ import annotations

import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import affected  # noqa: E402

ROOT = "/ws"
# core <- mid <- {leaf, gamja-console}; tool depends on nothing else in the workspace.
GRAPH = {
    "core": ("crates/core", []),
    "mid": ("crates/mid", ["core", "serde"]),
    "leaf": ("apps/leaf", ["mid"]),
    "gamja-console": ("apps/console", ["mid"]),
    "tool": ("crates/tool", []),
}


def _metadata() -> dict:
    packages = [
        {
            "id": f"{name} 0.1.0",
            "name": name,
            "manifest_path": f"{ROOT}/{path}/Cargo.toml",
            "dependencies": [{"name": dep} for dep in deps],
        }
        for name, (path, deps) in GRAPH.items()
    ]
    return {"workspace_root": ROOT, "workspace_members": [p["id"] for p in packages], "packages": packages}


class CiScopeTest(unittest.TestCase):
    def scope(self, *files: str) -> dict:
        return affected.ci_scope(sorted(files), _metadata())

    def test_leaf_crate_selects_only_itself(self) -> None:
        scope = self.scope("apps/leaf/src/main.rs")
        self.assertEqual(scope, {"full": False, "clippy": ["leaf"], "console": False})
        self.assertEqual(affected.format_ci_scope(scope), ["clippy_scope=-p leaf", "console=false"])

    def test_core_crate_selects_its_reverse_dependency_closure(self) -> None:
        scope = self.scope("crates/core/src/lib.rs")
        self.assertEqual(scope["clippy"], ["core", "gamja-console", "leaf", "mid"])
        self.assertTrue(scope["console"])
        self.assertFalse(scope["full"])

    def test_workspace_wide_inputs_select_the_full_workspace(self) -> None:
        for path in ("Cargo.lock", "Cargo.toml", "clippy.toml", "rust-toolchain.toml", ".cargo/config.toml",
                     ".github/workflows/ci.yml", "scripts/ci/affected.py"):
            scope = self.scope("apps/leaf/src/main.rs", path)
            self.assertEqual(scope, {"full": True, "clippy": None, "console": True}, path)
            self.assertEqual(affected.format_ci_scope(scope), ["clippy_scope=--workspace", "console=true"])
        # A crate manifest is not workspace-wide: it selects that crate's closure only.
        self.assertEqual(self.scope("crates/tool/Cargo.toml")["clippy"], ["tool"])

    def test_non_rust_change_skips_clippy_and_console(self) -> None:
        scope = self.scope("docs/README.md", "deploy/helm/values.yaml")
        self.assertEqual(scope, {"full": False, "clippy": [], "console": False})
        self.assertEqual(affected.format_ci_scope(scope), ["clippy_scope=", "console=false"])

    def test_console_audit_script_change_runs_the_audit(self) -> None:
        scope = self.scope(affected.CONSOLE_AUDIT_SCRIPT)
        self.assertEqual(scope, {"full": False, "clippy": [], "console": True})


if __name__ == "__main__":
    unittest.main()
