#!/usr/bin/env python3
"""Deterministic unit & invariant tests for scripts/ci/workspace_hack.py."""
from __future__ import annotations

import os
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import workspace_hack as wh  # noqa: E402


class WorkspaceHackUnitTest(unittest.TestCase):
    def test_parse_tree_separates_target_and_host_features(self) -> None:
        sample = "\n".join([
            "dashboard v0.1.0 (/ws/crates/dashboard) [default]",
            "├── libc v0.2.191 [default,extra_traits,std]",
            "├── serde_derive v1.0.229 (proc-macro) [default]",
            "│   └── proc-macro2 v1.0.107 [default,proc-macro,span-locations]",
            "[build-dependencies]",
            "└── cc v1.11.2 [parallel]",
            "    └── libc v0.2.191 [default,std]",
        ])
        target, host = wh.parse_tree_features(sample, {"dashboard"})
        self.assertEqual(
            target[("libc", "0.2.191")],
            frozenset({"default", "extra_traits", "std"}),
        )
        self.assertEqual(
            host[("libc", "0.2.191")],
            frozenset({"default", "std"}),
        )
        self.assertEqual(
            host[("proc-macro2", "1.0.107")],
            frozenset({"default", "proc-macro", "span-locations"}),
        )
        self.assertEqual(host[("cc", "1.11.2")], frozenset({"parallel"}))
        self.assertNotIn(("cc", "1.11.2"), target)
        self.assertNotIn(("dashboard", "0.1.0"), target)

    def test_format_dep_lines_handles_defaults_and_multi_version_aliases(self) -> None:
        lines = wh.format_dep_lines({
            ("cc", "1.11.2"): frozenset({"parallel"}),
            ("getrandom", "0.2.17"): frozenset({"std"}),
            ("getrandom", "0.4.3"): frozenset({"std", "sys_rng"}),
            ("libc", "0.2.191"): frozenset({"default", "extra_traits", "std"}),
            ("syn", "2.0.119"): frozenset({"default", "visit-mut"}),
            ("syn", "3.0.10"): frozenset({"default", "fold", "visit-mut"}),
            ("zstd-sys", "2.1.3+zstd.1.5.7"): frozenset({"legacy", "std"}),
        })
        self.assertEqual(
            lines,
            [
                'cc = { version = "1.11.2", default-features = false, features = ["parallel"] }',
                'getrandom-0-2 = { package = "getrandom", version = "0.2.17", default-features = false, features = ["std"] }',
                'getrandom-0-4 = { package = "getrandom", version = "0.4.3", default-features = false, features = ["std", "sys_rng"] }',
                'libc = { version = "0.2.191", features = ["extra_traits", "std"] }',
                'syn-2 = { package = "syn", version = "2.0.119", features = ["visit-mut"] }',
                'syn-3 = { package = "syn", version = "3.0.10", features = ["fold", "visit-mut"] }',
                'zstd-sys = { version = "2.1.3", default-features = false, features = ["legacy", "std"] }',
            ],
        )

    def test_render_manifest_includes_linux_section_and_excludes_empty_sections(self) -> None:
        manifest = wh.render_manifest(
            common_deps={("rustix", "1.1.6"): frozenset({"default", "fs"})},
            linux_deps={("rustix", "1.1.6"): frozenset({"mount"})},
            common_build={("cc", "1.11.2"): frozenset({"parallel"})},
            linux_build={},
        )
        self.assertIn("[dependencies]\n", manifest)
        self.assertIn('[target.\'cfg(target_os = "linux")\'.dependencies]\n', manifest)
        self.assertIn("[build-dependencies]\n", manifest)
        self.assertNotIn('[target.\'cfg(target_os = "linux")\'.build-dependencies]', manifest)

    def test_workspace_hack_manifest_drift(self) -> None:
        with mock.patch.dict(os.environ, {"CARGO_TERM_COLOR": "always"}):
            self.assertEqual(wh.main(["--check"]), 0)

    def test_workspace_hack_preserves_full_graph_and_unifies_narrowed_scopes(self) -> None:
        real_members, has_hack = wh.load_real_workspace_members()
        self.assertTrue(has_hack)
        all_ws = set(real_members) | {wh.WORKSPACE_HACK_PACKAGE}
        baseline = wh.query_tree(
            ["--workspace", "--exclude", wh.WORKSPACE_HACK_PACKAGE],
            wh.LINUX_TARGET,
            all_ws,
        )
        augmented = wh.query_tree(["--workspace"], wh.LINUX_TARGET, all_ws)
        for kind, original, final in zip(("target", "host"), baseline, augmented):
            with self.subTest(scope="full", kind=kind):
                # Exact equality includes keys, features, and even banned direct crates:
                # adding the synthetic member must not change the original main graph.
                self.assertEqual(original, final)

        self.assertIn("dashboard", real_members)
        for package in real_members:
            narrowed = wh.query_tree(
                ["-p", package, "-p", wh.WORKSPACE_HACK_PACKAGE],
                wh.LINUX_TARGET,
                all_ws,
            )
            for kind, original, selected in zip(("target", "host"), baseline, narrowed):
                with self.subTest(scope=package, kind=kind):
                    # Narrowed graphs can omit crates, but cannot introduce new ones or
                    # change shared features. Directly banned crates cannot be forced
                    # into the synthetic member and remain covered by full equality.
                    actual = {
                        k: features for k, features in selected.items()
                        if k[0] not in wh.BANNED_DIRECT_CRATES
                    }
                    expected = {k: original[k] for k in actual if k in original}
                    self.assertEqual(expected, actual)


if __name__ == "__main__":
    unittest.main()
