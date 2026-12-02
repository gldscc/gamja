# Gamja

## GitHub Collaboration

- Follow GitHub Flow for repository changes: create a purpose-scoped branch from the default branch and integrate via pull request. Do not use Git worktrees. Follow the [GitHub Flow rules](.agents/skills/github-flow/SKILL.md).
- Write PR titles and descriptions in English. Fill in the Why, What, How, and Verification sections of the [PR template](.github/pull_request_template.md) with actual evidence and any unverified items, keeping them accurate to the final scope of changes.

## Code and Verification

- Before making changes, verify the owning component and boundary contracts. Shared contracts live in `crates/contracts`, storage format and persistent I/O in `crates/volume`, Pool in `crates/pool`, replication in `crates/replication`, protocol adapters in their respective protocol crates, and the CSI Controller/Node in `apps/csi`. `apps/*` own MSA binary configuration and composition. User deployment files and Helm tests belong in `deploy`, while CI checks, chaos harnesses, and test profile configuration belong in `scripts/` and `.config/nextest.toml`.
- Do not directly mutate another component's internal state or duplicate its authority. Changes that cross boundaries must update both the explicit contracts and their consumers. Files and directories reflect the true owner of each capability, while higher-level modules handle composition.
- When changing contracts for write approval, `FLUSH`, writer fencing, or crash recovery, verify both the approval ordering and post-restart recovery results. Record the deployment conditions and measurements used in verification so they can be reproduced.
- Follow [.mise.toml](.mise.toml) and [scripts/ci](scripts/ci/README.md) for development tooling and task commands. Run build, test, and lint checks for every modified component. Validate deployment configurations with `mise run check deploy` for rendering and native config checks. Run local tests in small resource-bounded environments and clean up test containers, networks, volumes, and temporary credentials afterward.
