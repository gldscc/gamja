---
name: github-flow
description: Manage Gamja repository branches, commits, pushes, and pull requests using GitHub Flow. Use for GitHub repository work and PR preparation, creation, or updates.
---

# Gamja GitHub Flow

Do all work on a purpose-scoped branch created from the repository's default branch and integrate via pull request. Do not create or use Git worktrees. Use a concise branch name with a prefix matching the purpose: `feat/`, `fix/`, `refactor/`, `docs/`, or `chore/`.

1. Before starting, check the current branch, remote default branch, local changes, and related PRs. Preserve existing branches and user changes, and commit only changes within the requested scope. If uncommitted changes prevent safely switching branches, do not stash, reset, or delete them without permission—report the situation instead.
2. Create a purpose-scoped branch from the latest default branch, or continue on the existing branch for that task. Never commit or push directly to the default branch.
3. Verify the scope of changes and actual test/check results, then commit, push, and open a PR in accordance with the request and repository guidelines. If the user asked to skip tests, do not run them and record them as unverified.
4. Use `.github/pull_request_template.md` and write the PR title and body in English. Describe the rationale, before/after behavior, implementation details, ownership boundaries, and relevant verification results concretely. In the checklist, mark only items you actually verified and explain any items that are N/A or unverified. In particular, before opening or merging any PR, verify and fill out concrete evidence for the Clean Architecture, Clean Code, SRP, Scale-Out Bottleneck, and **`Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)`** items against the files modified or added in the PR (enforcing all 4 Constitutional Laws in `.agents/skills/gamja-architecture/SKILL.md` and `AGENTS.md`: zero additive layering/dual-backend residue, capability sealing & SSOT reuse, schema/keyspace purity, and multi-shard `K >= 4`/failover/zero-residual storage proofs or explicit stateless N/A rationale). Never report unrun checks as passing.
5. Whenever additional commits are pushed, update the PR title and description to match the final changes. Merging, force-pushing, and deleting branches follow explicit user instructions and current permissions for that task.
