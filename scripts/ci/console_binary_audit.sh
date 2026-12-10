#!/usr/bin/env bash
# Feature-isolated `gamja-console-user` / `gamja-console-admin` build, clippy, and 0-byte binary
# cross-leak audit (#717). Single source of the forbidden-string lists for both binaries.
#
# For each binary: isolated `--no-default-features --features <surface>` clippy (-D warnings) and
# build, then a byte scan proving the compiled binary contains zero bytes of the other surface's
# route strings and UI component names. Fails closed when a binary is missing or empty.
#
# Usage: bash scripts/ci/console_binary_audit.sh
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

PKG="gamja-console"
# Dedicated target dir: CI runs this audit concurrently with the workspace-wide clippy in the
# lint fan-out (#976), and the shared `target/` build lock would serialize the two.
export CARGO_TARGET_DIR="${REPO_ROOT}/target/console-audit"
TARGET_DIR="${CARGO_TARGET_DIR}"
CI_PROFILE="$(python3 scripts/ci/pipeline.py ci-profile)"

# Admin Console route strings and UI components that must never ship in `gamja-console-user`.
USER_FORBIDDEN=(
  "/console/api/admin/"
  "/console/api/autopilot/"
  "/console/api/ops/"
  "/auth/scim/"
  "OverviewView"
  "TopologyView"
  "PilotWidget"
  "GuardedAdminDialog"
)

# User Portal route strings and UI components that must never ship in `gamja-console-admin`.
ADMIN_FORBIDDEN=(
  "/console/api/user/uploads"
  "/console/api/user/objects/"
  "BucketsView"
  "UserTablesView"
  "UserVolumesView"
)

# Route strings match as raw bytes; UI component names (leading uppercase) match as whole
# identifiers so e.g. the Rust type `TableOverviewView` is not mistaken for `OverviewView`.
leaks() {
  local path="$1"
  local needle="$2"
  if [[ "${needle}" =~ ^[A-Z] ]]; then
    LC_ALL=C grep -Eq -a -- "(^|[^A-Za-z0-9_\$])${needle}([^A-Za-z0-9_\$]|\$)" "${path}"
  else
    LC_ALL=C grep -Fq -a -- "${needle}" "${path}"
  fi
}

audit_binary() {
  local feature="$1"
  local bin="$2"
  shift 2
  local forbidden=("$@")

  echo "==> ${bin}: isolated clippy (--no-default-features --features ${feature})"
  cargo clippy --locked --profile "${CI_PROFILE}" -p "${PKG}" --no-default-features --features "${feature}" \
    --bin "${bin}" -- -D warnings

  echo "==> ${bin}: isolated build"
  cargo build --locked --profile "${CI_PROFILE}" -p "${PKG}" --no-default-features --features "${feature}" \
    --bin "${bin}"

  local path="${TARGET_DIR}/${CI_PROFILE}/${bin}"
  if [[ ! -f "${path}" ]]; then
    echo "ERROR: ${bin} binary missing at ${path}" >&2
    exit 1
  fi
  if [[ ! -s "${path}" ]]; then
    echo "ERROR: ${bin} binary at ${path} is empty" >&2
    exit 1
  fi

  local failed=0
  for needle in "${forbidden[@]}"; do
    if leaks "${path}" "${needle}"; then
      echo "ERROR: ${bin} leaks forbidden bytes: '${needle}'" >&2
      failed=1
    fi
  done
  if [[ "${failed}" -ne 0 ]]; then
    exit 1
  fi
  printf '  OK  %-20s (%s bytes, 0/%d forbidden strings)\n' \
    "${bin}" "$(wc -c <"${path}" | tr -d ' ')" "${#forbidden[@]}"
}

audit_binary user gamja-console-user "${USER_FORBIDDEN[@]}"
audit_binary admin gamja-console-admin "${ADMIN_FORBIDDEN[@]}"
echo "Console binary 0-byte cross-leak audit PASSED."
