#!/usr/bin/env bash
# Single-source-of-truth Helm chart packager for Gamja releases and local verification.
# Stages deploy/helm so the vendored charts/csi subchart receives the same appVersion
# as the parent chart before `helm package` runs (preventing stale gamja-csi image tags).
# Compatible with both macOS system bash (3.2+) and Linux bash (5+).
set -euo pipefail

if [[ $# -ne 2 || -z "$1" || -z "$2" ]]; then
  echo "usage: $0 <semver> <out_dir>" >&2
  exit 2
fi

SEMVER="$1"
OUT_DIR="$2"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

stage_dir="$(mktemp -d "${TMPDIR:-/tmp}/gamja-helm-stage.XXXXXX")"
trap 'rm -rf "${stage_dir}"' EXIT

# Dereference symlinks (e.g. files/seccomp/gamja-io_uring.json) so the staged copy
# resolves identically to `helm package` from the repository root.
cp -RL "${REPO_ROOT}/deploy/helm" "${stage_dir}/helm"

# Sync vendored subchart appVersion to the release SEMVER from one place.
python3 - "${stage_dir}/helm/charts/csi/Chart.yaml" "${SEMVER}" <<'PY'
import pathlib
import re
import sys

chart_path = pathlib.Path(sys.argv[1])
semver = sys.argv[2]
text = chart_path.read_text(encoding="utf-8")
updated, count = re.subn(
    r'(?m)^appVersion:\s*.*$',
    f'appVersion: "{semver}"',
    text,
)
if count != 1:
    raise SystemExit(f"{chart_path}: expected 1 appVersion field, updated {count}")
chart_path.write_text(updated, encoding="utf-8")
PY

mkdir -p "${OUT_DIR}"

helm lint --strict "${REPO_ROOT}/deploy/controller"
helm lint --strict "${stage_dir}/helm"
helm lint --strict "${stage_dir}/helm/charts/csi"

helm package "${REPO_ROOT}/deploy/controller" --version "${SEMVER}" --app-version "${SEMVER}" -d "${OUT_DIR}"
helm package "${stage_dir}/helm" --version "${SEMVER}" --app-version "${SEMVER}" -d "${OUT_DIR}"
