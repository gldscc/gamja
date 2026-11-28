#!/usr/bin/env bash
set -euo pipefail

MODE="${1:-ci}"
case "${MODE}" in
  ci|nightly) ;;
  *)
    echo "Usage: $0 [ci|nightly]" >&2
    exit 2
    ;;
esac

# GitHub Actions macOS self-hosted runners execute with --noprofile --norc;
# ensure Homebrew and /usr/local tools (docker, colima) are on PATH.
export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH}"

if ! command -v docker >/dev/null 2>&1; then
  echo "error: docker CLI not found in PATH=${PATH}" >&2
  exit 1
fi

# Resolve Colima or default Docker daemon socket if DOCKER_HOST is not already set.
if ! docker info >/dev/null 2>&1; then
  if [[ -z "${DOCKER_HOST:-}" ]]; then
    for sock in \
      "${HOME}/.colima/default/docker.sock" \
      "${HOME}/.colima/gamja/docker.sock" \
      "${HOME}/.docker/run/docker.sock" \
      "/var/run/docker.sock"; do
      if [[ -S "${sock}" ]]; then
        export DOCKER_HOST="unix://${sock}"
        if docker info >/dev/null 2>&1; then
          break
        fi
      fi
    done
  fi
fi

DOCKER_PLATFORM="$(docker info --format '{{.OSType}}/{{.Architecture}}' 2>&1 || true)"
case "${DOCKER_PLATFORM}" in
  linux/aarch64|linux/arm64) ;;
  *)
    echo "error: expected live Linux ARM64 Docker daemon (linux/aarch64 or linux/arm64), got: ${DOCKER_PLATFORM}" >&2
    echo "DOCKER_HOST=${DOCKER_HOST:-<unset>}" >&2
    docker context ls >&2 || true
    docker info >&2 || true
    exit 1
    ;;
esac
echo "[ci] Docker daemon verified: ${DOCKER_PLATFORM} (DOCKER_HOST=${DOCKER_HOST:-default})"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
IMAGE_TAG="${GAMJA_CI_IMAGE:-gamja-ci:local}"

echo "[ci] Building/verifying CI image ${IMAGE_TAG} (linux/arm64)..."
docker build \
  --platform linux/arm64 \
  -t "${IMAGE_TAG}" \
  -f "${SCRIPT_DIR}/Dockerfile" \
  "${SCRIPT_DIR}"

if [[ "${GITHUB_REF:-}" == "refs/heads/main" ]]; then
  CARGO_CACHE_VOLUME="gamja-ci-cargo-v1-main"
else
  CARGO_CACHE_VOLUME="gamja-ci-cargo-v1-review"
fi
docker volume create "${CARGO_CACHE_VOLUME}" >/dev/null

RUN_SUFFIX="${GITHUB_RUN_ID:-local}-${GITHUB_RUN_ATTEMPT:-0}-$$"
CONTAINER_NAME="gamja-ci-${MODE}-${RUN_SUFFIX}"
# Mount a per-run Docker volume at /tmp so every test runs on native Linux ext4
# (avoiding overlayfs/tmpfs/virtiofs quirks for O_DIRECT + statx(DIOALIGN) + io_uring).
TMP_VOLUME="gamja-ci-tmp-${RUN_SUFFIX}"
docker volume create "${TMP_VOLUME}" >/dev/null

CLEANED_UP=0
cleanup() {
  local exit_code=$?
  if [[ "${CLEANED_UP}" -eq 1 ]]; then
    return
  fi
  CLEANED_UP=1
  docker rm -f "${CONTAINER_NAME}" >/dev/null 2>&1 || true
  docker volume rm -f "${TMP_VOLUME}" >/dev/null 2>&1 || true
  exit "${exit_code}"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "[ci] Running mode=${MODE} in container ${CONTAINER_NAME} (cache=${CARGO_CACHE_VOLUME})"

docker run \
  --rm \
  --init \
  --name "${CONTAINER_NAME}" \
  --platform linux/arm64 \
  --security-opt seccomp=unconfined \
  -v "${REPO_ROOT}:/workspace" \
  -v "${CARGO_CACHE_VOLUME}:/cargo-cache" \
  -v "${TMP_VOLUME}:/tmp" \
  -w /workspace \
  -e CARGO_HOME=/cargo-cache/registry-home \
  -e CARGO_TARGET_DIR=/cargo-cache/target \
  -e CARGO_TERM_COLOR=always \
  -e RUSTFLAGS="-C link-arg=-fuse-ld=lld" \
  -e CI_MODE="${MODE}" \
  "${IMAGE_TAG}" \
  bash -euo pipefail -c '
    chmod 1777 /tmp
    mkdir -p /cargo-cache/registry-home /cargo-cache/target
    git config --global --add safe.directory /workspace

    # Reclaim stale Cargo build artifacts when the CI runner disk drops below 8 GiB free
    # (preserving /cargo-cache/registry-home so crate downloads stay cached).
    avail_kb="$(df -Pk /cargo-cache | tail -n 1 | tr -s " " | cut -d " " -f 4)"
    if [[ "${avail_kb}" =~ ^[0-9]+$ && "${avail_kb}" -lt 8388608 ]]; then
      echo "[ci] Low disk space on /cargo-cache (${avail_kb} KiB free); pruning /cargo-cache/target..."
      rm -rf /cargo-cache/target/*
    fi

    step() {
      echo ""
      echo "================================================================"
      echo "[ci] $(date -u +%H:%M:%SZ) $*"
      echo "================================================================"
    }

    step "Environment diagnostics"
    uname -a
    df -hT /tmp /cargo-cache
    rustc --version
    cargo nextest --version

    if [[ "${CI_MODE}" == "ci" ]]; then
      step "1/6 check:fmt — Format check (cargo fmt --all --check)"
      cargo fmt --all --check

      step "2/6 console-web — Dashboard web install, typecheck, Vitest & Vite dist build"
      NPM_CONFIG_CACHE=/cargo-cache/.npm npm --prefix crates/dashboard/web ci --prefer-offline --no-audit --no-fund
      npm --prefix crates/dashboard/web run typecheck
      npm --prefix crates/dashboard/web run test
      npm --prefix crates/dashboard/web run build

      step "3/6 check:lint — 11-binary MSA Cargo DAG isolation (dag.sh) + workspace clippy (-D warnings)"
      bash .config/checks/dag.sh
      cargo clippy --locked --workspace --all-targets -- -D warnings

      step "4/6 build + test:fast — 11 MSA binaries + full workspace & MSA E2E tests (GAMJA_TEST_FAST_SYNC=1, ext4 /tmp)"
      bash .config/checks/run.sh build bins
      rm -rf /tmp/gamja-fast && mkdir -p /tmp/gamja-fast
      GAMJA_TEST_FAST_SYNC=1 TMPDIR=/tmp/gamja-fast cargo nextest run --locked --workspace --profile fast
      rm -rf /tmp/gamja-fast

      step "5/6 test:durability — Crash, SIGKILL, 2-Tier replication & MSA E2E real-sync tests (GAMJA_TEST_FAST_SYNC=0, ext4 /tmp)"
      rm -rf /tmp/gamja-durability && mkdir -p /tmp/gamja-durability
      GAMJA_TEST_FAST_SYNC=0 TMPDIR=/tmp/gamja-durability cargo nextest run --locked --workspace --profile durability
      rm -rf /tmp/gamja-durability

      step "6/6 check:deploy — MSA deploy render checks (Helm + Compose 2-Zone) + CLI/profile smoke"
      bash .config/checks/run.sh --help >/dev/null
      python3 .config/checks/affected.py list --json >/dev/null
      cargo nextest list --locked -p gamja --profile e2e >/dev/null
      GAMJA_BIN_DIR=/cargo-cache/target/debug \
        GAMJA_COMPOSE_BIN=/usr/local/bin/docker-compose \
        python3 .config/checks/deploy.py
    elif [[ "${CI_MODE}" == "nightly" ]]; then
      step "1/2 test:heavy — Heavy soak & throughput stress tests (GAMJA_TEST_FAST_SYNC=0, real OS sync, ext4 /tmp)"
      NPM_CONFIG_CACHE=/cargo-cache/.npm npm --prefix crates/dashboard/web ci --prefer-offline --no-audit --no-fund
      npm --prefix crates/dashboard/web run build
      bash .config/checks/run.sh build bins
      rm -rf /tmp/gamja-heavy && mkdir -p /tmp/gamja-heavy
      GAMJA_TEST_FAST_SYNC=0 TMPDIR=/tmp/gamja-heavy cargo nextest run --locked --workspace --profile heavy --run-ignored only
      rm -rf /tmp/gamja-heavy

      step "2/2 test:durability — Real-disk durability soak (GAMJA_TEST_FAST_SYNC=0, real OS sync, ext4 /tmp)"
      rm -rf /tmp/gamja-heavy-durability && mkdir -p /tmp/gamja-heavy-durability
      GAMJA_TEST_FAST_SYNC=0 TMPDIR=/tmp/gamja-heavy-durability cargo nextest run --locked --workspace --profile durability
      rm -rf /tmp/gamja-heavy-durability
    else
      echo "error: unknown CI_MODE=${CI_MODE}" >&2
      exit 2
    fi

    step "All checks completed cleanly (mode=${CI_MODE})"
  '
