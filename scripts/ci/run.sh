#!/usr/bin/env bash
# Unified 3-verb command dispatcher for Gamja (build | test | check).
# Compatible with both macOS system bash (3.2+) and Linux bash (5+).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "${REPO_ROOT}"

usage() {
  cat <<'EOF'
Gamja Unified Dev/Test/Check Command Grammar (3 verbs: build | test | check)

Usage:
  mise run build [bins|affected|changed|web|<component|crate>|all|docker] [args...]
  mise run test  [affected|changed|web|<component|crate>|e2e|fast|durability|heavy|all] [args...]
  mise run check [affected|changed|fmt|lint|web|deploy [docker|helm]|<component|crate>|all] [args...]

Defaults (bare verb):
  mise run build     -> bins     (all 11 MSA binaries)
  mise run test      -> affected (modified crates + transitive reverse dependents, fast-sync)
  mise run check     -> affected (cargo fmt --check + affected clippy -D warnings)

Explicit Workspace Gates (colon tasks in .mise.toml):
  mise run test:e2e          Real multi-process 11-binary MSA E2E (--profile e2e)
  mise run test:fast         Gate 1: non-durability workspace tests (GAMJA_TEST_FAST_SYNC=1)
  mise run test:durability   Gate 2: crash/SIGKILL/recovery/E2E (GAMJA_TEST_FAST_SYNC=0)
  mise run test:heavy        Gate 3: nightly soak stress tests (--run-ignored only)
  mise run check:fmt         Rust formatting check (cargo fmt --all --check)
  mise run check:lint        11-binary Cargo DAG isolation + workspace clippy (-D warnings)
  mise run check:web         Dashboard web typecheck + Vitest suite + Vite production build
  mise run check:deploy      MSA Helm & Compose render + real binary check-config
  mise run check:all         Sequential check:fmt -> check:lint -> check:deploy

MSA Short Aliases (<component> -> Cargo package; any workspace crate name also works):
  controller   -> gamja-controller   (quorum HA / CA / audit)
  agent        -> gamja-agent        (storage owner / replication / GC)
  console      -> gamja-console      (stateless UI / guarded admin)
  autopilot    -> gamja-autopilot    (optional standalone AI Ops service)
  gw-s3        -> gamja-gw-s3        (S3 protocol gateway)
  gw-nfs       -> gamja-gw-nfs       (NFSv4 protocol gateway)
  gw-registry  -> gamja-gw-registry  (OCI registry gateway)
  gw-webdav    -> gamja-gw-webdav    (WebDAV gateway)
  gw-table     -> gamja-gw-table     (DynamoDB-compatible Table & Vector gateway)
  gw-sqs       -> gamja-gw-sqs       (AWS SQS dual-wire queue gateway)
  gw-function    -> gamja-gw-function    (AWS Lambda V8 gateway)
  gw-rdb       -> gamja-gw-rdb       (Aurora PostgreSQL v3 + RDS IAM + RDS Data API gateway)
  id-vault     -> gamja-id           (OIDC IdP, Secrets Manager, KMS, STS, PKI/SSH Vault)
  csi          -> gamja-csi          (Block CSI controller & node)
  cli          -> gamja              (slim operator CLI & MSA E2E)

Examples:
  mise run build                     # build all 11 MSA binaries
  mise run build agent               # build gamja-agent only
  mise run build docker              # build all 11 MSA Docker images
  mise run test                      # test affected crates (default)
  mise run test changed              # test strictly directly modified crate(s)
  mise run test volume               # test any workspace crate directly
  mise run test agent                # test gamja-agent via short alias
  mise run test e2e                  # run 11-binary multi-process MSA E2E
  mise run check                     # fmt + clippy on affected crates (default)
  mise run check deploy              # validate Helm + Docker Compose with real binaries
  mise run check deploy helm         # validate Helm charts only
  mise run check deploy docker       # validate Docker Compose profiles only

List all mise tasks: mise tasks
EOF
}

resolve_pkg() {
  case "$1" in
    controller)  echo "gamja-controller" ;;
    agent)       echo "gamja-agent" ;;
    console)     echo "gamja-console" ;;
    autopilot)   echo "gamja-autopilot" ;;
    gw-s3)       echo "gamja-gw-s3" ;;
    gw-nfs)      echo "gamja-gw-nfs" ;;
    gw-registry) echo "gamja-gw-registry" ;;
    gw-webdav)   echo "gamja-gw-webdav" ;;
    gw-table)    echo "gamja-gw-table" ;;
    gw-sqs)      echo "gamja-gw-sqs" ;;
    gw-function)   echo "gamja-gw-function" ;;
    gw-rdb)      echo "gamja-gw-rdb" ;;
    id-vault)    echo "gamja-id" ;;
    csi)         echo "gamja-csi" ;;
    cli)         echo "gamja" ;;
    *)           echo "$1" ;;
  esac
}

validate_target() {
  case "$1" in
    [a-z]*) ;;
    *)
      echo "error: invalid target '$1' (run 'bash scripts/ci/run.sh --help' for usage)" >&2
      exit 2
      ;;
  esac
  case "$1" in
    *[!a-z0-9_-]*)
      echo "error: invalid target '$1' (run 'bash scripts/ci/run.sh --help' for usage)" >&2
      exit 2
      ;;
  esac
}

ensure_console_web_dist() {
  if [[ -f crates/dashboard/ui/dist-user/index.html && -f crates/dashboard/ui/dist-user/assets/console.js && -f crates/dashboard/ui/dist-user/assets/console.css && -f crates/dashboard/ui/dist-admin/index.html && -f crates/dashboard/ui/dist-admin/assets/console.js && -f crates/dashboard/ui/dist-admin/assets/console.css ]]; then
    return 0
  fi
  if [[ ! -d crates/dashboard/web/node_modules ]]; then
    npm --prefix crates/dashboard/web ci --prefer-offline --no-audit --no-fund
  fi
  npm --prefix crates/dashboard/web run build
}

build_msa_bins() {
  ensure_console_web_dist
  cargo build --locked \
    -p gamja-controller \
    -p gamja-agent \
    -p gamja-console \
    -p gamja-autopilot \
    -p gamja-gw-s3 \
    -p gamja-gw-nfs \
    -p gamja-gw-registry \
    -p gamja-gw-webdav \
    -p gamja-gw-table \
    -p gamja-gw-sqs \
    -p gamja-edge \
    -p gamja-gw-function \
    -p gamja-gw-rdb \
    -p gamja-id \
    -p gamja-csi \
    -p gamja \
    ${1+"$@"}
}

docker_image_tag() {
  case "$1" in
    controller)  echo "${GAMJA_CONTROLLER_IMAGE:-gamja-controller:local}" ;;
    agent)       echo "${GAMJA_AGENT_IMAGE:-gamja-agent:local}" ;;
    console)     echo "${GAMJA_CONSOLE_IMAGE:-gamja-console:local}" ;;
    autopilot)   echo "${GAMJA_AUTOPILOT_IMAGE:-gamja-autopilot:local}" ;;
    gw-s3)       echo "${GAMJA_GW_S3_IMAGE:-gamja-gw-s3:local}" ;;
    gw-nfs)      echo "${GAMJA_GW_NFS_IMAGE:-gamja-gw-nfs:local}" ;;
    gw-registry) echo "${GAMJA_GW_REGISTRY_IMAGE:-gamja-gw-registry:local}" ;;
    gw-webdav)   echo "${GAMJA_GW_WEBDAV_IMAGE:-gamja-gw-webdav:local}" ;;
    gw-table)    echo "${GAMJA_GW_TABLE_IMAGE:-gamja-gw-table:local}" ;;
    gw-sqs)      echo "${GAMJA_GW_SQS_IMAGE:-gamja-gw-sqs:local}" ;;
    gw-function)   echo "${GAMJA_GW_FUNCTION_IMAGE:-gamja-gw-function:local}" ;;
    gw-rdb)      echo "${GAMJA_GW_RDB_IMAGE:-gamja-gw-rdb:local}" ;;
    id-vault)    echo "${GAMJA_ID_VAULT_IMAGE:-gamja-id:local}" ;;
    csi)         echo "${GAMJA_CSI_IMAGE:-gamja-csi:local}" ;;
    cli)         echo "${GAMJA_CLI_IMAGE:-gamja-cli:local}" ;;
    *)           return 1 ;;
  esac
}

build_docker() {
  local components=(controller agent console autopilot gw-s3 gw-nfs gw-registry gw-webdav gw-table gw-sqs gw-function gw-rdb id-vault csi cli)
  if [[ $# -gt 0 && "$1" != -* ]]; then
    if docker_image_tag "$1" >/dev/null 2>&1; then
      components=("$1")
      shift
    else
      echo "error: unknown Docker MSA component '$1' (expected one of: ${components[*]})" >&2
      exit 2
    fi
  fi
  local comp tag
  for comp in "${components[@]}"; do
    tag="$(docker_image_tag "$comp")"
    docker build ${1+"$@"} -f "deploy/docker/${comp}/Dockerfile" -t "${tag}" .
  done
}

dispatch_build() {
  if [[ $# -eq 0 ]]; then
    build_msa_bins
    return
  fi

  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
    -*)
      build_msa_bins "$@"
      return
      ;;
  esac

  local target="$1"
  shift
  case "${target}" in
    bins)
      build_msa_bins ${1+"$@"}
      ;;
    affected)
      exec python3 scripts/ci/affected.py build ${1+"$@"}
      ;;
    changed)
      exec python3 scripts/ci/affected.py build --changed-only ${1+"$@"}
      ;;
    web)
      exec npm --prefix crates/dashboard/web run build ${1+"$@"}
      ;;
    all)
      ensure_console_web_dist
      exec cargo build --locked --workspace ${1+"$@"}
      ;;
    docker)
      build_docker ${1+"$@"}
      ;;
    *)
      validate_target "${target}"
      local pkg
      pkg="$(resolve_pkg "${target}")"
      exec cargo build --locked -p "${pkg}" ${1+"$@"}
      ;;
  esac
}

dispatch_test() {
  if [[ $# -eq 0 ]]; then
    exec python3 scripts/ci/affected.py test
  fi

  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
    -*)
      exec python3 scripts/ci/affected.py test "$@"
      ;;
  esac

  local target="$1"
  shift
  case "${target}" in
    affected)
      exec python3 scripts/ci/affected.py test ${1+"$@"}
      ;;
    changed)
      exec python3 scripts/ci/affected.py test --changed-only ${1+"$@"}
      ;;
    web)
      ensure_console_web_dist
      exec npm --prefix crates/dashboard/web run test ${1+"$@"}
      ;;
    e2e)
      build_msa_bins
      exec env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked -p gamja --profile e2e ${1+"$@"}
      ;;
    fast)
      build_msa_bins
      exec env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile fast ${1+"$@"}
      ;;
    durability)
      build_msa_bins
      exec env GAMJA_TEST_FAST_SYNC=0 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile durability ${1+"$@"}
      ;;
    heavy)
      exec env GAMJA_TEST_FAST_SYNC=0 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile heavy --run-ignored only ${1+"$@"}
      ;;
    all)
      build_msa_bins
      env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile fast ${1+"$@"}
      exec env GAMJA_TEST_FAST_SYNC=0 cargo nextest run --config-file .config/nextest.toml --locked --workspace --profile durability ${1+"$@"}
      ;;
    *)
      validate_target "${target}"
      local pkg
      pkg="$(resolve_pkg "${target}")"
      if [[ "${pkg}" == "gamja" ]]; then
        build_msa_bins
      fi
      exec env GAMJA_TEST_FAST_SYNC=1 cargo nextest run --config-file .config/nextest.toml --locked -p "${pkg}" --profile fast ${1+"$@"}
      ;;
  esac
}

dispatch_check() {
  if [[ $# -eq 0 ]]; then
    cargo fmt --all --check
    exec python3 scripts/ci/affected.py lint
  fi

  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
    -*)
      cargo fmt --all --check
      exec python3 scripts/ci/affected.py lint "$@"
      ;;
  esac

  local target="$1"
  shift
  case "${target}" in
    affected)
      cargo fmt --all --check
      exec python3 scripts/ci/affected.py lint ${1+"$@"}
      ;;
    changed)
      cargo fmt --all --check
      exec python3 scripts/ci/affected.py lint --changed-only ${1+"$@"}
      ;;
    fmt)
      exec cargo fmt --all --check ${1+"$@"}
      ;;
    lint)
      ensure_console_web_dist
      bash scripts/ci/dag.sh
      exec cargo clippy --locked --workspace --all-targets ${1+"$@"} -- -D warnings
      ;;
    web)
      npm --prefix crates/dashboard/web run typecheck
      npm --prefix crates/dashboard/web run build
      exec npm --prefix crates/dashboard/web run test
      ;;
    deploy)
      build_msa_bins
      exec python3 scripts/ci/deploy.py ${1+"$@"}
      ;;
    all)
      cargo fmt --all --check
      ensure_console_web_dist
      bash scripts/ci/dag.sh
      cargo clippy --locked --workspace --all-targets -- -D warnings
      build_msa_bins
      exec python3 scripts/ci/deploy.py
      ;;
    docker|helm)
      echo "error: use 'mise run check deploy ${target}' instead of 'mise run check ${target}'" >&2
      exit 2
      ;;
    *)
      validate_target "${target}"
      local pkg
      pkg="$(resolve_pkg "${target}")"
      exec cargo clippy --locked -p "${pkg}" --all-targets ${1+"$@"} -- -D warnings
      ;;
  esac
}

verb="${1-}"
case "${verb}" in
  ""|-h|--help|help)
    usage
    exit 0
    ;;
  build)
    shift
    dispatch_build ${1+"$@"}
    ;;
  test)
    shift
    dispatch_test ${1+"$@"}
    ;;
  check)
    shift
    dispatch_check ${1+"$@"}
    ;;
  *)
    echo "error: unknown verb '${verb}' (expected: build, test, check)" >&2
    usage >&2
    exit 2
    ;;
esac
