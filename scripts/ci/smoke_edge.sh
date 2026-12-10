#!/usr/bin/env bash
# Compose deploy smoke for #646: the five cluster-mTLS API routes reach their gateways only via
# gamja-proxy (:443, public TLS) -> gamja-edge-data (h2c in, HTTP/2 mTLS out as PeerRole::Edge).
#
#   1. Compile all images' binaries (incl. the `gamja` CLI behind init-storage) ONCE inside the
#      edge Dockerfile's `toolchain` stage (pinned bookworm Rust image + cmake; the runner's glibc
#      is newer than the bookworm runtime), then wrap each binary in its component's real
#      Dockerfile `runtime` stage (the build stage is swapped for a `COPY` of the prebuilt binary).
#      The production compose files are used unchanged: the io_uring data-plane services run
#      under deploy/seccomp/gamja-io_uring.json exactly as in a real Docker >= 25 deployment.
#   2. init-storage / init-controller, issue one join token per service, `up --wait`.
#   3. Assert: one request per route through Caddy :443 is non-5xx (DynamoDB ListTables, SQS
#      ListQueues, Lambda ListFunctions, rds-data ExecuteStatement, OIDC discovery); the
#      edge-data mTLS upstream metric is > 0; a direct plaintext request from inside the Compose
#      network to a migrated gateway port is rejected.
#
# Env: GAMJA_SMOKE_TARGET_DIR (cargo target dir for the containerized `ci-smoke` build),
#      GAMJA_SMOKE_SCCACHE_DIR (sccache local-disk dir; when set, the container compiles through
#      the host's static `sccache` binary at fixed in-container paths so cache keys match across
#      runs; CI persists it under the lint job's sccache key),
#      GAMJA_SMOKE_CARGO_HOME (isolated CARGO_HOME for the container; must not point inside
#      $HOME/.cargo, defaults to a per-run temp dir),
#      GAMJA_SMOKE_SKIP_BUILD=1 (reuse existing gamja-*:local images), GAMJA_SMOKE_KEEP=1.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
DOCKER_DIR="${ROOT}/deploy/docker"
TARGET_DIR="${GAMJA_SMOKE_TARGET_DIR:-${ROOT}/target/smoke-bookworm}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/gamja-smoke.XXXXXX")"
CARGO_HOME_DIR="${GAMJA_SMOKE_CARGO_HOME:-${WORK}/cargo-home}"
PROJECT="gamja-smoke"
HTTPS_PORT="${GAMJA_SMOKE_HTTPS_PORT:-443}"
# component dir : cargo package : binary : image (matching compose.yaml's `*_IMAGE` defaults).
COMPONENTS=(cli:gamja:gamja:gamja-cli:local controller:gamja-controller:gamja-controller:gamja-controller:local
  agent:gamja-agent:gamja-agent:gamja-agent:local
  console-user:gamja-console:gamja-console-user:gamja-console-user:local
  console-admin:gamja-console:gamja-console-admin:gamja-console-admin:local
  gw-s3:gamja-gw-s3:gamja-gw-s3:gamja-gw-s3:local edge:gamja-edge:gamja-edge:gamja-edge:local
  gw-table:gamja-gw-table:gamja-gw-table:gamja-gw-table:local gw-sqs:gamja-gw-sqs:gamja-gw-sqs:gamja-gw-sqs:local
  gw-function:gamja-gw-function:gamja-gw-function:gamja-gw-function:local
  gw-rdb:gamja-gw-rdb:gamja-gw-rdb:gamja-gw-rdb:local
  id-vault:gamja-id:gamja-id:gamja-id:local)
# service -> PeerRole join-token role : node id : .env token key.
ENROLL=(gamja-agent:agent:gamja-agent-1:GAMJA_AGENT_JOIN_TOKEN
  gamja-console-user:console:gamja-console-user-1:GAMJA_CONSOLE_USER_JOIN_TOKEN
  gamja-console-admin:console:gamja-console-admin-1:GAMJA_CONSOLE_ADMIN_JOIN_TOKEN
  gamja-gw-s3:gateway-s3:gamja-gw-s3-1:GAMJA_GW_S3_JOIN_TOKEN
  gamja-edge-data:edge:gamja-edge-data-1:GAMJA_EDGE_DATA_JOIN_TOKEN
  gamja-gw-table:gateway-table:gamja-gw-table-1:GAMJA_GW_TABLE_JOIN_TOKEN
  gamja-gw-sqs:gateway-sqs:gamja-gw-sqs-1:GAMJA_GW_SQS_JOIN_TOKEN
  gamja-gw-function:gateway-function:gamja-gw-function-1:GAMJA_GW_FUNCTION_JOIN_TOKEN
  gamja-gw-rdb:gateway-rdb:gamja-gw-rdb-1:GAMJA_GW_RDB_JOIN_TOKEN
  gamja-id:id-vault:gamja-id-vault-1:GAMJA_ID_VAULT_JOIN_TOKEN)

log() { printf '[smoke-edge] %s\n' "$*" >&2; }
fail() { log "FAIL: $*"; exit 1; }

compose() {
  [[ -f "${WORK}/.env" ]] || fail "internal: ${WORK}/.env missing; write_env must run before compose"
  docker compose -p "${PROJECT}" --env-file "${WORK}/.env" -f "${DOCKER_DIR}/compose.yaml" \
    --profile table --profile sqs --profile function --profile rdb --profile id-vault "$@"
}

cleanup() {
  local code=$?
  trap - EXIT
  # Compose was never touched if the failure happened before write_env (e.g. the image build).
  if [[ -f "${WORK}/.env" ]]; then
    [[ ${code} -eq 0 ]] || dump_diagnostics
    if [[ "${GAMJA_SMOKE_KEEP:-0}" != 1 ]]; then
      compose --profile init down -v --remove-orphans >/dev/null 2>&1 || true
    fi
  fi
  [[ "${GAMJA_SMOKE_KEEP:-0}" == 1 ]] || rm -rf "${WORK}"
  exit "${code}"
}
trap cleanup EXIT

# On failure: every container (incl. exited one-off initializers) and each service's last 50 lines.
dump_diagnostics() {
  local svc f
  log "diagnostics: docker compose ps -a"
  compose --profile init ps -a >&2 || true
  for f in "${WORK}"/init-*.log; do
    [[ -f "${f}" ]] || continue
    log "diagnostics: $(basename "${f}" .log) output (last 50 lines)"
    tail -n 50 "${f}" >&2 || true
  done
  while read -r svc; do
    log "diagnostics: logs ${svc} (last 50 lines)"
    compose --profile init logs --no-color --tail 50 "${svc}" >&2 || true
  done < <(compose --profile init config --services 2>/dev/null)
  dump_unhealthy_probes
}

# `compose logs` shows only what a service printed; a container that is up but failing its
# healthcheck needs the Docker health-probe results (exit code + probe output) to be diagnosable.
dump_unhealthy_probes() {
  local id name health
  while read -r id; do
    [[ -n "${id}" ]] || continue
    name="$(docker inspect --format '{{.Name}}' "${id}" 2>/dev/null)" || continue
    health="$(docker inspect --format '{{if .State.Health}}{{.State.Health.Status}}{{end}}' "${id}" 2>/dev/null)" || continue
    [[ -n "${health}" && "${health}" != healthy ]] || continue
    log "diagnostics: ${name#/} health=${health}; last healthcheck probes"
    docker inspect --format '{{range .State.Health.Log}}{{.Start}} exit={{.ExitCode}} {{printf "%q" .Output}}{{println}}{{end}}' \
      "${id}" >&2 || true
  done < <(docker ps -aq --filter "label=com.docker.compose.project=${PROJECT}")
}

set_env() { sed -i.bak "/^$1=/d" "${WORK}/.env" && echo "$1=$2" >>"${WORK}/.env"; }


build_images() {
  local toolchain="gamja-smoke-toolchain:local" pkgs=() entry comp pkg bin image ctx
  for entry in "${COMPONENTS[@]}"; do
    IFS=: read -r _ pkg _ <<<"${entry}"
    [[ " ${pkgs[*]-} " == *" ${pkg} "* ]] || pkgs+=(--package "${pkg}")
  done
  # The edge Dockerfile's `toolchain` stage is the pinned Rust image plus the native build deps
  # (cmake for pingora's libz-ng-sys); it is a superset of every other component's build stage.
  log "building toolchain image from edge/Dockerfile (target toolchain)"
  mkdir -p "${WORK}/toolchain-ctx"
  docker build --quiet --target toolchain -t "${toolchain}" \
    -f "${DOCKER_DIR}/edge/Dockerfile" "${WORK}/toolchain-ctx" >/dev/null
  log "building ${#COMPONENTS[@]} binaries once in ${toolchain}"
  case "${CARGO_HOME_DIR%/}" in
    "${HOME%/}/.cargo"|"${HOME%/}/.cargo/"*)
      fail "GAMJA_SMOKE_CARGO_HOME must not point inside ${HOME}/.cargo (would race with host cargo)" ;;
  esac
  mkdir -p "${TARGET_DIR}" "${CARGO_HOME_DIR}"
  CARGO_HOME_DIR="$(cd "${CARGO_HOME_DIR}" && pwd -P)"
  case "${CARGO_HOME_DIR%/}" in
    "${HOME%/}/.cargo"|"${HOME%/}/.cargo/"*)
      fail "GAMJA_SMOKE_CARGO_HOME must not resolve inside ${HOME}/.cargo (would race with host cargo)" ;;
  esac
  local cache=()
  if [[ -n "${GAMJA_SMOKE_SCCACHE_DIR:-}" ]]; then
    local sccache_bin
    sccache_bin="$(command -v sccache)" || fail "GAMJA_SMOKE_SCCACHE_DIR is set but no sccache binary is on PATH"
    mkdir -p "${GAMJA_SMOKE_SCCACHE_DIR}"
    cache=(-v "${sccache_bin}:/usr/local/bin/sccache:ro" -v "${GAMJA_SMOKE_SCCACHE_DIR}:/sccache"
      -e RUSTC_WRAPPER=sccache -e SCCACHE_DIR=/sccache -e "SCCACHE_CACHE_SIZE=${SCCACHE_CACHE_SIZE:-3G}")
  fi
  # `ci-smoke` (Cargo.toml): release semantics without LTO/opt-level 3. The in-container sccache
  # server is stopped before exit so its pending cache writes land on disk.
  docker run --rm --user "$(id -u):$(id -g)" \
    -v "${ROOT}:/source:ro" -v "${TARGET_DIR}:/target" \
    -v "${CARGO_HOME_DIR}:/cargo-home" ${cache[@]+"${cache[@]}"} \
    -e CARGO_HOME=/cargo-home -e HOME=/cargo-home -e CARGO_TARGET_DIR=/target \
    -w /source "${toolchain}" bash -c 'rc=0; cargo build --locked --profile ci-smoke "$@" || rc=$?
      if [[ -n "${RUSTC_WRAPPER:-}" ]]; then sccache --show-stats; sccache --stop-server >/dev/null; fi
      exit "${rc}"' smoke-build "${pkgs[@]}"
  for entry in "${COMPONENTS[@]}"; do
    IFS=: read -r comp pkg bin image <<<"${entry}"
    ctx="${WORK}/img-${comp}"
    mkdir -p "${ctx}"
    cp "${TARGET_DIR}/ci-smoke/${bin}" "${ctx}/${bin}"
    # Keep the ARG header and the real runtime stage; replace only the build stage.
    awk -v bin="${bin}" '
      /^FROM .* AS toolchain$/ { skip=1; next }
      /^FROM .* AS build$/ { print "FROM scratch AS build"; print "COPY " bin " /out/" bin; skip=1; next }
      /^FROM .* AS runtime$/ { skip=0 }
      /^FROM .* AS web-build$/ { skip=1; next }
      !skip { print }
    ' "${DOCKER_DIR}/${comp}/Dockerfile" >"${ctx}/Dockerfile"
    docker build --quiet -t "${image}" "${ctx}" >/dev/null
    log "image ${image}"
  done
}

write_env() {
  cp "${DOCKER_DIR}/.env.example" "${WORK}/.env"
  install -d -m 0700 "${WORK}/secrets"
  openssl rand -base64 32 >"${WORK}/secrets/admin-password"
  chmod 0444 "${WORK}/secrets/admin-password"
  set_env GAMJA_BOOTSTRAP_PASSWORD_FILE "${WORK}/secrets/admin-password"
  set_env GAMJA_HTTPS_PORT "${HTTPS_PORT}"
  set_env GAMJA_ID_VAULT_UNSEAL_KEY "$(openssl rand -base64 32)"
}

# Compose silently falls back to a pull, then a full in-Dockerfile build, for a missing
# `gamja-*:local` image; require every locally-built image the selected profiles reference.
check_images() {
  local image missing=()
  while read -r image; do
    [[ "${image}" == *:local ]] || continue # pinned upstream images (Caddy) are pulled by digest
    docker image inspect "${image}" >/dev/null 2>&1 || missing+=("${image}")
  done < <(compose --profile init config --images | sort -u)
  [[ ${#missing[@]} -eq 0 ]] || fail "images referenced by compose are not built locally: ${missing[*]} (add them to COMPONENTS)"
  log "all locally-built images referenced by compose are present"
}

init_run() {
  local svc="$1"
  compose --profile init run --rm "${svc}" >"${WORK}/${svc}.log" 2>&1 || fail "${svc} failed (see diagnostics below)"
}

# Fail fast (before any curl) naming every long-running service that is restarting, dead, or exited
# non-zero; `up --wait` alone only reports the first unhealthy dependency.
assert_stack_running() {
  local svc state status bad=()
  while IFS=$'\t' read -r svc state status; do
    case "${state}" in
      restarting | dead) bad+=("${svc} (${status})") ;;
      exited) [[ "${status}" == "Exited (0)"* ]] || bad+=("${svc} (${status})") ;;
    esac
  done < <(docker ps -a --filter "label=com.docker.compose.project=${PROJECT}" \
    --filter "label=com.docker.compose.oneoff=False" \
    --format '{{.Label "com.docker.compose.service"}}{{"\t"}}{{.State}}{{"\t"}}{{.Status}}')
  [[ ${#bad[@]} -eq 0 ]] || fail "services crash-looping or exited non-zero: ${bad[*]}"
}

start_stack() {
  init_run init-storage
  init_run init-controller
  if ! compose up -d --wait --wait-timeout 120 gamja-controller; then
    assert_stack_running
    fail "gamja-controller did not become healthy (see diagnostics below)"
  fi
  local entry svc role node key token
  for entry in "${ENROLL[@]}"; do
    IFS=: read -r svc role node key <<<"${entry}"
    token="$(compose exec -T gamja-controller /usr/local/bin/gamja-controller join-token issue \
      https://gamja-controller:7443 /var/lib/gamja/controller/pki "${role}" "${node}" 900 1 \
      | grep -Eo 'gjt1\.[A-Za-z0-9._-]+' | head -n1)"
    [[ -n "${token}" ]] || fail "no join token issued for ${svc} (${role})"
    set_env "${key}" "${token}"
  done
  if ! compose up -d --wait --wait-timeout 240; then
    assert_stack_running
    fail "compose up --wait failed (see diagnostics below)"
  fi
  assert_stack_running
  log "all long-running services up; none restarting or exited non-zero"
}

# Busybox wget from the pinned Caddy image, attached to the internal network only.
internal_wget() {
  local caddy_image
  caddy_image="$(compose config --images | grep '^caddy:' | head -n1)"
  docker run --rm --network "${PROJECT}_gamja-internal" --entrypoint wget "${caddy_image}" "$@"
}

route() {
  local name="$1"; shift
  local code
  code="$(curl -sk -o "${WORK}/${name}.body" -w '%{http_code}' --max-time 20 "$@")" || code=000
  log "${name}: HTTP ${code}"
  [[ "${code}" =~ ^[1-4][0-9][0-9]$ ]] || fail "${name} via :${HTTPS_PORT} returned ${code}: $(head -c 300 "${WORK}/${name}.body" 2>/dev/null)"
}

assert_routes() {
  local base="https://localhost:${HTTPS_PORT}" creds="AKIASMOKEEDGE0000000:smoke-secret-key"
  local sig=(--user "${creds}")
  route dynamodb-list-tables "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:dynamodb" \
    -H 'X-Amz-Target: DynamoDB_20120810.ListTables' -H 'Content-Type: application/x-amz-json-1.0' \
    --data '{}' "${base}/"
  route sqs-list-queues "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:sqs" \
    -H 'X-Amz-Target: AmazonSQS.ListQueues' -H 'Content-Type: application/x-amz-json-1.0' \
    --data '{}' "${base}/"
  route lambda-list-functions "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:lambda" \
    "${base}/2015-03-31/functions/"
  route rds-data-execute-statement "${sig[@]}" --aws-sigv4 "aws:amz:us-east-1:rds-data" \
    -H 'Content-Type: application/json' \
    --data '{"resourceArn":"arn:aws:rds:us-east-1:000000000000:cluster:default","secretArn":"arn:aws:secretsmanager:us-east-1:000000000000:secret:smoke","sql":"SELECT 1"}' \
    "${base}/Execute"
  route oidc-discovery "${base}/.well-known/openid-configuration"
}

assert_edge_metric() {
  local metrics count
  metrics="$(internal_wget -qO- http://gamja-edge-data:9090/metrics)" || fail "edge-data metrics unreachable"
  count="$(awk '/^gamja_edge_upstream_mtls_handshakes_total/ { s += $2 } END { print s + 0 }' <<<"${metrics}")"
  log "gamja_edge_upstream_mtls_handshakes_total=${count}"
  awk -v c="${count}" 'BEGIN { exit !(c > 0) }' || fail "edge-data established no mTLS upstream connections"
}

assert_plaintext_rejected() {
  if internal_wget -qO- -T 5 http://gamja-gw-table:8000/ >/dev/null 2>&1; then
    fail "plaintext HTTP to gamja-gw-table:8000 from the Compose network was served"
  fi
  log "plaintext HTTP to gamja-gw-table:8000 rejected (cluster mTLS only)"
}

main() {
  command -v docker >/dev/null || fail "docker is required"
  write_env
  [[ "${GAMJA_SMOKE_SKIP_BUILD:-0}" == 1 ]] || build_images
  check_images
  start_stack
  assert_routes
  assert_edge_metric
  assert_plaintext_rejected
  log "PASS: 5 routes via gamja-proxy -> gamja-edge-data mTLS, metric > 0, plaintext rejected"
}

main "$@"
