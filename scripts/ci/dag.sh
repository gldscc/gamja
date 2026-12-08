#!/usr/bin/env bash
# Strict Cargo workspace dependency DAG isolation proof across all 12 MSA binaries.
set -euo pipefail

check_forbidden() {
  local pkg="$1"
  local mode="$2"
  shift 2
  local forbidden=("$@")
  local tree
  if [[ "${mode}" == "normal" ]]; then
    tree="$(cargo tree --locked --offline -p "${pkg}" --edges normal --prefix none)"
  elif [[ "${mode}" == "direct" ]]; then
    tree="$(cargo tree --locked --offline -p "${pkg}" --edges normal --depth 1 --prefix none)"
  else
    tree="$(cargo tree --locked --offline -p "${pkg}" --prefix none)"
  fi

  local failed=0
  for crate in "${forbidden[@]}"; do
    if printf '%s\n' "${tree}" | grep -Eq "^${crate} v"; then
      echo "ERROR: DAG violation in ${pkg} (${mode}): forbidden crate '${crate}' found!" >&2
      failed=1
    fi
  done
  if [[ "${failed}" -ne 0 ]]; then
    exit 1
  fi
  local count
  count="$(printf '%s\n' "${tree}" | sort -u | wc -l | tr -d ' ')"
  printf '  OK  %-20s (%-6s, %3s unique crates, 0/%d forbidden)\n' "${pkg}" "${mode}" "${count}" "${#forbidden[@]}"
}

echo "Verifying strict MSA Cargo DAG isolation across all 15 binaries..."
check_forbidden gamja-controller  all    pool filesystem objects erasure table rdb vector s3 nfs registry webdav auth dashboard tonic autopilot id-vault
check_forbidden gamja-agent       all    s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-s3       all    pool replication volume kv filesystem erasure table rdb vector nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-nfs      all    pool replication volume kv filesystem erasure table rdb vector s3 registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-registry all    pool replication volume kv filesystem erasure table rdb vector s3 nfs webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-webdav   all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-table    all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-sqs      all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-function   all    pool replication volume kv metadata branch filesystem objects erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-rdb      normal pool replication volume kv filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot id-vault gamja-agent
check_forbidden gamja-console     all    pool replication volume kv filesystem erasure table rdb vector nfs webdav objects metadata tonic autopilot id-vault
check_forbidden gamja-autopilot   all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav auth dashboard tonic hooks id-vault
check_forbidden gamja-id          normal pool replication filesystem objects erasure s3 nfs registry webdav sqs rdb dashboard tonic gamja-controller
check_forbidden gamja-csi         normal pool replication table rdb vector s3 nfs registry webdav auth dashboard hooks autopilot gateway-kit id-vault
check_forbidden gamja             all    table rdb vector s3 nfs registry webdav dashboard tonic gamja-controller hooks autopilot gateway-kit id-vault
check_forbidden gamja             direct table rdb vector s3 nfs registry webdav dashboard filesystem objects metadata kv erasure hooks autopilot gateway-kit replication id-vault
check_forbidden function          normal pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot gateway-kit id-vault
check_forbidden kvstore           normal pool replication volume kv metadata placement branch filesystem objects erasure table rdb vector s3 nfs registry webdav sqs function dashboard tonic hooks autopilot gateway-kit auth id-vault
check_forbidden pki               all    transport gateway-kit hyper quinn id-vault
check_forbidden transport         all    gateway-kit id-vault rdb
check_forbidden replication       all    pool branch rdb s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden branch            all    pool table rdb objects replication filesystem erasure vector s3 nfs registry webdav auth dashboard tonic hooks autopilot gateway-kit kv metadata placement pki streaming id-vault
echo "All 15 MSA binary, function, transport-layer, replication, and branch DAG isolation checks PASSED."

bash scripts/ci/sync_nextest_filters.sh --check
