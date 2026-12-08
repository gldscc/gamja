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

echo "Verifying strict MSA Cargo DAG isolation across all 14 binaries..."
check_forbidden gamja-controller  all    pool filesystem objects erasure table rdb vector s3 nfs registry webdav auth dashboard tonic autopilot id-vault
check_forbidden gamja-agent       all    s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-s3       all    pool replication volume kv filesystem erasure table rdb vector nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-nfs      all    pool replication volume kv filesystem erasure table rdb vector s3 registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-registry all    pool replication volume kv filesystem erasure table rdb vector s3 nfs webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-webdav   all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-table    all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-sqs      all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav dashboard tonic hooks autopilot id-vault
check_forbidden gamja-gw-rdb      normal pool replication volume kv filesystem objects erasure table rdb vector s3 nfs registry webdav sqs dashboard tonic hooks autopilot id-vault gamja-agent
check_forbidden gamja-console     all    pool replication volume kv filesystem erasure table rdb vector nfs webdav objects metadata tonic autopilot id-vault
check_forbidden gamja-autopilot   all    pool replication volume kv filesystem erasure table rdb vector s3 nfs registry webdav auth dashboard tonic hooks id-vault
check_forbidden gamja-id          normal pool replication filesystem objects erasure s3 nfs registry webdav sqs rdb dashboard tonic gamja-controller
check_forbidden gamja-csi         normal pool replication table rdb vector s3 nfs registry webdav auth dashboard hooks autopilot gateway-kit id-vault
check_forbidden gamja             all    table rdb vector s3 nfs registry webdav dashboard tonic gamja-controller hooks autopilot gateway-kit id-vault
check_forbidden gamja             direct table rdb vector s3 nfs registry webdav dashboard filesystem objects metadata kv erasure hooks autopilot gateway-kit replication id-vault
check_forbidden pki               all    transport gateway-kit hyper quinn id-vault
check_forbidden transport         all    gateway-kit id-vault rdb
check_forbidden replication       all    pool branch rdb s3 nfs registry webdav auth dashboard tonic hooks autopilot id-vault
check_forbidden branch            all    pool table rdb objects replication filesystem erasure vector s3 nfs registry webdav auth dashboard tonic hooks autopilot gateway-kit kv metadata placement pki streaming id-vault
echo "All 14 MSA binary, transport-layer, replication, and branch DAG isolation checks PASSED."

python3 - <<'PY'
import pathlib, sys

text = pathlib.Path(".config/nextest.toml").read_text(encoding="utf-8")
lines = text.splitlines()

def strip_comment(line: str) -> str:
    in_d = in_s = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_d:
            if ch == "\\":
                i += 2
                continue
            if ch == '"':
                in_d = False
        elif in_s:
            if ch == "'":
                in_s = False
        elif ch == '"':
            in_d = True
        elif ch == "'":
            in_s = True
        elif ch == "#":
            return line[:i]
        i += 1
    return line

fields = {}
section = ""
i = 0
while i < len(lines):
    raw = strip_comment(lines[i]).strip()
    i += 1
    if not raw:
        continue
    if raw.startswith("[") and raw.endswith("]"):
        section = raw.strip("[]").strip()
        continue
    if "=" not in raw:
        continue
    key, val = [p.strip() for p in raw.split("=", 1)]
    parsed = val
    for delim in ('"""', "'''"):
        if val.startswith(delim):
            rest = val[len(delim):]
            if delim in rest:
                parsed = rest.split(delim, 1)[0]
            else:
                buf = [rest] if rest else []
                while i < len(lines):
                    nxt = lines[i]
                    i += 1
                    if delim in nxt:
                        buf.append(nxt.split(delim, 1)[0])
                        break
                    buf.append(nxt)
                parsed = "\n".join(buf)
            break
    else:
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            parsed = val[1:-1]
    fields.setdefault((section, key), []).append(parsed)

norm = lambda s: " ".join(s.split())
durability = norm(fields.get(("profile.durability", "default-filter"), [""])[-1])
fast = norm(fields.get(("profile.fast", "default-filter"), [""])[-1])
if not durability or not fast:
    sys.exit("ERROR: .config/nextest.toml missing profile.fast or profile.durability default-filter")
if not (fast.startswith("all() - (") and fast.endswith(")") and fast[len("all() - ("):-1].strip() == durability):
    sys.exit("ERROR: .config/nextest.toml profile.fast.default-filter drifted from `all() - (<profile.durability.default-filter>)`")

for (sec, key), vals in fields.items():
    if key == "retries" and any(v.strip() != "0" for v in vals):
        sys.exit(f"ERROR: .config/nextest.toml [{sec}] retries must be 0, found {vals!r}")
    if sec.startswith("test-groups.") and key == "max-threads" and any(v.strip() == "1" for v in vals):
        sys.exit(f"ERROR: .config/nextest.toml [{sec}] max-threads must never be 1")

print("Nextest fast/durability partition and scheduling invariants PASSED.")
PY
