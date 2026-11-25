#!/bin/sh
set -eu

operation=${1-}
case "$operation" in
    build|test|check) shift ;;
    *) exit 2 ;;
esac

usage() {
    cat <<EOF
Usage: mise run $operation <component> [arguments...]
Components:
  build: controller agent console gw-s3 gw-nfs gw-registry gw-webdav csi cli msa-bins all docker
  test:  affected affected:changed controller agent console gw-s3 gw-nfs gw-registry gw-webdav csi cli msa fast durability heavy all
  check: format dag affected rust docker helm deploy all
List all tasks: mise tasks
EOF
}

case "${1-}" in
    "") usage >&2; exit 2 ;;
    -h|--help) usage; exit 0 ;;
esac

component=$1
shift
case "$component" in
    [a-z]*) ;;
    *) usage >&2; exit 2 ;;
esac
case "$component" in
    *[!a-z0-9:-]*) usage >&2; exit 2 ;;
esac

exec mise run "$operation:$component" "$@"
