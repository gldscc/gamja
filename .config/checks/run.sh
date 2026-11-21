#!/bin/sh
set -eu

operation=${1-}
case "$operation" in
    build|test|check) shift ;;
    *) exit 2 ;;
esac

usage() {
    printf 'Usage: mise run %s <component> [arguments...]\nList components: mise tasks\n' "$operation"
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
