#!/bin/sh
set -eu

# Run only in an isolated Linux test worker with kernel headers and module privileges.
tests=$(CDPATH= cd "$(dirname "$0")" && pwd)
driver=$(CDPATH= cd "$tests/../../../../drivers/block" && pwd)
test ! -e /sys/module/gamja_map_test
build=$(mktemp -d)
loaded=0
cleanup() {
    if test "$loaded" = 1; then
        sudo rmmod gamja_map_test
    fi
    rm -r -- "$build"
}
trap cleanup EXIT
cp "$driver"/map.c "$driver"/map.h "$driver"/map_slot.c "$driver"/map_slot.h "$build/"
cp "$tests/kernel_check.c" "$build/check.c"
cat >"$build/Makefile" <<'EOF'
obj-m := gamja_map_test.o
gamja_map_test-y := check.o map.o map_slot.o
EOF
make -C "/lib/modules/$(uname -r)/build" M="$build" modules
sudo insmod "$build/gamja_map_test.ko"
loaded=1
sudo rmmod gamja_map_test
loaded=0
