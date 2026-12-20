#!/usr/bin/env sh
# Link the workload to an existing Alpine ARM64 SDK, including its Linux headers.
set -eu
[ "$#" = 2 ] || { echo "usage: $0 STOCK_SYSROOT OUTPUT" >&2; exit 2; }
scripts=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$scripts/guest-compiler.sh"
guest_sdk musl "$1"
guest_builtins
mkdir -p "$2/lib"
out=$(CDPATH= cd -- "$2" && pwd)
guest_cc -g -fPIE -static "$crt/crt1.o" "$crt/crti.o" "$scripts/test_cooperative_libc.c" \
    "$crt/libc.a" "$builtins" "$crt/crtn.o" -o "$out/probe-static"
guest_pie -g "$scripts/test_cooperative_libc.c" "$builtins" -o "$out/probe-dynamic"
cp -L "$libc" "$out$interpreter"
