#!/usr/bin/env sh
set -eu
if [ "$#" -ne 2 ]; then
    printf 'Usage: %s DEBIAN_SYSROOT OUTPUT\n' "$0" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$src/guest-compiler.sh"
guest_sdk glibc "$1"
guest_gio "$src/test_watch_gio.c" -o "$2"
