#!/usr/bin/env sh
set -eu
if [ "$#" -ne 2 ]; then
    printf 'Usage: %s DEBIAN_SYSROOT OUTPUT\n' "$0" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$src/guest-compiler.sh"
guest_sdk glibc "$1"
guest_gio -isystem "$sysroot/usr/include/gio-unix-2.0" "$src/test_ipc_dbus.c" -o "$2"
