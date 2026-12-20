#!/usr/bin/env sh
set -eu
if [ "$#" -ne 3 ]; then
    printf 'Usage: %s glibc|musl SYSROOT OUTPUT\n' "$0" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$src/guest-compiler.sh"
guest_sdk "$1" "$2"
mkdir -p "$3"
out=$(CDPATH= cd -- "$3" && pwd)
work=$(mktemp -d "$out/.watch.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
root=$work/rootfs
umask 022
mkdir -p "$root/bin" "$root/tmp" "$root/lib"
chmod 1777 "$root/tmp"
if [ "$1" = glibc ]; then
    install -D -m 755 "$libc" "$root/lib/aarch64-linux-gnu/libc.so.6"
fi
install -m 755 "$sysroot$interpreter" "$root$interpreter"
guest_pie -g "$src/test_watch_guest.c" -o "$root/bin/watch"
tar --owner=0 --group=0 -czf "$work/rootfs.tar.gz" -C "$root" .
mv -f "$work/rootfs.tar.gz" "$out/rootfs.tar.gz"
