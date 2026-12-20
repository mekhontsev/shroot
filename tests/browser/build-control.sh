#!/usr/bin/env sh
set -eu
test "$#" = 2
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$src/../guest-compiler.sh"
guest_sdk glibc "$1"
mkdir -p "$2"
guest_pie "$src/control.c" -o "$2/md-browser-control"
