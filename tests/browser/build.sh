#!/usr/bin/env sh
set -eu
if [ "$#" -lt 1 ]; then
    printf 'Usage: %s BUILD_DIRECTORY [CMAKE_OPTIONS...]\n' "$0" >&2
    exit 2
fi
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
build=$1
shift
cmake -S "$src/../.." -B "$build" -G Ninja "$@" -DSHROOT_BUILD_RUNTIME=ON
cmake --build "$build" --target shroot-cli bootstrap supervisor run service image \
    --parallel "${CMAKE_BUILD_PARALLEL_LEVEL:-4}"
