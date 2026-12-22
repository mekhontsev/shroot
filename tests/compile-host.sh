#!/usr/bin/env sh
set -eu
cc=${CC:-clang}
set -- -static -Wl,-z,noexecstack -Wl,-z,max-page-size=16384 "$@"
case "$("$cc" -dumpmachine)" in
    aarch64*android*)
        exec cmake -P "$(dirname "$0")/../cmake/TermuxHost.cmake" -- "$cc" "$@"
        ;;
    aarch64*) ;;
    *) printf 'Native controls require an ARM64 compiler: %s\n' "$cc" >&2; exit 2 ;;
esac
exec "$cc" "$@"
