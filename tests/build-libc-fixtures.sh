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
runtime=$src/../src
for source in guest exec execfd exec_policy ipc process_image thread_identity arguments files namespace proc sockets xattrs; do
    name=md-$source-fixture
    if [ "$source" = guest ]; then name=md-fixture; fi
    if [ "$source" = sockets ]; then name=md-socket-fixture; fi
    guest_pie -g -iquote "$runtime" "$src/test_$source.c" -o "$out/$name"
done
for source in lifecycle sandbox; do
    case "$source" in
        lifecycle) define=-DMD_GUEST_LIFECYCLE ;;
        sandbox) define=-DMD_GUEST_PROBE ;;
    esac
    guest_pie -g -iquote "$runtime" -DMD_NO_START -DMD_USE_LIBC "$define" \
        "$src/test_$source.c" "$runtime/event_wait.c" "$runtime/raw.c" "$runtime/memory.c" "$runtime/raw.S" \
        -o "$out/md-$source-fixture"
done
guest_cc -g -fPIC -shared "$src/test_plugin.c" "$libc" -Wl,-z,defs -o "$out/md-fixture.so"
