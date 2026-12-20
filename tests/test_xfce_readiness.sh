#!/bin/sh
# Host controls for the graphical readiness probes; no running desktop is used.
set -eu
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
build() {
    "${CC:-cc}" -std=c17 -O2 -Wall -Wextra -Werror "$src/$1" -o "$work/$2" $(pkg-config --cflags --libs "$3")
}
build fixtures/xfce_readiness_x11.c x11 x11
build fixtures/xfce_readiness_dbus.c manager dbus-1
build test_xfce_session.c observer dbus-1
timeout 15 xvfb-run -a "$work/x11"
for mode in current later stale; do
    timeout 15 dbus-run-session -- "$work/manager" "$work/observer" "$mode"
done
printf '%s\n' 'PASS Xfce readiness: mapped clients, live WM, ordered session state and owner loss'
