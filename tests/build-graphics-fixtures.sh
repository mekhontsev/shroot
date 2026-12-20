#!/usr/bin/env sh
set -eu
test "$#" = 3
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$src/guest-compiler.sh"
guest_sdk glibc "$1"
out=$(CDPATH= cd -- "$2" && pwd)
work=$(CDPATH= cd -- "$3" && pwd)
if [ -f "$sysroot/usr/include/X11/Xlib.h" ]; then
    guest_pie "$src/test_x11_desktop.c" -l:libX11.so.6 -o "$out/md-x11-desktop"
fi
if [ -f "$sysroot/usr/include/dbus-1.0/dbus/dbus.h" ]; then
    guest_pie -I"$sysroot/usr/include/dbus-1.0" -I"$crt/dbus-1.0/include" \
        "$src/test_xfce_session.c" -l:libdbus-1.so.3 -o "$out/md-xfce-session"
fi
if [ -f "$sysroot/usr/include/wayland-client.h" ]; then
    protocol=$sysroot/usr/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml
    wayland-scanner client-header "$protocol" "$work/xdg-shell-client-protocol.h"
    wayland-scanner private-code "$protocol" "$work/xdg-shell-protocol.c"
    guest_pie -I"$work" "$src/test_wayland.c" "$work/xdg-shell-protocol.c" \
        -l:libwayland-client.so.0 -o "$out/md-wayland-fixture"
fi
