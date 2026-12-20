# Sourced by the cross-builders. Select the guest SDK once, independently
# of whether the result is a static executable, a PIE or a plugin.
guest_sdk() {
    cc=${CC:-clang}
    sysroot=$(CDPATH= cd -- "$2" && pwd)
    resource=$("$cc" -print-resource-dir)
    case "$1" in
        glibc)
            target=aarch64-linux-gnu
            crt=$sysroot/usr/lib/aarch64-linux-gnu
            lib=$sysroot/lib/aarch64-linux-gnu
            headers=$sysroot/usr/include/aarch64-linux-gnu
            interpreter=/lib/ld-linux-aarch64.so.1
            libc=$lib/libc.so.6
            if [ ! -f "$libc" ]; then libc=$crt/libc.so.6; fi ;;
        musl)
            target=aarch64-linux-musl
            crt=$sysroot/usr/lib
            lib=$sysroot/lib
            headers=$sysroot/usr/include
            interpreter=/lib/ld-musl-aarch64.so.1
            libc=$sysroot$interpreter ;;
        *) echo "Unknown guest libc: $1" >&2; exit 2 ;;
    esac
}

guest_builtins() {
    builtins=${COMPILER_BUILTINS:-$("$cc" --target="$target" --rtlib=compiler-rt --print-libgcc-file-name)}
    [ -f "$builtins" ] || { echo "Missing ARM64 builtins: $builtins; set COMPILER_BUILTINS" >&2; exit 1; }
}

guest_cc() {
    "$cc" --target="$target" --sysroot="$sysroot" -nostdinc -nostdlib \
        -isystem "$resource/include" -isystem "$headers" -isystem "$sysroot/usr/include" \
        -fuse-ld=lld -std=c17 -O2 -Wall -Wextra -Werror "$@"
}

guest_pie() {
    guest_cc -fPIE -pie "$crt/Scrt1.o" "$crt/crti.o" -L"$crt" -L"$lib" \
        "$@" "$libc" "$crt/crtn.o" -Wl,--dynamic-linker="$interpreter"
}

guest_gio() {
    guest_pie -g -isystem "$sysroot/usr/include/glib-2.0" -isystem "$crt/glib-2.0/include" \
        "$@" -l:libgio-2.0.so.0 -l:libgobject-2.0.so.0 -l:libglib-2.0.so.0
}
