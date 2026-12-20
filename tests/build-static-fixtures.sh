#!/usr/bin/env sh
set -eu
[ "$#" = 3 ] || { echo "usage: $0 glibc|musl SYSROOT OUTPUT" >&2; exit 2; }
src=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
. "$src/guest-compiler.sh"
guest_sdk "$1" "$2"
mkdir -p "$3"
out=$(CDPATH= cd -- "$3" && pwd)
gcc=
if [ "$1" = glibc ]; then
    object=$("$cc" --target="$target" --sysroot="$sysroot" --gcc-toolchain="$sysroot/usr" \
        -print-file-name=crtbeginT.o)
    case "$object" in
        "$sysroot"/usr/lib/gcc/*/crtbeginT.o) gcc=${object%/*} ;;
        *) echo "Missing ARM64 GCC startup objects in $sysroot" >&2; exit 1 ;;
    esac
    set -- "$gcc/libgcc.a" "$gcc/libgcc_eh.a"
else
    guest_builtins
    set -- "$builtins"
fi
for kind in exec pie; do
    if [ "$kind" = exec ]; then
        start=crt1.o
        flags='-static -fno-pie'
        begin=crtbeginT.o
        end=crtend.o
    else
        start=rcrt1.o
        flags='-static-pie -fPIE'
        begin=crtbeginS.o
        end=crtendS.o
    fi
    for alignment in 65536 2097152; do
        suffix=
        if [ "$alignment" = 2097152 ]; then suffix=-2m; fi
        guest_cc -g $flags "$crt/$start" "$crt/crti.o" ${gcc:+"$gcc/$begin"} \
            "$src/test_static.c" -Wl,--start-group "$crt/libc.a" "$@" -Wl,--end-group \
            ${gcc:+"$gcc/$end"} "$crt/crtn.o" -Wl,-z,max-page-size="$alignment" \
            -o "$out/md-static-$kind$suffix"
    done
done
# No libc, interpreter or mapped ELF headers. Keep this with the static ABI set.
guest_cc -static -ffreestanding -fno-stack-protector -Wl,-T,"$src/freestanding.ld" \
    "$src/../src/raw.S" "$src/test_freestanding.c" -o "$out/md-freestanding-fixture"
