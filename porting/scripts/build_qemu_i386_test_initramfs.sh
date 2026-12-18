#!/usr/bin/env bash
# Build the freestanding i386 stock-negative/patched-positive APatch test initramfs.
set -euo pipefail

if (( $# != 3 )); then
    printf 'Usage: %s /path/to/init_x86_32_kpm_su_test.c /path/to/hello.x86_32.kpm /absolute/path/to/output.cpio.gz\n' "$0" >&2
    exit 2
fi

source_file=$1
kpm_file=$2
output=$3
case "$output" in
    /*) ;;
    *) printf 'Output path must be absolute\n' >&2; exit 2 ;;
esac
for input in "$source_file" "$kpm_file"; do
    if [[ ! -f "$input" || ! -r "$input" ]]; then
        printf 'Missing or unreadable input: %s\n' "$input" >&2
        exit 2
    fi
done

compiler=${CLANG:-clang}
work=$(mktemp -d "${TMPDIR:-/tmp}/apatch-i386-kpm-su.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/root"/{dev,proc,sys,tmp,etc,root,usr,bin,sbin}

"$compiler" --target=i386-unknown-linux-gnu -m32 \
    -O2 -Wall -Wextra -Werror \
    -ffreestanding -fno-builtin -fno-stack-protector -fno-stack-check \
    -fno-pic -fno-pie -fomit-frame-pointer \
    -fno-asynchronous-unwind-tables -fno-unwind-tables \
    -nostdlib -nostartfiles -nodefaultlibs -static \
    -Wl,-no-pie -Wl,--build-id=none -Wl,--no-undefined -Wl,-z,noexecstack \
    -Wl,-e,_start -o "$work/root/init" "$source_file"
chmod 0755 "$work/root/init"

if nm -u "$work/root/init" | grep -q .; then
    printf 'Freestanding i386 init has undefined symbols\n' >&2
    nm -u "$work/root/init" >&2
    exit 1
fi
if readelf -lW "$work/root/init" | grep -q INTERP; then
    printf 'i386 init unexpectedly requires a dynamic interpreter\n' >&2
    exit 1
fi
if ! readelf -hW "$work/root/init" | grep -Eq 'Class:[[:space:]]+ELF32'; then
    printf 'i386 init is not ELF32\n' >&2
    readelf -hW "$work/root/init" >&2
    exit 1
fi
if ! readelf -hW "$work/root/init" | grep -Eq 'Machine:[[:space:]]+Intel 80386'; then
    printf 'i386 init has the wrong ELF machine\n' >&2
    readelf -hW "$work/root/init" >&2
    exit 1
fi
if readelf -hW "$work/root/init" | grep -Eq 'Type:[[:space:]]+DYN'; then
    printf 'i386 init must be a fixed-address static executable, not PIE\n' >&2
    exit 1
fi
if ! readelf -hW "$kpm_file" | grep -Eq 'Class:[[:space:]]+ELF32' || \
   ! readelf -hW "$kpm_file" | grep -Eq 'Machine:[[:space:]]+Intel 80386'; then
    printf 'KPM is not an ELF32 Intel 80386 module: %s\n' "$kpm_file" >&2
    readelf -hW "$kpm_file" >&2
    exit 1
fi

# Keep the architecture in the guest filename so it cannot be confused with
# the x86_64 demo.  Executable modes are intentional for both test payloads.
install -m 0755 "$kpm_file" "$work/root/hello.x86_32.kpm"
mkdir -p "$(dirname "$output")"
(
    cd "$work/root"
    find . -print0 | LC_ALL=C sort -z | \
        cpio --null -o --format=newc --owner=0:0 2>/dev/null | \
        gzip -9 -n > "$work/initramfs.cpio.gz"
)
install -m 0644 "$work/initramfs.cpio.gz" "$output"

file "$work/root/init" "$work/root/hello.x86_32.kpm"
sha256sum "$output"
