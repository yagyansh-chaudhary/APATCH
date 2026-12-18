#!/usr/bin/env bash
set -euo pipefail

if (( $# != 3 )); then
    printf 'Usage: %s /path/to/init_kpm_su_test.c /path/to/hello.x86_64.kpm /path/to/output.cpio.gz\n' "$0" >&2
    exit 2
fi

source_file=$1
kpm_file=$2
output=$3
case "$output" in
    /*) ;;
    *) printf 'Output path must be absolute\n' >&2; exit 2 ;;
esac

work=$(mktemp -d /tmp/apatch-x86-64-kpm-su.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$work/root"/{dev,proc,sys,tmp,etc,root,usr,bin,sbin}
clang --target=x86_64-unknown-linux-gnu \
    -O2 -ffreestanding -fno-builtin -fno-stack-protector \
    -fno-pie -mno-red-zone -nostdlib -static -Wl,-no-pie \
    -Wl,--build-id=none -Wl,-e,_start \
    -o "$work/root/init" "$source_file"
chmod 0755 "$work/root/init"
if nm -u "$work/root/init" | grep -q .; then
    printf 'Freestanding init has undefined symbols\n' >&2
    nm -u "$work/root/init" >&2
    exit 1
fi
if readelf -lW "$work/root/init" | grep -q INTERP; then
    printf 'Init unexpectedly requires a dynamic interpreter\n' >&2
    exit 1
fi
install -m 0644 "$kpm_file" "$work/root/hello.kpm"
mkdir -p "$(dirname "$output")"
(
    cd "$work/root"
    find . -print0 | cpio --null -o --format=newc --owner=0:0 2>/dev/null | gzip -9 > "$output"
)
file "$work/root/init"
sha256sum "$output"
