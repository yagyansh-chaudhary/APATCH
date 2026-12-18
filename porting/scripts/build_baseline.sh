#!/bin/bash
# Baseline verification build: kptools + kpimg-x86 (upstream 0.13.9, unmodified)
# Run inside WSL Ubuntu as the normal user.
set -e

SRC="/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch"
BUILD="$HOME/build/KernelPatch"
OUT="/mnt/c/Users/user/Desktop/APATCH PORT/porting/build"
mkdir -p "$OUT"

echo "=== [1/5] sync sources to native fs ==="
rm -rf "$BUILD"
mkdir -p "$(dirname "$BUILD")"
cp -a "$SRC" "$BUILD"

echo "=== [2/5] build kpimg-x86 (payload; 'hdr' step also seeds tools/preset.h) ==="
cd "$BUILD/kernel"
make x86 2>&1 | tail -15
ls -la kpimg-x86 kpimg-x86.elf
cp kpimg-x86 "$OUT/kpimg-x86"
cp kpimg-x86.elf "$OUT/kpimg-x86.elf"

echo "=== [3/5] build kptools (cmake) ==="
mkdir -p "$BUILD/tools/build"
cd "$BUILD/tools/build"
cmake .. -DCMAKE_BUILD_TYPE=Release >/dev/null 2>&1
make -j"$(nproc)" 2>&1 | tail -5
ls -la kptools
cp kptools "$OUT/kptools-linux-x86_64"

echo "=== [4/5] sanity: kptools runs ==="
"$OUT/kptools-linux-x86_64" --help 2>&1 | head -25

echo "=== [5/5] inspect kpimg-x86 payload ==="
file "$OUT/kpimg-x86" "$OUT/kpimg-x86.elf"
echo "BASELINE BUILD OK"
