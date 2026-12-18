#!/usr/bin/env bash
# Build the x86_64 Android kptools binary with the project-local NDK.
set -euo pipefail
export PATH="/usr/bin:/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SDK="$REPO_ROOT/porting/toolchain/android-sdk"
CMAKE="$SDK/cmake/3.31.6/bin/cmake.exe"
NINJA="$SDK/cmake/3.31.6/bin/ninja.exe"
NDK="$SDK/ndk/29.0.14206865"
SOURCE_DIR="$REPO_ROOT/KernelPatch/tools"
BUILD_DIR="$SOURCE_DIR/build/android-x86_64"
REPORT="$REPO_ROOT/porting/reports/android_kptools_x86_64_build.log"

mkdir -p "$BUILD_DIR"
"$CMAKE" \
    -S "$SOURCE_DIR" \
    -B "$BUILD_DIR" \
    -G Ninja \
    -DCMAKE_MAKE_PROGRAM="$NINJA" \
    -DCMAKE_TOOLCHAIN_FILE="$NDK/build/cmake/android.toolchain.cmake" \
    -DANDROID_ABI=x86_64 \
    -DANDROID_PLATFORM=android-26 \
    -DCMAKE_BUILD_TYPE=Release 2>&1 | tee "$REPORT"
"$CMAKE" --build "$BUILD_DIR" --parallel 4 2>&1 | tee -a "$REPORT"

file "$BUILD_DIR/kptools"
