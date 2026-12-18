#!/usr/bin/env bash
# Build a Windows/MSYS2 kptools binary outside the source directory.
set -euo pipefail
export PATH="/usr/bin:/bin:$PATH"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
SOURCE_DIR="$REPO_ROOT/KernelPatch/tools"
BUILD_DIR="$REPO_ROOT/porting/build/kptools-msys"
REPORT="$REPO_ROOT/porting/reports/kptools_msys_build.log"

mkdir -p "$BUILD_DIR"
cmake \
    -S "$SOURCE_DIR" \
    -B "$BUILD_DIR" \
    -G "Unix Makefiles" \
    -DCMAKE_BUILD_TYPE=Release 2>&1 | tee "$REPORT"
cmake --build "$BUILD_DIR" --parallel 4 2>&1 | tee -a "$REPORT"

"$BUILD_DIR/kptools.exe" --help 2>&1 | head -n 12
