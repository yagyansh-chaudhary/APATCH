#!/bin/bash
# Build kptools (x86 port) in WSL kali-linux without root.
# Deps (cmake + zstd-dev + zlib-dev + cmake runtime libs) extracted under /tmp/kpdebs.
set -e
export LD_LIBRARY_PATH=/tmp/kpdebs/root/usr/lib/x86_64-linux-gnu
CMAKE=/tmp/kpdebs/cmake-root/usr/bin/cmake
P=/tmp/kpdebs
TOOLS="/mnt/c/Users/user/Desktop/apatch/APATCH PORT/KernelPatch/tools"
cd "$TOOLS"
rm -rf build-x86port
"$CMAKE" -B build-x86port -S . \
  -DCMAKE_PREFIX_PATH="$P/root/usr;$P/zlib-dev-root/usr;$P/zstd-dev-root/usr" \
  -Dzstd_DIR="$P/zstd-dev-root/usr/lib/x86_64-linux-gnu/cmake/zstd" \
  -DZLIB_INCLUDE_DIR="$P/zlib-dev-root/usr/include" \
  -DZLIB_LIBRARY="$P/zlib-dev-root/usr/lib/x86_64-linux-gnu/libz.a" \
  -DZSTD_INCLUDE_DIR="$P/zstd-dev-root/usr/include" \
  -DZSTD_LIBRARY="$P/zstd-dev-root/usr/lib/x86_64-linux-gnu/libzstd.so" \
  -DCMAKE_EXE_LINKER_FLAGS="-L$P/zlib-dev-root/usr/lib/x86_64-linux-gnu -L$P/zstd-dev-root/usr/lib/x86_64-linux-gnu -L$P/root/usr/lib/x86_64-linux-gnu -Wl,-rpath,/tmp/kpdebs/zstd-dev-root/usr/lib/x86_64-linux-gnu -Wl,-rpath,/tmp/kpdebs/zlib-dev-root/usr/lib/x86_64-linux-gnu" \
  "$@"
"$CMAKE" --build build-x86port -j8
ls -la build-x86port/kptools
