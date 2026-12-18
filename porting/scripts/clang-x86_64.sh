#!/usr/bin/env bash
# Cross-compile freestanding Linux x86_64 objects with the Windows LLVM tools.
exec "/c/Program Files/LLVM/bin/clang.exe" --target=x86_64-unknown-linux-gnu "$@"
