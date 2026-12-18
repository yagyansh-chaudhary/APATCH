#!/bin/bash
# Install the build toolchain for the APatch x86/x86_64 port inside WSL Ubuntu
# NOTE: this script is executed as root via `wsl -u root`, so no sudo needed.
set -e
export DEBIAN_FRONTEND=noninteractive
echo "=== whoami: $(whoami) ==="
echo "=== apt update ==="
apt-get update -y
echo "=== apt install ==="
apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    bc \
    p7zip-full \
    xz-utils \
    cpio \
    gcc-aarch64-linux-gnu \
    binutils-aarch64-linux-gnu \
    file
echo "=== done ==="
gcc --version | head -1
make --version | head -1
cmake --version | head -1
aarch64-linux-gnu-gcc --version | head -1
7z i | head -4
