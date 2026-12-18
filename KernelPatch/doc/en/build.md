# How to Build

## Build kpimg

Require a bare-metal cross compiler  
[Download here](https://developer.arm.com/downloads/-/arm-gnu-toolchain-downloads)

```shell
export TARGET_COMPILE=aarch64-none-elf-
cd kernel
export ANDROID=1 # Android version, including support for the 'su' command
make
```

> **x86_64 / x86_32 support (port branch `port/x86-x86_64`):** `make x86` builds the x86_64
> payload (`kpimg-x86`, ~236 KB, host gcc) and `make x86_32` the 32-bit payload
> (`kpimg-x86_32`, ~501 KB, `i686-linux-gnu-` toolchain). See `porting/PORT_REPORT.md`.

## Build kptools

kptools can run anywhere, just compile it.  

- Using Makefile

```shell
export ANDROID=1
cd tools
make
```

- Using CMake

```shell
cd tools
mkdir build
cd build
cmake ..
make
```

## Building kpatch

kpatch runs in the user space of the target system, so you can build it as usual.  
If you are using it for Android, you can use AndroidKernelPatch.

- Using Makefile

```shell
cd user
make
```

- Using CMake

```shell
cd user
mkdir build
cd build
cmake ..
make
```

- Compile for Android

```shell
export ANDROID_NDK=/path/to/ndk
export ANDROID=1
cd user
mkdir -p build/android && cd build/android
cmake -DCMAKE_TOOLCHAIN_FILE=$ANDROID_NDK/build/cmake/android.toolchain.cmake \
    -DCMAKE_BUILD_TYPE=Release \
    -DANDROID_PLATFORM=android-33 \
    -DANDROID_ABI=arm64-v8a ../..
cmake --build .
```

## Build KernelPatch Module

example:

```shell
export TARGET_COMPILE=aarch64-none-elf-
cd kpms/demo-hello
make
```
