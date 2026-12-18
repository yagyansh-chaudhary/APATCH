# QEMU boot-test harness (x86_64 bzImage)

Date: 2026-11-08
Host: Linux 7.0.0-42-generic, QEMU 8.2.2 (Debian), /dev/kvm present and usable, 8 CPUs, ~7.7 GiB RAM.

A reusable, safe harness for boot-testing x86_64 bzImages under QEMU. It never
modifies the running system: the kernel image is only **read** from the path
passed as an argument (`qemu -kernel <path>`); nothing under `/boot` or WSL is
touched; the VM has no network (`-net none`), no display, and no disk.

## Files

| Path | Purpose |
|---|---|
| `porting/scripts/qemu_boot.sh` | Main harness: boots a bzImage, captures serial to a log, greps for boot markers |
| `porting/scripts/mk_initramfs.sh` | Builds `build/hosttest/initramfs.cpio.gz` from `init.c` |
| `porting/scripts/init.c` | Minimal static `/init`: banner + supercall test + `reboot(RB_POWER_OFF)` |
| `build/hosttest/qemu_stock.log` | Control run: stock kernel, no initrd |
| `build/hosttest/qemu_stock_initrd.log` | Control run: stock kernel + initramfs (supercall = ENOENT) |
| `build/hosttest/qemu_nokaslr_test.log` | Extra-arg passthrough check (`nokaslr`) |
| `build/hosttest/initramfs.cpio.gz` | Built initramfs (340 KiB) |

## Usage

```bash
# basic boot test (90s default timeout)
scripts/qemu_boot.sh build/hostkernel/host-kernel.bzImage build/hosttest/qemu_stock.log

# with initramfs and/or custom timeout and/or extra kernel cmdline args
scripts/qemu_boot.sh <bzImage> <log> -initrd <initramfs.cpio.gz> [timeout-secs] [extra-cmdline...]

# e.g. force no-KASLR (only ever added when explicitly passed):
scripts/qemu_boot.sh my-kernel.bzImage out.log -initrd build/hosttest/initramfs.cpio.gz 90 nokaslr

# rebuild the initramfs after editing init.c
scripts/mk_initramfs.sh build/hosttest/initramfs.cpio.gz
```

Environment overrides: `QEMU_BIN` (qemu binary), `QEMU_TIMEOUT` (default seconds).

### What the harness does

* `qemu-system-x86_64 -m 2048 -smp 2 -machine q35 -kernel <bzImage> \
  -append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=-1 [extra...]" \
  -serial file:<log> -display none -no-reboot -net none` plus `-initrd <path>` when given.
* Acceleration: probes KVM with a short-lived `-enable-kvm -machine none -nodefaults`
  probe; uses `-enable-kvm` if the probe succeeds, otherwise TCG. If the real KVM
  run then fails outright, it retries once without KVM. KVM is never required.
* Hard stop: `timeout --signal=KILL <N>` (default 90 s). `panic=-1` + `-no-reboot`
  make the VM exit on panic/triple-fault instead of looping.
* The kernel cmdline never contains `nokaslr` unless you pass it as an extra arg.
* After the run it prints whether the log contains `Linux version`, the first
  matching line, and any `KP x86` lines (KernelPatch x86-port markers).
* **Exit code 0 if `Linux version` was seen, 1 otherwise** (so it is CI-friendly:
  `scripts/qemu_boot.sh k.bzImage log && echo BOOT_OK`).

### The initramfs `/init` (supercall smoke test)

`init.c` is compiled `gcc -static -O2` and packaged with `cpio -H newc | gzip -9`
by `mk_initramfs.sh`. At boot it mounts proc/sys/devtmpfs (best effort), prints a
banner, and issues the APatch supercall exactly as encoded in
`porting/scripts/supercall_userspace_test.c`:

* `__NR_supercall` = **76** on x86_64
* `syscall(76, "port-superkey-1158", ver_and_cmd(SUPERCALL_HELLO))`
* `ver_and_cmd = (kp_version << 32) | (0x1158 << 16) | (cmd & 0xFFFF)`,
  kp_version = 0x000d09 (0.13.9), `SUPERCALL_HELLO = 0x1000`
  → observed `ver_and_cmd = 0xd0911581000`
* prints the raw return in hex (and errno on -1), then powers off with
  `reboot(RB_POWER_OFF)` so QEMU exits by itself (`reboot: Power down`).

On a patched kernel a successful HELLO returns `SUPERCALL_HELLO_MAGIC 0x11581158`
and logs `hello1158`; the harness additionally greps the serial log for `KP x86`.

## Control results: stock 7.0.0-42-generic kernel

Kernel under test (read-only copy): `build/hostkernel/host-kernel.bzImage`
(copy of host `/boot/vmlinuz-7.0.0-42-generic`; config in
`build/hostkernel/host-kernel.config` — `CONFIG_BLK_DEV_INITRD=y`,
`CONFIG_RD_GZIP=y`, `CONFIG_SERIAL_8250_CONSOLE=y`, `CONFIG_DEVTMPFS=y`).

### 1. Plain boot, no initrd → `build/hosttest/qemu_stock.log`

```
== qemu_boot.sh ==
  accel    : kvm
  timeout  : 90s
  cmdline  : console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=-1
  qemu rc  : 0
-- 'Linux version' in log: YES
-- 'KP x86' lines in log: (none)
EXIT=0
```

**Yes — the stock 7.0.0-42 kernel prints `Linux version` on serial well within
90 s (at t=0.000000, KVM).** First lines of the log:

```
[    0.000000] Linux version 7.0.0-42-generic (buildd@lcy02-amd64-051) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0, GNU ld (GNU Binutils for Ubuntu) 2.42) #42~24.04.1-Ubuntu SMP PREEMPT_DYNAMIC Mon Oct 19 14:43:01 UTC 2 (Ubuntu 7.0.0-42.42~24.04.1-generic 7.0.14)
[    0.000000] Command line: console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=-1
[    0.000000] KERNEL supported cpus:
[    0.000000]   Intel GenuineIntel
[    0.000000]   AMD AuthenticAMD
...
```

Without an initrd the kernel panics at ~1.5 s with "VFS: Unable to mount root
fs" (expected — there is no root=), and `panic=-1` + `-no-reboot` end the VM;
the harness still reports success because `Linux version` was seen. 429 log lines.

### 2. Boot with initramfs → `build/hosttest/qemu_stock_initrd.log`

```
  initrd   : build/hosttest/initramfs.cpio.gz
  qemu rc  : 0            <- VM powered itself off, no timeout needed
-- 'Linux version' in log: YES
-- 'KP x86' lines in log: (none)
EXIT=0
```

Init output from the serial log (t≈1.6 s):

```
==========================================================
 APATCH port boot-test init (static /init)
 arch: x86_64  __NR_supercall=76
==========================================================
supercall: key="port-superkey-1158" cmd=0x1000 ver_and_cmd=0xd0911581000
supercall result: ret=-1 errno=2 (No such file or directory) -> 0xfffffffffffffffe
EXPECTED on a STOCK (unpatched) kernel: ENOSYS (38) or ENOENT (2)
init: powering off (reboot(RB_POWER_OFF))
[    1.635501] ACPI: PM: Preparing to enter system sleep state S5
[    1.637941] reboot: Power down
```

**Control result: on the stock kernel the supercall returns `-1` with
`errno = ENOENT (2)` (raw `-2` = `0xfffffffffffffffe`) — the syscall number 76
does not exist, exactly the expected ENOSYS/ENOENT behaviour on an unpatched
kernel.** No `KP x86` markers appear. This is the baseline a patched kernel must
differ from (it should return `0x11581158` and log `hello1158` / `KP x86 ...`).

### 3. Extra-arg passthrough check → `build/hosttest/qemu_nokaslr_test.log`

`... 25 nokaslr` produced `Command line: ... panic=-1 nokaslr` in the guest and
`Kernel Offset: disabled` — confirming `nokaslr` is only ever added when
explicitly requested. Default runs show a normal `Kernel Offset: 0x8600000 ...`.

### 4. Negative test

Pointing the harness at a non-kernel file yields `Linux version: NO` and
**exit code 1** (and exercises the KVM-failure → TCG retry path). Good for
catching corrupt/invalid images in CI.

## Using it for the port

```bash
# control (stock):
scripts/qemu_boot.sh build/hostkernel/host-kernel.bzImage build/hosttest/qemu_stock.log
scripts/qemu_boot.sh build/hostkernel/host-kernel.bzImage build/hosttest/qemu_stock_initrd.log \
    -initrd build/hosttest/initramfs.cpio.gz 90

# patched candidate:
scripts/qemu_boot.sh build/<candidate>.bzImage build/hosttest/qemu_candidate.log \
    -initrd build/hosttest/initramfs.cpio.gz 90
# success = exit 0 AND log contains "Linux version" AND "KP x86" AND
# "supercall result: ret=0x11581158"
```
