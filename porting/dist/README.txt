APatch x86/x86_64 port — release bundle
=======================================

Contents
--------
  kpimg-x86             KernelPatch payload for x86_64 kernels (make x86)
  kpimg-x86_64          same x86_64 payload under the APatch app asset name
                        (app stages assets/kpimg-x86_64; DeviceInfoUtils.kt)
  kpimg-x86_32          Experimental 32-bit payload (build-only; unsupported)
  kptools-*             Host-specific patcher variants present at package time
                        (e.g. kptools-linux-x86_64, kptools-msys.exe)
  kpuser.zip            Userspace supercall/development headers (upstream parity)
  kpms/                 Demo KernelPatch Modules (relocatable ELF .kpm files):
      kpms/demo-hello-x86_64.kpm   demo KPM, ELF64 EM_X86_64 ET_REL
      kpms/demo-hello-x86_32.kpm   demo KPM, ELF32 EM_386   ET_REL
  MANIFEST.txt          size + sha256 for every shipped file (incl. kpms/)
  SIGNING.md            how to sign / verify this bundle (artifacts ship UNSIGNED)

Verify this bundle
------------------
  cd <this dir>
  sha256sum -c <(awk 'NR>7 && NF==3 {print $3"  "$1}' MANIFEST.txt)
  # or manually compare each sha256 in MANIFEST.txt

Patch a kernel (x86_64 bzImage, e.g. WSL2 kernel)
--------------------------------------------------
  # Select the binary for your host first:
  #   Linux:        KPTOOLS=./kptools-linux-x86_64
  #   Windows/MSYS: KPTOOLS=./kptools-msys.exe
  KPTOOLS="${KPTOOLS:-./kptools-linux-x86_64}"

  # 1. Basic patch (no extras), x86_64 kernel with kpimg-x86
  "$KPTOOLS" -p -i <bzImage> -k kpimg-x86 -o <patched.bzImage> -s "<superkey>"

  # 32-bit x86 is build-only/experimental. Do not use kpimg-x86_32 for a
  # production boot image: supercall/syscall dispatch remain unimplemented.

  # 2. Patch with an embedded demo KPM at patch time (x86_64)
  "$KPTOOLS" -p -i <bzImage> -k kpimg-x86 -s "<superkey>" -o <patched.bzImage> \
      -M kpms/demo-hello-x86_64.kpm -T kpm -V "EXTRA_EVENT_PRE_KERNEL_INIT"
  #    The x86_32 KPM is for ELF/metadata testing only, not runtime support.

  # 3. Inspect / unpatch
  "$KPTOOLS" -l -i <patched.bzImage>                          # list patch info (shows embedded KPMs)
  "$KPTOOLS" -u -i <patched.bzImage> -o <restored.bzImage>    # unpatch

Demo KPM usage
--------------
  The kpms/*.kpm files are loadable KernelPatch Modules. Embed one at patch
  time with -M <file> -T kpm -V <event> (see example 2 above), or load it at
  runtime inside the patched kernel via the supercall interface
  (sc_kpm_load / SUPERCALL_KPM_LOAD in KernelPatch scdefs.h).
  Module metadata (extractable with kptools' KPM info path):
    name=kpm-hello-demo  version=1.0.0  license=GPL v2
    author=bmax121  description=KernelPatch Module Example

Verify the supercall from userspace (inside the booted, patched kernel)
-----------------------------------------------------------------------
  x86_64:  syscall(76,  "<superkey>", ver_and_cmd("<superkey>", SUPERCALL_HELLO));  # expect SUPERCALL_HELLO_ECHO
  (per-arch numbers in KernelPatch scdefs.h: arm64=45, x86_64=76, x86=92;
   32-bit x86 runtime is not implemented and is not a supported target.)

QEMU boot test (Windows, isolated; no WSL installation required):
  .\porting\scripts\qemu_boot_windows.ps1 -Kernel <patched.bzImage> `
    -Initrd <initramfs.cpio.gz> -Log <boot.log> -ExtraCmdline noapic
  Build the SU/KPM initramfs with porting/scripts/build_qemu_test_initramfs.sh.

Rebuild from source
-------------------
  cd KernelPatch/kernel && make x86        # -> kpimg-x86
  cd KernelPatch/kernel && make x86_32     # -> kpimg-x86_32  (i686-linux-gnu- toolchain)
  cd KernelPatch/tools  && cmake -B build && cmake --build build   # -> kptools
  cd KernelPatch/kpms/demo-hello && make x86_64 && make x86_32    # -> hello.x86_64.kpm / hello.x86_32.kpm
    (outputs are copied to porting/build/kpms/ as demo-hello-x86_64.kpm / demo-hello-x86_32.kpm)

Full report: porting/PORT_REPORT.md   Status: porting/CURRENT_STATUS.md
Upstream: KernelPatch 0.13.9, APatch 11224.  Port branch: port/x86-x86_64.
