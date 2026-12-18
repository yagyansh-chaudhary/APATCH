#!/usr/bin/env bash
# package_release.sh — assemble an APatch x86/x86_64 port release layout.
#
# Usage: package_release.sh [output-dir]
#   output-dir defaults to "<repo>/porting/dist"
#
# Copies the built artifacts from porting/build/ into the output dir and writes:
#   MANIFEST.txt  — size + sha256 for every shipped file
#   README.txt    — usage (patch/unpatch/boot-test commands, demo KPM usage)
#   SIGNING.md    — user-side signing/verification instructions (artifacts ship unsigned)
# Demo KPMs (relocatable ELF modules from porting/build/kpms/) are shipped under
# kpms/ in the output dir.
#
# NOTE: the bzImage in porting/build is untrusted test data — this script never
# executes it; it is not copied into the release (it is a test input, not an
# artifact).

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BUILD_DIR="$REPO_ROOT/porting/build"
OUT_DIR="${1:-$REPO_ROOT/porting/dist}"
if command -v cygpath >/dev/null 2>&1; then
    OUT_DIR="$(cygpath "$OUT_DIR")"
fi

mkdir -p "$OUT_DIR"

# Artifacts to ship: kpimgs + every kptools variant present in the build dir.
ARTIFACTS=(
    "kpimg-x86"
    "kpimg-x86_32"
    "kpuser.zip"
)

# Demo KPMs: every *.kpm in porting/build/kpms/ is shipped under "kpms/" in the
# output dir (they are data, not executables — chmod 0644).
KPM_DIR="$BUILD_DIR/kpms"

# Add any other kptools-* variants that exist (e.g. kptools, kptools-android-*, ...)
for f in "$BUILD_DIR"/kptools*; do
    [ -e "$f" ] || continue
    [ -f "$f" ] || continue
    name="$(basename "$f")"
    skip=0
    for a in "${ARTIFACTS[@]}"; do
        [ "$name" = "$a" ] && skip=1
    done
    # skip dev/debug builds unless they are the canonical linux-x86_64 one
    case "$name" in
        kptools-asan|kptools-test) skip=1 ;;
    esac
    [ "$skip" = 0 ] && ARTIFACTS+=("$name")
done

copied=()
for name in "${ARTIFACTS[@]}"; do
    src="$BUILD_DIR/$name"
    if [ ! -e "$src" ]; then
        echo "WARNING: expected artifact missing, skipping: $src" >&2
        continue
    fi
    cp -f "$src" "$OUT_DIR/$name"
    if [ "$name" = "kpuser.zip" ]; then
        chmod 0644 "$OUT_DIR/$name"
    else
        chmod 0755 "$OUT_DIR/$name"
    fi
    copied+=("$name")
done

# App-compat alias: the APatch app downloads/loads the x86_64 payload as the
# release asset "kpimg-x86_64" (app/build.gradle.kts downloadKpimgX86_64 ->
# assets/kpimg-x86_64; DeviceInfoUtils.kt kpimgAssetName(): x86_64 ->
# "kpimg-x86_64"). The engine Makefile names the same ELF64 EM_X86_64 payload
# "kpimg-x86" (X86_TARGET=kpimg-x86), so ship it under both names:
# kpimg-x86 (Makefile/upstream host name) and kpimg-x86_64 (app asset name).
if [ -e "$OUT_DIR/kpimg-x86" ]; then
    cp -f "$OUT_DIR/kpimg-x86" "$OUT_DIR/kpimg-x86_64"
    chmod 0755 "$OUT_DIR/kpimg-x86_64"
    case " ${copied[*]} " in *" kpimg-x86_64 "*) ;; *) copied+=("kpimg-x86_64") ;; esac
fi

# Ship demo KPMs (if the build dir has any) under kpms/.
kpms=()
if [ -d "$KPM_DIR" ]; then
    mkdir -p "$OUT_DIR/kpms"
    for f in "$KPM_DIR"/*.kpm; do
        [ -e "$f" ] || continue
        name="$(basename "$f")"
        cp -f "$f" "$OUT_DIR/kpms/$name"
        chmod 0644 "$OUT_DIR/kpms/$name"
        copied+=("kpms/$name")
        kpms+=("$name")
    done
fi

if [ "${#copied[@]}" -eq 0 ]; then
    echo "ERROR: no artifacts found in $BUILD_DIR — build first (make x86 / make x86_32 / cmake kptools)" >&2
    exit 1
fi

# --- MANIFEST.txt: size + sha256 per shipped file (recursive, kpms/ included) ---
MANIFEST="$OUT_DIR/MANIFEST.txt"
{
    echo "APatch x86/x86_64 port — release manifest"
    echo "Generated: $(date -u '+%Y-%m-%d %H:%M:%S UTC')"
    echo "Source build dir: $BUILD_DIR"
    echo "NOTE: all artifacts are UNSIGNED. See SIGNING.md for signing/verification."
    echo
    printf '%-32s %12s  %s\n' "FILE" "BYTES" "SHA256"
    printf '%-32s %12s  %s\n' "----" "-----" "------"
    # deterministic order: top-level files first (as copied), then kpms/
    for name in "${copied[@]}"; do
        f="$OUT_DIR/$name"
        size="$(stat -c '%s' "$f")"
        sum="$(sha256sum "$f" | awk '{print $1}')"
        printf '%-32s %12s  %s\n' "$name" "$size" "$sum"
    done
} > "$MANIFEST"

# --- README.txt: usage ---
README="$OUT_DIR/README.txt"
cat > "$README" <<'EOF'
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
EOF

# --- SIGNING.md: user-side signing/verification instructions ---
SIGNING="$OUT_DIR/SIGNING.md"
cat > "$SIGNING" <<'EOF'
# Signing and verifying this release bundle

All artifacts in this directory (kpimg-x86, kpimg-x86_64, kpimg-x86_32, kptools-*, kpuser.zip, kpms/*.kpm)
are shipped **UNSIGNED**. MANIFEST.txt records each file's size and SHA-256 so you
can verify integrity, but it is not itself signed. To get authenticity, sign the
manifest (or the files) yourself with a key only you control.

## 1. Verify integrity against MANIFEST.txt (no signature needed)

    cd <this dir>
    sha256sum -c <(awk 'NR>7 && NF==3 {print $3"  "$1}' MANIFEST.txt)

Every line must report `OK`. A mismatch means the file is corrupt or tampered.

## 2. Sign with minisign (recommended, small and auditable)

    # one-time: create a key pair (store the password in a password manager)
    minisign -G -p minisign.pub -s minisign.key

    # sign the manifest (covers every file via its sha256)
    minisign -S -s minisign.key -m MANIFEST.txt -x MANIFEST.txt.minisig

    # verify on any machine with the public key
    minisign -V -p minisign.pub -m MANIFEST.txt -x MANIFEST.txt.minisig

    # or sign each artifact directly
    for f in kpimg-x86 kpimg-x86_64 kpimg-x86_32 kptools-linux-x86_64 kptools-x86port kpms/*.kpm; do
        minisign -S -s minisign.key -m "$f" -x "$f.minisig"
    done

## 3. Sign with GnuPG

    # sign the manifest
    gpg --detach-sign --armor -o MANIFEST.txt.asc MANIFEST.txt

    # verify (needs the signer's public key imported first)
    gpg --verify MANIFEST.txt.asc MANIFEST.txt

    # then re-check file integrity against the verified manifest
    sha256sum -c <(awk 'NR>7 && NF==3 {print $3"  "$1}' MANIFEST.txt)

    # or sign files individually
    for f in kpimg-x86 kpimg-x86_64 kpimg-x86_32 kptools-linux-x86_64 kptools-x86port kpms/*.kpm; do
        gpg --detach-sign --armor -o "$f.asc" "$f"
    done

## 4. Distribute

Ship the bundle together with MANIFEST.txt plus MANIFEST.txt.minisig (or
MANIFEST.txt.asc) and your public key (minisign.pub / exported gpg key).
Recipients verify the signature on the manifest first, then the sha256 of
every file against it. Until you do this, treat the artifacts as unsigned
build output: integrity-checkable via MANIFEST.txt, but not authenticated.
EOF

echo "Release assembled in: $OUT_DIR"
echo "Files shipped: ${copied[*]}"
echo "Manifest: $MANIFEST"
echo "README:   $README"
echo "Signing:  $SIGNING"
