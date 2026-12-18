#!/usr/bin/env bash
set -uo pipefail

if (( $# < 4 || $# > 6 )); then
    printf 'Usage: %s x86_64|i386 KERNEL INITRD LOG [TIMEOUT_SECONDS] [EXTRA_APPEND]\n' "$0" >&2
    exit 2
fi

arch=$1
kernel=$2
initrd=$3
log=$4
seconds=${5:-120}
extra_append=${6:-}
case "$arch" in
    x86_64) emulator=qemu-system-x86_64 ;;
    i386) emulator=qemu-system-i386 ;;
    *) printf 'Unsupported architecture: %s\n' "$arch" >&2; exit 2 ;;
esac
case "$log" in
    /*) ;;
    *) printf 'Log path must be absolute\n' >&2; exit 2 ;;
esac
for input in "$kernel" "$initrd"; do
    if [[ ! -f "$input" ]]; then
        printf 'Missing input: %s\n' "$input" >&2
        exit 2
    fi
done
if [[ -e "$log" || -e "$log.host" || -e "$log.status" ]]; then
    printf 'Refusing to overwrite existing log set: %s\n' "$log" >&2
    exit 2
fi
mkdir -p "$(dirname "$log")"

append='console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 loglevel=7 panic=1 rdinit=/init'
if [[ -n "$extra_append" ]]; then
    append="$append $extra_append"
fi

printf 'kernel_sha256=' > "$log.status"
sha256sum "$kernel" | cut -d' ' -f1 >> "$log.status"
printf 'initrd_sha256=' >> "$log.status"
sha256sum "$initrd" | cut -d' ' -f1 >> "$log.status"
printf 'emulator=%s\ncpu=max\nappend=%s\n' "$emulator" "$append" >> "$log.status"

memory=${QEMU_MEMORY:-1024M}
smp=${QEMU_SMP:-1}
if [[ ! $smp =~ ^[1-9][0-9]*$ ]]; then
    printf 'QEMU_SMP must be a positive integer\n' >&2
    exit 2
fi
printf 'memory=%s\nsmp=%s\n' "$memory" "$smp" >> "$log.status"

start=$SECONDS
timeout --signal=TERM --kill-after=10s "${seconds}s" \
    "$emulator" -machine pc,accel=tcg -cpu max -m "$memory" -smp "$smp" \
    -kernel "$kernel" -initrd "$initrd" -append "$append" \
    -display none -monitor none -serial "file:$log" -no-reboot -net none \
    > "$log.host" 2>&1
rc=$?
elapsed=$((SECONDS - start))
printf 'exit_code=%d\nelapsed_seconds=%d\n' "$rc" "$elapsed" >> "$log.status"

printf '\n=== %s ===\n' "$log"
cat "$log.status"
printf '%s\n' '--- significant serial markers ---'
if [[ -f "$log" ]]; then
    grep -aE 'Linux version|KPTEST|I386_STOCK|X86_64_STOCK|KP x86|hello init|Kernel panic|uncompression error|System halted|Triple fault|invalid opcode|reboot: Power down|Run /init' "$log" || true
else
    printf 'No serial log created\n'
fi
if [[ -s "$log.host" ]]; then
    printf '%s\n' '--- emulator diagnostics ---'
    cat "$log.host"
fi
exit "$rc"
