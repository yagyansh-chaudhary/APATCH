#!/system/bin/sh

ARCH=$(getprop ro.product.cpu.abi)

IS_INSTALL_NEXT_SLOT=$1

# Load utility functions
. ./util_functions.sh

# x86/x86_64 PCs & VMs have no Android A/B slots; only do slot detection on
# devices that actually report one. On x86, SLOT stays empty and
# find_boot_image falls back to file-based/EFI/grub discovery.
if [ "$ARCH" = "x86" ] || [ "$ARCH" = "x86_64" ]; then
  get_current_slot
else
  if [ "$IS_INSTALL_NEXT_SLOT" = "true" ]; then
    get_next_slot
  else
    get_current_slot
  fi
fi

find_boot_image

[ -e "$BOOTIMAGE" ] || { >&2 echo "- can't find boot.img!"; exit 1; }

true
