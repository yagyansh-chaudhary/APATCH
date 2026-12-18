#!/bin/sh
# By SakuraKyuo
# x86 port: file-based boot image support (Android-x86 has no /dev/block/by-name/boot)

OUTFD=/proc/self/fd/$2

function ui_print() {
  echo -e "ui_print $1\nui_print" >> $OUTFD
}

function ui_printfile() {
  while IFS='' read -r line || $BB [[ -n "$line" ]]; do
    ui_print "$line";
  done < $1;
}

function kernelFlagsErr(){
	ui_print "- Installation has Aborted!"
	ui_print "- APatch requires CONFIG_KALLSYMS to be Enabled."
	ui_print "- But your kernel seems NOT enabled it."
	exit 1
}

function apatchNote(){
	ui_print "- APatch Patch Done"
	ui_print "- We do have saved Origin Boot image to /data"
	ui_print "- If you encounter bootloop, reboot into Recovery and flash it"
	exit 0
}

function failed(){
	ui_printfile /dev/tmp/install/log
	ui_print "- APatch Patch Failed."
	ui_print "- Please feedback to the developer with the screenshots."
	exit 1
}

# Pick the kptools binary for this device's ABI (lib/<abi>/libkptools.so),
# falling back to arm64-v8a for compatibility with older zips.
KPTOOLS=./lib/arm64-v8a/libkptools.so
for a in $(getprop ro.product.cpu.abilist) $(getprop ro.product.cpu.abi); do
	if [ -x "./lib/$a/libkptools.so" ]; then
		KPTOOLS=./lib/$a/libkptools.so
		break
	fi
done
# Select kpimg by the same ABI list used for kptools. Keep the un-suffixed
# name as a fallback for older, single-architecture ZIPs.
KPIMG=./assets/kpimg
for a in $(getprop ro.product.cpu.abilist) $(getprop ro.product.cpu.abi); do
	case "$a" in
		arm64-v8a) candidates="kpimg-arm64" ;;
		x86_64) candidates="kpimg-x86_64" ;;
		x86) candidates="kpimg-x86_32 kpimg-x86" ;;
		*) continue ;;
	esac
	for image in $candidates; do
		if [ -f "./assets/$image" ]; then
			KPIMG=./assets/$image
			break 2
		fi
	done
done

function boot_execute_ab(){
	local patch_rc
	$KPTOOLS unpack boot.img || failed
	if [[ ! $($KPTOOLS -i ./kernel -f | grep CONFIG_KALLSYMS=y) ]]; then
		kernelFlagsErr
	fi
	mv kernel kernel-origin || failed
	$KPTOOLS -p --image kernel-origin --kpimg $KPIMG --out ./kernel > /dev/tmp/install/log 2>&1
	patch_rc=$?
	if [ $patch_rc -ne 0 ] || ! grep -q "patch done" /dev/tmp/install/log; then
		failed
	fi
	ui_printfile /dev/tmp/install/log
	$KPTOOLS repack boot.img || failed
	dd if=/dev/tmp/install/new-boot.img of=/dev/block/by-name/boot$slot || failed
	mv boot.img /data/boot.img || failed
	apatchNote
}

function boot_execute(){
	local patch_rc
	$KPTOOLS unpack boot.img || failed
	if [[ ! $($KPTOOLS -i ./kernel -f | grep CONFIG_KALLSYMS=y) ]]; then
		kernelFlagsErr
	fi
	mv kernel kernel-origin || failed
	$KPTOOLS -p --image kernel-origin --kpimg $KPIMG --out ./kernel > /dev/tmp/install/log 2>&1
	patch_rc=$?
	if [ $patch_rc -ne 0 ] || ! grep -q "patch done" /dev/tmp/install/log; then
		failed
	fi
	ui_printfile /dev/tmp/install/log
	$KPTOOLS repack boot.img || failed
	dd if=/dev/tmp/install/new-boot.img of=/dev/block/by-name/boot || failed
	mv boot.img /data/boot.img || failed
	apatchNote
}

# ---------------------------------------------------------------------------
# x86/x86_64 (Android-x86) file-based boot image path.
# There is no /dev/block/by-name/boot* on these devices; the boot image is a
# regular file (sdcard file, ESP/grub kernel, ...). We reuse the SAME discovery
# chain as the in-app flow (util_functions.sh find_boot_image) and the SAME
# kptools invocation, then write the patched image back to the file in place.
# util_functions.sh is shipped in the zip under assets/ next to this script.
# ---------------------------------------------------------------------------

# APATCH_ROOT lets tests override the discovery roots (/sdcard, /boot/efi, ...)
# without touching the real filesystem. Empty on device.
APATCH_ROOT="${APATCH_ROOT:-}"

# find_boot_image_file: same fallback order as util_functions.sh find_boot_image
# steps 0-2 (block/fstab steps are skipped: no boot partition on x86), with all
# absolute roots prefixed by $APATCH_ROOT when set (testability only).
# Sets BOOTIMG (file path) on success.
find_boot_image_file() {
	BOOTIMG=""
	local pfx="$APATCH_ROOT"
	# 0) user-configurable override: BOOTIMG_FILE env var (the recovery zip can
	#    be told the path via env, e.g. BOOTIMG_FILE=/sdcard/boot.img) or the
	#    BOOTIMG_FILE getvar (settable via /data/adb/.magisk config etc.)
	local bf="$BOOTIMG_FILE"
	[ -z "$bf" ] && bf="$BOOTIMG_FILE_ENV"
	if [ -z "$bf" ]; then
		local config
		for config in "$pfx/data/adb/.magisk/config" "$pfx/data/.magisk/config" "$pfx/cache/.magisk/config"; do
			if [ -f "$config" ]; then
				bf=$(sed -n "s/^BOOTIMG_FILE=//p" "$config" 2>/dev/null | head -n 1)
				[ -n "$bf" ] && break
			fi
		done
	fi
	if [ -n "$bf" ] && [ -f "$bf" ]; then
		BOOTIMG="$bf"
		return 0
	fi
	# 1) a boot image file on accessible storage
	local f
	for f in $pfx/sdcard/boot.img $pfx/sdcard/Download/boot.img \
	         $pfx/storage/emulated/0/boot.img $pfx/storage/emulated/0/Download/boot.img \
	         $pfx/data/local/tmp/boot.img $pfx/data/media/0/boot.img \
	         $pfx/data/media/0/Download/boot.img; do
		if [ -f "$f" ]; then
			BOOTIMG="$f"
			return 0
		fi
	done
	# 2) already-mounted ESP / grub trees (Android-x86 mounts the ESP under
	#    /boot/efi or /efi; distro-style installs use /boot/grub)
	local d cfg kimg esp_img
	for d in $pfx/boot/efi $pfx/efi $pfx/boot/grub $pfx/boot; do
		if [ -d "$d/EFI" ] || [ -f "$d/grub/grub.cfg" ] || [ -f "$d/grub.cfg" ]; then
			cfg=$(find "$d" -maxdepth 4 -name grub.cfg 2>/dev/null | head -n 1)
			if [ -n "$cfg" ] && [ -f "$cfg" ]; then
				# grub 'linux'/'linuxefi' paths are relative to the ESP root ($d).
				# Non-greedy match: take the token right after linux/linuxefi,
				# not the last one on the line (kernel cmdline args follow).
				kimg=$(grep -E '^[[:space:]]*(linuxefi|linux)[[:space:]]+' "$cfg" 2>/dev/null | head -n 1 | sed -E 's/^[[:space:]]*(linuxefi|linux)[[:space:]]+(\/?[^[:space:]]+).*/\2/')
				if [ -n "$kimg" ]; then
					# Absolute GRUB paths are rooted at the ESP, not at /.
					# $d already carries APATCH_ROOT when it is set.
					[ "${kimg#/}" = "$kimg" ] && kimg="$d/$kimg" || kimg="$d$kimg"
					if [ -f "$kimg" ]; then
						BOOTIMG="$kimg"
						return 0
					fi
				fi
			fi
			# or a boot.img dropped directly on the ESP
			esp_img=$(find "$d" -maxdepth 3 \( -name boot.img -o -name 'boot*.img' -o -name kernel -o -name bzImage \) -type f 2>/dev/null | head -n 1)
			if [ -n "$esp_img" ] && [ -f "$esp_img" ]; then
				BOOTIMG="$esp_img"
				return 0
			fi
		fi
	done
	return 1
}

# boot_execute_file: patch the file-based boot image with the same kptools args
# as boot_execute()/boot_execute_ab() and write the result back to the file.
# $1 = boot image file path. Backs up the original to <file>.apatch-orig.
function boot_execute_file(){
	local img="$1"
	local patch_rc
	ui_print "- [InstallAP] x86 file-based boot image: $img"
	cp "$img" boot.img || failed
	$KPTOOLS unpack boot.img || failed
	if [[ ! $($KPTOOLS -i ./kernel -f | grep CONFIG_KALLSYMS=y) ]]; then
		kernelFlagsErr
	fi
	mv kernel kernel-origin || failed
	$KPTOOLS -p --image kernel-origin --kpimg $KPIMG --out ./kernel > /dev/tmp/install/log 2>&1
	patch_rc=$?
	if [ $patch_rc -ne 0 ] || ! grep -q "patch done" /dev/tmp/install/log; then
		failed
	fi
	ui_printfile /dev/tmp/install/log
	$KPTOOLS repack boot.img || failed
	# keep an untouched backup next to the image so UninstallAP.sh can restore it
	if [ ! -f "$img.apatch-orig" ]; then
		cp "$img" "$img.apatch-orig" || failed
		ui_print "- [InstallAP] original backed up to $img.apatch-orig"
	fi
	# write patched image back to the same file path (regular file, in place)
	cat /dev/tmp/install/new-boot.img > "$img" || failed
	mv boot.img /data/boot.img || failed
	ui_print "- [InstallAP] patched image written back to $img"
	apatchNote
}

function main(){

cd /dev/tmp/install

chmod a+x $KPIMG
chmod a+x $KPTOOLS

slot=$(getprop ro.boot.slot_suffix)

# Android-x86: no /dev/block/by-name/boot* exists. Detect that and take the
# file-based path BEFORE the A/B block-device logic (which stays untouched).
if [ ! -e /dev/block/by-name/boot$slot ] && [ ! -e /dev/block/by-name/boot ]; then
	ui_print ""
	ui_print "- [InstallAP] No /dev/block/by-name/boot* partition (Android-x86?)."
	ui_print "- [InstallAP] Falling back to file-based boot image discovery."
	if find_boot_image_file; then
		ui_print "- [InstallAP] Found boot image file: $BOOTIMG"
		boot_execute_file "$BOOTIMG"
	else
		ui_print "- [InstallAP] ERROR: could not locate a boot image file."
		ui_print "- [InstallAP] Set BOOTIMG_FILE (env or /data/adb/.magisk config), or place"
		ui_print "- [InstallAP] boot.img in /sdcard or /sdcard/Download, or on the ESP (/boot/efi)."
		failed
	fi
fi

if [[ ! "$slot" == "" ]]; then

	ui_print ""
	ui_print "- You are using A/B device."

	# Script author
	ui_print "- Install Script by SakuraKyuo"

	# Get kernel
	ui_print ""
	dd if=/dev/block/by-name/boot$slot of=/dev/tmp/install/boot.img || failed
	ui_print "- Detected boot partition."
	boot_execute_ab

else

	ui_print "You are using A Only device."

	# Get kernel
	ui_print ""
	dd if=/dev/block/by-name/boot of=/dev/tmp/install/boot.img || failed
	ui_print "- Detected boot partition."
	boot_execute

fi

}

main
