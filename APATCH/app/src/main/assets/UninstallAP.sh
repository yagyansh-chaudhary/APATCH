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

function apatchNote(){
	ui_print "- APatch Unpatch Done"
	exit 0
}

function failed(){
	ui_print "- APatch Unpatch Failed."
	ui_print "- Please feedback to the developer with the screenshots."
	exit 1
}

# Pick the kptools binary for this device's ABI, falling back to arm64-v8a.
KPTOOLS=./lib/arm64-v8a/libkptools.so
for a in $(getprop ro.product.cpu.abilist) $(getprop ro.product.cpu.abi); do
	if [ -x "./lib/$a/libkptools.so" ]; then
		KPTOOLS=./lib/$a/libkptools.so
		break
	fi
done

function boot_execute_ab(){
	$KPTOOLS unpack boot.img || failed
	mv kernel kernel-origin || failed
	$KPTOOLS -u --image kernel-origin  --out ./kernel || failed
	$KPTOOLS repack boot.img || failed
	dd if=/dev/tmp/install/new-boot.img of=/dev/block/by-name/boot$slot || failed
	apatchNote
}

function boot_execute(){
	$KPTOOLS unpack boot.img || failed
	mv kernel kernel-origin || failed
	$KPTOOLS -u --image kernel-origin  --out ./kernel || failed
	$KPTOOLS repack boot.img || failed
	dd if=/dev/tmp/install/new-boot.img of=/dev/block/by-name/boot || failed
	apatchNote
}

# ---------------------------------------------------------------------------
# x86/x86_64 (Android-x86) file-based boot image path (reverse of InstallAP.sh).
# Restores the original image from the <file>.apatch-orig backup if InstallAP.sh
# made one; otherwise unpatches the kernel in place with kptools -u and writes
# the repacked image back to the same file. Discovery chain is identical to
# InstallAP.sh / util_functions.sh find_boot_image (steps 0-2).
# APATCH_ROOT prefixes all roots when set (testability only, empty on device).
# ---------------------------------------------------------------------------

APATCH_ROOT="${APATCH_ROOT:-}"

find_boot_image_file() {
	BOOTIMG=""
	local pfx="$APATCH_ROOT"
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
	local d cfg kimg esp_img
	for d in $pfx/boot/efi $pfx/efi $pfx/boot/grub $pfx/boot; do
		if [ -d "$d/EFI" ] || [ -f "$d/grub/grub.cfg" ] || [ -f "$d/grub.cfg" ]; then
			cfg=$(find "$d" -maxdepth 4 -name grub.cfg 2>/dev/null | head -n 1)
			if [ -n "$cfg" ] && [ -f "$cfg" ]; then
				# non-greedy: token right after linux/linuxefi (see InstallAP.sh)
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
			esp_img=$(find "$d" -maxdepth 3 \( -name boot.img -o -name 'boot*.img' -o -name kernel -o -name bzImage \) -type f 2>/dev/null | head -n 1)
			if [ -n "$esp_img" ] && [ -f "$esp_img" ]; then
				BOOTIMG="$esp_img"
				return 0
			fi
		fi
	done
	return 1
}

# boot_unexecute_file: $1 = boot image file path.
function boot_unexecute_file(){
	local img="$1"
	ui_print "- [UninstallAP] x86 file-based boot image: $img"
	# Prefer restoring the backup InstallAP.sh saved next to the image.
	if [ -f "$img.apatch-orig" ]; then
		ui_print "- [UninstallAP] restoring original from $img.apatch-orig"
		cat "$img.apatch-orig" > "$img" || failed
		ui_print "- [UninstallAP] original image restored to $img"
		apatchNote
	fi
	# No backup: unpatch in place with kptools -u, same invocation as the
	# block-device path, then write the repacked image back to the file.
	cp "$img" boot.img || failed
	$KPTOOLS unpack boot.img || failed
	mv kernel kernel-origin || failed
	$KPTOOLS -u --image kernel-origin --out ./kernel || failed
	$KPTOOLS repack boot.img || failed
	cat /dev/tmp/install/new-boot.img > "$img" || failed
	ui_print "- [UninstallAP] unpatched image written back to $img"
	apatchNote
}

function main(){

cd /dev/tmp/install

chmod a+x $KPTOOLS

slot=$(getprop ro.boot.slot_suffix)

# Android-x86: no /dev/block/by-name/boot* exists.
if [ ! -e /dev/block/by-name/boot$slot ] && [ ! -e /dev/block/by-name/boot ]; then
	ui_print ""
	ui_print "- [UninstallAP] No /dev/block/by-name/boot* partition (Android-x86?)."
	ui_print "- [UninstallAP] Falling back to file-based boot image discovery."
	if find_boot_image_file; then
		ui_print "- [UninstallAP] Found boot image file: $BOOTIMG"
		boot_unexecute_file "$BOOTIMG"
	else
		ui_print "- [UninstallAP] ERROR: could not locate a boot image file."
		ui_print "- [UninstallAP] Set BOOTIMG_FILE (env or /data/adb/.magisk config), or place"
		ui_print "- [UninstallAP] boot.img in /sdcard or /sdcard/Download, or on the ESP (/boot/efi)."
		failed
	fi
fi

if [[ ! "$slot" == "" ]]; then

	ui_print ""
	ui_print "- You are using A/B device."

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
