# demo-hello KPM — build a freestanding relocatable ELF (.kpm) for the
# current host arch, or explicitly for x86_64 / x86_32.
#
# Upstream builds KPMs with a bare-metal aarch64-none-elf- toolchain:
#     export TARGET_COMPILE=aarch64-none-elf-
#     make            # -> hello.kpm (ELF64 EM_AARCH64, R_AARCH64_*)
#
# This port adds native-arch targets so the demo builds on x86_64/x86_32
# hosts (the loader and kptools accept EM_X86_64 / EM_386 KPMs):
#
#     make            # native arch (cc)          -> hello.kpm
#     make x86_64     # x86_64 (host gcc, -m64)   -> hello.x86_64.kpm
#     make x86_32     # i386   (-m32, needs multilib or i686-linux-gnu-gcc)
#                     #                          -> hello.x86_32.kpm
#
# KPM headers come from the KernelPatch kernel tree:
#   kernel/include            (kpmodule.h, compiler.h, ktypes.h, common.h, ...)
#   kernel/patch/include      (kputils.h, uapi/scdefs.h, ...)
#   kernel/linux/include      (linux/printk.h, linux/string.h stubs)
# Include order matters: kernel/include first so <compiler.h>/<stdint.h> are
# the KP stubs, not the host libc ones.

# Resolve the KernelPatch kernel/ dir. The project path contains a space
# ("APATCH PORT"), which breaks make's $(dir ...) text functions, so locate
# kpmodule.h with find and cut the path down with sed (string ops that do not
# split on whitespace).
KPM_H := $(shell find "$$PWD/../.." -maxdepth 5 -type f -name kpmodule.h 2>/dev/null | head -1)
KDIR  := $(if $(KPM_H),$(shell printf '%s' "$(KPM_H)" | sed 's|/include/kpmodule\.h$$||'))
ifeq ($(KDIR),)
KPM_H := $(shell find /mnt/c/Users -maxdepth 9 -type f -name kpmodule.h -path "*kernel/include*" 2>/dev/null | head -1)
KDIR  := $(if $(KPM_H),$(shell printf '%s' "$(KPM_H)" | sed 's|/include/kpmodule\.h$$||'))
endif

CC      ?= cc
CFLAGS  ?= -O2 -g0 -fno-stack-protector -fno-stack-check -fno-pic -fno-pie \
           -mgeneral-regs-only -fno-common -ffreestanding -fno-builtin \
           -fno-asynchronous-unwind-tables -fno-unwind-tables -nostdinc -nostdlib \
           -Wall -Wno-unused \
           -ffunction-sections -fdata-sections
INCLUDES := "-I$(KDIR)/include" \
            "-I$(KDIR)/patch/include" \
            "-I$(KDIR)/linux/include"

SRC := hello.c
OUT := hello.kpm

.PHONY: all x86_64 x86_32 clean

all: $(OUT)

# convenience: build both arch variants
both: x86_64 x86_32

# Native / generic target (arm64 cross toolchain via TARGET_COMPILE, or cc).
# Keep these as unstripped relocatable links: .kpm.info, .kpm.* callbacks,
# .symtab/.strtab, and REL(A) sections are all required by the runtime loader.
$(OUT): $(SRC)
	$(TARGET_COMPILE)$(CC) $(CFLAGS) $(INCLUDES) -c $(SRC) -o hello.o
	$(TARGET_COMPILE)$(CC) -r -nostdlib -o $(OUT) hello.o
	@rm -f hello.o

x86_64: $(SRC)
	$(CC) -m64 -mcmodel=kernel $(CFLAGS) $(INCLUDES) -c $(SRC) -o hello.x86_64.o
	$(CC) -m64 -r -nostdlib -o hello.x86_64.kpm hello.x86_64.o
	@rm -f hello.x86_64.o

x86_32: $(SRC)
	$(CC) -m32 $(CFLAGS) $(INCLUDES) -c $(SRC) -o hello.x86_32.o
	$(CC) -m32 -r -nostdlib -o hello.x86_32.kpm hello.x86_32.o
	@rm -f hello.x86_32.o

clean:
	rm -f $(OUT) hello.o hello.x86_64.o hello.x86_32.o hello.x86_64.kpm hello.x86_32.kpm
