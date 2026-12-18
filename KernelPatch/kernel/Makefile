ARM_BUILD_GOALS := all kpimg kpimg.elf
ifeq ($(strip $(MAKECMDGOALS)),)
    NEED_ARM_BUILD := 1
else ifneq ($(filter $(ARM_BUILD_GOALS),$(MAKECMDGOALS)),)
    NEED_ARM_BUILD := 1
endif

X86_32_BUILD_GOALS := x86_32
ifeq ($(strip $(MAKECMDGOALS)),)
    NEED_X86_32_BUILD := 1
else ifneq ($(filter $(X86_32_BUILD_GOALS),$(MAKECMDGOALS)),)
    NEED_X86_32_BUILD := 1
endif

ifdef NEED_ARM_BUILD
    ifndef TARGET_COMPILE
        $(error TARGET_COMPILE not set)
    endif
endif

TARGET=kpimg
X86_TARGET=kpimg-x86
X86_32_TARGET=kpimg-x86_32

CC = $(TARGET_COMPILE)gcc
LD = $(TARGET_COMPILE)ld
AS = $(TARGET_COMPILE)as
OBJCOPY = $(TARGET_COMPILE)objcopy

X86_CC ?= gcc
X86_LD ?= ld
X86_OBJCOPY ?= objcopy
X86_NM ?= nm
X86_OBJDUMP ?= objdump
X86_READELF ?= readelf

X86_32_CC ?= gcc
X86_32_LD ?= ld
X86_32_OBJCOPY ?= objcopy
X86_32_NM ?= nm
X86_32_READELF ?= readelf

CFLAGS += -Wall -fno-builtin -std=gnu11 -nostdinc -mgeneral-regs-only -ffixed-x18
CFLAGS += -g

# x86_32 is a zero-linked static PIE. i386 has no PC-relative data addressing,
# so every C object must use the GOT; entry.S applies the resulting RELATIVE
# relocations before calling any C code. No dynamic loader or interpreter is
# needed (or available) in the kernel.
X86_32_CFLAGS := -Wall -Wextra -Wno-unused-function -Wno-unused-variable -fno-builtin -fpic -fvisibility=hidden -fno-stack-protector
X86_32_CFLAGS += -fno-asynchronous-unwind-tables -fno-unwind-tables
X86_32_CFLAGS += -fcf-protection=none -m32 -mno-red-zone
X86_32_CFLAGS += -mgeneral-regs-only -std=gnu11 -nostdinc -Os
X86_32_CFLAGS += -DCONFIG_X86_32 -DDEBUG

# kpimg-x86 links at 0 and runs from wherever it was injected. Code references
# must be RIP-relative and static data pointers are rebased from .rela.dyn by
# x86_start.c before any runtime code uses them. Do not add -fno-pie here: GCC
# treats it as disabling -fpic too and silently emits absolute string/data
# addresses, which fault as soon as the relocated payload uses them.
# -fcf-protection=branch emits endbr64 at function entries: target kernels
# built with CONFIG_X86_KERNEL_IBT=y fault (#CP) any indirect call that does
# not land on endbr64, and the hook transit reaches our callbacks with
# indirect calls. On non-IBT kernels endbr64 is a harmless 4-byte nop.
X86_CFLAGS := -Wall -Wextra -fno-builtin -fpic -fvisibility=hidden -fno-stack-protector
# Keep a valid RBP frame chain for CONFIG_HARDENED_USERCOPY's
# arch_within_stack_frames() checks when the runtime copies user data.
X86_CFLAGS += -fno-omit-frame-pointer
X86_CFLAGS += -fcf-protection=branch -m64 -mno-red-zone
X86_CFLAGS += -mgeneral-regs-only -std=gnu11 -nostdinc -Os
X86_CFLAGS += -DCONFIG_X86_64 -DDEBUG

# boot bisect: make x86 X86_PATCH_STAGE=N gates x86_patch_init's stages
ifdef X86_PATCH_STAGE
	X86_CFLAGS += -DX86_PATCH_STAGE=$(X86_PATCH_STAGE)
endif

# boot bisect inside stage 3: make x86 X86_PATCH_STAGE=3 X86_PATCH_SUB=N
ifdef X86_PATCH_SUB
	X86_CFLAGS += -DX86_PATCH_SUB=$(X86_PATCH_SUB)
endif

ifdef DEBUG
	CFLAGS += -DDEBUG -DMAP_DEBUG -g
	X86_CFLAGS += -DDEBUG -g
	X86_32_CFLAGS += -DDEBUG -g
endif

ifdef ANDROID
	CFLAGS += -DANDROID
	X86_CFLAGS += -DANDROID
	X86_32_CFLAGS += -DANDROID
endif

INCLUDE := -I. -Iinclude -Ipatch/include -Ilinux -Ilinux/include -Ilinux/arch/arm64/include -Ilinux/tools/arch/arm64/include

X86_INCLUDE := -I. -Iinclude -Ipatch/include -Ilinux -Ilinux/include -Ilinux/include/uapi/asm-generic -Ilinux/tools/arch/arm64/include
X86_INCLUDE += -Ilinux/arch/x86/include

# x86_32: prioritize asm-x86_32 directory so <asm/ptrace.h> finds the 32-bit version
# Put include directory after asm-x86_32 so pgtable_x86_32.h is found first
X86_32_INCLUDE := -I. -Ipatch/include-x86_32 -Ipatch/include -Ilinux -Ilinux/include -Ilinux/include/uapi/asm-generic -Ilinux/include/uapi/asm-x86_32 -Ilinux/tools/arch/arm64/include
X86_32_INCLUDE += -Ilinux/arch/x86/include/asm-x86_32
X86_32_INCLUDE += -Iinclude


BASE_SRCS += base/setup.c
BASE_SRCS += base/setup1.S
BASE_SRCS += base/cache.S
BASE_SRCS += base/tlsf.c
BASE_SRCS += base/start.c 
BASE_SRCS += base/map.c 
BASE_SRCS += base/map1.S 
BASE_SRCS += base/hook.c 
BASE_SRCS += base/fphook.c 
BASE_SRCS += base/hotpatch.c 
BASE_SRCS += base/hmem.c 
BASE_SRCS += base/predata.c 
BASE_SRCS += base/puff/puff.c
BASE_SRCS += base/puff/setjmp_aarch64.S
BASE_SRCS += base/symbol.c 
BASE_SRCS += base/baselib.c 
BASE_SRCS += base/sha256.c 

BASE_SRCS += $(wildcard patch/*.c)
BASE_SRCS += $(wildcard patch/common/*.c)
BASE_SRCS += $(wildcard patch/module/*.c)
BASE_SRCS += $(wildcard patch/ksyms/*.c)

ifdef ANDROID
	BASE_SRCS += $(wildcard patch/android/*.c)
endif

SRCS += $(BASE_SRCS)
SRCS += $(LINUX_SRCS)

OBJS := $(SRCS:.c=.o)
OBJS := $(OBJS:.S=.o)

X86_OBJS := x86/setup.x86.o x86/entry.x86.o x86/x86_start.x86.o
X86_OBJS += x86/hook.x86.o x86/x86_runtime.x86.o x86/hotpatch.x86.o x86/x86_setjmp.x86.o
X86_OBJS += x86/patch.x86.o
# portable payload support sources, shared with the arm64 build
X86_OBJS += base/baselib.x86.o base/sha256.x86.o base/tlsf.x86.o base/predata.x86.o base/symbol.x86.o
X86_OBJS += base/puff/puff.x86.o
# the shared runtime: supercall, syscall layer, SU, kstorage, KPM loader
X86_OBJS += patch/ksyms/libs.x86.o patch/ksyms/misc.x86.o patch/ksyms/execv.x86.o patch/ksyms/task_cred.x86.o
X86_OBJS += patch/common/accctl.x86.o patch/common/kp_spinlock.x86.o patch/common/kstorage.x86.o
X86_OBJS += patch/common/secpass.x86.o patch/common/selinux_hide.x86.o patch/common/selinux_sepolicy.x86.o
X86_OBJS += patch/common/sucompat.x86.o patch/common/supercall.x86.o patch/common/supercmd.x86.o
X86_OBJS += patch/common/syscall.x86.o patch/common/sysname.x86.o patch/common/taskob.x86.o
X86_OBJS += patch/common/test.x86.o patch/common/user_event.x86.o patch/common/utils.x86.o
X86_OBJS += patch/module/module.x86.o patch/module/relo.x86.o

X86_32_OBJS := x86_32/setup.x86_32.o x86_32/entry.x86_32.o x86_32/x86_32_start.x86_32.o
X86_32_OBJS += x86_32/hook.x86_32.o x86_32/hotpatch.x86_32.o x86_32/x86_32_setjmp.x86_32.o
X86_32_OBJS += x86_32/patch.x86_32.o
X86_32_OBJS += x86_32/x86_32_runtime.x86_32.o
# portable payload support sources - use x86_32 specific variants where needed
X86_32_OBJS += base/baselib.x86_32.o base/sha256.x86_32.o base/tlsf.x86_32.o base/predata_x86_32.o base/symbol.x86_32.o
X86_32_OBJS += base/puff/puff.x86_32.o
# the shared runtime: supercall, syscall layer, SU, kstorage, KPM loader
X86_32_OBJS += patch/ksyms/libs.x86_32.o patch/ksyms/misc.x86_32.o patch/ksyms-x86_32/execv.x86_32.o patch/ksyms-x86_32/task_cred.x86_32.o
X86_32_OBJS += patch/common/accctl.x86_32.o patch/common-x86_32/kp_spinlock.x86_32.o patch/common-x86_32/kstorage.x86_32.o
X86_32_OBJS += patch/common-x86_32/secpass.x86_32.o patch/common-x86_32/selinux_hide.x86_32.o patch/common-x86_32/selinux_sepolicy.x86_32.o
X86_32_OBJS += patch/common-x86_32/sucompat.x86_32.o patch/common-x86_32/supercall.x86_32.o patch/common/supercmd.x86_32.o
X86_32_OBJS += patch/common-x86_32/syscall.x86_32.o patch/common/sysname.x86_32.o patch/common-x86_32/taskob.x86_32.o
X86_32_OBJS += patch/common-x86_32/test.x86_32.o patch/common-x86_32/user_event.x86_32.o patch/common-x86_32/utils.x86_32.o
X86_32_OBJS += patch/module-x86_32/module.x86_32.o patch/module-x86_32/relo.x86_32.o

# Existing non-PIC objects must never be silently reused after switching the
# payload model (or the shared word-size definitions). The project has no auto-
# dependency generation, so make the affected objects depend on these inputs.
$(X86_32_OBJS): Makefile include/ktypes.h include/io.h include/barrier.h include/sha256.h

# Shared C sources compiled with the x86 toolchain
# hmem.c depends on hook.h (ARM64 specific — skip for now)


all: hdr ${TARGET} ${X86_TARGET}

${TARGET}: ${TARGET}.elf
	${OBJCOPY} -O binary -S $^ $@

${TARGET}.elf: ${OBJS}
	${LD} -nostdlib -static -no-pie -Tkpimg.lds -o $@ $^

${X86_TARGET}: ${X86_TARGET}.elf
	${X86_OBJCOPY} --set-section-flags .bss=alloc,load,data,contents -O binary -S $^ $@
	@set -e; \
	 E=$$($(X86_NM) $^ | awk '/ _kp_end$$/{print $$1}'); \
	 E_DEC=$$(printf '%d' "0x$$E"); \
	 Z=$$(stat -c %s $@); \
	 if [ "$$Z" -lt "$$E_DEC" ]; then \
	   echo "  [x86] FATAL: raw blob $$Z < _kp_end $$E_DEC; runtime .bss would overlap extras/trampoline"; \
	   exit 1; \
	 fi; \
	 echo "  [x86] raw blob includes runtime .bss ($$Z bytes, _kp_end=$$E_DEC)"

${X86_TARGET}.elf: ${X86_OBJS} kpimg-x86.lds
	${X86_LD} -m elf_x86_64 -nostdlib -pie --no-dynamic-linker -Tkpimg-x86.lds -o $@ ${X86_OBJS}
	@set -e; \
	 E=$$($(X86_NM) $@ | awk '/ kpimg_x86_entry$$/{print $$1}'); \
	 if [ "$$E" = "0000000000000000" ]; then \
	   echo "  [x86] kpimg_x86_entry at blob+0 (matches KP_X86_ENTRY_OFFSET)"; \
	 else \
	   echo "  [x86] FATAL: kpimg_x86_entry is at 0x$$E, not 0: update KP_X86_ENTRY_OFFSET in kernel/include/preset.h"; \
	   exit 1; \
	 fi; \
	 BAD=$$($(X86_READELF) -rW $@ | awk '/R_X86_64_/ && $$3 != "R_X86_64_RELATIVE" {print}'); \
	 if [ -n "$$BAD" ]; then \
	   echo "  [x86] FATAL: unsupported runtime relocations (only R_X86_64_RELATIVE is self-relocated):"; \
	   echo "$$BAD"; exit 1; \
	 fi; \
	 if $(X86_READELF) -dW $@ | grep -q TEXTREL; then \
	   echo "  [x86] FATAL: payload requires text relocations; rebuild all objects with -fpic"; \
	   exit 1; \
	 fi; \
	 N=$$($(X86_READELF) -rW $@ | grep -c R_X86_64_RELATIVE || true); \
	 S=$$($(X86_NM) $@ | awk '/ _kp_rela_start$$/{print $$1}'); \
	 T=$$($(X86_NM) $@ | awk '/ _kp_rela_end$$/{print $$1}'); \
	 if [ "$$N" = "0" ] || [ "$$S" = "$$T" ]; then \
	   echo "  [x86] FATAL: .rela.dyn range is empty despite $$N dynamic relocations"; \
	   exit 1; \
	 fi; \
	 R=$$(( (0x$$T - 0x$$S) / 24 )); \
	 if [ "$$R" -ne "$$N" ]; then \
	   echo "  [x86] FATAL: runtime relocation range covers $$R of $$N entries; check for orphan .rela.* input sections"; \
	   exit 1; \
	 fi; \
	 echo "  [x86] relocatable static PIE: $$N relative data relocations, no text relocations"

${X86_32_TARGET}: ${X86_32_TARGET}.elf
	${X86_32_OBJCOPY} --set-section-flags .bss=alloc,load,data,contents -O binary -S $^ $@
	@set -e; \
	 E=$$($(X86_32_NM) $^ | awk '/ _kp_end$$/{print $$1}'); \
	 if [ -z "$$E" ]; then echo "  [x86_32] FATAL: _kp_end is missing"; exit 1; fi; \
	 E_DEC=$$(printf '%d' "0x$$E"); \
	 Z=$$(stat -c %s $@); \
	 if [ "$$Z" -ne "$$E_DEC" ]; then \
	   echo "  [x86_32] FATAL: raw blob $$Z != _kp_end $$E_DEC; BSS or a trailing allocated section is missing"; \
	   exit 1; \
	 fi; \
	 echo "  [x86_32] raw blob includes all sections and runtime .bss ($$Z bytes, _kp_end=$$E_DEC)"

${X86_32_TARGET}.elf: ${X86_32_OBJS} kpimg-x86_32.lds
	${X86_32_LD} -m elf_i386 -nostdlib -pie --no-dynamic-linker -z text -z defs -Tkpimg-x86_32.lds -o $@ ${X86_32_OBJS}
	@set -e; \
	 E=$$($(X86_32_NM) $@ | awk '/ kpimg_x86_32_entry$$/{print $$1}'); \
	 if [ "$$E" != "00000000" ]; then \
	   echo "  [x86_32] FATAL: kpimg_x86_32_entry is at 0x$$E, not blob+0"; exit 1; \
	 fi; \
	 TYPE=$$($(X86_32_READELF) -hW $@ | awk '/ Type:/{print $$2}'); \
	 if [ "$$TYPE" != "DYN" ]; then echo "  [x86_32] FATAL: expected a static-PIE DYN image, got $$TYPE"; exit 1; fi; \
	 UNDEF=$$($(X86_32_NM) -u $@); \
	 if [ -n "$$UNDEF" ]; then echo "  [x86_32] FATAL: undefined symbols:"; echo "$$UNDEF"; exit 1; fi; \
	 BAD=$$($(X86_32_READELF) -rW $@ | awk '/R_386_/ && $$3 != "R_386_RELATIVE" {print}'); \
	 if [ -n "$$BAD" ]; then \
	   echo "  [x86_32] FATAL: unsupported runtime relocations (entry.S handles only R_386_RELATIVE):"; \
	   echo "$$BAD"; exit 1; \
	 fi; \
	 if $(X86_32_READELF) -dW $@ | grep -q TEXTREL; then \
	   echo "  [x86_32] FATAL: payload requires text relocations; rebuild all objects with -fpic"; exit 1; \
	 fi; \
	 N=$$($(X86_32_READELF) -rW $@ | grep -c R_386_RELATIVE || true); \
	 S=$$($(X86_32_NM) $@ | awk '/ _kp_rel_start$$/{print $$1}'); \
	 T=$$($(X86_32_NM) $@ | awk '/ _kp_rel_end$$/{print $$1}'); \
	 if [ "$$N" = "0" ] || [ -z "$$S" ] || [ -z "$$T" ] || [ "$$S" = "$$T" ]; then \
	   echo "  [x86_32] FATAL: .rel.dyn range is empty despite $$N dynamic relocations"; exit 1; \
	 fi; \
	 R=$$(( 0x$$T - 0x$$S )); \
	 EXPECTED=$$(( $$N * 8 )); \
	 if [ "$$R" -ne "$$EXPECTED" ]; then \
	   echo "  [x86_32] FATAL: runtime relocation range is $$R bytes, expected $$EXPECTED for $$N entries; check for orphan .rel.* sections"; \
	   exit 1; \
	 fi; \
	 echo "  [x86_32] relocatable static PIE: $$N relative data relocations, no undefined symbols or text relocations"

# The copied x86 transit templates receive their hook_chain_t in r10. GCC
# must not reuse that caller-saved register for stacked arguments before the
# template's inline asm reads it.
x86/hook.x86.o: X86_CFLAGS += -ffixed-r10

x86/%.x86.o: x86/%.c
	${X86_CC} $(X86_CFLAGS) $(X86_INCLUDE) -Iinclude -I. -c -O2 -o $@ $<

x86/%.x86.o: x86/%.S
	${X86_CC} $(X86_CFLAGS) -Iinclude -I. -c -o $@ $<

%.x86.o: %.c
	${X86_CC} $(X86_CFLAGS) $(X86_INCLUDE) -c -O2 -o $@ $<

# puff needs INFLATE_ALOW_INVALID_DISTANCE for the x86 build too
base/puff/puff.x86.o: base/puff/puff.c
	${X86_CC} $(X86_CFLAGS) $(X86_INCLUDE) -c -O2 -DINFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR -o $@ $<

# sha256 with -O0 to prevent compiler optimizations breaking crypto
base/sha256.x86.o: base/sha256.c
	${X86_CC} $(X86_CFLAGS) $(X86_INCLUDE) -c -O0 -o $@ $<

x86_32/%.x86_32.o: x86_32/%.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -Iinclude -I. -c -O2 -o $@ $<

x86_32/%.x86_32.o: x86_32/%.S
	${X86_32_CC} $(X86_32_CFLAGS) -Iinclude -I. -c -o $@ $<

%.x86_32.o: %.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# puff needs INFLATE_ALLOW_INVALID_DISTANCE for the x86_32 build too
base/puff/puff.x86_32.o: base/puff/puff.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -DINFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR -o $@ $<

# sha256 with -O0 to prevent compiler optimizations breaking crypto
base/sha256.x86_32.o: base/sha256.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O0 -o $@ $<

# x86_32 specific predata
base/predata_x86_32.o: base/predata_x86_32.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific syscall
patch/common-x86_32/syscall.x86_32.o: patch/common-x86_32/syscall.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

%.o: %.c
	${CC} $(CFLAGS) $(INCLUDE) -c -O2 -o $@ $<

base/sha256.o: base/sha256.c
	${CC} $(CFLAGS) $(INCLUDE) -c -O0 -o $@ $<

base/puff/puff.o: base/puff/puff.c
	${CC} $(CFLAGS) $(INCLUDE) -c -O2 -DINFLATE_ALLOW_INVALID_DISTANCE_TOOFAR_ARRR -o $@ $<

%.o: %.S
	${CC} $(CFLAGS) $(INCLUDE) -c -o $@ $<

.PHONY: hdr x86 x86_32
hdr:
	cp -Rf patch/include/uapi ../user/
	cp -f ../version ../user/
	cp -f include/preset.h ../tools/

x86: hdr ${X86_TARGET}

x86_32: hdr ${X86_32_TARGET}

.PHONY: clean
clean:
	rm -rf kpimg kpimg.elf kpimg-x86 kpimg-x86.elf
	rm -rf kpimg-x86_32 kpimg-x86_32.elf
	find . -name '*.o' | xargs rm -f

# x86_32 specific shared files
patch/ksyms-x86_32/execv.x86_32.o: patch/ksyms-x86_32/execv.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific task_cred
patch/ksyms-x86_32/task_cred.x86_32.o: patch/ksyms-x86_32/task_cred.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific kp_spinlock
patch/common-x86_32/kp_spinlock.x86_32.o: patch/common-x86_32/kp_spinlock.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific kstorage
patch/common-x86_32/kstorage.x86_32.o: patch/common-x86_32/kstorage.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific selinux_hide
patch/common-x86_32/selinux_hide.x86_32.o: patch/common-x86_32/selinux_hide.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 module
patch/module-x86_32/module.x86_32.o: patch/module-x86_32/module.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 relo
patch/module-x86_32/relo.x86_32.o: patch/module-x86_32/relo.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific supercall
patch/common-x86_32/supercall.x86_32.o: patch/common-x86_32/supercall.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific sucompat
patch/common-x86_32/sucompat.x86_32.o: patch/common-x86_32/sucompat.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific selinux_sepolicy
patch/common-x86_32/selinux_sepolicy.x86_32.o: patch/common-x86_32/selinux_sepolicy.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific secpass
patch/common-x86_32/secpass.x86_32.o: patch/common-x86_32/secpass.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific taskob
patch/common-x86_32/taskob.x86_32.o: patch/common-x86_32/taskob.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific user_event
patch/common-x86_32/user_event.x86_32.o: patch/common-x86_32/user_event.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<

# x86_32 specific test
patch/common-x86_32/test.x86_32.o: patch/common-x86_32/test.c
	${X86_32_CC} $(X86_32_CFLAGS) $(X86_32_INCLUDE) -c -O2 -o $@ $<
