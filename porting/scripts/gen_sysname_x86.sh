#!/bin/bash
# Splice an x86_64 syscall name table into kernel/patch/common/sysname.c,
# generated from the authoritative syscall_64.tbl. The arm64 table stays
# the default; CONFIG_X86_64 builds get the x86_64 mapping (NR -> handler
# name, later resolved with the __x64_ prefix by syscalln_name_addr).
set -e
SYSNAME="/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/patch/common/sysname.c"
cp -f "$SYSNAME" "$SYSNAME.bak"

python3 - <<'EOF'
tbl = "/tmp/syscall_64.tbl"
path = "/mnt/c/Users/user/Desktop/APATCH PORT/KernelPatch/kernel/patch/common/sysname.c"
src = open(path, encoding="utf-8").read()

entries = []
for line in open(tbl, encoding="utf-8"):
    line = line.split("#", 1)[0].strip()
    if not line:
        continue
    parts = line.split()
    if len(parts) < 4 or parts[1] == "x32":
        continue
    nr = int(parts[0])
    if nr >= 460:
        continue
    entries.append((nr, parts[3]))

rows = "".join('    [%d] = { "%s", 0 },\n' % (nr, name) for nr, name in entries)
x86_table = (
    "#ifdef CONFIG_X86_64\n"
    "/* x86_64 syscall numbers (generated from arch/x86/entry/syscalls/syscall_64.tbl) */\n"
    "struct\n"
    "{\n"
    "    const char *name;\n"
    "    uintptr_t addr;\n"
    "} syscall_name_table[460] = {\n"
    + rows +
    "};\n"
    "\n"
    "/* ia32 compat table: filled by the 32-bit phase of the port */\n"
    "struct\n"
    "{\n"
    "    const char *name;\n"
    "    uintptr_t addr;\n"
    "} compat_syscall_name_table[460] = { 0 };\n"
    "#else\n"
)

marker_tables = "struct\n{\n    const char *name;\n    uintptr_t addr;\n} syscall_name_table[460] = {"
assert src.count(marker_tables) == 1, "arm64 table marker not found"
src = src.replace(marker_tables, x86_table + marker_tables, 1)

# close the #else around the arm64 tables: find the end of the compat table
marker_compat_end = "} compat_syscall_name_table[460] = {"
idx = src.index(marker_compat_end)
# find the terminating "};" after that initializer
end = src.index("};", idx)
src = src[: end + 2] + "\n#endif\n" + src[end + 2 :]

open(path, "w", encoding="utf-8").write(src)
print("sysname.c spliced OK")
EOF

grep -c "CONFIG_X86_64" "$SYSNAME"
echo "x86_64 rows: $(grep -cE '^\s*\[[0-9]+\] = \{ "sys_' "$SYSNAME")"
