set pagination off
break x86_move_elf_tail
run
info args
print insert_file
print delta
print image->elf_size
print/x image->elf
bt
