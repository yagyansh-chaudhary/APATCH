set pagination off
break x86_64.c:2372
run
print image->elf
print ((Elf64_Ehdr*)image->elf)->e_phnum
print *(Elf64_Phdr*)((char*)image->elf + ((Elf64_Ehdr*)image->elf)->e_phoff)@6
print image->phys_base
print image->virt_base
print payload_flat_offset
print trampoline_flat_offset
print payload_entry
print start_kernel_offset
bt
