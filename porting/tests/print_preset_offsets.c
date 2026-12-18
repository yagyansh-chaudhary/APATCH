#include <stdio.h>
#include <stddef.h>
#include "preset.h"

int main(void)
{
    printf("sizeof(preset_t)=%zu\n", sizeof(preset_t));
    printf("sizeof(setup_preset_t)=%zu\n", sizeof(setup_preset_t));
    printf("setup_offset=%zu\n", offsetof(setup_preset_t, setup_offset));
    printf("kpimg_size=%zu\n", offsetof(setup_preset_t, kpimg_size));
    printf("x86_orig_text_filesz=%zu\n", offsetof(setup_preset_t, x86_orig_text_filesz));
    printf("x86_extended_size=%zu\n", offsetof(setup_preset_t, x86_extended_size));
    printf("x86_orig_payload_size=%zu\n", offsetof(setup_preset_t, x86_orig_payload_size));
    printf("x86_orig_memsz=%zu\n", offsetof(setup_preset_t, x86_orig_memsz));
    return 0;
}
