/* Fixed patch_update_x86 function with extras support */
static int patch_update_x86(const char *kimg_path, const char *kpimg_path, const char *out_path,
                            const char *superkey, bool root_key, const char **additional,
                            extra_config_t *extra_configs, int extra_config_num)
{
    x86_bzimage_t image;
    if (load_x86_bzimage(kimg_path, &image)) {
        tools_loge("load x86 bzImage failed\n");
        return -1;
    }

    char *kpimg = NULL;
    int kpimg_len = 0;
    read_file(kpimg_path, &kpimg, &kpimg_len);
    if (kpimg_len < (int)sizeof(preset_t)) {
        tools_loge("x86 kpimg is too small\n");
        free(kpimg);
        free_x86_bzimage(&image);
        return -1;
    }

    preset_t *preset = (preset_t *)kpimg;
    char magic[MAGIC_LEN] = KP_MAGIC;
    if (memcmp(preset->header.magic, magic, MAGIC_LEN) ||
        !(preset->header.config_flags & CONFIG_FLAG_X86_64)) {
        tools_loge("kpimg is not an x86_64 payload\n");
        free(kpimg);
        free_x86_bzimage(&image);
        return -1;
    }

    setup_preset_t *setup = &preset->setup;
    memset(setup, 0, sizeof(*setup));
    kallsym_t kallsym = { 0 };
    int kver = 0;
    if (!find_linux_banner(&kallsym, image.flat, image.flat_size, &kver)) {
        setup->kernel_version.major = kallsym.version.major;
        setup->kernel_version.minor = kallsym.version.minor;
        setup->kernel_version.patch = kallsym.version.patch;
    }

    bool is_android = !!(preset->header.config_flags & CONFIG_ANDROID);

    if (!root_key) {
        strncpy((char *)setup->superkey, superkey, SUPER_KEY_LEN - 1);
    } else if (superkey && superkey[0]) {
        BYTE digest[SHA256_BLOCK_SIZE];
        SHA256_CTX ctx;
        sha256_init(&ctx);
        sha256_update(&ctx, (const BYTE *)superkey, strnlen(superkey, SUPER_KEY_LEN));
        sha256_final(&ctx, digest);
        memcpy(setup->root_superkey, digest, ROOT_SUPER_KEY_HASH_LEN);
    }

    /* Populate the architecture-neutral bootstrap symbols used by the first
       x86 runtime stage. They remain flat-image offsets, matching arm64's
       kernel-relative preset convention. Missing optional symbols are zero. */
    if (fillin_patch_config(&kallsym, image.flat, (int)image.flat_size, &setup->patch_config, 0, is_android, false)) {
        tools_loge("fillin_patch_config failed for x86\n");
        free(kpimg);
        free_x86_bzimage(&image);
        return -1;
    }
    if (setup->patch_config.kallsyms_lookup_name) {
        setup->kallsyms_lookup_name_offset = (int64_t)setup->patch_config.kallsyms_lookup_name;
    }
    if (setup->patch_config.printk) {
        setup->printk_offset = (int64_t)setup->patch_config.printk;
    }
    /* The x86 runtime bootstraps every other symbol through
       kallsyms_lookup_name at boot; a kernel without it cannot be patched
       into anything useful, so refuse instead of shipping a dead patch. */
    if (!setup->kallsyms_lookup_name_offset) {
        tools_loge("x86 kernel has no usable kallsyms_lookup_name symbol\n");
        free(kpimg);
        free_x86_bzimage(&image);
        return -1;
    }

    /* Calculate extra size if any */
    int extra_size = 0;
    for (int i = 0; i < extra_config_num; i++) {
        extra_config_t *config = extra_configs + i;
        patch_extra_item_t *item = config->item;
        extra_size += sizeof(*item);
        if (item->args_size > 0) extra_size += item->args_size;
        extra_size += item->con_size;
    }
    /* Add terminating empty extra item */
    extra_size += sizeof(patch_extra_item_t);

    setup->extra_size = extra_size;

    int rc = inject_x86_kpimg_with_extra(&image, kpimg, kpimg_len, extra_configs, extra_config_num);
    if (!rc) rc = write_x86_bzimage(&image, out_path);
    if (!rc) tools_logi("x86 patch done: %s\n", out_path);

    free(kpimg);
    free_x86_bzimage(&image);
    return rc;
}
