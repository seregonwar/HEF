/* HEF - Strict W^X static Linux ELF64 packager & backend dispatcher.
 * Emits 3 program headers:
 *   0: PT_LOAD      (PF_R | PF_X) — ELF headers + native machine code + rodata
 *   1: PT_LOAD      (PF_R | PF_W) — zero-initialized scratch memory on next 64 KiB page
 *   2: PT_GNU_STACK (PF_R | PF_W) — strictly non-executable stack
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"

#include "fastci/hash.h"

#include <stdlib.h>
#include <string.h>

#define ELF_ET_EXEC      2U
#define ELF_EM_X86_64    62U
#define ELF_EM_AARCH64   183U
#define ELF_PT_LOAD      1U
#define ELF_PT_GNU_STACK 0x6474E551U
#define ELF_PF_X         1U
#define ELF_PF_W         2U
#define ELF_PF_R         4U

static void wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void wr64(uint8_t *p, uint64_t v) {
    wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr32(p + 4, (uint32_t)(v >> 32U));
}

static void write_phdr(uint8_t *p, uint32_t type, uint32_t flags,
                       uint64_t offset, uint64_t vaddr, uint64_t paddr,
                       uint64_t filesz, uint64_t memsz, uint64_t align) {
    wr32(p + 0U,  type);
    wr32(p + 4U,  flags);
    wr64(p + 8U,  offset);
    wr64(p + 16U, vaddr);
    wr64(p + 24U, paddr);
    wr64(p + 32U, filesz);
    wr64(p + 40U, memsz);
    wr64(p + 48U, align);
}

void hef_native_artifact_free(hef_native_artifact_t *art) {
    if (art == NULL) {
        return;
    }
    free(art->elf_bytes);
    memset(art, 0, sizeof(*art));
}

const char *hef_backend_version_str_ex(hef_isa_t isa, hef_exe_format_t fmt) {
    switch (isa) {
        case HEF_ISA_X86_64:
            return (fmt == HEF_EXE_PE64) ? HEF_BACKEND_X86_64_PE64_VERSION
                                         : HEF_BACKEND_X86_64_VERSION;
        case HEF_ISA_AARCH64:
            return (fmt == HEF_EXE_MACHO64) ? HEF_BACKEND_AARCH64_MACHO_VERSION
                                            : HEF_BACKEND_AARCH64_VERSION;
        default:
            return "unknown-backend";
    }
}

const char *hef_backend_version_str(hef_isa_t isa) {
    return hef_backend_version_str_ex(isa, hef_host_exe_format());
}

hef_status_t hef_elf64_emit(hef_isa_t isa,
                            const uint8_t *code_buf, size_t code_len,
                            const uint8_t *rodata_buf, size_t rodata_len,
                            uint64_t entry_code_offset,
                            uint64_t data_vaddr,
                            uint64_t data_memsz,
                            uint8_t **out_elf, size_t *out_elf_len,
                            hef_err_t *err) {
    if (code_buf == NULL || code_len == 0U || out_elf == NULL || out_elf_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_elf64_emit");
    }
    uint16_t e_machine = 0U;
    if (isa == HEF_ISA_X86_64) {
        e_machine = ELF_EM_X86_64;
    } else if (isa == HEF_ISA_AARCH64) {
        e_machine = ELF_EM_AARCH64;
    } else {
        return hef_err_set(err, HEF_ERR_UNSUP, "unsupported ELF64 target ISA %d", (int)isa);
    }

    uint64_t code_off   = HEF_ELF_HDR_TOTAL_SIZE;
    uint64_t rodata_off = hef_elf64_align_up(code_off + (uint64_t)code_len, 16ULL);
    uint64_t total_file = rodata_off + (uint64_t)rodata_len;

    if (total_file > HEF_MAX_CONTAINER_BYTES) {
        return hef_err_set(err, HEF_ERR_LIMIT, "emitted ELF64 exceeds size limit");
    }
    if (data_vaddr < hef_elf64_align_up(HEF_ELF_BASE_VADDR + total_file, HEF_ELF_PAGE_SIZE)) {
        return hef_err_set(err, HEF_ERR_CODEGEN, "W^X violation: RW data overlaps RX segment page");
    }

    uint8_t *elf = (uint8_t *)calloc(1U, (size_t)total_file);
    if (elf == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating ELF64 image");
    }

    /* ELF64 Header (64 bytes) */
    elf[0] = 0x7FU;
    elf[1] = 'E';
    elf[2] = 'L';
    elf[3] = 'F';
    elf[4] = 2U; /* ELFCLASS64 */
    elf[5] = 1U; /* ELFDATA2LSB */
    elf[6] = 1U; /* EV_CURRENT */
    elf[7] = 0U; /* ELFOSABI_NONE (System V) */
    wr16(elf + 16U, ELF_ET_EXEC);
    wr16(elf + 18U, e_machine);
    wr32(elf + 20U, 1U); /* e_version = EV_CURRENT */
    wr64(elf + 24U, HEF_ELF_BASE_VADDR + code_off + entry_code_offset); /* e_entry */
    wr64(elf + 32U, 64ULL); /* e_phoff */
    wr64(elf + 40U, 0ULL);  /* e_shoff */
    wr32(elf + 48U, 0U);    /* e_flags */
    wr16(elf + 52U, 64U);   /* e_ehsize */
    wr16(elf + 54U, 56U);   /* e_phentsize */
    wr16(elf + 56U, 3U);    /* e_phnum = 3 (RX load, RW bss, GNU_STACK RW) */
    wr16(elf + 58U, 0U);
    wr16(elf + 60U, 0U);
    wr16(elf + 62U, 0U);

    /* Phdr 0: PT_LOAD (PF_R | PF_X) — headers + native code + rodata */
    write_phdr(elf + 64U,
               ELF_PT_LOAD,
               ELF_PF_R | ELF_PF_X,
               0ULL,
               HEF_ELF_BASE_VADDR,
               HEF_ELF_BASE_VADDR,
               total_file,
               total_file,
               HEF_ELF_PAGE_SIZE);

    /* Phdr 1: PT_LOAD (PF_R | PF_W) — zero-initialized scratch memory on separate page */
    write_phdr(elf + 64U + 56U,
               ELF_PT_LOAD,
               ELF_PF_R | ELF_PF_W,
               0ULL,
               data_vaddr,
               data_vaddr,
               0ULL,
               data_memsz,
               HEF_ELF_PAGE_SIZE);

    /* Phdr 2: PT_GNU_STACK (PF_R | PF_W) — non-executable stack */
    write_phdr(elf + 64U + 112U,
               ELF_PT_GNU_STACK,
               ELF_PF_R | ELF_PF_W,
               0ULL, 0ULL, 0ULL, 0ULL, 0ULL, 16ULL);

    memcpy(elf + code_off, code_buf, code_len);
    if (rodata_len > 0U && rodata_buf != NULL) {
        memcpy(elf + rodata_off, rodata_buf, rodata_len);
    }

    *out_elf     = elf;
    *out_elf_len = (size_t)total_file;
    return HEF_OK;
}

hef_status_t hef_backend_compile_ex(hef_isa_t target_isa,
                                    hef_exe_format_t exe_format,
                                    const hef_hla_prog_t *prog,
                                    const hef_fpm_t *fpm,
                                    hef_opt_profile_t profile,
                                    hef_native_artifact_t *out,
                                    hef_err_t *err) {
    if (prog == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_backend_compile_ex");
    }
    if (!prog->is_canonical) {
        return hef_err_set(err, HEF_ERR_VERIFY,
                           "native backend requires verified canonical HLA");
    }
    switch (target_isa) {
        case HEF_ISA_X86_64:
            return hef_backend_emit_x86_64_ex(prog, fpm, profile, exe_format, out, err);
        case HEF_ISA_AARCH64:
            return hef_backend_emit_aarch64_ex(prog, fpm, profile, exe_format, out, err);
        default:
            return hef_err_set(err, HEF_ERR_UNSUP, "unsupported backend ISA %d", (int)target_isa);
    }
}

hef_status_t hef_backend_compile(hef_isa_t target_isa,
                                 const hef_hla_prog_t *prog,
                                 const hef_fpm_t *fpm,
                                 hef_opt_profile_t profile,
                                 hef_native_artifact_t *out,
                                 hef_err_t *err) {
    return hef_backend_compile_ex(target_isa, HEF_EXE_ELF64, prog, fpm, profile, out, err);
}
