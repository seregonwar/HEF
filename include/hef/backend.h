/* HEF - Native machine-code backends (x86-64 & ARM64) and W^X ELF64 emitter.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_BACKEND_H
#define HEF_BACKEND_H

#include "hef/format.h"
#include "hef/hla.h"
#include "hef/types.h"

#define HEF_BACKEND_X86_64_VERSION  "x86_64-elf64-v1"
#define HEF_BACKEND_AARCH64_VERSION "aarch64-elf64-v1"

/* Standard Linux ELF64 virtual memory layout (strict W^X: RX code+rodata, RW scratch data) */
#define HEF_ELF_PAGE_SIZE      0x10000ULL /* 64 KiB alignment: valid on 4 KiB & 64 KiB kernels */
#define HEF_ELF_BASE_VADDR     0x400000ULL
#define HEF_ELF_HDR_TOTAL_SIZE 240ULL     /* 64B Ehdr + 3*56B Phdr (RX, RW, GNU_STACK) + 8B pad */

typedef struct {
    hef_isa_t         isa;
    hef_opt_profile_t profile;
    uint64_t          hw_features;     /* Active HEF_HW_FEAT_* bits */
    uint8_t          *elf_bytes;       /* Owned standalone W^X ELF64 binary */
    size_t            elf_len;
    uint32_t          code_bytes;
    uint32_t          rodata_bytes;
    uint32_t          translated_insts;
    uint64_t          codegen_ns;
    fci_digest_t      elf_blake3;
} hef_native_artifact_t;

void hef_native_artifact_free(hef_native_artifact_t *art);

/* Low-level ELF64 W^X executable packager shared by both native backends.
 * Segment 0 (PF_R | PF_X): ELF headers + code_buf + rodata_buf (base HEF_ELF_BASE_VADDR).
 * Segment 1 (PF_R | PF_W): Zero-initialized scratch data (HEF_SCRATCH_MEM_BYTES) on next page. */
hef_status_t hef_elf64_emit(hef_isa_t isa,
                            const uint8_t *code_buf, size_t code_len,
                            const uint8_t *rodata_buf, size_t rodata_len,
                            uint64_t entry_code_offset,
                            uint64_t data_vaddr,
                            uint64_t data_memsz,
                            uint8_t **out_elf, size_t *out_elf_len,
                            hef_err_t *err);

/* Compute the exact virtual addresses used by both backends and ELF64 emitter */
static inline uint64_t hef_elf64_code_vaddr(void) {
    return HEF_ELF_BASE_VADDR + HEF_ELF_HDR_TOTAL_SIZE;
}

static inline uint64_t hef_elf64_align_up(uint64_t v, uint64_t align) {
    return (v + align - 1ULL) & ~(align - 1ULL);
}

/* Backend entry points (both consume the same verified Canonical HLA + Fast Path Map) */
hef_status_t hef_backend_emit_x86_64(const hef_hla_prog_t *prog,
                                     const hef_fpm_t *fpm,
                                     hef_opt_profile_t profile,
                                     hef_native_artifact_t *out,
                                     hef_err_t *err);

hef_status_t hef_backend_emit_aarch64(const hef_hla_prog_t *prog,
                                      const hef_fpm_t *fpm,
                                      hef_opt_profile_t profile,
                                      hef_native_artifact_t *out,
                                      hef_err_t *err);

/* Unified backend dispatcher */
hef_status_t hef_backend_compile(hef_isa_t target_isa,
                                 const hef_hla_prog_t *prog,
                                 const hef_fpm_t *fpm,
                                 hef_opt_profile_t profile,
                                 hef_native_artifact_t *out,
                                 hef_err_t *err);

const char *hef_backend_version_str(hef_isa_t isa);

#endif /* HEF_BACKEND_H */
