/* HEF - Native machine-code backends (x86-64 & ARM64) and W^X native emitters (ELF64, Mach-O64, PE32+).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_BACKEND_H
#define HEF_BACKEND_H

#include "hef/format.h"
#include "hef/hla.h"
#include "hef/types.h"

#define HEF_BACKEND_X86_64_VERSION        "x86_64-elf64-v1"
#define HEF_BACKEND_X86_64_PE64_VERSION   "x86_64-pe64-v1"
#define HEF_BACKEND_AARCH64_VERSION       "aarch64-elf64-v1"
#define HEF_BACKEND_AARCH64_MACHO_VERSION "aarch64-macho64-v1"

/* Standard Linux ELF64 virtual memory layout (strict W^X: RX code+rodata, RW scratch data) */
#define HEF_ELF_PAGE_SIZE      0x10000ULL /* 64 KiB alignment: valid on 4 KiB & 64 KiB kernels */
#define HEF_ELF_BASE_VADDR     0x400000ULL
#define HEF_ELF_HDR_TOTAL_SIZE 240ULL     /* 64B Ehdr + 3*56B Phdr (RX, RW, GNU_STACK) + 8B pad */

/* Apple Silicon macOS Mach-O 64-bit virtual memory layout (16 KiB pages, MH_PIE, W^X) */
#define HEF_MACHO_PAGE_SIZE    0x4000ULL
#define HEF_MACHO_TEXT_VMADDR  0x100000000ULL
#define HEF_MACHO_CODE_OFFSET  0x1000ULL

/* Windows x64 PE32+ (.exe) virtual memory layout (4 KiB pages, DYNAMIC_BASE + NX_COMPAT, W^X) */
#define HEF_PE64_FILE_ALIGN       0x200U
#define HEF_PE64_SECT_ALIGN       0x1000U
#define HEF_PE64_IMAGE_BASE       0x0000000140000000ULL
#define HEF_PE64_TEXT_RVA         0x1000U
#define HEF_PE64_HDR_SIZE         0x200U
#define HEF_PE64_IMPORT_META_SIZE 0x100U

typedef enum {
    HEF_PE64_IAT_EXIT_PROCESS = 0,
    HEF_PE64_IAT_GET_STD_HANDLE = 1,
    HEF_PE64_IAT_WRITE_FILE = 2,
    HEF_PE64_IAT_QPC = 3,
    HEF_PE64_IAT_QPF = 4,
    HEF_PE64_IAT_COUNT = 5
} hef_pe64_iat_slot_t;

typedef enum {
    HEF_EXE_ELF64   = 0, /* Linux static W^X ELF64 */
    HEF_EXE_MACHO64 = 1, /* macOS Apple Silicon ARM64 MH_PIE Mach-O 64-bit */
    HEF_EXE_PE64    = 2  /* Windows x64 DYNAMIC_BASE + NX_COMPAT W^X PE32+ */
} hef_exe_format_t;

typedef struct {
    hef_isa_t         isa;
    hef_exe_format_t  exe_format;
    hef_opt_profile_t profile;
    uint64_t          hw_features;     /* Active HEF_HW_FEAT_* bits */
    uint8_t          *elf_bytes;       /* Owned standalone W^X native binary (ELF64, Mach-O64, or PE32+) */
    size_t            elf_len;
    uint32_t          code_bytes;
    uint32_t          rodata_bytes;
    uint32_t          translated_insts;
    uint64_t          codegen_ns;
    fci_digest_t      elf_blake3;
} hef_native_artifact_t;

void hef_native_artifact_free(hef_native_artifact_t *art);

/* Low-level ELF64 W^X executable packager shared by Linux native backends.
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

/* Low-level Mach-O 64-bit ARM64 W^X MH_PIE executable packager with embedded
 * SHA-256 ad-hoc LC_CODE_SIGNATURE (CodeDirectory v0x20400) for Apple Silicon. */
hef_status_t hef_macho64_emit(const uint8_t *code_buf, size_t code_len,
                              const uint8_t *rodata_buf, size_t rodata_len,
                              uint64_t entry_code_offset,
                              uint64_t data_vaddr,
                              uint64_t data_memsz,
                              uint8_t **out_macho, size_t *out_macho_len,
                              hef_err_t *err);

/* Low-level Windows x64 PE32+ W^X executable packager (DYNAMIC_BASE | HIGH_ENTROPY_VA | NX_COMPAT). */
hef_status_t hef_pe64_emit(const uint8_t *code_buf, size_t code_len,
                           const uint8_t *rodata_buf, size_t rodata_len,
                           uint64_t entry_code_offset,
                           uint32_t data_memsz,
                           uint8_t **out_pe, size_t *out_pe_len,
                           hef_err_t *err);

/* Compute the exact virtual addresses used by both backends and emitters */
static inline uint64_t hef_elf64_code_vaddr(void) {
    return HEF_ELF_BASE_VADDR + HEF_ELF_HDR_TOTAL_SIZE;
}

static inline uint64_t hef_macho64_code_vaddr(void) {
    return HEF_MACHO_TEXT_VMADDR + HEF_MACHO_CODE_OFFSET;
}

static inline uint64_t hef_elf64_align_up(uint64_t v, uint64_t align) {
    return (v + align - 1ULL) & ~(align - 1ULL);
}

static inline hef_exe_format_t hef_host_exe_format(void) {
#if defined(__APPLE__)
    return HEF_EXE_MACHO64;
#elif defined(_WIN32)
    return HEF_EXE_PE64;
#else
    return HEF_EXE_ELF64;
#endif
}

/* Backend entry points (all consume the same verified Canonical HLA + Fast Path Map) */
hef_status_t hef_backend_emit_x86_64_ex(const hef_hla_prog_t *prog,
                                        const hef_fpm_t *fpm,
                                        hef_opt_profile_t profile,
                                        hef_exe_format_t exe_format,
                                        hef_native_artifact_t *out,
                                        hef_err_t *err);

hef_status_t hef_backend_emit_x86_64(const hef_hla_prog_t *prog,
                                     const hef_fpm_t *fpm,
                                     hef_opt_profile_t profile,
                                     hef_native_artifact_t *out,
                                     hef_err_t *err);

hef_status_t hef_backend_emit_aarch64_ex(const hef_hla_prog_t *prog,
                                         const hef_fpm_t *fpm,
                                         hef_opt_profile_t profile,
                                         hef_exe_format_t exe_format,
                                         hef_native_artifact_t *out,
                                         hef_err_t *err);

hef_status_t hef_backend_emit_aarch64(const hef_hla_prog_t *prog,
                                      const hef_fpm_t *fpm,
                                      hef_opt_profile_t profile,
                                      hef_native_artifact_t *out,
                                      hef_err_t *err);

/* Unified backend dispatchers */
hef_status_t hef_backend_compile_ex(hef_isa_t target_isa,
                                    hef_exe_format_t exe_format,
                                    const hef_hla_prog_t *prog,
                                    const hef_fpm_t *fpm,
                                    hef_opt_profile_t profile,
                                    hef_native_artifact_t *out,
                                    hef_err_t *err);

hef_status_t hef_backend_compile(hef_isa_t target_isa,
                                 const hef_hla_prog_t *prog,
                                 const hef_fpm_t *fpm,
                                 hef_opt_profile_t profile,
                                 hef_native_artifact_t *out,
                                 hef_err_t *err);

const char *hef_backend_version_str(hef_isa_t isa);
const char *hef_backend_version_str_ex(hef_isa_t isa, hef_exe_format_t fmt);

#endif /* HEF_BACKEND_H */
