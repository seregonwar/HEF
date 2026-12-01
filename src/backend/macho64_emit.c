/* HEF - Native Apple Silicon ARM64 Mach-O 64-bit W^X MH_PIE Executable Emitter.
 *
 * Emits a fully standalone, 16 KiB-page-aligned Mach-O 64-bit executable with:
 *   - Strict W^X segments: __PAGEZERO (---), __TEXT (R-X), __DATA (RW- zerofill), __LINKEDIT (R--)
 *   - Modern dyld metadata: LC_DYLD_CHAINED_FIXUPS, LC_DYLD_EXPORTS_TRIE, LC_SYMTAB,
 *     LC_DYSYMTAB, LC_LOAD_DYLINKER (/usr/lib/dyld), LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib),
 *     LC_BUILD_VERSION (macOS 12.0 / SDK 15.0), LC_MAIN
 *   - Deterministic embedded SHA-256 ad-hoc LC_CODE_SIGNATURE (CodeDirectory v0x20400,
 *     CS_ADHOC | CS_LINKER_SIGNED, 4 KiB page hashes) so executables run natively on
 *     Apple Silicon without invoking external codesign subprocesses.
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"
#include "hef/crypto.h"

#include <stdlib.h>
#include <string.h>

/* Mach-O 64-bit constants */
#define MH_MAGIC_64_VAL          0xFEEDFACFU
#define CPU_TYPE_ARM64_VAL       0x0100000CU
#define CPU_SUBTYPE_ARM64_ALL    0x00000000U
#define MH_EXECUTE_VAL           2U
#define MH_FLAGS_PIE_STD         0x00200085U /* NOUNDEFS | DYLDLINK | TWOLEVEL | PIE */

#define LC_SEGMENT_64_VAL        0x00000019U
#define LC_SYMTAB_VAL            0x00000002U
#define LC_DYSYMTAB_VAL          0x0000000BU
#define LC_LOAD_DYLIB_VAL        0x0000000CU
#define LC_LOAD_DYLINKER_VAL     0x0000000EU
#define LC_CODE_SIGNATURE_VAL    0x0000001DU
#define LC_BUILD_VERSION_VAL     0x00000032U
#define LC_MAIN_VAL              0x80000028U
#define LC_DYLD_EXPORTS_TRIE_VAL 0x80000033U
#define LC_DYLD_CHAINED_FIX_VAL  0x80000034U

#define VM_PROT_NONE_VAL         0U
#define VM_PROT_READ_VAL         1U
#define VM_PROT_WRITE_VAL        2U
#define VM_PROT_EXEC_VAL         4U

#define S_ZEROFILL_VAL           0x00000001U
#define S_ATTR_PURE_INSNS        0x80000400U /* S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS */

/* Apple Code Signature (Big-Endian) constants */
#define CSMAGIC_CODEDIRECTORY    0xFADE0C02U
#define CSMAGIC_EMBEDDED_SIG     0xFADE0CC0U
#define CSSLOT_CODEDIRECTORY     0U
#define CS_VERSION_EXECSEG       0x00020400U
#define CS_FLAGS_ADHOC_LINKER    0x00020002U /* CS_ADHOC (0x2) | CS_LINKER_SIGNED (0x20000) */
#define CS_HASHTYPE_SHA256       2U
#define CS_PAGE_SHIFT            12U         /* 4096-byte code-sign pages */
#define CS_PAGE_SIZE             4096U
#define CS_EXECSEG_MAIN_BINARY   1ULL
#define CS_CD_HDR_SIZE           88U         /* CodeDirectory v0x20400 fixed header */

static void le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void le64(uint8_t *p, uint64_t v) {
    le32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    le32(p + 4U, (uint32_t)(v >> 32U));
}

static void be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U) & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static void be64(uint8_t *p, uint64_t v) {
    be32(p, (uint32_t)(v >> 32U));
    be32(p + 4U, (uint32_t)(v & 0xFFFFFFFFULL));
}

static void write_seg64(uint8_t *p, const char *segname, uint32_t cmdsize,
                        uint64_t vmaddr, uint64_t vmsize,
                        uint64_t fileoff, uint64_t filesize,
                        uint32_t maxprot, uint32_t initprot, uint32_t nsects) {
    le32(p + 0U,  LC_SEGMENT_64_VAL);
    le32(p + 4U,  cmdsize);
    size_t n = strlen(segname);
    if (n > 16U) n = 16U;
    memcpy(p + 8U, segname, n);
    le64(p + 24U, vmaddr);
    le64(p + 32U, vmsize);
    le64(p + 40U, fileoff);
    le64(p + 48U, filesize);
    le32(p + 56U, maxprot);
    le32(p + 60U, initprot);
    le32(p + 64U, nsects);
    le32(p + 68U, 0U);
}

static void write_sect64(uint8_t *p, const char *sectname, const char *segname,
                         uint64_t addr, uint64_t size, uint32_t offset,
                         uint32_t align_log2, uint32_t flags) {
    size_t n1 = strlen(sectname);
    size_t n2 = strlen(segname);
    if (n1 > 16U) n1 = 16U;
    if (n2 > 16U) n2 = 16U;
    memcpy(p + 0U, sectname, n1);
    memcpy(p + 16U, segname, n2);
    le64(p + 32U, addr);
    le64(p + 40U, size);
    le32(p + 48U, offset);
    le32(p + 52U, align_log2);
    le32(p + 56U, 0U); /* reloff */
    le32(p + 60U, 0U); /* nreloc */
    le32(p + 64U, flags);
    le32(p + 68U, 0U); /* reserved1 */
    le32(p + 72U, 0U); /* reserved2 */
    le32(p + 76U, 0U); /* reserved3 */
}

hef_status_t hef_macho64_emit(const uint8_t *code_buf, size_t code_len,
                              const uint8_t *rodata_buf, size_t rodata_len,
                              uint64_t entry_code_offset,
                              uint64_t data_vaddr,
                              uint64_t data_memsz,
                              uint8_t **out_macho, size_t *out_macho_len,
                              hef_err_t *err) {
    if (code_buf == NULL || code_len == 0U || out_macho == NULL || out_macho_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_macho64_emit");
    }

    uint64_t code_off   = HEF_MACHO_CODE_OFFSET;
    uint64_t rodata_off = hef_elf64_align_up(code_off + (uint64_t)code_len, 16ULL);
    uint64_t text_end   = rodata_off + (uint64_t)rodata_len;
    uint64_t text_size  = hef_elf64_align_up(text_end, HEF_MACHO_PAGE_SIZE);

    uint64_t expected_data_vaddr = HEF_MACHO_TEXT_VMADDR + text_size;
    if (data_vaddr != expected_data_vaddr) {
        return hef_err_set(err, HEF_ERR_CODEGEN,
                           "Mach-O W^X layout mismatch: data_vaddr=0x%llx expected 0x%llx",
                           (unsigned long long)data_vaddr,
                           (unsigned long long)expected_data_vaddr);
    }

    uint64_t data_vmsize = hef_elf64_align_up(data_memsz > 0ULL ? data_memsz : HEF_MACHO_PAGE_SIZE,
                                              HEF_MACHO_PAGE_SIZE);
    uint64_t linkedit_vmaddr  = data_vaddr + data_vmsize;
    uint64_t linkedit_fileoff = text_size;

    /* __LINKEDIT layout:
     *   [0..55]   : LC_DYLD_CHAINED_FIXUPS (32B header + 20B starts_in_image + 4B pad = 56B)
     *   [56..63]  : LC_DYLD_EXPORTS_TRIE   (8B empty trie)
     *   [64..71]  : LC_SYMTAB string table (8B zero-filled)
     *   [72..79]  : 8B pad so LC_CODE_SIGNATURE starts on 16-byte boundary (offset 80)
     *   [80..end] : LC_CODE_SIGNATURE      (SuperBlob + CodeDirectory v0x20400 + SHA-256 page hashes)
     */
    const uint64_t fixups_rel  = 0ULL;
    const uint32_t fixups_sz   = 56U;
    const uint64_t exports_rel = 56ULL;
    const uint32_t exports_sz  = 8U;
    const uint64_t strtab_rel  = 64ULL;
    const uint32_t strtab_sz   = 8U;
    const uint64_t sig_rel     = 80ULL;

    uint64_t sig_fileoff = linkedit_fileoff + sig_rel;
    if (sig_fileoff > HEF_MAX_CONTAINER_BYTES || sig_fileoff > 0xFFFFFFFFULL) {
        return hef_err_set(err, HEF_ERR_LIMIT, "Mach-O binary exceeds size limit");
    }

    static const char k_cs_ident[] = "hef.native";
    const uint32_t ident_len  = (uint32_t)sizeof(k_cs_ident); /* includes NUL terminator = 11 */
    const uint32_t n_slots    = (uint32_t)((sig_fileoff + (uint64_t)(CS_PAGE_SIZE - 1U)) /
                                           (uint64_t)CS_PAGE_SIZE);
    const uint32_t cd_len     = CS_CD_HDR_SIZE + ident_len + n_slots * HEF_SHA256_BYTES;
    const uint32_t super_len  = 20U + cd_len; /* 12B SuperBlob + 8B BlobIndex + CodeDirectory */
    const uint32_t sig_sz     = (uint32_t)hef_elf64_align_up((uint64_t)super_len, 16ULL);

    uint64_t linkedit_filesz = sig_rel + (uint64_t)sig_sz;
    uint64_t linkedit_vmsz   = hef_elf64_align_up(linkedit_filesz, HEF_MACHO_PAGE_SIZE);
    uint64_t total_file      = linkedit_fileoff + linkedit_filesz;

    if (total_file > HEF_MAX_CONTAINER_BYTES) {
        return hef_err_set(err, HEF_ERR_LIMIT, "Mach-O total size exceeds container limit");
    }

    /* Load command sizes (all strictly 8-byte aligned) */
    const uint32_t text_nsects      = (rodata_len > 0U) ? 2U : 1U;
    const uint32_t sz_pagezero      = 72U;
    const uint32_t sz_text_seg      = 72U + text_nsects * 80U;
    const uint32_t sz_data_seg      = 72U + 80U; /* 1 section: __bss (S_ZEROFILL) */
    const uint32_t sz_linkedit_seg  = 72U;
    const uint32_t sz_chained       = 16U;
    const uint32_t sz_exports       = 16U;
    const uint32_t sz_symtab        = 24U;
    const uint32_t sz_dysymtab      = 80U;
    const uint32_t sz_dylinker      = 32U; /* 12B + "/usr/lib/dyld\0" (14B) -> 32B */
    const uint32_t sz_build_ver     = 24U;
    const uint32_t sz_main          = 24U;
    const uint32_t sz_dylib         = 56U; /* 24B + "/usr/lib/libSystem.B.dylib\0" (27B) -> 56B */
    const uint32_t sz_codesig       = 16U;

    const uint32_t ncmds = 13U;
    const uint32_t sizeofcmds = sz_pagezero + sz_text_seg + sz_data_seg + sz_linkedit_seg +
                                sz_chained + sz_exports + sz_symtab + sz_dysymtab +
                                sz_dylinker + sz_build_ver + sz_main + sz_dylib + sz_codesig;

    if (32U + sizeofcmds > code_off) {
        return hef_err_set(err, HEF_ERR_CODEGEN, "Mach-O load commands exceed code offset");
    }

    uint8_t *img = (uint8_t *)calloc(1U, (size_t)total_file);
    if (img == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating Mach-O 64-bit image");
    }

    /* 1. mach_header_64 (32 bytes) */
    le32(img + 0U,  MH_MAGIC_64_VAL);
    le32(img + 4U,  CPU_TYPE_ARM64_VAL);
    le32(img + 8U,  CPU_SUBTYPE_ARM64_ALL);
    le32(img + 12U, MH_EXECUTE_VAL);
    le32(img + 16U, ncmds);
    le32(img + 20U, sizeofcmds);
    le32(img + 24U, MH_FLAGS_PIE_STD);
    le32(img + 28U, 0U);

    uint8_t *cur = img + 32U;

    /* LC 1: __PAGEZERO */
    write_seg64(cur, "__PAGEZERO", sz_pagezero,
                0ULL, HEF_MACHO_TEXT_VMADDR, 0ULL, 0ULL,
                VM_PROT_NONE_VAL, VM_PROT_NONE_VAL, 0U);
    cur += sz_pagezero;

    /* LC 2: __TEXT (R-X, strict W^X) */
    write_seg64(cur, "__TEXT", sz_text_seg,
                HEF_MACHO_TEXT_VMADDR, text_size,
                0ULL, text_size,
                VM_PROT_READ_VAL | VM_PROT_EXEC_VAL,
                VM_PROT_READ_VAL | VM_PROT_EXEC_VAL,
                text_nsects);
    write_sect64(cur + 72U, "__text", "__TEXT",
                 HEF_MACHO_TEXT_VMADDR + code_off, (uint64_t)code_len,
                 (uint32_t)code_off, 2U, S_ATTR_PURE_INSNS);
    if (rodata_len > 0U) {
        write_sect64(cur + 152U, "__const", "__TEXT",
                     HEF_MACHO_TEXT_VMADDR + rodata_off, (uint64_t)rodata_len,
                     (uint32_t)rodata_off, 4U, 0U);
    }
    cur += sz_text_seg;

    /* LC 3: __DATA (RW-, pure zerofill scratchpad, strict W^X) */
    write_seg64(cur, "__DATA", sz_data_seg,
                data_vaddr, data_vmsize,
                0ULL, 0ULL,
                VM_PROT_READ_VAL | VM_PROT_WRITE_VAL,
                VM_PROT_READ_VAL | VM_PROT_WRITE_VAL,
                1U);
    write_sect64(cur + 72U, "__bss", "__DATA",
                 data_vaddr, data_vmsize, 0U, 4U, S_ZEROFILL_VAL);
    cur += sz_data_seg;

    /* LC 4: __LINKEDIT (R--) */
    write_seg64(cur, "__LINKEDIT", sz_linkedit_seg,
                linkedit_vmaddr, linkedit_vmsz,
                linkedit_fileoff, linkedit_filesz,
                VM_PROT_READ_VAL, VM_PROT_READ_VAL, 0U);
    cur += sz_linkedit_seg;

    /* LC 5: LC_DYLD_CHAINED_FIXUPS */
    le32(cur + 0U,  LC_DYLD_CHAINED_FIX_VAL);
    le32(cur + 4U,  sz_chained);
    le32(cur + 8U,  (uint32_t)(linkedit_fileoff + fixups_rel));
    le32(cur + 12U, fixups_sz);
    cur += sz_chained;

    /* LC 6: LC_DYLD_EXPORTS_TRIE */
    le32(cur + 0U,  LC_DYLD_EXPORTS_TRIE_VAL);
    le32(cur + 4U,  sz_exports);
    le32(cur + 8U,  (uint32_t)(linkedit_fileoff + exports_rel));
    le32(cur + 12U, exports_sz);
    cur += sz_exports;

    /* LC 7: LC_SYMTAB */
    le32(cur + 0U,  LC_SYMTAB_VAL);
    le32(cur + 4U,  sz_symtab);
    le32(cur + 8U,  (uint32_t)(linkedit_fileoff + strtab_rel)); /* symoff */
    le32(cur + 12U, 0U);                                        /* nsyms */
    le32(cur + 16U, (uint32_t)(linkedit_fileoff + strtab_rel)); /* stroff */
    le32(cur + 20U, strtab_sz);                                 /* strsize */
    cur += sz_symtab;

    /* LC 8: LC_DYSYMTAB (all zero counts) */
    le32(cur + 0U, LC_DYSYMTAB_VAL);
    le32(cur + 4U, sz_dysymtab);
    cur += sz_dysymtab;

    /* LC 9: LC_LOAD_DYLINKER */
    le32(cur + 0U, LC_LOAD_DYLINKER_VAL);
    le32(cur + 4U, sz_dylinker);
    le32(cur + 8U, 12U);
    memcpy(cur + 12U, "/usr/lib/dyld", 14U);
    cur += sz_dylinker;

    /* LC 10: LC_BUILD_VERSION (macOS 12.0 min, SDK 15.0) */
    le32(cur + 0U,  LC_BUILD_VERSION_VAL);
    le32(cur + 4U,  sz_build_ver);
    le32(cur + 8U,  1U);          /* PLATFORM_MACOS */
    le32(cur + 12U, 0x000C0000U); /* minos 12.0.0 */
    le32(cur + 16U, 0x000F0000U); /* sdk   15.0.0 */
    le32(cur + 20U, 0U);          /* ntools */
    cur += sz_build_ver;

    /* LC 11: LC_MAIN */
    le32(cur + 0U,  LC_MAIN_VAL);
    le32(cur + 4U,  sz_main);
    le64(cur + 8U,  code_off + entry_code_offset);
    le64(cur + 16U, 0ULL); /* default stack size */
    cur += sz_main;

    /* LC 12: LC_LOAD_DYLIB (/usr/lib/libSystem.B.dylib) */
    le32(cur + 0U,  LC_LOAD_DYLIB_VAL);
    le32(cur + 4U,  sz_dylib);
    le32(cur + 8U,  24U);         /* name offset */
    le32(cur + 12U, 2U);          /* timestamp */
    le32(cur + 16U, 0x05470000U); /* current_version 1351.0.0 */
    le32(cur + 20U, 0x00010000U); /* compatibility_version 1.0.0 */
    memcpy(cur + 24U, "/usr/lib/libSystem.B.dylib", 27U);
    cur += sz_dylib;

    /* LC 13: LC_CODE_SIGNATURE */
    le32(cur + 0U,  LC_CODE_SIGNATURE_VAL);
    le32(cur + 4U,  sz_codesig);
    le32(cur + 8U,  (uint32_t)sig_fileoff);
    le32(cur + 12U, sig_sz);

    /* Copy __text & __const payloads */
    memcpy(img + code_off, code_buf, code_len);
    if (rodata_len > 0U && rodata_buf != NULL) {
        memcpy(img + rodata_off, rodata_buf, rodata_len);
    }

    /* Populate __LINKEDIT dyld_chained_fixups_header (0 fixups across 4 segments) */
    uint8_t *fxp = img + linkedit_fileoff + fixups_rel;
    le32(fxp + 0U,  0U);  /* fixups_version */
    le32(fxp + 4U,  32U); /* starts_offset */
    le32(fxp + 8U,  52U); /* imports_offset */
    le32(fxp + 12U, 52U); /* symbols_offset */
    le32(fxp + 16U, 0U);  /* imports_count */
    le32(fxp + 20U, 1U);  /* DYLD_CHAINED_IMPORT */
    le32(fxp + 24U, 0U);  /* symbols_format */
    le32(fxp + 32U, 4U);  /* dyld_chained_starts_in_image.seg_count = 4 */

    /* Populate embedded ad-hoc SHA-256 LC_CODE_SIGNATURE (Big-Endian) */
    uint8_t *sig = img + sig_fileoff;
    be32(sig + 0U,  CSMAGIC_EMBEDDED_SIG);
    be32(sig + 4U,  super_len);
    be32(sig + 8U,  1U); /* 1 blob: CodeDirectory */
    be32(sig + 12U, CSSLOT_CODEDIRECTORY);
    be32(sig + 16U, 20U);

    uint8_t *cd = sig + 20U;
    be32(cd + 0x00U, CSMAGIC_CODEDIRECTORY);
    be32(cd + 0x04U, cd_len);
    be32(cd + 0x08U, CS_VERSION_EXECSEG);
    be32(cd + 0x0CU, CS_FLAGS_ADHOC_LINKER);
    be32(cd + 0x10U, CS_CD_HDR_SIZE + ident_len); /* hashOffset */
    be32(cd + 0x14U, CS_CD_HDR_SIZE);             /* identOffset */
    be32(cd + 0x18U, 0U);                         /* nSpecialSlots */
    be32(cd + 0x1CU, n_slots);                    /* nCodeSlots */
    be32(cd + 0x20U, (uint32_t)sig_fileoff);      /* codeLimit */
    cd[0x24U] = (uint8_t)HEF_SHA256_BYTES;
    cd[0x25U] = (uint8_t)CS_HASHTYPE_SHA256;
    cd[0x26U] = 0U;
    cd[0x27U] = (uint8_t)CS_PAGE_SHIFT;
    be32(cd + 0x28U, 0U);
    be32(cd + 0x2CU, 0U); /* scatterOffset */
    be32(cd + 0x30U, 0U); /* teamOffset */
    be32(cd + 0x34U, 0U); /* spare3 */
    be64(cd + 0x38U, 0ULL); /* codeLimit64 */
    be64(cd + 0x40U, 0ULL); /* execSegBase */
    be64(cd + 0x48U, text_size); /* execSegLimit */
    be64(cd + 0x50U, CS_EXECSEG_MAIN_BINARY); /* execSegFlags */

    memcpy(cd + CS_CD_HDR_SIZE, k_cs_ident, ident_len);

    uint8_t *hash_dst = cd + CS_CD_HDR_SIZE + ident_len;
    for (uint32_t s = 0U; s < n_slots; ++s) {
        uint64_t off = (uint64_t)s * (uint64_t)CS_PAGE_SIZE;
        size_t   len = (size_t)((sig_fileoff - off >= (uint64_t)CS_PAGE_SIZE)
                                    ? (uint64_t)CS_PAGE_SIZE
                                    : (sig_fileoff - off));
        hef_sha256(img + off, len, hash_dst + (size_t)s * HEF_SHA256_BYTES);
    }

    *out_macho     = img;
    *out_macho_len = (size_t)total_file;
    return HEF_OK;
}
