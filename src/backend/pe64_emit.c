/* HEF - Strict W^X standalone Windows x64 PE32+ (.exe) emitter.
 * Emits a position-independent (RIP-relative) 64-bit PE32+ console executable with:
 *   - .text  (R | X): native x86-64 machine code (zero absolute addresses, never writable)
 *   - .rdata (R)    : KERNEL32.dll IAT + Import Directory + ILT + program rodata (never W/X)
 *   - .data  (R | W): zero-initialized scratch memory (HEF_SCRATCH_MEM_BYTES, never executable)
 *   - DllCharacteristics: HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT (ASLR + DEP)
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"

#include <stdlib.h>
#include <string.h>

#define PE_DOS_MAGIC        0x5A4DU
#define PE_NT_SIGNATURE     0x00004550U /* "PE\0\0" */
#define PE_MACHINE_AMD64    0x8664U
#define PE_OPT_MAGIC_PE64   0x020BU

#define PE_CHAR_EXEC_IMAGE  0x0002U
#define PE_CHAR_LARGE_ADDR  0x0020U

#define PE_SUBSYS_CUI       3U

#define PE_DLL_HIGH_ENTROPY 0x0020U
#define PE_DLL_DYNAMIC_BASE 0x0040U
#define PE_DLL_NX_COMPAT    0x0100U

#define PE_SCN_CNT_CODE     0x00000020U
#define PE_SCN_CNT_IDATA    0x00000040U
#define PE_SCN_CNT_UDATA    0x00000080U
#define PE_SCN_MEM_EXECUTE  0x20000000U
#define PE_SCN_MEM_READ     0x40000000U
#define PE_SCN_MEM_WRITE    0x80000000U

/* Fixed offsets inside .rdata for KERNEL32.dll import structures */
#define PE_RDATA_IAT_OFF     0x000U /* 5 slots * 8B + 8B NULL = 48B */
#define PE_RDATA_IAT_SIZE    ((HEF_PE64_IAT_COUNT + 1U) * 8U)
#define PE_RDATA_IDIR_OFF    0x030U /* 2 * 20B (KERNEL32 + terminator) = 40B */
#define PE_RDATA_IDIR_SIZE   40U
#define PE_RDATA_ILT_OFF     0x058U /* 5 slots * 8B + 8B NULL = 48B */
#define PE_RDATA_STR_OFF     0x088U /* "KERNEL32.dll\0" + 5 Hint/Name entries (< 0x100) */

static void pe_wr16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void pe_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void pe_wr64(uint8_t *p, uint64_t v) {
    pe_wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    pe_wr32(p + 4U, (uint32_t)(v >> 32U));
}

static void pe_write_section(uint8_t *p, const char *name,
                             uint32_t vsize, uint32_t vaddr,
                             uint32_t raw_size, uint32_t raw_ptr,
                             uint32_t chars) {
    size_t nlen = strlen(name);
    if (nlen > 8U) nlen = 8U;
    memcpy(p, name, nlen);
    pe_wr32(p + 8U,  vsize);
    pe_wr32(p + 12U, vaddr);
    pe_wr32(p + 16U, raw_size);
    pe_wr32(p + 20U, raw_ptr);
    pe_wr32(p + 36U, chars);
}

hef_status_t hef_pe64_emit(const uint8_t *code_buf, size_t code_len,
                           const uint8_t *rodata_buf, size_t rodata_len,
                           uint64_t entry_code_offset,
                           uint32_t data_memsz,
                           uint8_t **out_pe, size_t *out_pe_len,
                           hef_err_t *err) {
    if (code_buf == NULL || code_len == 0U || out_pe == NULL || out_pe_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_pe64_emit");
    }
    if (entry_code_offset >= code_len) {
        return hef_err_set(err, HEF_ERR_CODEGEN, "PE64 entry offset out of range");
    }
    if (data_memsz == 0U) {
        data_memsz = HEF_SCRATCH_MEM_BYTES;
    }

    uint64_t text_rva_64   = HEF_PE64_TEXT_RVA;
    uint64_t text_vsize_64 = (uint64_t)code_len;
    uint64_t text_raw_64   = hef_elf64_align_up(text_vsize_64, HEF_PE64_FILE_ALIGN);
    uint64_t text_foff_64  = HEF_PE64_HDR_SIZE;

    uint64_t rdata_rva_64   = hef_elf64_align_up(text_rva_64 + text_vsize_64, HEF_PE64_SECT_ALIGN);
    uint64_t rdata_vsize_64 = (uint64_t)HEF_PE64_IMPORT_META_SIZE + (uint64_t)rodata_len;
    uint64_t rdata_raw_64   = hef_elf64_align_up(rdata_vsize_64, HEF_PE64_FILE_ALIGN);
    uint64_t rdata_foff_64  = text_foff_64 + text_raw_64;

    uint64_t data_rva_64    = hef_elf64_align_up(rdata_rva_64 + rdata_vsize_64, HEF_PE64_SECT_ALIGN);
    uint64_t data_vsize_64  = (uint64_t)data_memsz;
    uint64_t image_size_64  = hef_elf64_align_up(data_rva_64 + data_vsize_64, HEF_PE64_SECT_ALIGN);
    uint64_t total_file_64  = rdata_foff_64 + rdata_raw_64;

    if (total_file_64 > HEF_MAX_CONTAINER_BYTES || image_size_64 > 0x40000000ULL) {
        return hef_err_set(err, HEF_ERR_LIMIT, "emitted PE32+ image exceeds size ceiling");
    }

    uint32_t text_rva    = (uint32_t)text_rva_64;
    uint32_t text_vsize  = (uint32_t)text_vsize_64;
    uint32_t text_raw    = (uint32_t)text_raw_64;
    uint32_t text_foff   = (uint32_t)text_foff_64;

    uint32_t rdata_rva   = (uint32_t)rdata_rva_64;
    uint32_t rdata_vsize = (uint32_t)rdata_vsize_64;
    uint32_t rdata_raw   = (uint32_t)rdata_raw_64;
    uint32_t rdata_foff  = (uint32_t)rdata_foff_64;

    uint32_t data_rva    = (uint32_t)data_rva_64;
    uint32_t data_vsize  = (uint32_t)data_vsize_64;
    uint32_t image_size  = (uint32_t)image_size_64;

    uint8_t *pe = (uint8_t *)calloc(1U, (size_t)total_file_64);
    if (pe == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating PE32+ image");
    }

    /* 1. Minimal DOS Header (64 bytes, e_lfanew = 0x40) */
    pe_wr16(pe + 0x00U, PE_DOS_MAGIC);
    pe_wr32(pe + 0x3CU, 0x00000040U);

    /* 2. PE Signature + COFF File Header (at 0x40) */
    uint8_t *nt = pe + 0x40U;
    pe_wr32(nt + 0x00U, PE_NT_SIGNATURE);
    uint8_t *coff = nt + 0x04U;
    pe_wr16(coff + 0U,  PE_MACHINE_AMD64);
    pe_wr16(coff + 2U,  3U);    /* NumberOfSections: .text, .rdata, .data */
    pe_wr32(coff + 4U,  0U);    /* TimeDateStamp: 0 for deterministic builds */
    pe_wr32(coff + 8U,  0U);    /* PointerToSymbolTable */
    pe_wr32(coff + 12U, 0U);    /* NumberOfSymbols */
    pe_wr16(coff + 16U, 240U);  /* SizeOfOptionalHeader (PE32+ = 0xF0) */
    pe_wr16(coff + 18U, (uint16_t)(PE_CHAR_EXEC_IMAGE | PE_CHAR_LARGE_ADDR));

    /* 3. Optional Header PE32+ (240 bytes, at 0x58) */
    uint8_t *opt = coff + 20U;
    pe_wr16(opt + 0U,   PE_OPT_MAGIC_PE64);
    opt[2] = 14U; /* MajorLinkerVersion */
    opt[3] = 0U;  /* MinorLinkerVersion */
    pe_wr32(opt + 4U,   text_raw);
    pe_wr32(opt + 8U,   rdata_raw);
    pe_wr32(opt + 12U,  data_vsize);
    pe_wr32(opt + 16U,  text_rva + (uint32_t)entry_code_offset);
    pe_wr32(opt + 20U,  text_rva);
    pe_wr64(opt + 24U,  HEF_PE64_IMAGE_BASE);
    pe_wr32(opt + 32U,  HEF_PE64_SECT_ALIGN);
    pe_wr32(opt + 36U,  HEF_PE64_FILE_ALIGN);
    pe_wr16(opt + 40U,  6U);    /* MajorOperatingSystemVersion */
    pe_wr16(opt + 42U,  0U);
    pe_wr16(opt + 44U,  0U);    /* MajorImageVersion */
    pe_wr16(opt + 46U,  2U);    /* MinorImageVersion */
    pe_wr16(opt + 48U,  6U);    /* MajorSubsystemVersion */
    pe_wr16(opt + 50U,  0U);
    pe_wr32(opt + 52U,  0U);    /* Win32VersionValue */
    pe_wr32(opt + 56U,  image_size);
    pe_wr32(opt + 60U,  HEF_PE64_HDR_SIZE);
    pe_wr32(opt + 64U,  0U);    /* CheckSum */
    pe_wr16(opt + 68U,  PE_SUBSYS_CUI);
    pe_wr16(opt + 70U,  (uint16_t)(PE_DLL_HIGH_ENTROPY | PE_DLL_DYNAMIC_BASE | PE_DLL_NX_COMPAT));
    pe_wr64(opt + 72U,  0x00100000ULL); /* SizeOfStackReserve = 1 MiB */
    pe_wr64(opt + 80U,  0x00040000ULL); /* SizeOfStackCommit  = 256 KiB */
    pe_wr64(opt + 88U,  0x00100000ULL); /* SizeOfHeapReserve  = 1 MiB */
    pe_wr64(opt + 96U,  0x00001000ULL); /* SizeOfHeapCommit   = 4 KiB */
    pe_wr32(opt + 104U, 0U);            /* LoaderFlags */
    pe_wr32(opt + 108U, 16U);           /* NumberOfRvaAndSizes */

    /* DataDirectory[1]: IMAGE_DIRECTORY_ENTRY_IMPORT */
    pe_wr32(opt + 112U + 1U * 8U + 0U, rdata_rva + PE_RDATA_IDIR_OFF);
    pe_wr32(opt + 112U + 1U * 8U + 4U, PE_RDATA_IDIR_SIZE);

    /* DataDirectory[12]: IMAGE_DIRECTORY_ENTRY_IAT (allows loader to bind IAT inside R-only .rdata) */
    pe_wr32(opt + 112U + 12U * 8U + 0U, rdata_rva + PE_RDATA_IAT_OFF);
    pe_wr32(opt + 112U + 12U * 8U + 4U, PE_RDATA_IAT_SIZE);

    /* 4. Section Headers (3 * 40 bytes = 120 bytes, at 0x148 .. 0x1BF <= 0x200) */
    uint8_t *sh = opt + 240U;
    pe_write_section(sh + 0U * 40U, ".text",
                     text_vsize, text_rva, text_raw, text_foff,
                     PE_SCN_CNT_CODE | PE_SCN_MEM_EXECUTE | PE_SCN_MEM_READ);
    pe_write_section(sh + 1U * 40U, ".rdata",
                     rdata_vsize, rdata_rva, rdata_raw, rdata_foff,
                     PE_SCN_CNT_IDATA | PE_SCN_MEM_READ);
    pe_write_section(sh + 2U * 40U, ".data",
                     data_vsize, data_rva, 0U, 0U,
                     PE_SCN_CNT_UDATA | PE_SCN_MEM_READ | PE_SCN_MEM_WRITE);

    /* 5. Copy native x86-64 code into .text */
    memcpy(pe + text_foff, code_buf, code_len);

    /* 6. Build KERNEL32.dll Import Directory, ILT, IAT, Hint/Name table inside .rdata */
    static const char *const k_imports[HEF_PE64_IAT_COUNT] = {
        "ExitProcess",
        "GetStdHandle",
        "WriteFile",
        "QueryPerformanceCounter",
        "QueryPerformanceFrequency"
    };

    uint8_t *rdata = pe + rdata_foff;
    uint32_t cur = PE_RDATA_STR_OFF;

    static const char k_dll[] = "KERNEL32.dll";
    uint32_t dll_name_rva = rdata_rva + cur;
    memcpy(rdata + cur, k_dll, sizeof(k_dll));
    cur += (uint32_t)sizeof(k_dll);
    if ((cur & 1U) != 0U) cur++;

    for (uint32_t i = 0U; i < HEF_PE64_IAT_COUNT; ++i) {
        size_t slen = strlen(k_imports[i]) + 1U;
        if (cur + 2U + slen > HEF_PE64_IMPORT_META_SIZE) {
            free(pe);
            return hef_err_set(err, HEF_ERR_CODEGEN, "PE32+ import metadata overflow");
        }
        uint64_t hint_rva = (uint64_t)(rdata_rva + cur);
        pe_wr64(rdata + PE_RDATA_IAT_OFF + (size_t)i * 8U, hint_rva);
        pe_wr64(rdata + PE_RDATA_ILT_OFF + (size_t)i * 8U, hint_rva);
        pe_wr16(rdata + cur, 0U); /* Hint = 0 */
        memcpy(rdata + cur + 2U, k_imports[i], slen);
        cur += 2U + (uint32_t)slen;
        if ((cur & 1U) != 0U) cur++;
    }

    /* Import Directory Descriptor 0 (KERNEL32.dll); Descriptor 1 remains zero-terminated */
    uint8_t *id0 = rdata + PE_RDATA_IDIR_OFF;
    pe_wr32(id0 + 0U,  rdata_rva + PE_RDATA_ILT_OFF); /* OriginalFirstThunk */
    pe_wr32(id0 + 4U,  0U);                           /* TimeDateStamp */
    pe_wr32(id0 + 8U,  0U);                           /* ForwarderChain */
    pe_wr32(id0 + 12U, dll_name_rva);                 /* Name */
    pe_wr32(id0 + 16U, rdata_rva + PE_RDATA_IAT_OFF); /* FirstThunk */

    /* 7. Copy program rodata immediately after import metadata */
    if (rodata_len > 0U && rodata_buf != NULL) {
        memcpy(rdata + HEF_PE64_IMPORT_META_SIZE, rodata_buf, rodata_len);
    }

    *out_pe     = pe;
    *out_pe_len = (size_t)total_file_64;
    return HEF_OK;
}
