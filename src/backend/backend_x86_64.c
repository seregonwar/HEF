/* HEF - Native x86-64 machine-code backend (System V Linux ELF64, strict W^X).
 * Supports both HEF_PROFILE_SIMD (SSE2 packed 4x f32) and HEF_PROFILE_SCALAR (scalar f32).
 *
 * Pinned registers:
 *   r14 = RW scratch memory base (HEF_SCRATCH_MEM_BYTES)
 *   r15 = RX rodata section base
 *   rbp = current HLA function frame pointer
 *
 * Frame layout (relative to rbp, 16-byte aligned after push rbp; mov rbp, rsp):
 *   r[0..15] : [rbp - 8*(i+1)]           (-8 .. -128)
 *   v[0..7]  : [rbp - 128 - 16*(k+1)]    (-144 .. -256)
 *   locals   : [rbp - 256 - aligned_frame + offset]
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"

#include "fastci/hash.h"
#include "fastci/os.h"

#include <stdlib.h>
#include <string.h>

typedef enum {
    X64_FIX_BRANCH   = 1, /* rel32 to (func_idx, inst_idx) */
    X64_FIX_CALL     = 2, /* rel32 to function entry */
    X64_FIX_STUB     = 3, /* rel32 to runtime stub id */
    X64_FIX_RODATA64 = 4, /* imm64 = rodata_vaddr */
    X64_FIX_DATA64   = 5  /* imm64 = data_vaddr */
} x64_fix_kind_t;

typedef enum {
    X64_STUB_TRAP_DIV0  = 0,
    X64_STUB_WRITE      = 1,
    X64_STUB_PRINT_I64  = 2,
    X64_STUB_PRINT_U64  = 3,
    X64_STUB_PRINT_STR  = 4,
    X64_STUB_CLOCK_NS   = 5,
    X64_STUB_EXIT       = 6,
    X64_STUB_MEM_SIZE   = 7,
    X64_STUB_COUNT      = 8
} x64_stub_id_t;

typedef struct {
    x64_fix_kind_t kind;
    size_t         patch_off;
    uint32_t       func_idx;
    uint32_t       target;
} x64_fixup_t;

typedef struct {
    uint8_t    *buf;
    size_t      len;
    size_t      cap;
    x64_fixup_t *fixups;
    size_t      fix_count;
    size_t      fix_cap;
    bool        oom;
} x64_emit_t;

static void x_reserve(x64_emit_t *e, size_t extra) {
    if (e->oom) return;
    if (e->len + extra <= e->cap) return;
    size_t ncap = e->cap ? e->cap * 2U : 4096U;
    while (ncap < e->len + extra) ncap *= 2U;
    uint8_t *nb = (uint8_t *)realloc(e->buf, ncap);
    if (nb == NULL) {
        e->oom = true;
        return;
    }
    e->buf = nb;
    e->cap = ncap;
}

static void x_b1(x64_emit_t *e, uint8_t b) {
    x_reserve(e, 1U);
    if (!e->oom) e->buf[e->len++] = b;
}

static void x_b2(x64_emit_t *e, uint8_t a, uint8_t b) {
    x_reserve(e, 2U);
    if (!e->oom) { e->buf[e->len++] = a; e->buf[e->len++] = b; }
}

static void x_b3(x64_emit_t *e, uint8_t a, uint8_t b, uint8_t c) {
    x_reserve(e, 3U);
    if (!e->oom) { e->buf[e->len++] = a; e->buf[e->len++] = b; e->buf[e->len++] = c; }
}

static void x_b4(x64_emit_t *e, uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    x_reserve(e, 4U);
    if (!e->oom) {
        e->buf[e->len++] = a; e->buf[e->len++] = b;
        e->buf[e->len++] = c; e->buf[e->len++] = d;
    }
}

static void x_u32(x64_emit_t *e, uint32_t v) {
    x_reserve(e, 4U);
    if (!e->oom) {
        e->buf[e->len++] = (uint8_t)(v & 0xFFU);
        e->buf[e->len++] = (uint8_t)((v >> 8U) & 0xFFU);
        e->buf[e->len++] = (uint8_t)((v >> 16U) & 0xFFU);
        e->buf[e->len++] = (uint8_t)((v >> 24U) & 0xFFU);
    }
}

static void x_u64(x64_emit_t *e, uint64_t v) {
    x_u32(e, (uint32_t)(v & 0xFFFFFFFFULL));
    x_u32(e, (uint32_t)(v >> 32U));
}

static void x_patch_u32(x64_emit_t *e, size_t off, uint32_t v) {
    e->buf[off + 0U] = (uint8_t)(v & 0xFFU);
    e->buf[off + 1U] = (uint8_t)((v >> 8U) & 0xFFU);
    e->buf[off + 2U] = (uint8_t)((v >> 16U) & 0xFFU);
    e->buf[off + 3U] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void x_patch_u64(x64_emit_t *e, size_t off, uint64_t v) {
    x_patch_u32(e, off, (uint32_t)(v & 0xFFFFFFFFULL));
    x_patch_u32(e, off + 4U, (uint32_t)(v >> 32U));
}

static void x_add_fix(x64_emit_t *e, x64_fix_kind_t kind, size_t off,
                      uint32_t func_idx, uint32_t target) {
    if (e->oom) return;
    if (e->fix_count == e->fix_cap) {
        size_t ncap = e->fix_cap ? e->fix_cap * 2U : 128U;
        x64_fixup_t *nf = (x64_fixup_t *)realloc(e->fixups, ncap * sizeof(x64_fixup_t));
        if (nf == NULL) { e->oom = true; return; }
        e->fixups = nf;
        e->fix_cap = ncap;
    }
    e->fixups[e->fix_count++] = (x64_fixup_t){ kind, off, func_idx, target };
}

/* x86-64 register numbers */
enum {
    X_RAX = 0, X_RCX = 1, X_RDX = 2, X_RBX = 3,
    X_RSP = 4, X_RBP = 5, X_RSI = 6, X_RDI = 7,
    X_R8  = 8, X_R9  = 9, X_R10 = 10, X_R11 = 11,
    X_R14 = 14, X_R15 = 15
};

static int32_t r_off(uint8_t r) {
    return -8 * (int32_t)((uint32_t)r + 1U);
}

static int32_t v_off(uint8_t v) {
    return -128 - 16 * (int32_t)((uint32_t)v + 1U);
}

static void x_ld_rbp64(x64_emit_t *e, uint8_t reg, int32_t disp) {
    x_b3(e, (uint8_t)(0x48U | (((uint32_t)reg >> 3U) << 2U)), 0x8BU,
         (uint8_t)(0x85U | (((uint32_t)reg & 7U) << 3U)));
    x_u32(e, (uint32_t)disp);
}

static void x_st_rbp64(x64_emit_t *e, int32_t disp, uint8_t reg) {
    x_b3(e, (uint8_t)(0x48U | (((uint32_t)reg >> 3U) << 2U)), 0x89U,
         (uint8_t)(0x85U | (((uint32_t)reg & 7U) << 3U)));
    x_u32(e, (uint32_t)disp);
}

static void x_ld_rbp32(x64_emit_t *e, uint8_t reg, int32_t disp) {
    if (reg >= 8U) x_b1(e, 0x44U);
    x_b2(e, 0x8BU, (uint8_t)(0x85U | (((uint32_t)reg & 7U) << 3U)));
    x_u32(e, (uint32_t)disp);
}

static void x_st_rbp32(x64_emit_t *e, int32_t disp, uint8_t reg) {
    if (reg >= 8U) x_b1(e, 0x44U);
    x_b2(e, 0x89U, (uint8_t)(0x85U | (((uint32_t)reg & 7U) << 3U)));
    x_u32(e, (uint32_t)disp);
}

static void x_movabs(x64_emit_t *e, uint8_t reg, uint64_t imm) {
    x_b2(e, (uint8_t)(0x48U | (reg >> 3U)), (uint8_t)(0xB8U | (reg & 7U)));
    x_u64(e, imm);
}

static void x_call_stub(x64_emit_t *e, x64_stub_id_t stub) {
    x_b1(e, 0xE8U);
    x_add_fix(e, X64_FIX_STUB, e->len, 0U, (uint32_t)stub);
    x_u32(e, 0U);
}

static void x_jmp_stub(x64_emit_t *e, x64_stub_id_t stub) {
    x_b1(e, 0xE9U);
    x_add_fix(e, X64_FIX_STUB, e->len, 0U, (uint32_t)stub);
    x_u32(e, 0U);
}

/* Scratch bounds helper: rax = (rax + imm) safely clamped within [0, 65536 - access_bytes] */
static void x_emit_scratch_addr(x64_emit_t *e, int64_t imm, uint32_t access_bytes) {
    if (imm != 0) {
        x_movabs(e, X_RDX, (uint64_t)imm);
        x_b3(e, 0x48U, 0x01U, 0xD0U); /* add rax, rdx */
    }
    /* and eax, 0xFFFF */
    x_b1(e, 0x25U);
    x_u32(e, (uint32_t)(HEF_SCRATCH_MEM_BYTES - 1U));
    /* cmp eax, (HEF_SCRATCH_MEM_BYTES - access_bytes); jbe +2; xor eax, eax */
    x_b1(e, 0x3DU);
    x_u32(e, (uint32_t)(HEF_SCRATCH_MEM_BYTES - access_bytes));
    x_b2(e, 0x76U, 0x02U); /* jbe +2 */
    x_b2(e, 0x31U, 0xC0U); /* xor eax, eax */
}

/* Emit Linux x86-64 minimal syscall runtime stubs (no libc dependency, W^X pure RX) */
static void x_emit_runtime_stubs(x64_emit_t *e, size_t stub_offs[X64_STUB_COUNT]) {
    /* STUB_TRAP_DIV0: exit_group(136) */
    stub_offs[X64_STUB_TRAP_DIV0] = e->len;
    x_b1(e, 0xBFU); x_u32(e, (uint32_t)HEF_TRAP_DIV_ZERO); /* mov edi, 136 */
    x_b1(e, 0xB8U); x_u32(e, 231U);                        /* mov eax, SYS_exit_group */
    x_b2(e, 0x0FU, 0x05U);                                 /* syscall */

    /* STUB_EXIT(rdi=code): exit_group(rdi) */
    stub_offs[X64_STUB_EXIT] = e->len;
    x_b1(e, 0xB8U); x_u32(e, 231U);
    x_b2(e, 0x0FU, 0x05U);

    /* STUB_MEM_SIZE(): return HEF_SCRATCH_MEM_BYTES */
    stub_offs[X64_STUB_MEM_SIZE] = e->len;
    x_b1(e, 0xB8U); x_u32(e, (uint32_t)HEF_SCRATCH_MEM_BYTES);
    x_b1(e, 0xC3U);

    /* STUB_WRITE(rdi=buf, rsi=len): write(1, buf, len) */
    stub_offs[X64_STUB_WRITE] = e->len;
    x_b3(e, 0x48U, 0x89U, 0xF2U); /* mov rdx, rsi */
    x_b3(e, 0x48U, 0x89U, 0xFEU); /* mov rsi, rdi */
    x_b1(e, 0xBFU); x_u32(e, 1U); /* mov edi, 1 (stdout) */
    x_b1(e, 0xB8U); x_u32(e, 1U); /* mov eax, SYS_write */
    x_b2(e, 0x0FU, 0x05U);        /* syscall */
    x_b1(e, 0xC3U);

    /* STUB_PRINT_STR(rdi=ro_off, rsi=len): write(1, r15 + rdi, rsi) */
    stub_offs[X64_STUB_PRINT_STR] = e->len;
    x_b3(e, 0x48U, 0x89U, 0xF2U);        /* mov rdx, rsi */
    x_b4(e, 0x49U, 0x8DU, 0x34U, 0x3FU); /* lea rsi, [r15 + rdi] */
    x_b1(e, 0xBFU); x_u32(e, 1U);        /* mov edi, 1 */
    x_b1(e, 0xB8U); x_u32(e, 1U);        /* mov eax, SYS_write */
    x_b2(e, 0x0FU, 0x05U);               /* syscall */
    x_b1(e, 0xC3U);

    /* STUB_CLOCK_NS(): clock_gettime(CLOCK_MONOTONIC=1, &ts) -> sec*1e9 + nsec */
    stub_offs[X64_STUB_CLOCK_NS] = e->len;
    x_b4(e, 0x48U, 0x83U, 0xECU, 0x18U);       /* sub rsp, 24 */
    x_b1(e, 0xBFU); x_u32(e, 1U);              /* mov edi, 1 (CLOCK_MONOTONIC) */
    x_b3(e, 0x48U, 0x89U, 0xE6U);              /* mov rsi, rsp */
    x_b1(e, 0xB8U); x_u32(e, 228U);            /* mov eax, SYS_clock_gettime */
    x_b2(e, 0x0FU, 0x05U);                     /* syscall */
    x_b4(e, 0x48U, 0x8BU, 0x04U, 0x24U);       /* mov rax, [rsp] */
    x_b3(e, 0x48U, 0x69U, 0xC0U); x_u32(e, 1000000000U); /* imul rax, rax, 1e9 */
    x_b4(e, 0x48U, 0x03U, 0x44U, 0x24U); x_b1(e, 0x08U); /* add rax, [rsp+8] */
    x_b4(e, 0x48U, 0x83U, 0xC4U, 0x18U);       /* add rsp, 24 */
    x_b1(e, 0xC3U);

    /* STUB_PRINT_U64(rdi=val): format unsigned decimal + '\n' and write to stdout */
    stub_offs[X64_STUB_PRINT_U64] = e->len;
    x_b4(e, 0x48U, 0x83U, 0xECU, 0x28U);       /* sub rsp, 40 */
    x_b4(e, 0x48U, 0x8DU, 0x74U, 0x24U); x_b1(e, 0x20U); /* lea rsi, [rsp+32] */
    x_b3(e, 0x48U, 0x89U, 0xF0U);              /* mov rax, rsi (save end) */
    x_b3(e, 0x49U, 0x89U, 0xF0U);              /* mov r8, rsi (end ptr) */
    x_b4(e, 0x48U, 0x83U, 0xEEU, 0x01U);       /* sub rsi, 1 */
    x_b3(e, 0xC6U, 0x06U, 0x0AU);              /* mov byte [rsi], '\n' */
    x_b3(e, 0x48U, 0x89U, 0xF8U);              /* mov rax, rdi (val) */
    x_b2(e, 0x41U, 0xB9U); x_u32(e, 10U);      /* mov r9d, 10 */
    size_t u64_loop = e->len;
    x_b2(e, 0x31U, 0xD2U);                     /* xor edx, edx */
    x_b3(e, 0x49U, 0xF7U, 0xF1U);              /* div r9 (rax=q, rdx=rem) */
    x_b3(e, 0x80U, 0xC2U, 0x30U);              /* add dl, '0' */
    x_b4(e, 0x48U, 0x83U, 0xEEU, 0x01U);       /* sub rsi, 1 */
    x_b2(e, 0x88U, 0x16U);                     /* mov [rsi], dl */
    x_b3(e, 0x48U, 0x85U, 0xC0U);              /* test rax, rax */
    int32_t u64_rel = (int32_t)u64_loop - (int32_t)(e->len + 2U);
    x_b2(e, 0x75U, (uint8_t)(u64_rel & 0xFF)); /* jnz u64_loop */
    x_b3(e, 0x4CU, 0x89U, 0xC2U);              /* mov rdx, r8 */
    x_b3(e, 0x48U, 0x29U, 0xF2U);              /* sub rdx, rsi (len) */
    x_b1(e, 0xBFU); x_u32(e, 1U);              /* mov edi, 1 */
    x_b1(e, 0xB8U); x_u32(e, 1U);              /* mov eax, SYS_write */
    x_b2(e, 0x0FU, 0x05U);                     /* syscall */
    x_b4(e, 0x48U, 0x83U, 0xC4U, 0x28U);       /* add rsp, 40 */
    x_b1(e, 0xC3U);

    /* STUB_PRINT_I64(rdi=val): format signed decimal + '\n' (handles INT64_MIN safely) */
    stub_offs[X64_STUB_PRINT_I64] = e->len;
    x_b4(e, 0x48U, 0x83U, 0xECU, 0x28U);       /* sub rsp, 40 */
    x_b4(e, 0x48U, 0x8DU, 0x74U, 0x24U); x_b1(e, 0x20U); /* lea rsi, [rsp+32] */
    x_b3(e, 0x49U, 0x89U, 0xF0U);              /* mov r8, rsi (end ptr) */
    x_b4(e, 0x48U, 0x83U, 0xEEU, 0x01U);       /* sub rsi, 1 */
    x_b3(e, 0xC6U, 0x06U, 0x0AU);              /* mov byte [rsi], '\n' */
    x_b3(e, 0x48U, 0x89U, 0xF8U);              /* mov rax, rdi */
    x_b3(e, 0x45U, 0x31U, 0xD2U);              /* xor r10d, r10d (is_neg = 0) */
    x_b3(e, 0x48U, 0x85U, 0xC0U);              /* test rax, rax */
    size_t jns_pos = e->len;
    x_b2(e, 0x79U, 0x00U);                     /* jns positive */
    x_b3(e, 0x48U, 0xF7U, 0xD8U);              /* neg rax (wraps INT64_MIN to 2^63 unsigned!) */
    x_b2(e, 0x41U, 0xBAU); x_u32(e, 1U);       /* mov r10d, 1 */
    e->buf[jns_pos + 1U] = (uint8_t)(e->len - (jns_pos + 2U));
    x_b2(e, 0x41U, 0xB9U); x_u32(e, 10U);      /* mov r9d, 10 */
    size_t i64_loop = e->len;
    x_b2(e, 0x31U, 0xD2U);                     /* xor edx, edx */
    x_b3(e, 0x49U, 0xF7U, 0xF1U);              /* div r9 */
    x_b3(e, 0x80U, 0xC2U, 0x30U);              /* add dl, '0' */
    x_b4(e, 0x48U, 0x83U, 0xEEU, 0x01U);       /* sub rsi, 1 */
    x_b2(e, 0x88U, 0x16U);                     /* mov [rsi], dl */
    x_b3(e, 0x48U, 0x85U, 0xC0U);              /* test rax, rax */
    int32_t i64_rel = (int32_t)i64_loop - (int32_t)(e->len + 2U);
    x_b2(e, 0x75U, (uint8_t)(i64_rel & 0xFF)); /* jnz i64_loop */
    x_b3(e, 0x45U, 0x85U, 0xD2U);              /* test r10d, r10d */
    size_t jz_pos = e->len;
    x_b2(e, 0x74U, 0x00U);                     /* jz emit_write */
    x_b4(e, 0x48U, 0x83U, 0xEEU, 0x01U);       /* sub rsi, 1 */
    x_b3(e, 0xC6U, 0x06U, 0x2DU);              /* mov byte [rsi], '-' */
    e->buf[jz_pos + 1U] = (uint8_t)(e->len - (jz_pos + 2U));
    x_b3(e, 0x4CU, 0x89U, 0xC2U);              /* mov rdx, r8 */
    x_b3(e, 0x48U, 0x29U, 0xF2U);              /* sub rdx, rsi */
    x_b1(e, 0xBFU); x_u32(e, 1U);              /* mov edi, 1 */
    x_b1(e, 0xB8U); x_u32(e, 1U);              /* mov eax, SYS_write */
    x_b2(e, 0x0FU, 0x05U);                     /* syscall */
    x_b4(e, 0x48U, 0x83U, 0xC4U, 0x28U);       /* add rsp, 40 */
    x_b1(e, 0xC3U);
}

hef_status_t hef_backend_emit_x86_64(const hef_hla_prog_t *prog,
                                     const hef_fpm_t *fpm,
                                     hef_opt_profile_t profile,
                                     hef_native_artifact_t *out,
                                     hef_err_t *err) {
    (void)fpm;
    if (prog == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_backend_emit_x86_64");
    }
    memset(out, 0, sizeof(*out));
    uint64_t t0 = fci_now_ns();

    x64_emit_t em;
    memset(&em, 0, sizeof(em));

    size_t stub_offs[X64_STUB_COUNT];
    memset(stub_offs, 0, sizeof(stub_offs));

    size_t *func_offs = (size_t *)calloc(prog->func_count, sizeof(size_t));
    size_t **inst_offs = (size_t **)calloc(prog->func_count, sizeof(size_t *));
    if (func_offs == NULL || inst_offs == NULL) {
        free(func_offs);
        free(inst_offs);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating x86_64 offset tables");
    }
    for (uint32_t fi = 0; fi < prog->func_count; ++fi) {
        if (prog->funcs[fi].inst_count > 0U) {
            inst_offs[fi] = (size_t *)calloc(prog->funcs[fi].inst_count, sizeof(size_t));
            if (inst_offs[fi] == NULL) {
                for (uint32_t k = 0; k < fi; ++k) free(inst_offs[k]);
                free(inst_offs);
                free(func_offs);
                return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating x86_64 inst_offs");
            }
        }
    }

    /* _start at code offset 0 */
    size_t entry_off = em.len;
    /* movabs r14, data_vaddr */
    x_b2(&em, 0x49U, 0xBEU);
    x_add_fix(&em, X64_FIX_DATA64, em.len, 0U, 0U);
    x_u64(&em, 0ULL);
    /* movabs r15, rodata_vaddr */
    x_b2(&em, 0x49U, 0xBFU);
    x_add_fix(&em, X64_FIX_RODATA64, em.len, 0U, 0U);
    x_u64(&em, 0ULL);
    /* and rsp, -16 */
    x_b4(&em, 0x48U, 0x83U, 0xE4U, 0xF0U);
    /* Zero initial args rdi..r9 */
    x_b2(&em, 0x31U, 0xFFU);        /* xor edi, edi */
    x_b2(&em, 0x31U, 0xF6U);        /* xor esi, esi */
    x_b2(&em, 0x31U, 0xD2U);        /* xor edx, edx */
    x_b2(&em, 0x31U, 0xC9U);        /* xor ecx, ecx */
    x_b3(&em, 0x45U, 0x31U, 0xC0U); /* xor r8d, r8d */
    x_b3(&em, 0x45U, 0x31U, 0xC9U); /* xor r9d, r9d */
    /* call entry_func */
    x_b1(&em, 0xE8U);
    x_add_fix(&em, X64_FIX_CALL, em.len, 0U, prog->entry_func);
    x_u32(&em, 0U);
    /* mov rdi, rax; exit_group(rdi) */
    x_b3(&em, 0x48U, 0x89U, 0xC7U);
    x_jmp_stub(&em, X64_STUB_EXIT);

    /* Runtime stubs */
    x_emit_runtime_stubs(&em, stub_offs);

    static const uint8_t k_arg_regs[6] = { X_RDI, X_RSI, X_RDX, X_RCX, X_R8, X_R9 };
    uint32_t translated = 0U;

    /* Emit every verified Canonical HLA function */
    for (uint32_t fi = 0; fi < prog->func_count && !em.oom; ++fi) {
        const hef_hla_func_t *fn = &prog->funcs[fi];
        func_offs[fi] = em.len;

        uint32_t aligned_locals = (fn->frame_size + 15U) & ~15U;
        uint32_t total_frame    = 256U + aligned_locals;
        int32_t  locals_base    = -(int32_t)total_frame;

        /* Prologue */
        x_b1(&em, 0x55U);               /* push rbp */
        x_b3(&em, 0x48U, 0x89U, 0xE5U); /* mov rbp, rsp */
        x_b3(&em, 0x48U, 0x81U, 0xECU); /* sub rsp, total_frame */
        x_u32(&em, total_frame);

        /* Zero virtual register bank r0..r15 and v0..v7 */
        x_b2(&em, 0x31U, 0xC0U); /* xor eax, eax */
        for (uint8_t r = 0; r < HEF_HLA_NUM_REGS; ++r) {
            x_st_rbp64(&em, r_off(r), X_RAX);
        }
        x_b4(&em, 0x66U, 0x0FU, 0xEFU, 0xC0U); /* pxor xmm0, xmm0 */
        for (uint8_t v = 0; v < HEF_HLA_NUM_VREGS; ++v) {
            x_b4(&em, 0xF3U, 0x0FU, 0x7FU, 0x85U); /* movdqu [rbp+disp32], xmm0 */
            x_u32(&em, (uint32_t)v_off(v));
        }
        /* Store incoming parameters into r0..r(param_count-1) */
        for (uint8_t p = 0; p < fn->param_count && p < 6U; ++p) {
            x_st_rbp64(&em, r_off(p), k_arg_regs[p]);
        }

        for (uint32_t pc = 0; pc < fn->inst_count && !em.oom; ++pc) {
            inst_offs[fi][pc] = em.len;
            const hef_hla_inst_t *in = &fn->insts[pc];
            translated++;

            switch ((hef_hla_op_t)in->opcode) {
                case HLA_OP_NOP:
                    x_b1(&em, 0x90U);
                    break;
                case HLA_OP_FENCE:
                    x_b3(&em, 0x0FU, 0xAEU, 0xF0U); /* mfence */
                    break;
                case HLA_OP_MOVI:
                    x_movabs(&em, X_RAX, (uint64_t)in->imm);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_MOV:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_ADD:
                case HLA_OP_SUB:
                case HLA_OP_MUL:
                case HLA_OP_AND:
                case HLA_OP_OR:
                case HLA_OP_XOR:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    if (in->opcode == HLA_OP_ADD)      x_b3(&em, 0x48U, 0x01U, 0xC8U);
                    else if (in->opcode == HLA_OP_SUB) x_b3(&em, 0x48U, 0x29U, 0xC8U);
                    else if (in->opcode == HLA_OP_MUL) x_b4(&em, 0x48U, 0x0FU, 0xAFU, 0xC1U);
                    else if (in->opcode == HLA_OP_AND) x_b3(&em, 0x48U, 0x21U, 0xC8U);
                    else if (in->opcode == HLA_OP_OR)  x_b3(&em, 0x48U, 0x09U, 0xC8U);
                    else                               x_b3(&em, 0x48U, 0x31U, 0xC8U);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_ADDI:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_movabs(&em, X_RCX, (uint64_t)in->imm);
                    x_b3(&em, 0x48U, 0x01U, 0xC8U);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_MULI:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_movabs(&em, X_RCX, (uint64_t)in->imm);
                    x_b4(&em, 0x48U, 0x0FU, 0xAFU, 0xC1U); /* imul rax, rcx */
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_NEG:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_b3(&em, 0x48U, 0xF7U, 0xD8U);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_NOT:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_b3(&em, 0x48U, 0xF7U, 0xD0U);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_SHL:
                case HLA_OP_SHR:
                case HLA_OP_SAR:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    if (in->opcode == HLA_OP_SHL)      x_b3(&em, 0x48U, 0xD3U, 0xE0U);
                    else if (in->opcode == HLA_OP_SHR) x_b3(&em, 0x48U, 0xD3U, 0xE8U);
                    else                               x_b3(&em, 0x48U, 0xD3U, 0xF8U);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_SDIV:
                case HLA_OP_SREM: {
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    /* Trap if divisor == 0 */
                    x_b3(&em, 0x48U, 0x85U, 0xC9U); /* test rcx, rcx */
                    size_t jnz_ok = em.len;
                    x_b2(&em, 0x75U, 0x00U);        /* jnz +5 */
                    x_jmp_stub(&em, X64_STUB_TRAP_DIV0);
                    em.buf[jnz_ok + 1U] = (uint8_t)(em.len - (jnz_ok + 2U));
                    /* Cross-arch parity for INT64_MIN / -1: match ARM64 sdiv (INT64_MIN, rem=0) */
                    x_b4(&em, 0x48U, 0x83U, 0xF9U, 0xFFU); /* cmp rcx, -1 */
                    size_t jne_div = em.len;
                    x_b2(&em, 0x75U, 0x00U);               /* jne do_div */
                    x_movabs(&em, X_RDX, 0x8000000000000000ULL);
                    x_b3(&em, 0x48U, 0x39U, 0xD0U);        /* cmp rax, rdx */
                    size_t jne_div2 = em.len;
                    x_b2(&em, 0x75U, 0x00U);               /* jne do_div */
                    if (in->opcode == HLA_OP_SREM) {
                        x_b2(&em, 0x31U, 0xD2U); /* xor edx, edx */
                    }
                    size_t jmp_done = em.len;
                    x_b2(&em, 0xEBU, 0x00U);               /* jmp done */
                    em.buf[jne_div + 1U]  = (uint8_t)(em.len - (jne_div + 2U));
                    em.buf[jne_div2 + 1U] = (uint8_t)(em.len - (jne_div2 + 2U));
                    x_b2(&em, 0x48U, 0x99U);               /* cqo */
                    x_b3(&em, 0x48U, 0xF7U, 0xF9U);        /* idiv rcx */
                    em.buf[jmp_done + 1U] = (uint8_t)(em.len - (jmp_done + 2U));
                    x_st_rbp64(&em, r_off(in->dst),
                               (in->opcode == HLA_OP_SDIV) ? X_RAX : X_RDX);
                    break;
                }
                case HLA_OP_UDIV:
                case HLA_OP_UREM: {
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    x_b3(&em, 0x48U, 0x85U, 0xC9U);
                    size_t jnz_ok = em.len;
                    x_b2(&em, 0x75U, 0x00U);
                    x_jmp_stub(&em, X64_STUB_TRAP_DIV0);
                    em.buf[jnz_ok + 1U] = (uint8_t)(em.len - (jnz_ok + 2U));
                    x_b2(&em, 0x31U, 0xD2U);        /* xor edx, edx */
                    x_b3(&em, 0x48U, 0xF7U, 0xF1U); /* div rcx */
                    x_st_rbp64(&em, r_off(in->dst),
                               (in->opcode == HLA_OP_UDIV) ? X_RAX : X_RDX);
                    break;
                }
                case HLA_OP_CMP_EQ: case HLA_OP_CMP_NE: case HLA_OP_CMP_LT:
                case HLA_OP_CMP_LE: case HLA_OP_CMP_GT: case HLA_OP_CMP_GE:
                case HLA_OP_CMP_ULT: case HLA_OP_CMP_ULE: {
                    uint8_t setcc = 0x94U;
                    switch ((hef_hla_op_t)in->opcode) {
                        case HLA_OP_CMP_EQ:  setcc = 0x94U; break;
                        case HLA_OP_CMP_NE:  setcc = 0x95U; break;
                        case HLA_OP_CMP_LT:  setcc = 0x9CU; break;
                        case HLA_OP_CMP_LE:  setcc = 0x9EU; break;
                        case HLA_OP_CMP_GT:  setcc = 0x9FU; break;
                        case HLA_OP_CMP_GE:  setcc = 0x9DU; break;
                        case HLA_OP_CMP_ULT: setcc = 0x92U; break;
                        case HLA_OP_CMP_ULE: setcc = 0x96U; break;
                        default: break;
                    }
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    x_b3(&em, 0x48U, 0x39U, 0xC8U); /* cmp rax, rcx */
                    x_b3(&em, 0x0FU, setcc, 0xC0U); /* setcc al */
                    x_b3(&em, 0x0FU, 0xB6U, 0xC0U); /* movzx eax, al */
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                }
                case HLA_OP_LOAD64:
                    x_ld_rbp64(&em, X_RAX, locals_base + (int32_t)in->imm);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_STORE64:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_st_rbp64(&em, locals_base + (int32_t)in->imm, X_RAX);
                    break;
                case HLA_OP_LOAD32:
                    x_ld_rbp32(&em, X_RAX, locals_base + (int32_t)in->imm);
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_STORE32:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_st_rbp32(&em, locals_base + (int32_t)in->imm, X_RAX);
                    break;
                case HLA_OP_GLOAD64:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_emit_scratch_addr(&em, in->imm, 8U);
                    x_b4(&em, 0x49U, 0x8BU, 0x04U, 0x06U); /* mov rax, [r14 + rax] */
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_GSTORE64:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_emit_scratch_addr(&em, in->imm, 8U);
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    x_b4(&em, 0x49U, 0x89U, 0x0CU, 0x06U); /* mov [r14 + rax], rcx */
                    break;
                case HLA_OP_GLOAD32:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_emit_scratch_addr(&em, in->imm, 4U);
                    x_b4(&em, 0x41U, 0x8BU, 0x04U, 0x06U); /* mov eax, [r14 + rax] */
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_GSTORE32:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_emit_scratch_addr(&em, in->imm, 4U);
                    x_ld_rbp64(&em, X_RCX, r_off(in->src2));
                    x_b4(&em, 0x41U, 0x89U, 0x0CU, 0x06U); /* mov [r14 + rax], ecx */
                    break;
                case HLA_OP_LEA_RO:
                    x_b3(&em, 0x4CU, 0x89U, 0xF8U); /* mov rax, r15 */
                    if (in->imm != 0) {
                        x_movabs(&em, X_RCX, (uint64_t)in->imm);
                        x_b3(&em, 0x48U, 0x01U, 0xC8U);
                    }
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                case HLA_OP_JMP: {
                    uint32_t tgt = (uint32_t)in->imm;
                    x_b1(&em, 0xE9U);
                    x_add_fix(&em, X64_FIX_BRANCH, em.len, fi, tgt);
                    x_u32(&em, 0U);
                    break;
                }
                case HLA_OP_JZ:
                case HLA_OP_JNZ: {
                    uint32_t tgt = (uint32_t)in->imm;
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_b3(&em, 0x48U, 0x85U, 0xC0U); /* test rax, rax */
                    x_b2(&em, 0x0FU, (in->opcode == HLA_OP_JZ) ? 0x84U : 0x85U);
                    x_add_fix(&em, X64_FIX_BRANCH, em.len, fi, tgt);
                    x_u32(&em, 0U);
                    break;
                }
                case HLA_OP_CALL: {
                    uint8_t argc = in->aux;
                    for (uint8_t a = 0; a < argc && a < 6U; ++a) {
                        x_ld_rbp64(&em, k_arg_regs[a], r_off(a));
                    }
                    x_b1(&em, 0xE8U);
                    x_add_fix(&em, X64_FIX_CALL, em.len, fi, (uint32_t)in->imm);
                    x_u32(&em, 0U);
                    x_st_rbp64(&em, r_off(0U), X_RAX);
                    break;
                }
                case HLA_OP_RET:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_b3(&em, 0x48U, 0x89U, 0xECU); /* mov rsp, rbp */
                    x_b1(&em, 0x5DU);               /* pop rbp */
                    x_b1(&em, 0xC3U);               /* ret */
                    break;
                case HLA_OP_HOSTCALL: {
                    /* Always load r0 & r1 into SysV arg registers rdi & rsi for HEF SDK ABI v1 */
                    x_ld_rbp64(&em, X_RDI, r_off(0U));
                    x_ld_rbp64(&em, X_RSI, r_off(1U));
                    x64_stub_id_t stub = X64_STUB_EXIT;
                    switch ((hef_sdk_call_t)in->imm) {
                        case HEF_SDK_WRITE:     stub = X64_STUB_WRITE; break;
                        case HEF_SDK_PRINT_I64: stub = X64_STUB_PRINT_I64; break;
                        case HEF_SDK_PRINT_U64: stub = X64_STUB_PRINT_U64; break;
                        case HEF_SDK_PRINT_STR: stub = X64_STUB_PRINT_STR; break;
                        case HEF_SDK_CLOCK_NS:  stub = X64_STUB_CLOCK_NS; break;
                        case HEF_SDK_EXIT:      stub = X64_STUB_EXIT; break;
                        case HEF_SDK_MEM_SIZE:  stub = X64_STUB_MEM_SIZE; break;
                        default:
                            for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_offs[k]);
                            free(inst_offs); free(func_offs); free(em.buf); free(em.fixups);
                            return hef_err_set(err, HEF_ERR_CODEGEN, "unsupported hostcall %lld",
                                               (long long)in->imm);
                    }
                    x_call_stub(&em, stub);
                    x_st_rbp64(&em, r_off(0U), X_RAX);
                    break;
                }

                /* ---- Portable 128-bit 4x f32 Vector Ops (SSE2 SIMD vs Scalar) ---- */
                case HLA_OP_VEC_LOAD_F32:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_emit_scratch_addr(&em, in->imm, 16U);
                    if (profile == HEF_PROFILE_SIMD) {
                        x_b4(&em, 0x41U, 0x0FU, 0x10U, 0x04U); x_b1(&em, 0x06U); /* movups xmm0, [r14+rax] */
                        x_b4(&em, 0xF3U, 0x0FU, 0x7FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->dst));
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            x_b4(&em, 0x41U, 0x8BU, 0x0CU, 0x06U); /* mov ecx, [r14+rax] */
                            x_st_rbp32(&em, v_off(in->dst) + (int32_t)(lane * 4U), X_RCX);
                            if (lane < 3U) {
                                x_b4(&em, 0x48U, 0x83U, 0xC0U, 0x04U); /* add rax, 4 */
                            }
                        }
                    }
                    break;
                case HLA_OP_VEC_STORE_F32:
                    x_ld_rbp64(&em, X_RAX, r_off(in->src1));
                    x_emit_scratch_addr(&em, in->imm, 16U);
                    if (profile == HEF_PROFILE_SIMD) {
                        x_b4(&em, 0xF3U, 0x0FU, 0x6FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->src2));
                        x_b4(&em, 0x41U, 0x0FU, 0x11U, 0x04U); x_b1(&em, 0x06U); /* movups [r14+rax], xmm0 */
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            x_ld_rbp32(&em, X_RCX, v_off(in->src2) + (int32_t)(lane * 4U));
                            x_b4(&em, 0x41U, 0x89U, 0x0CU, 0x06U); /* mov [r14+rax], ecx */
                            if (lane < 3U) {
                                x_b4(&em, 0x48U, 0x83U, 0xC0U, 0x04U);
                            }
                        }
                    }
                    break;
                case HLA_OP_VEC_SPLAT_F32:
                    x_b1(&em, 0xB8U);
                    x_u32(&em, (uint32_t)in->imm); /* mov eax, imm32 (f32 bits) */
                    if (profile == HEF_PROFILE_SIMD) {
                        x_b4(&em, 0x66U, 0x0FU, 0x6EU, 0xC0U); /* movd xmm0, eax */
                        x_b4(&em, 0x0FU, 0xC6U, 0xC0U, 0x00U); /* shufps xmm0, xmm0, 0 */
                        x_b4(&em, 0xF3U, 0x0FU, 0x7FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->dst));
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            x_st_rbp32(&em, v_off(in->dst) + (int32_t)(lane * 4U), X_RAX);
                        }
                    }
                    break;
                case HLA_OP_VEC_ADD_F32:
                case HLA_OP_VEC_SUB_F32:
                case HLA_OP_VEC_MUL_F32: {
                    uint8_t fop = (in->opcode == HLA_OP_VEC_ADD_F32) ? 0x58U
                                : (in->opcode == HLA_OP_VEC_SUB_F32) ? 0x5CU : 0x59U;
                    if (profile == HEF_PROFILE_SIMD) {
                        x_b4(&em, 0xF3U, 0x0FU, 0x6FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->src1));
                        x_b4(&em, 0xF3U, 0x0FU, 0x6FU, 0x8DU); x_u32(&em, (uint32_t)v_off(in->src2));
                        x_b3(&em, 0x0FU, fop, 0xC1U); /* addps/subps/mulps xmm0, xmm1 */
                        x_b4(&em, 0xF3U, 0x0FU, 0x7FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->dst));
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            int32_t lo = (int32_t)(lane * 4U);
                            x_b4(&em, 0xF3U, 0x0FU, 0x10U, 0x85U); x_u32(&em, (uint32_t)(v_off(in->src1) + lo)); /* movss xmm0, [...] */
                            x_b4(&em, 0xF3U, 0x0FU, fop, 0x85U);   x_u32(&em, (uint32_t)(v_off(in->src2) + lo)); /* addss/subss/mulss xmm0, [...] */
                            x_b4(&em, 0xF3U, 0x0FU, 0x11U, 0x85U); x_u32(&em, (uint32_t)(v_off(in->dst) + lo));  /* movss [...], xmm0 */
                        }
                    }
                    break;
                }
                case HLA_OP_VEC_EXTRACT_BITS: {
                    uint32_t lane = (uint32_t)(in->aux & 3U);
                    x_ld_rbp32(&em, X_RAX, v_off(in->src1) + (int32_t)(lane * 4U));
                    x_st_rbp64(&em, r_off(in->dst), X_RAX);
                    break;
                }
                case HLA_OP_VEC_INSERT_BITS: {
                    uint32_t lane = (uint32_t)(in->aux & 3U);
                    if (in->dst != in->src1) {
                        x_b4(&em, 0xF3U, 0x0FU, 0x6FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->src1));
                        x_b4(&em, 0xF3U, 0x0FU, 0x7FU, 0x85U); x_u32(&em, (uint32_t)v_off(in->dst));
                    }
                    x_ld_rbp32(&em, X_RAX, r_off(in->src2));
                    x_st_rbp32(&em, v_off(in->dst) + (int32_t)(lane * 4U), X_RAX);
                    break;
                }
                default:
                    for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_offs[k]);
                    free(inst_offs); free(func_offs); free(em.buf); free(em.fixups);
                    return hef_err_set(err, HEF_ERR_CODEGEN,
                                       "x86-64 backend encountered non-canonical opcode 0x%02x",
                                       (unsigned)in->opcode);
            }
        }
    }

    if (em.oom) {
        for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_offs[k]);
        free(inst_offs); free(func_offs); free(em.buf); free(em.fixups);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM during x86-64 code generation");
    }

    /* Compute final virtual addresses now that code_len is exact */
    uint64_t code_vaddr   = hef_elf64_code_vaddr();
    uint64_t rodata_vaddr = hef_elf64_align_up(code_vaddr + (uint64_t)em.len, 16ULL);
    uint64_t seg0_end     = rodata_vaddr + (uint64_t)prog->rodata_len;
    uint64_t data_vaddr   = hef_elf64_align_up(seg0_end, HEF_ELF_PAGE_SIZE);

    /* Apply all fixups */
    for (size_t i = 0; i < em.fix_count; ++i) {
        const x64_fixup_t *fx = &em.fixups[i];
        switch (fx->kind) {
            case X64_FIX_BRANCH: {
                size_t dst_off = inst_offs[fx->func_idx][fx->target];
                int32_t rel = (int32_t)((int64_t)dst_off - (int64_t)(fx->patch_off + 4U));
                x_patch_u32(&em, fx->patch_off, (uint32_t)rel);
                break;
            }
            case X64_FIX_CALL: {
                size_t dst_off = func_offs[fx->target];
                int32_t rel = (int32_t)((int64_t)dst_off - (int64_t)(fx->patch_off + 4U));
                x_patch_u32(&em, fx->patch_off, (uint32_t)rel);
                break;
            }
            case X64_FIX_STUB: {
                size_t dst_off = stub_offs[fx->target];
                int32_t rel = (int32_t)((int64_t)dst_off - (int64_t)(fx->patch_off + 4U));
                x_patch_u32(&em, fx->patch_off, (uint32_t)rel);
                break;
            }
            case X64_FIX_RODATA64:
                x_patch_u64(&em, fx->patch_off, rodata_vaddr);
                break;
            case X64_FIX_DATA64:
                x_patch_u64(&em, fx->patch_off, data_vaddr);
                break;
        }
    }

    for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_offs[k]);
    free(inst_offs);
    free(func_offs);
    free(em.fixups);

    uint8_t *elf = NULL;
    size_t   elf_len = 0U;
    hef_status_t st = hef_elf64_emit(HEF_ISA_X86_64,
                                     em.buf, em.len,
                                     prog->rodata, prog->rodata_len,
                                     entry_off, data_vaddr, HEF_SCRATCH_MEM_BYTES,
                                     &elf, &elf_len, err);
    uint32_t code_bytes = (uint32_t)em.len;
    free(em.buf);
    if (st != HEF_OK) {
        return st;
    }

    out->isa              = HEF_ISA_X86_64;
    out->profile          = profile;
    out->hw_features      = (profile == HEF_PROFILE_SIMD) ? HEF_HW_FEAT_SSE2 : 0ULL;
    out->elf_bytes        = elf;
    out->elf_len          = elf_len;
    out->code_bytes       = code_bytes;
    out->rodata_bytes     = prog->rodata_len;
    out->translated_insts = translated;
    out->codegen_ns       = fci_now_ns() - t0;
    fci_blake3_hash(elf, elf_len, &out->elf_blake3);
    return HEF_OK;
}
