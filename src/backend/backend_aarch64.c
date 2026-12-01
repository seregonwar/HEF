/* HEF - Native AArch64 (ARM64) machine-code backend (Linux ELF64, strict W^X).
 * Supports both HEF_PROFILE_SIMD (NEON 128-bit 4x f32) and HEF_PROFILE_SCALAR (scalar FP f32).
 *
 * Pinned callee-saved registers:
 *   x27 = RW scratch memory base (HEF_SCRATCH_MEM_BYTES)
 *   x28 = RX rodata section base
 *   x29 = frame pointer, x30 = link register
 *
 * Frame layout (positive offsets from constant sp, 16-byte aligned):
 *   [sp, #0]            : saved x29, x30 (16 bytes)
 *   [sp, #(16 + 8*i)]   : scalar r[0..15] (128 bytes)
 *   [sp, #(144 + 16*k)] : vector v[0..7]  (128 bytes, 16-byte aligned)
 *   [sp, #(272 + off)]  : HLA local frame
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"

#include "fastci/hash.h"
#include "fastci/os.h"

#include <stdlib.h>
#include <string.h>

typedef enum {
    A64_FIX_B        = 1, /* B rel26 to (func_idx, inst_idx) */
    A64_FIX_BCOND    = 2, /* B.cond / CBZ / CBNZ rel19 to (func_idx, inst_idx) */
    A64_FIX_BL_FUNC  = 3, /* BL rel26 to function entry */
    A64_FIX_BL_STUB  = 4, /* BL rel26 to runtime stub */
    A64_FIX_B_STUB   = 5, /* B rel26 to runtime stub */
    A64_FIX_RODATA64 = 6, /* 4-insn movz/movk sequence = rodata_vaddr */
    A64_FIX_DATA64   = 7  /* 4-insn movz/movk sequence = data_vaddr */
} a64_fix_kind_t;

typedef enum {
    A64_STUB_TRAP_DIV0  = 0,
    A64_STUB_WRITE      = 1,
    A64_STUB_PRINT_I64  = 2,
    A64_STUB_PRINT_U64  = 3,
    A64_STUB_PRINT_STR  = 4,
    A64_STUB_CLOCK_NS   = 5,
    A64_STUB_EXIT       = 6,
    A64_STUB_MEM_SIZE   = 7,
    A64_STUB_COUNT      = 8
} a64_stub_id_t;

typedef struct {
    a64_fix_kind_t kind;
    size_t         word_idx;
    uint32_t       func_idx;
    uint32_t       target;
} a64_fixup_t;

typedef struct {
    uint32_t    *words;
    size_t       count;
    size_t       cap;
    a64_fixup_t *fixups;
    size_t       fix_count;
    size_t       fix_cap;
    bool         oom;
} a64_emit_t;

static void a_emit(a64_emit_t *e, uint32_t insn) {
    if (e->oom) return;
    if (e->count == e->cap) {
        size_t ncap = e->cap ? e->cap * 2U : 1024U;
        uint32_t *nw = (uint32_t *)realloc(e->words, ncap * sizeof(uint32_t));
        if (nw == NULL) { e->oom = true; return; }
        e->words = nw;
        e->cap = ncap;
    }
    e->words[e->count++] = insn;
}

static void a_add_fix(a64_emit_t *e, a64_fix_kind_t kind, size_t widx,
                      uint32_t func_idx, uint32_t target) {
    if (e->oom) return;
    if (e->fix_count == e->fix_cap) {
        size_t ncap = e->fix_cap ? e->fix_cap * 2U : 128U;
        a64_fixup_t *nf = (a64_fixup_t *)realloc(e->fixups, ncap * sizeof(a64_fixup_t));
        if (nf == NULL) { e->oom = true; return; }
        e->fixups = nf;
        e->fix_cap = ncap;
    }
    e->fixups[e->fix_count++] = (a64_fixup_t){ kind, widx, func_idx, target };
}

/* AArch64 condition codes */
enum {
    A64_EQ = 0, A64_NE = 1, A64_HS = 2, A64_LO = 3,
    A64_HI = 8, A64_LS = 9, A64_GE = 10, A64_LT = 11,
    A64_GT = 12, A64_LE = 13
};

static uint32_t enc_movz(uint32_t rd, uint16_t imm16, uint32_t shift) {
    return 0xD2800000U | ((shift & 3U) << 21U) | ((uint32_t)imm16 << 5U) | (rd & 31U);
}

static uint32_t enc_movk(uint32_t rd, uint16_t imm16, uint32_t shift) {
    return 0xF2800000U | ((shift & 3U) << 21U) | ((uint32_t)imm16 << 5U) | (rd & 31U);
}

static void a_mov_imm64(a64_emit_t *e, uint32_t rd, uint64_t val) {
    a_emit(e, enc_movz(rd, (uint16_t)(val & 0xFFFFU), 0U));
    if ((val >> 16U) != 0ULL) {
        uint16_t p1 = (uint16_t)((val >> 16U) & 0xFFFFU);
        uint16_t p2 = (uint16_t)((val >> 32U) & 0xFFFFU);
        uint16_t p3 = (uint16_t)((val >> 48U) & 0xFFFFU);
        if (p1 != 0U) a_emit(e, enc_movk(rd, p1, 1U));
        if (p2 != 0U) a_emit(e, enc_movk(rd, p2, 2U));
        if (p3 != 0U) a_emit(e, enc_movk(rd, p3, 3U));
    }
}

static void a_mov_imm64_fixed4(a64_emit_t *e, uint32_t rd, a64_fix_kind_t kind) {
    a_add_fix(e, kind, e->count, 0U, rd);
    a_emit(e, enc_movz(rd, 0U, 0U));
    a_emit(e, enc_movk(rd, 0U, 1U));
    a_emit(e, enc_movk(rd, 0U, 2U));
    a_emit(e, enc_movk(rd, 0U, 3U));
}

static uint32_t enc_add_imm(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0x91000000U | ((imm12 & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (rd & 31U);
}

static uint32_t enc_sub_imm(uint32_t rd, uint32_t rn, uint32_t imm12) {
    return 0xD1000000U | ((imm12 & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (rd & 31U);
}

static uint32_t enc_add_reg(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0x8B000000U | ((rm & 31U) << 16U) | ((rn & 31U) << 5U) | (rd & 31U);
}

static uint32_t enc_sub_reg(uint32_t rd, uint32_t rn, uint32_t rm) {
    return 0xCB000000U | ((rm & 31U) << 16U) | ((rn & 31U) << 5U) | (rd & 31U);
}

static uint32_t enc_mov_reg(uint32_t rd, uint32_t rm) {
    return 0xAA0003E0U | ((rm & 31U) << 16U) | (rd & 31U);
}

static uint32_t enc_ldr64_u(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xF9400000U | (((byte_off >> 3U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (rt & 31U);
}

static uint32_t enc_str64_u(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xF9000000U | (((byte_off >> 3U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (rt & 31U);
}

static uint32_t enc_ldr32_u(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xB9400000U | (((byte_off >> 2U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (rt & 31U);
}

static uint32_t enc_str32_u(uint32_t rt, uint32_t rn, uint32_t byte_off) {
    return 0xB9000000U | (((byte_off >> 2U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (rt & 31U);
}

static uint32_t enc_ldr_q_u(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0x3DC00000U | (((byte_off >> 4U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (vt & 31U);
}

static uint32_t enc_str_q_u(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0x3D800000U | (((byte_off >> 4U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (vt & 31U);
}

static uint32_t enc_ldr_s_u(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0xBD400000U | (((byte_off >> 2U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (vt & 31U);
}

static uint32_t enc_str_s_u(uint32_t vt, uint32_t rn, uint32_t byte_off) {
    return 0xBD000000U | (((byte_off >> 2U) & 0xFFFU) << 10U) | ((rn & 31U) << 5U) | (vt & 31U);
}

static uint32_t r_sp_off(uint8_t r) { return 16U + 8U * (uint32_t)r; }
static uint32_t v_sp_off(uint8_t v) { return 144U + 16U * (uint32_t)v; }

/* Frame offset load/store (handles arbitrary local offsets cleanly via x12 if > 32760) */
static void a_ld_frame64(a64_emit_t *e, uint32_t rt, uint32_t sp_off) {
    if ((sp_off & 7U) == 0U && sp_off < 32768U) {
        a_emit(e, enc_ldr64_u(rt, 31U, sp_off));
    } else {
        a_mov_imm64(e, 12U, (uint64_t)sp_off);
        a_emit(e, 0x8B206000U | (12U << 16U) | (31U << 5U) | 12U); /* add x12, sp, x12 */
        a_emit(e, enc_ldr64_u(rt, 12U, 0U));
    }
}

static void a_st_frame64(a64_emit_t *e, uint32_t rt, uint32_t sp_off) {
    if ((sp_off & 7U) == 0U && sp_off < 32768U) {
        a_emit(e, enc_str64_u(rt, 31U, sp_off));
    } else {
        a_mov_imm64(e, 12U, (uint64_t)sp_off);
        a_emit(e, 0x8B206000U | (12U << 16U) | (31U << 5U) | 12U);
        a_emit(e, enc_str64_u(rt, 12U, 0U));
    }
}

static void a_ld_frame32(a64_emit_t *e, uint32_t rt, uint32_t sp_off) {
    if ((sp_off & 3U) == 0U && sp_off < 16384U) {
        a_emit(e, enc_ldr32_u(rt, 31U, sp_off));
    } else {
        a_mov_imm64(e, 12U, (uint64_t)sp_off);
        a_emit(e, 0x8B206000U | (12U << 16U) | (31U << 5U) | 12U);
        a_emit(e, enc_ldr32_u(rt, 12U, 0U));
    }
}

static void a_st_frame32(a64_emit_t *e, uint32_t rt, uint32_t sp_off) {
    if ((sp_off & 3U) == 0U && sp_off < 16384U) {
        a_emit(e, enc_str32_u(rt, 31U, sp_off));
    } else {
        a_mov_imm64(e, 12U, (uint64_t)sp_off);
        a_emit(e, 0x8B206000U | (12U << 16U) | (31U << 5U) | 12U);
        a_emit(e, enc_str32_u(rt, 12U, 0U));
    }
}

/* Scratch addr in x9 = clamp_mask((x9 + imm), 65536 - access_bytes), final pointer in x9 = x27 + x9 */
static void a_emit_scratch_ptr(a64_emit_t *e, int64_t imm, uint32_t access_bytes) {
    if (imm != 0) {
        a_mov_imm64(e, 10U, (uint64_t)imm);
        a_emit(e, enc_add_reg(9U, 9U, 10U));
    }
    a_mov_imm64(e, 10U, (uint64_t)(HEF_SCRATCH_MEM_BYTES - 1U));
    a_emit(e, 0x8A000000U | (10U << 16U) | (9U << 5U) | 9U); /* and x9, x9, x10 */
    a_mov_imm64(e, 10U, (uint64_t)(HEF_SCRATCH_MEM_BYTES - access_bytes));
    a_emit(e, 0xEB00001FU | (10U << 16U) | (9U << 5U));      /* cmp x9, x10 */
    a_emit(e, 0x54000000U | (2U << 5U) | A64_LS);            /* b.ls +2 insns */
    a_emit(e, enc_movz(9U, 0U, 0U));                         /* mov x9, #0 */
    a_emit(e, enc_add_reg(9U, 27U, 9U));                     /* add x9, x27, x9 */
}

static void a_emit_sub_sp(a64_emit_t *e, uint32_t bytes) {
    if (bytes <= 4095U) {
        a_emit(e, enc_sub_imm(31U, 31U, bytes));
    } else {
        a_mov_imm64(e, 12U, (uint64_t)bytes);
        a_emit(e, 0xCB206000U | (12U << 16U) | (31U << 5U) | 31U); /* sub sp, sp, x12 */
    }
}

static void a_emit_add_sp(a64_emit_t *e, uint32_t bytes) {
    if (bytes <= 4095U) {
        a_emit(e, enc_add_imm(31U, 31U, bytes));
    } else {
        a_mov_imm64(e, 12U, (uint64_t)bytes);
        a_emit(e, 0x8B206000U | (12U << 16U) | (31U << 5U) | 31U); /* add sp, sp, x12 */
    }
}

/* Emit OS-specific syscall: Linux (x8=nr, svc #0) or Darwin ARM64 (x16=nr, svc #0x80) */
static void a_emit_sys_exit(a64_emit_t *e, bool is_darwin) {
    if (is_darwin) {
        a_emit(e, enc_movz(16U, 1U, 0U)); /* Darwin BSD SYS_exit = 1 */
        a_emit(e, 0xD4001001U);           /* svc #0x80 */
    } else {
        a_emit(e, enc_movz(8U, 94U, 0U)); /* Linux SYS_exit_group = 94 */
        a_emit(e, 0xD4000001U);           /* svc #0 */
    }
}

static void a_emit_sys_write(a64_emit_t *e, bool is_darwin) {
    if (is_darwin) {
        a_emit(e, enc_movz(16U, 4U, 0U)); /* Darwin BSD SYS_write = 4 */
        a_emit(e, 0xD4001001U);           /* svc #0x80 */
    } else {
        a_emit(e, enc_movz(8U, 64U, 0U)); /* Linux SYS_write = 64 */
        a_emit(e, 0xD4000001U);           /* svc #0 */
    }
}

static uint32_t enc_adrp(uint32_t rd, int64_t page_delta) {
    uint32_t immlo = (uint32_t)(page_delta & 3LL);
    uint32_t immhi = (uint32_t)((page_delta >> 2) & 0x7FFFFLL);
    return 0x90000000U | (immlo << 29U) | (immhi << 5U) | (rd & 31U);
}

/* AArch64 OS runtime stubs (Linux ELF64 & macOS Apple Silicon Mach-O 64-bit) */
static void a_emit_runtime_stubs(a64_emit_t *e, bool is_darwin,
                                 size_t stub_words[A64_STUB_COUNT]) {
    /* STUB_TRAP_DIV0: exit(136) */
    stub_words[A64_STUB_TRAP_DIV0] = e->count;
    a_emit(e, enc_movz(0U, (uint16_t)HEF_TRAP_DIV_ZERO, 0U));
    a_emit_sys_exit(e, is_darwin);

    /* STUB_EXIT(x0=code): exit(x0) */
    stub_words[A64_STUB_EXIT] = e->count;
    a_emit_sys_exit(e, is_darwin);

    /* STUB_MEM_SIZE(): return HEF_SCRATCH_MEM_BYTES */
    stub_words[A64_STUB_MEM_SIZE] = e->count;
    a_mov_imm64(e, 0U, (uint64_t)HEF_SCRATCH_MEM_BYTES);
    a_emit(e, 0xD65F03C0U); /* ret */

    /* STUB_WRITE(x0=buf, x1=len): write(1, buf, len) */
    stub_words[A64_STUB_WRITE] = e->count;
    a_emit(e, enc_mov_reg(2U, 1U));   /* x2 = len */
    a_emit(e, enc_mov_reg(1U, 0U));   /* x1 = buf */
    a_emit(e, enc_movz(0U, 1U, 0U));  /* x0 = 1 (stdout) */
    a_emit_sys_write(e, is_darwin);
    a_emit(e, 0xD65F03C0U);

    /* STUB_PRINT_STR(x0=ro_off, x1=len): write(1, x28 + x0, x1) */
    stub_words[A64_STUB_PRINT_STR] = e->count;
    a_emit(e, enc_mov_reg(2U, 1U));      /* x2 = len */
    a_emit(e, enc_add_reg(1U, 28U, 0U)); /* x1 = x28 + ro_off */
    a_emit(e, enc_movz(0U, 1U, 0U));     /* x0 = 1 */
    a_emit_sys_write(e, is_darwin);
    a_emit(e, 0xD65F03C0U);

    /* STUB_CLOCK_NS(): monotonic nanoseconds */
    stub_words[A64_STUB_CLOCK_NS] = e->count;
    if (is_darwin) {
        /* Apple Silicon user-space architectural timer: zero syscalls, overflow-free */
        a_emit(e, 0xD53BE049U); /* mrs x9, cntvct_el0 */
        a_emit(e, 0xD53BE00AU); /* mrs x10, cntfrq_el0 */
        a_emit(e, enc_mov_reg(0U, 9U));
        /* cbz x10, +8 -> fallback raw ticks if freq == 0 */
        size_t cbz_idx = e->count;
        a_emit(e, 0xB4000000U | 10U);
        a_emit(e, 0x9AC00800U | (10U << 16U) | (9U << 5U) | 11U);              /* udiv x11, x9, x10 (sec) */
        a_emit(e, 0x9B008000U | (10U << 16U) | (9U << 10U) | (11U << 5U) | 12U); /* msub x12, x11, x10, x9 (rem) */
        a_mov_imm64(e, 13U, 1000000000ULL);
        a_emit(e, 0x9B007C00U | (13U << 16U) | (11U << 5U) | 11U);             /* mul x11, x11, 1e9 */
        a_emit(e, 0x9B007C00U | (13U << 16U) | (12U << 5U) | 12U);             /* mul x12, x12, 1e9 */
        a_emit(e, 0x9AC00800U | (10U << 16U) | (12U << 5U) | 12U);             /* udiv x12, x12, x10 */
        a_emit(e, enc_add_reg(0U, 11U, 12U));
        size_t done_idx = e->count;
        if (!e->oom) {
            int32_t d = (int32_t)done_idx - (int32_t)cbz_idx;
            e->words[cbz_idx] = 0xB4000000U | (((uint32_t)d & 0x7FFFFU) << 5U) | 10U;
        }
        a_emit(e, 0xD65F03C0U);
    } else {
        /* Linux clock_gettime(CLOCK_MONOTONIC=1, sp) -> sec*1e9 + nsec */
        a_emit(e, enc_sub_imm(31U, 31U, 32U));
        a_emit(e, enc_movz(0U, 1U, 0U));
        a_emit(e, enc_add_imm(1U, 31U, 0U)); /* mov x1, sp */
        a_emit(e, enc_movz(8U, 113U, 0U));   /* SYS_clock_gettime */
        a_emit(e, 0xD4000001U);
        a_emit(e, enc_ldr64_u(9U, 31U, 0U));  /* sec */
        a_emit(e, enc_ldr64_u(10U, 31U, 8U)); /* nsec */
        a_mov_imm64(e, 11U, 1000000000ULL);
        a_emit(e, 0x9B007C00U | (11U << 16U) | (9U << 5U) | 9U); /* mul x9, x9, x11 */
        a_emit(e, enc_add_reg(0U, 9U, 10U));
        a_emit(e, enc_add_imm(31U, 31U, 32U));
        a_emit(e, 0xD65F03C0U);
    }

    /* STUB_PRINT_U64(x0=val): format unsigned decimal + '\n' and write(1, ptr, len) */
    stub_words[A64_STUB_PRINT_U64] = e->count;
    a_emit(e, enc_sub_imm(31U, 31U, 48U));
    a_emit(e, enc_add_imm(10U, 31U, 32U)); /* x10 = cur = sp + 32 */
    a_emit(e, enc_mov_reg(12U, 10U));      /* x12 = end */
    a_emit(e, enc_sub_imm(10U, 10U, 1U));  /* cur-- */
    a_emit(e, enc_movz(11U, '\n', 0U));
    a_emit(e, 0x39000000U | (10U << 5U) | 11U); /* strb w11, [x10] */
    a_emit(e, enc_mov_reg(9U, 0U));        /* x9 = val */
    a_emit(e, enc_movz(13U, 10U, 0U));     /* x13 = 10 */
    size_t u_loop = e->count;
    a_emit(e, 0x9AC00800U | (13U << 16U) | (9U << 5U) | 14U);             /* udiv x14, x9, x13 */
    a_emit(e, 0x9B008000U | (13U << 16U) | (9U << 10U) | (14U << 5U) | 11U); /* msub x11, x14, x13, x9 */
    a_emit(e, enc_add_imm(11U, 11U, '0'));
    a_emit(e, enc_sub_imm(10U, 10U, 1U));
    a_emit(e, 0x39000000U | (10U << 5U) | 11U); /* strb w11, [x10] */
    a_emit(e, enc_mov_reg(9U, 14U));
    int32_t u_off = (int32_t)u_loop - (int32_t)e->count;
    a_emit(e, 0xB5000000U | (((uint32_t)u_off & 0x7FFFFU) << 5U) | 9U); /* cbnz x9, u_loop */
    a_emit(e, enc_sub_reg(2U, 12U, 10U));  /* x2 = end - cur */
    a_emit(e, enc_mov_reg(1U, 10U));       /* x1 = cur */
    a_emit(e, enc_movz(0U, 1U, 0U));       /* x0 = 1 */
    a_emit_sys_write(e, is_darwin);
    a_emit(e, enc_add_imm(31U, 31U, 48U));
    a_emit(e, 0xD65F03C0U);

    /* STUB_PRINT_I64(x0=val): format signed decimal + '\n' (handles INT64_MIN safely) */
    stub_words[A64_STUB_PRINT_I64] = e->count;
    a_emit(e, enc_sub_imm(31U, 31U, 48U));
    a_emit(e, enc_add_imm(10U, 31U, 32U)); /* x10 = cur = sp + 32 */
    a_emit(e, enc_mov_reg(12U, 10U));      /* x12 = end */
    a_emit(e, enc_sub_imm(10U, 10U, 1U));
    a_emit(e, enc_movz(11U, '\n', 0U));
    a_emit(e, 0x39000000U | (10U << 5U) | 11U);
    a_emit(e, enc_mov_reg(9U, 0U));        /* x9 = val */
    a_emit(e, enc_movz(15U, 0U, 0U));      /* x15 = is_neg = 0 */
    /* cmp x9, xzr; b.ge +3; neg x9, x9; mov x15, #1 */
    a_emit(e, 0xEB00001FU | (31U << 16U) | (9U << 5U));
    a_emit(e, 0x54000000U | (3U << 5U) | A64_GE);
    a_emit(e, 0xCB0003E0U | (9U << 16U) | 9U); /* neg x9, x9 */
    a_emit(e, enc_movz(15U, 1U, 0U));
    a_emit(e, enc_movz(13U, 10U, 0U));
    size_t i_loop = e->count;
    a_emit(e, 0x9AC00800U | (13U << 16U) | (9U << 5U) | 14U);
    a_emit(e, 0x9B008000U | (13U << 16U) | (9U << 10U) | (14U << 5U) | 11U);
    a_emit(e, enc_add_imm(11U, 11U, '0'));
    a_emit(e, enc_sub_imm(10U, 10U, 1U));
    a_emit(e, 0x39000000U | (10U << 5U) | 11U);
    a_emit(e, enc_mov_reg(9U, 14U));
    int32_t i_off = (int32_t)i_loop - (int32_t)e->count;
    a_emit(e, 0xB5000000U | (((uint32_t)i_off & 0x7FFFFU) << 5U) | 9U);
    /* cbz x15, +4; sub x10, x10, #1; mov w11, '-'; strb w11, [x10] */
    a_emit(e, 0xB4000000U | (4U << 5U) | 15U);
    a_emit(e, enc_sub_imm(10U, 10U, 1U));
    a_emit(e, enc_movz(11U, '-', 0U));
    a_emit(e, 0x39000000U | (10U << 5U) | 11U);
    a_emit(e, enc_sub_reg(2U, 12U, 10U));
    a_emit(e, enc_mov_reg(1U, 10U));
    a_emit(e, enc_movz(0U, 1U, 0U));
    a_emit_sys_write(e, is_darwin);
    a_emit(e, enc_add_imm(31U, 31U, 48U));
    a_emit(e, 0xD65F03C0U);
}

hef_status_t hef_backend_emit_aarch64_ex(const hef_hla_prog_t *prog,
                                         const hef_fpm_t *fpm,
                                         hef_opt_profile_t profile,
                                         hef_exe_format_t exe_format,
                                         hef_native_artifact_t *out,
                                         hef_err_t *err) {
    (void)fpm;
    if (prog == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_backend_emit_aarch64_ex");
    }
    bool is_darwin = (exe_format == HEF_EXE_MACHO64);
    memset(out, 0, sizeof(*out));
    uint64_t t0 = fci_now_ns();

    a64_emit_t em;
    memset(&em, 0, sizeof(em));

    size_t stub_words[A64_STUB_COUNT];
    memset(stub_words, 0, sizeof(stub_words));

    size_t  *func_words = (size_t *)calloc(prog->func_count, sizeof(size_t));
    size_t **inst_words = (size_t **)calloc(prog->func_count, sizeof(size_t *));
    if (func_words == NULL || inst_words == NULL) {
        free(func_words);
        free(inst_words);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating AArch64 offset tables");
    }
    for (uint32_t fi = 0; fi < prog->func_count; ++fi) {
        if (prog->funcs[fi].inst_count > 0U) {
            inst_words[fi] = (size_t *)calloc(prog->funcs[fi].inst_count, sizeof(size_t));
            if (inst_words[fi] == NULL) {
                for (uint32_t k = 0; k < fi; ++k) free(inst_words[k]);
                free(inst_words); free(func_words);
                return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating AArch64 inst_words");
            }
        }
    }

    /* _start at word 0 */
    size_t entry_word = em.count;
    a_mov_imm64_fixed4(&em, 27U, A64_FIX_DATA64);
    a_mov_imm64_fixed4(&em, 28U, A64_FIX_RODATA64);
    for (uint32_t r = 0; r < 6U; ++r) {
        a_emit(&em, enc_movz(r, 0U, 0U));
    }
    a_add_fix(&em, A64_FIX_BL_FUNC, em.count, 0U, prog->entry_func);
    a_emit(&em, 0x94000000U); /* bl entry_func */
    /* Exit with x0 */
    a_add_fix(&em, A64_FIX_B_STUB, em.count, 0U, A64_STUB_EXIT);
    a_emit(&em, 0x14000000U); /* b STUB_EXIT */

    a_emit_runtime_stubs(&em, is_darwin, stub_words);

    uint32_t translated = 0U;

    for (uint32_t fi = 0; fi < prog->func_count && !em.oom; ++fi) {
        const hef_hla_func_t *fn = &prog->funcs[fi];
        func_words[fi] = em.count;

        uint32_t aligned_locals = (fn->frame_size + 15U) & ~15U;
        uint32_t total_frame    = 272U + aligned_locals; /* 16 + 128 + 128 + locals */

        /* Prologue */
        a_emit_sub_sp(&em, total_frame);
        a_emit(&em, 0xA9007BFDU);            /* stp x29, x30, [sp, #0] */
        a_emit(&em, enc_add_imm(29U, 31U, 0U)); /* mov x29, sp */

        /* Zero scalar & vector register bank */
        for (uint8_t r = 0; r < HEF_HLA_NUM_REGS; ++r) {
            a_emit(&em, enc_str64_u(31U, 31U, r_sp_off(r))); /* str xzr, [sp, #off] */
        }
        for (uint8_t v = 0; v < HEF_HLA_NUM_VREGS; ++v) {
            a_emit(&em, enc_str64_u(31U, 31U, v_sp_off(v)));
            a_emit(&em, enc_str64_u(31U, 31U, v_sp_off(v) + 8U));
        }
        for (uint8_t p = 0; p < fn->param_count && p < 6U; ++p) {
            a_emit(&em, enc_str64_u((uint32_t)p, 31U, r_sp_off(p)));
        }

        for (uint32_t pc = 0; pc < fn->inst_count && !em.oom; ++pc) {
            inst_words[fi][pc] = em.count;
            const hef_hla_inst_t *in = &fn->insts[pc];
            translated++;

            switch ((hef_hla_op_t)in->opcode) {
                case HLA_OP_NOP:
                    a_emit(&em, 0xD503201FU);
                    break;
                case HLA_OP_FENCE:
                    a_emit(&em, 0xD5033BBFU); /* dmb ish */
                    break;
                case HLA_OP_MOVI:
                    a_mov_imm64(&em, 9U, (uint64_t)in->imm);
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_MOV:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_ADD:
                case HLA_OP_SUB:
                case HLA_OP_MUL:
                case HLA_OP_AND:
                case HLA_OP_OR:
                case HLA_OP_XOR:
                case HLA_OP_SHL:
                case HLA_OP_SHR:
                case HLA_OP_SAR:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, enc_ldr64_u(10U, 31U, r_sp_off(in->src2)));
                    if (in->opcode == HLA_OP_ADD)      a_emit(&em, enc_add_reg(9U, 9U, 10U));
                    else if (in->opcode == HLA_OP_SUB) a_emit(&em, enc_sub_reg(9U, 9U, 10U));
                    else if (in->opcode == HLA_OP_MUL) a_emit(&em, 0x9B007C00U | (10U << 16U) | (9U << 5U) | 9U);
                    else if (in->opcode == HLA_OP_AND) a_emit(&em, 0x8A000000U | (10U << 16U) | (9U << 5U) | 9U);
                    else if (in->opcode == HLA_OP_OR)  a_emit(&em, 0xAA000000U | (10U << 16U) | (9U << 5U) | 9U);
                    else if (in->opcode == HLA_OP_XOR) a_emit(&em, 0xCA000000U | (10U << 16U) | (9U << 5U) | 9U);
                    else if (in->opcode == HLA_OP_SHL) a_emit(&em, 0x9AC02000U | (10U << 16U) | (9U << 5U) | 9U);
                    else if (in->opcode == HLA_OP_SHR) a_emit(&em, 0x9AC02400U | (10U << 16U) | (9U << 5U) | 9U);
                    else                               a_emit(&em, 0x9AC02800U | (10U << 16U) | (9U << 5U) | 9U);
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_ADDI:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_mov_imm64(&em, 10U, (uint64_t)in->imm);
                    a_emit(&em, enc_add_reg(9U, 9U, 10U));
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_MULI:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_mov_imm64(&em, 10U, (uint64_t)in->imm);
                    a_emit(&em, 0x9B007C00U | (10U << 16U) | (9U << 5U) | 9U); /* mul x9, x9, x10 */
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_NEG:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, 0xCB0003E0U | (9U << 16U) | 9U);
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_NOT:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, 0xAA2003E0U | (9U << 16U) | 9U);
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_SDIV:
                case HLA_OP_SREM:
                case HLA_OP_UDIV:
                case HLA_OP_UREM: {
                    bool is_signed = (in->opcode == HLA_OP_SDIV || in->opcode == HLA_OP_SREM);
                    bool is_rem    = (in->opcode == HLA_OP_SREM || in->opcode == HLA_OP_UREM);
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, enc_ldr64_u(10U, 31U, r_sp_off(in->src2)));
                    /* Explicit trap on div-by-zero (ARM64 sdiv/udiv otherwise returns 0!) */
                    a_emit(&em, 0xB5000000U | (2U << 5U) | 10U); /* cbnz x10, +2 */
                    a_add_fix(&em, A64_FIX_B_STUB, em.count, fi, A64_STUB_TRAP_DIV0);
                    a_emit(&em, 0x14000000U); /* b STUB_TRAP_DIV0 */
                    uint32_t div_op = is_signed ? 0x9AC00C00U : 0x9AC00800U;
                    a_emit(&em, div_op | (10U << 16U) | (9U << 5U) | 11U); /* x11 = x9 / x10 */
                    if (is_rem) {
                        a_emit(&em, 0x9B008000U | (10U << 16U) | (9U << 10U) | (11U << 5U) | 11U); /* msub x11, x11, x10, x9 */
                    }
                    a_emit(&em, enc_str64_u(11U, 31U, r_sp_off(in->dst)));
                    break;
                }
                case HLA_OP_CMP_EQ: case HLA_OP_CMP_NE: case HLA_OP_CMP_LT:
                case HLA_OP_CMP_LE: case HLA_OP_CMP_GT: case HLA_OP_CMP_GE:
                case HLA_OP_CMP_ULT: case HLA_OP_CMP_ULE: {
                    uint32_t cond = A64_EQ;
                    switch ((hef_hla_op_t)in->opcode) {
                        case HLA_OP_CMP_EQ:  cond = A64_EQ; break;
                        case HLA_OP_CMP_NE:  cond = A64_NE; break;
                        case HLA_OP_CMP_LT:  cond = A64_LT; break;
                        case HLA_OP_CMP_LE:  cond = A64_LE; break;
                        case HLA_OP_CMP_GT:  cond = A64_GT; break;
                        case HLA_OP_CMP_GE:  cond = A64_GE; break;
                        case HLA_OP_CMP_ULT: cond = A64_LO; break;
                        case HLA_OP_CMP_ULE: cond = A64_LS; break;
                        default: break;
                    }
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, enc_ldr64_u(10U, 31U, r_sp_off(in->src2)));
                    a_emit(&em, 0xEB00001FU | (10U << 16U) | (9U << 5U)); /* cmp x9, x10 */
                    a_emit(&em, 0x9A9F07E0U | (((cond ^ 1U) & 15U) << 12U) | 9U); /* cset x9, cond */
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                }
                case HLA_OP_LOAD64:
                    a_ld_frame64(&em, 9U, 272U + (uint32_t)in->imm);
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_STORE64:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_st_frame64(&em, 9U, 272U + (uint32_t)in->imm);
                    break;
                case HLA_OP_LOAD32:
                    a_ld_frame32(&em, 9U, 272U + (uint32_t)in->imm);
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_STORE32:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_st_frame32(&em, 9U, 272U + (uint32_t)in->imm);
                    break;
                case HLA_OP_GLOAD64:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit_scratch_ptr(&em, in->imm, 8U);
                    a_emit(&em, enc_ldr64_u(9U, 9U, 0U));
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_GSTORE64:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit_scratch_ptr(&em, in->imm, 8U);
                    a_emit(&em, enc_ldr64_u(10U, 31U, r_sp_off(in->src2)));
                    a_emit(&em, enc_str64_u(10U, 9U, 0U));
                    break;
                case HLA_OP_GLOAD32:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit_scratch_ptr(&em, in->imm, 4U);
                    a_emit(&em, enc_ldr32_u(9U, 9U, 0U));
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_GSTORE32:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit_scratch_ptr(&em, in->imm, 4U);
                    a_emit(&em, enc_ldr64_u(10U, 31U, r_sp_off(in->src2)));
                    a_emit(&em, enc_str32_u(10U, 9U, 0U));
                    break;
                case HLA_OP_LEA_RO:
                    a_emit(&em, enc_mov_reg(9U, 28U));
                    if (in->imm != 0) {
                        a_mov_imm64(&em, 10U, (uint64_t)in->imm);
                        a_emit(&em, enc_add_reg(9U, 9U, 10U));
                    }
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                case HLA_OP_JMP: {
                    uint32_t tgt = (uint32_t)in->imm;
                    a_add_fix(&em, A64_FIX_B, em.count, fi, tgt);
                    a_emit(&em, 0x14000000U);
                    break;
                }
                case HLA_OP_JZ:
                case HLA_OP_JNZ: {
                    uint32_t tgt = (uint32_t)in->imm;
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_add_fix(&em, A64_FIX_BCOND, em.count, fi, tgt);
                    a_emit(&em, ((in->opcode == HLA_OP_JZ) ? 0xB4000000U : 0xB5000000U) | 9U);
                    break;
                }
                case HLA_OP_CALL: {
                    uint8_t argc = in->aux;
                    for (uint8_t a = 0; a < argc && a < 6U; ++a) {
                        a_emit(&em, enc_ldr64_u((uint32_t)a, 31U, r_sp_off(a)));
                    }
                    a_add_fix(&em, A64_FIX_BL_FUNC, em.count, fi, (uint32_t)in->imm);
                    a_emit(&em, 0x94000000U);
                    a_emit(&em, enc_str64_u(0U, 31U, r_sp_off(0U)));
                    break;
                }
                case HLA_OP_RET:
                    a_emit(&em, enc_ldr64_u(0U, 31U, r_sp_off(in->src1)));
                    a_emit(&em, 0xA9407BFDU); /* ldp x29, x30, [sp, #0] */
                    a_emit_add_sp(&em, total_frame);
                    a_emit(&em, 0xD65F03C0U); /* ret */
                    break;
                case HLA_OP_HOSTCALL: {
                    /* Always load r0 & r1 into AAPCS64 x0 & x1 for HEF SDK ABI v1 */
                    a_emit(&em, enc_ldr64_u(0U, 31U, r_sp_off(0U)));
                    a_emit(&em, enc_ldr64_u(1U, 31U, r_sp_off(1U)));
                    a64_stub_id_t stub = A64_STUB_EXIT;
                    switch ((hef_sdk_call_t)in->imm) {
                        case HEF_SDK_WRITE:     stub = A64_STUB_WRITE; break;
                        case HEF_SDK_PRINT_I64: stub = A64_STUB_PRINT_I64; break;
                        case HEF_SDK_PRINT_U64: stub = A64_STUB_PRINT_U64; break;
                        case HEF_SDK_PRINT_STR: stub = A64_STUB_PRINT_STR; break;
                        case HEF_SDK_CLOCK_NS:  stub = A64_STUB_CLOCK_NS; break;
                        case HEF_SDK_EXIT:      stub = A64_STUB_EXIT; break;
                        case HEF_SDK_MEM_SIZE:  stub = A64_STUB_MEM_SIZE; break;
                        default:
                            for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_words[k]);
                            free(inst_words); free(func_words); free(em.words); free(em.fixups);
                            return hef_err_set(err, HEF_ERR_CODEGEN, "unsupported hostcall %lld",
                                               (long long)in->imm);
                    }
                    a_add_fix(&em, A64_FIX_BL_STUB, em.count, fi, (uint32_t)stub);
                    a_emit(&em, 0x94000000U);
                    a_emit(&em, enc_str64_u(0U, 31U, r_sp_off(0U)));
                    break;
                }

                /* ---- Portable 128-bit 4x f32 Vector Ops (NEON SIMD vs Scalar FP) ---- */
                case HLA_OP_VEC_LOAD_F32:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit_scratch_ptr(&em, in->imm, 16U);
                    if (profile == HEF_PROFILE_SIMD) {
                        a_emit(&em, enc_ldr_q_u(0U, 9U, 0U));
                        a_emit(&em, enc_str_q_u(0U, 31U, v_sp_off(in->dst)));
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            a_emit(&em, enc_ldr32_u(10U, 9U, lane * 4U));
                            a_emit(&em, enc_str32_u(10U, 31U, v_sp_off(in->dst) + lane * 4U));
                        }
                    }
                    break;
                case HLA_OP_VEC_STORE_F32:
                    a_emit(&em, enc_ldr64_u(9U, 31U, r_sp_off(in->src1)));
                    a_emit_scratch_ptr(&em, in->imm, 16U);
                    if (profile == HEF_PROFILE_SIMD) {
                        a_emit(&em, enc_ldr_q_u(0U, 31U, v_sp_off(in->src2)));
                        a_emit(&em, enc_str_q_u(0U, 9U, 0U));
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            a_emit(&em, enc_ldr32_u(10U, 31U, v_sp_off(in->src2) + lane * 4U));
                            a_emit(&em, enc_str32_u(10U, 9U, lane * 4U));
                        }
                    }
                    break;
                case HLA_OP_VEC_SPLAT_F32:
                    a_mov_imm64(&em, 9U, (uint64_t)(uint32_t)in->imm);
                    if (profile == HEF_PROFILE_SIMD) {
                        a_emit(&em, 0x4E040C00U | (9U << 5U) | 0U); /* dup v0.4s, w9 */
                        a_emit(&em, enc_str_q_u(0U, 31U, v_sp_off(in->dst)));
                    } else {
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            a_emit(&em, enc_str32_u(9U, 31U, v_sp_off(in->dst) + lane * 4U));
                        }
                    }
                    break;
                case HLA_OP_VEC_ADD_F32:
                case HLA_OP_VEC_SUB_F32:
                case HLA_OP_VEC_MUL_F32:
                    if (profile == HEF_PROFILE_SIMD) {
                        uint32_t nop = (in->opcode == HLA_OP_VEC_ADD_F32) ? 0x4E20D400U
                                     : (in->opcode == HLA_OP_VEC_SUB_F32) ? 0x4EA0D400U
                                                                          : 0x6E20DC00U;
                        a_emit(&em, enc_ldr_q_u(0U, 31U, v_sp_off(in->src1)));
                        a_emit(&em, enc_ldr_q_u(1U, 31U, v_sp_off(in->src2)));
                        a_emit(&em, nop | (1U << 16U) | (0U << 5U) | 0U); /* fadd/fsub/fmul v0.4s, v0.4s, v1.4s */
                        a_emit(&em, enc_str_q_u(0U, 31U, v_sp_off(in->dst)));
                    } else {
                        uint32_t sop = (in->opcode == HLA_OP_VEC_ADD_F32) ? 0x1E202800U
                                     : (in->opcode == HLA_OP_VEC_SUB_F32) ? 0x1E203800U
                                                                          : 0x1E200800U;
                        for (uint32_t lane = 0; lane < 4U; ++lane) {
                            uint32_t lo = lane * 4U;
                            a_emit(&em, enc_ldr_s_u(0U, 31U, v_sp_off(in->src1) + lo));
                            a_emit(&em, enc_ldr_s_u(1U, 31U, v_sp_off(in->src2) + lo));
                            a_emit(&em, sop | (1U << 16U) | (0U << 5U) | 0U);
                            a_emit(&em, enc_str_s_u(0U, 31U, v_sp_off(in->dst) + lo));
                        }
                    }
                    break;
                case HLA_OP_VEC_EXTRACT_BITS: {
                    uint32_t lane = (uint32_t)(in->aux & 3U);
                    a_emit(&em, enc_ldr32_u(9U, 31U, v_sp_off(in->src1) + lane * 4U));
                    a_emit(&em, enc_str64_u(9U, 31U, r_sp_off(in->dst)));
                    break;
                }
                case HLA_OP_VEC_INSERT_BITS: {
                    uint32_t lane = (uint32_t)(in->aux & 3U);
                    if (in->dst != in->src1) {
                        a_emit(&em, enc_ldr_q_u(0U, 31U, v_sp_off(in->src1)));
                        a_emit(&em, enc_str_q_u(0U, 31U, v_sp_off(in->dst)));
                    }
                    a_emit(&em, enc_ldr32_u(9U, 31U, r_sp_off(in->src2)));
                    a_emit(&em, enc_str32_u(9U, 31U, v_sp_off(in->dst) + lane * 4U));
                    break;
                }
                default:
                    for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_words[k]);
                    free(inst_words); free(func_words); free(em.words); free(em.fixups);
                    return hef_err_set(err, HEF_ERR_CODEGEN,
                                       "AArch64 backend encountered non-canonical opcode 0x%02x",
                                       (unsigned)in->opcode);
            }
        }
    }

    if (em.oom) {
        for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_words[k]);
        free(inst_words); free(func_words); free(em.words); free(em.fixups);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM during AArch64 code generation");
    }

    size_t   code_len     = em.count * 4U;
    uint64_t code_vaddr   = is_darwin ? hef_macho64_code_vaddr() : hef_elf64_code_vaddr();
    uint64_t rodata_vaddr = hef_elf64_align_up(code_vaddr + (uint64_t)code_len, 16ULL);
    uint64_t seg0_end     = rodata_vaddr + (uint64_t)prog->rodata_len;
    uint64_t data_vaddr   = hef_elf64_align_up(seg0_end,
                                               is_darwin ? HEF_MACHO_PAGE_SIZE : HEF_ELF_PAGE_SIZE);

    /* Apply all fixups */
    for (size_t i = 0; i < em.fix_count; ++i) {
        const a64_fixup_t *fx = &em.fixups[i];
        switch (fx->kind) {
            case A64_FIX_B: {
                int32_t delta = (int32_t)((int64_t)inst_words[fx->func_idx][fx->target] - (int64_t)fx->word_idx);
                em.words[fx->word_idx] = 0x14000000U | ((uint32_t)delta & 0x03FFFFFFU);
                break;
            }
            case A64_FIX_BCOND: {
                int32_t delta = (int32_t)((int64_t)inst_words[fx->func_idx][fx->target] - (int64_t)fx->word_idx);
                if (delta < -262144 || delta > 262143) {
                    for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_words[k]);
                    free(inst_words); free(func_words); free(em.words); free(em.fixups);
                    return hef_err_set(err, HEF_ERR_CODEGEN, "AArch64 conditional branch range exceeded");
                }
                em.words[fx->word_idx] |= (((uint32_t)delta & 0x7FFFFU) << 5U);
                break;
            }
            case A64_FIX_BL_FUNC: {
                int32_t delta = (int32_t)((int64_t)func_words[fx->target] - (int64_t)fx->word_idx);
                em.words[fx->word_idx] = 0x94000000U | ((uint32_t)delta & 0x03FFFFFFU);
                break;
            }
            case A64_FIX_BL_STUB: {
                int32_t delta = (int32_t)((int64_t)stub_words[fx->target] - (int64_t)fx->word_idx);
                em.words[fx->word_idx] = 0x94000000U | ((uint32_t)delta & 0x03FFFFFFU);
                break;
            }
            case A64_FIX_B_STUB: {
                int32_t delta = (int32_t)((int64_t)stub_words[fx->target] - (int64_t)fx->word_idx);
                em.words[fx->word_idx] = 0x14000000U | ((uint32_t)delta & 0x03FFFFFFU);
                break;
            }
            case A64_FIX_RODATA64:
            case A64_FIX_DATA64: {
                uint64_t val = (fx->kind == A64_FIX_RODATA64) ? rodata_vaddr : data_vaddr;
                uint32_t rd  = fx->target;
                if (is_darwin) {
                    /* Position-independent PC-relative ADRP + ADD (required for MH_PIE / ASLR) */
                    uint64_t pc_va      = code_vaddr + (uint64_t)fx->word_idx * 4ULL;
                    uint64_t pc_page    = pc_va & ~0xFFFULL;
                    uint64_t tgt_page   = val & ~0xFFFULL;
                    int64_t  page_delta = ((int64_t)(tgt_page - pc_page)) / 4096LL;
                    em.words[fx->word_idx + 0U] = enc_adrp(rd, page_delta);
                    em.words[fx->word_idx + 1U] = enc_add_imm(rd, rd, (uint32_t)(val & 0xFFFU));
                    em.words[fx->word_idx + 2U] = 0xD503201FU; /* nop */
                    em.words[fx->word_idx + 3U] = 0xD503201FU; /* nop */
                } else {
                    em.words[fx->word_idx + 0U] = enc_movz(rd, (uint16_t)(val & 0xFFFFU), 0U);
                    em.words[fx->word_idx + 1U] = enc_movk(rd, (uint16_t)((val >> 16U) & 0xFFFFU), 1U);
                    em.words[fx->word_idx + 2U] = enc_movk(rd, (uint16_t)((val >> 32U) & 0xFFFFU), 2U);
                    em.words[fx->word_idx + 3U] = enc_movk(rd, (uint16_t)((val >> 48U) & 0xFFFFU), 3U);
                }
                break;
            }
        }
    }

    for (uint32_t k = 0; k < prog->func_count; ++k) free(inst_words[k]);
    free(inst_words);
    free(func_words);
    free(em.fixups);

    /* Serialize 32-bit little-endian instruction words */
    uint8_t *code_bytes_buf = (uint8_t *)malloc(code_len);
    if (code_bytes_buf == NULL) {
        free(em.words);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM serializing AArch64 code buffer");
    }
    for (size_t w = 0; w < em.count; ++w) {
        uint32_t insn = em.words[w];
        code_bytes_buf[w * 4U + 0U] = (uint8_t)(insn & 0xFFU);
        code_bytes_buf[w * 4U + 1U] = (uint8_t)((insn >> 8U) & 0xFFU);
        code_bytes_buf[w * 4U + 2U] = (uint8_t)((insn >> 16U) & 0xFFU);
        code_bytes_buf[w * 4U + 3U] = (uint8_t)((insn >> 24U) & 0xFFU);
    }
    free(em.words);

    uint8_t *bin     = NULL;
    size_t   bin_len = 0U;
    hef_status_t st  = is_darwin
        ? hef_macho64_emit(code_bytes_buf, code_len,
                           prog->rodata, prog->rodata_len,
                           entry_word * 4U, data_vaddr, HEF_SCRATCH_MEM_BYTES,
                           &bin, &bin_len, err)
        : hef_elf64_emit(HEF_ISA_AARCH64,
                         code_bytes_buf, code_len,
                         prog->rodata, prog->rodata_len,
                         entry_word * 4U, data_vaddr, HEF_SCRATCH_MEM_BYTES,
                         &bin, &bin_len, err);
    free(code_bytes_buf);
    if (st != HEF_OK) {
        return st;
    }

    out->isa              = HEF_ISA_AARCH64;
    out->exe_format       = exe_format;
    out->profile          = profile;
    out->hw_features      = (profile == HEF_PROFILE_SIMD) ? HEF_HW_FEAT_NEON : 0ULL;
    out->elf_bytes        = bin;
    out->elf_len          = bin_len;
    out->code_bytes       = (uint32_t)code_len;
    out->rodata_bytes     = prog->rodata_len;
    out->translated_insts = translated;
    out->codegen_ns       = fci_now_ns() - t0;
    fci_blake3_hash(bin, bin_len, &out->elf_blake3);
    return HEF_OK;
}

hef_status_t hef_backend_emit_aarch64(const hef_hla_prog_t *prog,
                                      const hef_fpm_t *fpm,
                                      hef_opt_profile_t profile,
                                      hef_native_artifact_t *out,
                                      hef_err_t *err) {
    return hef_backend_emit_aarch64_ex(prog, fpm, profile, HEF_EXE_ELF64, out, err);
}
