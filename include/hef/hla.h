/* HEF - High-Level Assembly (HLA) Classic, Superset, and Canonical IR definitions.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_HLA_H
#define HEF_HLA_H

#include "hef/types.h"

/* Canonical & Superset HLA Opcodes.
 * Opcode numbering is partitioned by class so Fast Path Map scanning (both C and ASM)
 * can classify instructions with simple range comparisons:
 *   0x00..0x3F : Scalar ALU, constants, moves, shifts, comparisons
 *   0x40..0x5F : Stack frame, linear memory, rodata addressing, fences
 *   0x60..0x7F : Control flow (branches, calls, returns, hostcalls)
 *   0x80..0x9F : Canonical 4-lane f32 SIMD vector operations
 *   0xA0..0xBF : HLA Superset high-level operations (lowered to Canonical HLA)
 */
typedef enum {
    /* 0x00..0x3F: Scalar Classic ALU & Moves */
    HLA_OP_NOP       = 0x00,
    HLA_OP_MOV       = 0x01, /* rDst = rSrc1 */
    HLA_OP_MOVI      = 0x02, /* rDst = imm64 */
    HLA_OP_ADD       = 0x03, /* rDst = rSrc1 + rSrc2 (64-bit wrap) */
    HLA_OP_SUB       = 0x04, /* rDst = rSrc1 - rSrc2 (64-bit wrap) */
    HLA_OP_MUL       = 0x05, /* rDst = rSrc1 * rSrc2 (64-bit wrap) */
    HLA_OP_SDIV      = 0x06, /* rDst = (int64)rSrc1 / (int64)rSrc2 (traps div0) */
    HLA_OP_UDIV      = 0x07, /* rDst = (uint64)rSrc1 / (uint64)rSrc2 (traps div0) */
    HLA_OP_SREM      = 0x08, /* rDst = (int64)rSrc1 % (int64)rSrc2 (traps div0) */
    HLA_OP_UREM      = 0x09, /* rDst = (uint64)rSrc1 % (uint64)rSrc2 (traps div0) */
    HLA_OP_NEG       = 0x0A, /* rDst = -rSrc1 */
    HLA_OP_ADDI      = 0x0B, /* rDst = rSrc1 + imm64 */
    HLA_OP_MULI      = 0x0C, /* rDst = rSrc1 * imm64 */
    HLA_OP_AND       = 0x10,
    HLA_OP_OR        = 0x11,
    HLA_OP_XOR       = 0x12,
    HLA_OP_NOT       = 0x13,
    HLA_OP_SHL       = 0x14, /* shift amount masked & 63 */
    HLA_OP_SHR       = 0x15, /* logical right shift, masked & 63 */
    HLA_OP_SAR       = 0x16, /* arithmetic right shift, masked & 63 */
    HLA_OP_CMP_EQ    = 0x20, /* rDst = (rSrc1 == rSrc2) ? 1 : 0 */
    HLA_OP_CMP_NE    = 0x21,
    HLA_OP_CMP_LT    = 0x22, /* signed < */
    HLA_OP_CMP_LE    = 0x23, /* signed <= */
    HLA_OP_CMP_GT    = 0x24, /* signed > */
    HLA_OP_CMP_GE    = 0x25, /* signed >= */
    HLA_OP_CMP_ULT   = 0x26, /* unsigned < */
    HLA_OP_CMP_ULE   = 0x27, /* unsigned <= */

    /* 0x40..0x5F: Memory, Stack Frame, Rodata & Synchronization */
    HLA_OP_LOAD64    = 0x40, /* rDst = *(uint64_t*)(frame + imm) */
    HLA_OP_STORE64   = 0x41, /* *(uint64_t*)(frame + imm) = rSrc1 */
    HLA_OP_LOAD32    = 0x42, /* rDst = zero_ext(*(uint32_t*)(frame + imm)) */
    HLA_OP_STORE32   = 0x43, /* *(uint32_t*)(frame + imm) = (uint32_t)rSrc1 */
    HLA_OP_GLOAD64   = 0x44, /* rDst = *(uint64_t*)(scratch_base + (rSrc1 + imm) % SCRATCH) */
    HLA_OP_GSTORE64  = 0x45, /* *(uint64_t*)(scratch_base + (rSrc1 + imm) % SCRATCH) = rSrc2 */
    HLA_OP_GLOAD32   = 0x46, /* rDst = zero_ext(*(uint32_t*)(scratch_base + offset)) */
    HLA_OP_GSTORE32  = 0x47, /* *(uint32_t*)(scratch_base + offset) = (uint32_t)rSrc2 */
    HLA_OP_LEA_RO    = 0x48, /* rDst = &rodata[imm] (extra = length) */
    HLA_OP_FENCE     = 0x4F, /* Full architectural memory fence */

    /* 0x60..0x7F: Control Flow & HEF SDK ABI Hostcalls */
    HLA_OP_JMP       = 0x60, /* pc = (uint32_t)imm */
    HLA_OP_JZ        = 0x61, /* if (rSrc1 == 0) pc = (uint32_t)imm */
    HLA_OP_JNZ       = 0x62, /* if (rSrc1 != 0) pc = (uint32_t)imm */
    HLA_OP_CALL      = 0x63, /* r0 = call func[imm](r0..r(aux-1)) */
    HLA_OP_RET       = 0x64, /* return rSrc1 */
    HLA_OP_HOSTCALL  = 0x65, /* invoke HEF SDK ABI hostcall imm (hef_sdk_call_t) */

    /* 0x80..0x9F: Canonical 128-bit 4x f32 Vector Instructions */
    HLA_OP_VEC_SPLAT_F32    = 0x80, /* vDst = {f32(imm), f32(imm), f32(imm), f32(imm)} */
    HLA_OP_VEC_LOAD_F32     = 0x81, /* vDst = *(f32x4*)(scratch_base + rSrc1 + imm) */
    HLA_OP_VEC_STORE_F32    = 0x82, /* *(f32x4*)(scratch_base + rSrc1 + imm) = vSrc2 */
    HLA_OP_VEC_ADD_F32      = 0x83, /* vDst = vSrc1 + vSrc2 (4x IEEE-754 f32) */
    HLA_OP_VEC_SUB_F32      = 0x84, /* vDst = vSrc1 - vSrc2 */
    HLA_OP_VEC_MUL_F32      = 0x85, /* vDst = vSrc1 * vSrc2 */
    HLA_OP_VEC_EXTRACT_BITS = 0x86, /* rDst = uint32_bits(vSrc1[aux & 3]) */
    HLA_OP_VEC_INSERT_BITS  = 0x87, /* vDst = vSrc1 with lane (aux & 3) = (uint32_t)rSrc2 */

    /* 0xA0..0xBF: HLA Superset High-Level Primitives (lowered to Canonical HLA) */
    HLA_OP_SUPER_MADD       = 0xA0, /* rDst = rDst + rSrc1 * rSrc2 */
    HLA_OP_SUPER_MIN_I64    = 0xA1, /* rDst = min_signed(rSrc1, rSrc2) */
    HLA_OP_SUPER_MAX_I64    = 0xA2, /* rDst = max_signed(rSrc1, rSrc2) */
    HLA_OP_SUPER_VEC_FMA    = 0xA3, /* vDst = vDst + vSrc1 * vSrc2 (deterministic mul+add) */
    HLA_OP_SUPER_VEC_DOT    = 0xA4, /* rDst = f32_bits(dot4(vSrc1, vSrc2)) */
    HLA_OP_SUPER_MEM_ZERO   = 0xA5  /* zero imm bytes (multiple of 8) at scratch[rSrc1] */
} hef_hla_op_t;

/* Stable HEF SDK ABI v1/v1.1 Hostcall Identifiers */
typedef enum {
    HEF_SDK_WRITE        = 1,  /* r0 = rodata_ptr, r1 = len -> writes stdout */
    HEF_SDK_PRINT_I64    = 2,  /* r0 = int64_t -> writes signed decimal + '\n' */
    HEF_SDK_PRINT_U64    = 3,  /* r0 = uint64_t -> writes unsigned decimal + '\n' */
    HEF_SDK_PRINT_STR    = 4,  /* r0 = rodata_off, r1 = len -> writes rodata bytes */
    HEF_SDK_CLOCK_NS     = 5,  /* -> r0 = monotonic clock nanoseconds */
    HEF_SDK_EXIT         = 6,  /* r0 = exit code -> terminates process */
    HEF_SDK_MEM_SIZE     = 7,  /* -> r0 = HEF_SCRATCH_MEM_BYTES */

    /* Portable Host Info & Desktop UI Capability Hostcalls (16..28) */
    HEF_SDK_HOST_INFO    = 16, /* r0 = query_id (0=os, 1=isa, 2=cache_hit, 3=cpus) -> r0 */
    HEF_SDK_UI_OPEN      = 17, /* r0 = title_off, r1 = title_len, r2 = w, r3 = h -> r0 */
    HEF_SDK_UI_POLL      = 18, /* -> r0 = bit0:open|bit1:down|bit2:click|bits3..10:key */
    HEF_SDK_UI_MOUSE     = 19, /* -> r0 = (u32)x | ((u64)(u32)y << 32) */
    HEF_SDK_UI_CLEAR     = 20, /* r0 = 0x00RRGGBB */
    HEF_SDK_UI_RECT      = 21, /* r0..r5 = x, y, w, h, rgb, style */
    HEF_SDK_UI_LINE      = 22, /* r0..r5 = x0, y0, x1, y1, rgb, thickness */
    HEF_SDK_UI_CIRCLE    = 23, /* r0..r4 = cx, cy, radius, rgb, filled */
    HEF_SDK_UI_TEXT      = 24, /* r0..r5 = x, y, rodata_off, len, rgb, scale */
    HEF_SDK_UI_TEXT_I64  = 25, /* r0..r5 = x, y, val, rgb, scale, base (10|16) */
    HEF_SDK_UI_TEXT_HOST = 26, /* r0..r4 = x, y, field_id, rgb, scale */
    HEF_SDK_UI_PRESENT   = 27, /* r0 = target_fps -> r0 = dt_us */
    HEF_SDK_UI_CLOSE     = 28, /* close active window */

    /* HEF SDK ABI v1.2: Wall Time, Embedded Resources, Sandboxed KV, Signature Info (32..38) */
    HEF_SDK_TIME_MS      = 32, /* -> r0 = Unix epoch wall-clock milliseconds */
    HEF_SDK_RES_COUNT    = 33, /* -> r0 = number of indexed HRES embedded resources */
    HEF_SDK_RES_SIZE     = 34, /* r0 = res_idx -> r0 = byte size (or -1) */
    HEF_SDK_RES_READ     = 35, /* r0=idx, r1=res_off, r2=scratch_dst, r3=len -> bytes copied */
    HEF_SDK_KV_GET       = 36, /* r0=key_id, r1=default_val -> r0 = persisted int64 */
    HEF_SDK_KV_SET       = 37, /* r0=key_id, r1=val -> r0 = 0 on ok, -1 on error */
    HEF_SDK_SIG_INFO     = 38  /* r0=query (0=valid_sig 0/1, 1=fingerprint_u64) -> r0 */
} hef_sdk_call_t;

static inline bool hef_sdk_call_is_valid(int64_t id) {
    return (id >= (int64_t)HEF_SDK_WRITE && id <= (int64_t)HEF_SDK_MEM_SIZE) ||
           (id >= (int64_t)HEF_SDK_HOST_INFO && id <= (int64_t)HEF_SDK_UI_CLOSE) ||
           (id >= (int64_t)HEF_SDK_TIME_MS && id <= (int64_t)HEF_SDK_SIG_INFO);
}

static inline bool hef_sdk_call_is_ui(int64_t id) {
    return id >= (int64_t)HEF_SDK_UI_OPEN && id <= (int64_t)HEF_SDK_UI_CLOSE;
}

static inline bool hef_sdk_call_needs_vm(int64_t id) {
    return id >= (int64_t)HEF_SDK_HOST_INFO;
}

/* Instruction flags */
#define HEF_OPF_NONE     0x00U
#define HEF_OPF_SUPERSET 0x01U

/* Fixed-width 16-byte canonical binary instruction layout */
typedef struct {
    uint8_t  opcode;
    uint8_t  flags;
    uint8_t  dst;
    uint8_t  src1;
    uint8_t  src2;
    uint8_t  aux;
    uint16_t extra;
    int64_t  imm;
} hef_hla_inst_t;

#if defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 201112L)
_Static_assert(sizeof(hef_hla_inst_t) == 16, "hef_hla_inst_t must be exactly 16 bytes");
#endif

typedef struct {
    char            name[HEF_MAX_FUNC_NAME];
    uint8_t         param_count;   /* 0..6 */
    uint8_t         returns_vec;   /* 0 = scalar r0, 1 = vector v0 */
    uint16_t        reserved;
    uint32_t        frame_size;    /* 16-byte aligned local stack frame size */
    hef_hla_inst_t *insts;
    uint32_t        inst_count;
    uint32_t        inst_cap;
} hef_hla_func_t;

typedef struct {
    char            app_id[HEF_MAX_APP_ID];
    hef_hla_mode_t  source_mode;   /* Classic or Superset before lowering */
    bool            is_canonical;  /* True once Superset ops are lowered */
    uint32_t        entry_func;    /* Index into funcs[] */
    hef_hla_func_t *funcs;
    uint32_t        func_count;
    uint32_t        func_cap;
    uint8_t        *rodata;
    uint32_t        rodata_len;
    uint32_t        rodata_cap;
    uint64_t        imports_mask;  /* Bitmask of HEF_SDK_* calls used */
} hef_hla_prog_t;

/* Program lifecycle & construction */
void         hef_hla_prog_init(hef_hla_prog_t *prog, const char *app_id, hef_hla_mode_t mode);
void         hef_hla_prog_free(hef_hla_prog_t *prog);
hef_status_t hef_hla_add_func(hef_hla_prog_t *prog, const char *name,
                              uint8_t param_count, uint32_t frame_size,
                              uint32_t *out_func_idx, hef_err_t *err);
hef_status_t hef_hla_emit(hef_hla_func_t *fn, const hef_hla_inst_t *inst, hef_err_t *err);
hef_status_t hef_hla_add_rodata(hef_hla_prog_t *prog, const void *data, uint32_t len,
                                uint32_t *out_offset, hef_err_t *err);
int32_t      hef_hla_find_func(const hef_hla_prog_t *prog, const char *name);

/* Fixed-width little-endian instruction serialization */
void hef_hla_inst_encode(const hef_hla_inst_t *inst, uint8_t out16[16]);
void hef_hla_inst_decode(const uint8_t in16[16], hef_hla_inst_t *out);

/* Text HLA assembler (supports both HLA Classic and HLA Superset syntax) */
hef_status_t hef_hla_assemble(const char *src, size_t src_len,
                              const char *app_id,
                              hef_hla_prog_t *out_prog,
                              hef_err_t *err);

/* Lower HLA Superset primitives into shared Canonical HLA */
hef_status_t hef_hla_lower_to_canonical(hef_hla_prog_t *prog, hef_err_t *err);

/* Canonical optimizer (constant folding with SaRCAsm SIMD kernels, strength reduction, DCE) */
hef_status_t hef_hla_optimize(hef_hla_prog_t *prog, uint32_t *folded_ops_out, hef_err_t *err);

/* Strict semantic & bounds verifier (must pass before serialization or code generation) */
hef_status_t hef_hla_verify(const hef_hla_prog_t *prog, bool require_canonical, hef_err_t *err);

/* Binary HLA_CODE section encode / decode */
hef_status_t hef_hla_serialize_code(const hef_hla_prog_t *prog,
                                    uint8_t **out_buf, size_t *out_len,
                                    hef_err_t *err);
hef_status_t hef_hla_deserialize_code(const uint8_t *buf, size_t len,
                                      hef_hla_prog_t *prog,
                                      hef_err_t *err);

#endif /* HEF_HLA_H */
