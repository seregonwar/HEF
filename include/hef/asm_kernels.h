/* HEF - SaRCAsm / native assembly kernels and pure-C11 bit-exact references.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 *
 * Every assembly kernel obeys <= 3 arguments and strictly bounded pointer accesses
 * (zero over-reads) for Fil-C InvisiCaps + SaRCAsm verification on x86_64 and ARM64.
 */
#ifndef HEF_ASM_KERNELS_H
#define HEF_ASM_KERNELS_H

#include "hef/types.h"

#if defined(HEF_USE_ASM) && (HEF_USE_ASM != 0)
#  define HEF_HAS_ASM_KERNELS 1
/* 64-bit structural fingerprint over `inst_count` 16-byte canonical HLA instructions.
 * Signature: uint64_t(ptr, size_t, uint64_t) */
extern uint64_t hef_asm_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed);

/* Single-pass scanner over `inst_count` fixed-width 16-byte canonical HLA instructions.
 * Writes 4 opcode-class counters into out_counts[0..3]:
 *   [0] = scalar ALU/move/cmp, [1] = memory/rodata, [2] = branches/calls/hostcall, [3] = SIMD vector
 * Signature: void(ptr, size_t, ptr) */
extern void hef_asm_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out_counts[4]);

/* 4-lane IEEE-754 float32 vector addition (SSE2 addps / NEON fadd.4s).
 * Signature: void(ptr, ptr, ptr) */
extern void hef_asm_vec4_f32_add(float dst[4], const float a[4], const float b[4]);

/* 4-lane IEEE-754 float32 vector multiplication (SSE2 mulps / NEON fmul.4s).
 * Signature: void(ptr, ptr, ptr) */
extern void hef_asm_vec4_f32_mul(float dst[4], const float a[4], const float b[4]);

/* 32-bit XOR/rotate fold over `len` bytes for Fast Path Map structural checksums.
 * Signature: uint32_t(ptr, size_t) */
extern uint32_t hef_asm_xor_fold32(const uint8_t *data, size_t len);
#else
#  define HEF_HAS_ASM_KERNELS 0
#endif

/* Bit-exact pure-C11 reference kernels (always built for fallback & differential tests) */
uint64_t hef_ref_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed);
void     hef_ref_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out_counts[4]);
void     hef_ref_vec4_f32_add(float dst[4], const float a[4], const float b[4]);
void     hef_ref_vec4_f32_mul(float dst[4], const float a[4], const float b[4]);
uint32_t hef_ref_xor_fold32(const uint8_t *data, size_t len);

/* Runtime-dispatched wrappers (SaRCAsm assembly when compiled in, else C11 reference) */
bool     hef_asm_is_active(void);
uint64_t hef_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed);
void     hef_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out_counts[4]);
void     hef_vec4_f32_add(float dst[4], const float a[4], const float b[4]);
void     hef_vec4_f32_mul(float dst[4], const float a[4], const float b[4]);
uint32_t hef_xor_fold32(const uint8_t *data, size_t len);

#endif /* HEF_ASM_KERNELS_H */
