/* HEF - ARM64 ELF assembly kernels (Fil-C SaRCAsm & native Linux GCC/Clang).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 *
 * Dual-compatible annotations:
 *   - Under Fil-C, clang invokes SaRCAsm which parses `//! RET(ARGS)` function
 *     signatures and instruments every memory access with InvisiCaps bounds checks.
 *   - Under native Linux GCC/Clang, `//` is a standard ARM64 line comment.
 *
 * All kernels are leaf functions with <= 3 arguments, zero callee-saved spills,
 * zero stack allocations, and strictly bounded memory accesses.
 */

.arch armv8-a
.text

/* ============================================================================
 * 1. uint64_t hef_asm_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed)
 *    x0 = insts (16 bytes per inst), x1 = inst_count, x2 = seed
 * ============================================================================ */
.globl hef_asm_hla_checksum
.type hef_asm_hla_checksum, %function
.p2align 4
hef_asm_hla_checksum: //! uint64_t(ptr, size_t, uint64_t)
    /* K0 = 0x9E3779B97F4A7C15 */
    movz    x3, #0x7C15
    movk    x3, #0x7F4A, lsl #16
    movk    x3, #0x79B9, lsl #32
    movk    x3, #0x9E37, lsl #48
    /* K1 = 0xBF58476D1CE4E5B9 */
    movz    x4, #0xE5B9
    movk    x4, #0x1CE4, lsl #16
    movk    x4, #0x476D, lsl #32
    movk    x4, #0xBF58, lsl #48
    /* K2 = 0x94D049BB133111EB */
    movz    x5, #0x11EB
    movk    x5, #0x1331, lsl #16
    movk    x5, #0x49BB, lsl #32
    movk    x5, #0x94D0, lsl #48

    mul     x6, x1, x3
    eor     x6, x6, x2
.Lchk_loop:
    cbz     x1, .Lchk_fin
    ldr     x7, [x0, #0]
    eor     x6, x6, x7
    mul     x6, x6, x4
    eor     x6, x6, x6, lsr #31
    ldr     x8, [x0, #8]
    eor     x6, x6, x8
    mul     x6, x6, x5
    eor     x6, x6, x6, lsr #29
    add     x0, x0, #16
    sub     x1, x1, #1
    b       .Lchk_loop
.Lchk_fin:
    eor     x6, x6, x6, lsr #30
    mul     x6, x6, x4
    eor     x6, x6, x6, lsr #27
    mul     x6, x6, x5
    eor     x0, x6, x6, lsr #31
    ret
.size hef_asm_hla_checksum, .-hef_asm_hla_checksum

/* ============================================================================
 * 2. void hef_asm_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out[4])
 *    x0 = insts, x1 = inst_count, x2 = out_counts[4]
 * ============================================================================ */
.globl hef_asm_scan_opcodes
.type hef_asm_scan_opcodes, %function
.p2align 4
hef_asm_scan_opcodes: //! void(ptr, size_t, ptr)
    mov     w3, #0
    mov     w4, #0
    mov     w5, #0
    mov     w6, #0
.Lscan_loop:
    cbz     x1, .Lscan_done
    ldrb    w7, [x0, #0]
    cmp     w7, #0x40
    b.lo    .Lscan_alu
    cmp     w7, #0x60
    b.lo    .Lscan_mem
    cmp     w7, #0x80
    b.lo    .Lscan_ctrl
    add     w6, w6, #1
    b       .Lscan_next
.Lscan_alu:
    add     w3, w3, #1
    b       .Lscan_next
.Lscan_mem:
    add     w4, w4, #1
    b       .Lscan_next
.Lscan_ctrl:
    add     w5, w5, #1
.Lscan_next:
    add     x0, x0, #16
    sub     x1, x1, #1
    b       .Lscan_loop
.Lscan_done:
    str     w3, [x2, #0]
    str     w4, [x2, #4]
    str     w5, [x2, #8]
    str     w6, [x2, #12]
    ret
.size hef_asm_scan_opcodes, .-hef_asm_scan_opcodes

/* ============================================================================
 * 3. void hef_asm_vec4_f32_add(float dst[4], const float a[4], const float b[4])
 *    NEON 4-lane IEEE-754 f32 addition. x0 = dst, x1 = a, x2 = b
 * ============================================================================ */
.globl hef_asm_vec4_f32_add
.type hef_asm_vec4_f32_add, %function
.p2align 4
hef_asm_vec4_f32_add: //! void(ptr, ptr, ptr)
    ldr     q0, [x1, #0]
    ldr     q1, [x2, #0]
    fadd    v0.4s, v0.4s, v1.4s
    str     q0, [x0, #0]
    ret
.size hef_asm_vec4_f32_add, .-hef_asm_vec4_f32_add

/* ============================================================================
 * 4. void hef_asm_vec4_f32_mul(float dst[4], const float a[4], const float b[4])
 *    NEON 4-lane IEEE-754 f32 multiplication. x0 = dst, x1 = a, x2 = b
 * ============================================================================ */
.globl hef_asm_vec4_f32_mul
.type hef_asm_vec4_f32_mul, %function
.p2align 4
hef_asm_vec4_f32_mul: //! void(ptr, ptr, ptr)
    ldr     q0, [x1, #0]
    ldr     q1, [x2, #0]
    fmul    v0.4s, v0.4s, v1.4s
    str     q0, [x0, #0]
    ret
.size hef_asm_vec4_f32_mul, .-hef_asm_vec4_f32_mul

/* ============================================================================
 * 5. uint32_t hef_asm_xor_fold32(const uint8_t *data, size_t len)
 *    x0 = data, x1 = len
 * ============================================================================ */
.globl hef_asm_xor_fold32
.type hef_asm_xor_fold32, %function
.p2align 4
hef_asm_xor_fold32: //! uint32_t(ptr, size_t)
    /* acc = 0x811C9DC5 ^ (uint32_t)len */
    movz    w2, #0x9DC5
    movk    w2, #0x811C, lsl #16
    eor     w2, w2, w1
    /* C0 = 0x9E3779B9 */
    movz    w3, #0x79B9
    movk    w3, #0x9E37, lsl #16
    /* C1 = 0x01000193 */
    movz    w4, #0x0193
    movk    w4, #0x0100, lsl #16
    /* C2 = 0x85EBCA6B */
    movz    w5, #0xCA6B
    movk    w5, #0x85EB, lsl #16
.Lxf_wloop:
    cmp     x1, #4
    b.lo    .Lxf_bloop
    ldr     w6, [x0, #0]
    eor     w2, w2, w6
    ror     w2, w2, #27
    add     w2, w2, w3
    add     x0, x0, #4
    sub     x1, x1, #4
    b       .Lxf_wloop
.Lxf_bloop:
    cbz     x1, .Lxf_fin
    ldrb    w6, [x0, #0]
    eor     w2, w2, w6
    mul     w2, w2, w4
    add     x0, x0, #1
    sub     x1, x1, #1
    b       .Lxf_bloop
.Lxf_fin:
    eor     w2, w2, w2, lsr #16
    mul     w2, w2, w5
    eor     w0, w2, w2, lsr #13
    ret
.size hef_asm_xor_fold32, .-hef_asm_xor_fold32

.section .note.GNU-stack,"",@progbits
