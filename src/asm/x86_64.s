# HEF - x86_64 ELF assembly kernels (Fil-C SaRCAsm & native Linux GCC/Clang).
# Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
#
# Dual-compatible annotations:
#   - Under Fil-C, clang invokes SaRCAsm which parses `#! RET(ARGS)` function
#     signatures and instruments every memory access with InvisiCaps bounds checks.
#   - Under native Linux GCC/Clang, `#` starts a standard GAS line comment.
#
# All kernels are leaf functions with <= 3 arguments, zero callee-saved spills,
# zero stack allocations, and strictly bounded memory accesses.

.text

# ============================================================================
# 1. uint64_t hef_asm_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed)
#    %rdi = insts (16 bytes per inst), %rsi = inst_count, %rdx = seed
# ============================================================================
.globl hef_asm_hla_checksum
.type hef_asm_hla_checksum, @function
.p2align 4
hef_asm_hla_checksum: #! uint64_t(ptr, size_t, uint64_t)
    movabsq $0x9E3779B97F4A7C15, %r8
    movabsq $0xBF58476D1CE4E5B9, %r9
    movabsq $0x94D049BB133111EB, %r10
    movq    %rsi, %rax
    imulq   %r8, %rax
    xorq    %rdx, %rax
.Lchk_loop:
    testq   %rsi, %rsi
    jz      .Lchk_fin
    movq    (%rdi), %rcx
    xorq    %rcx, %rax
    imulq   %r9, %rax
    movq    %rax, %rcx
    shrq    $31, %rcx
    xorq    %rcx, %rax
    movq    8(%rdi), %rcx
    xorq    %rcx, %rax
    imulq   %r10, %rax
    movq    %rax, %rcx
    shrq    $29, %rcx
    xorq    %rcx, %rax
    addq    $16, %rdi
    decq    %rsi
    jmp     .Lchk_loop
.Lchk_fin:
    movq    %rax, %rcx
    shrq    $30, %rcx
    xorq    %rcx, %rax
    imulq   %r9, %rax
    movq    %rax, %rcx
    shrq    $27, %rcx
    xorq    %rcx, %rax
    imulq   %r10, %rax
    movq    %rax, %rcx
    shrq    $31, %rcx
    xorq    %rcx, %rax
    ret
.size hef_asm_hla_checksum, .-hef_asm_hla_checksum

# ============================================================================
# 2. void hef_asm_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out[4])
#    %rdi = insts, %rsi = inst_count, %rdx = out_counts[4]
# ============================================================================
.globl hef_asm_scan_opcodes
.type hef_asm_scan_opcodes, @function
.p2align 4
hef_asm_scan_opcodes: #! void(ptr, size_t, ptr)
    xorl    %r8d, %r8d
    xorl    %r9d, %r9d
    xorl    %r10d, %r10d
    xorl    %r11d, %r11d
.Lscan_loop:
    testq   %rsi, %rsi
    jz      .Lscan_done
    movzbl  (%rdi), %eax
    cmpl    $0x40, %eax
    jb      .Lscan_alu
    cmpl    $0x60, %eax
    jb      .Lscan_mem
    cmpl    $0x80, %eax
    jb      .Lscan_ctrl
    incl    %r11d
    jmp     .Lscan_next
.Lscan_alu:
    incl    %r8d
    jmp     .Lscan_next
.Lscan_mem:
    incl    %r9d
    jmp     .Lscan_next
.Lscan_ctrl:
    incl    %r10d
.Lscan_next:
    addq    $16, %rdi
    decq    %rsi
    jmp     .Lscan_loop
.Lscan_done:
    movl    %r8d, 0(%rdx)
    movl    %r9d, 4(%rdx)
    movl    %r10d, 8(%rdx)
    movl    %r11d, 12(%rdx)
    ret
.size hef_asm_scan_opcodes, .-hef_asm_scan_opcodes

# ============================================================================
# 3. void hef_asm_vec4_f32_add(float dst[4], const float a[4], const float b[4])
#    SSE2 4-lane IEEE-754 f32 addition. %rdi = dst, %rsi = a, %rdx = b
# ============================================================================
.globl hef_asm_vec4_f32_add
.type hef_asm_vec4_f32_add, @function
.p2align 4
hef_asm_vec4_f32_add: #! void(ptr, ptr, ptr)
    movups  (%rsi), %xmm0
    movups  (%rdx), %xmm1
    addps   %xmm1, %xmm0
    movups  %xmm0, (%rdi)
    ret
.size hef_asm_vec4_f32_add, .-hef_asm_vec4_f32_add

# ============================================================================
# 4. void hef_asm_vec4_f32_mul(float dst[4], const float a[4], const float b[4])
#    SSE2 4-lane IEEE-754 f32 multiplication. %rdi = dst, %rsi = a, %rdx = b
# ============================================================================
.globl hef_asm_vec4_f32_mul
.type hef_asm_vec4_f32_mul, @function
.p2align 4
hef_asm_vec4_f32_mul: #! void(ptr, ptr, ptr)
    movups  (%rsi), %xmm0
    movups  (%rdx), %xmm1
    mulps   %xmm1, %xmm0
    movups  %xmm0, (%rdi)
    ret
.size hef_asm_vec4_f32_mul, .-hef_asm_vec4_f32_mul

# ============================================================================
# 5. uint32_t hef_asm_xor_fold32(const uint8_t *data, size_t len)
#    %rdi = data, %rsi = len
# ============================================================================
.globl hef_asm_xor_fold32
.type hef_asm_xor_fold32, @function
.p2align 4
hef_asm_xor_fold32: #! uint32_t(ptr, size_t)
    movl    $0x811C9DC5, %eax
    xorl    %esi, %eax
.Lxf_wloop:
    cmpq    $4, %rsi
    jb      .Lxf_bloop
    movl    (%rdi), %ecx
    xorl    %ecx, %eax
    roll    $5, %eax
    addl    $0x9E3779B9, %eax
    addq    $4, %rdi
    subq    $4, %rsi
    jmp     .Lxf_wloop
.Lxf_bloop:
    testq   %rsi, %rsi
    jz      .Lxf_fin
    movzbl  (%rdi), %ecx
    xorl    %ecx, %eax
    imull   $0x01000193, %eax, %eax
    incq    %rdi
    decq    %rsi
    jmp     .Lxf_bloop
.Lxf_fin:
    movl    %eax, %ecx
    shrl    $16, %ecx
    xorl    %ecx, %eax
    imull   $0x85EBCA6B, %eax, %eax
    movl    %eax, %ecx
    shrl    $13, %ecx
    xorl    %ecx, %eax
    ret
.size hef_asm_xor_fold32, .-hef_asm_xor_fold32

.section .note.GNU-stack,"",@progbits
