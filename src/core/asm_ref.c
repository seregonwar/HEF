/* HEF - C11 reference implementations and runtime dispatch for assembly kernels.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/asm_kernels.h"

#include <string.h>

static uint32_t hef_rotl32(uint32_t x, unsigned int r) {
    return (x << r) | (x >> (32U - r));
}

uint64_t hef_ref_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed) {
    const uint64_t k0 = UINT64_C(0x9E3779B97F4A7C15);
    const uint64_t k1 = UINT64_C(0xBF58476D1CE4E5B9);
    const uint64_t k2 = UINT64_C(0x94D049BB133111EB);
    uint64_t       h  = seed ^ ((uint64_t)inst_count * k0);

    for (size_t i = 0; i < inst_count; ++i) {
        const uint8_t *p  = insts + (i * 16U);
        uint64_t       w0 = hef_read_u64_le(p);
        uint64_t       w1 = hef_read_u64_le(p + 8U);
        h ^= w0;
        h *= k1;
        h ^= (h >> 31U);
        h ^= w1;
        h *= k2;
        h ^= (h >> 29U);
    }

    h ^= (h >> 30U);
    h *= k1;
    h ^= (h >> 27U);
    h *= k2;
    h ^= (h >> 31U);
    return h;
}

void hef_ref_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out_counts[4]) {
    uint32_t c0 = 0U;
    uint32_t c1 = 0U;
    uint32_t c2 = 0U;
    uint32_t c3 = 0U;

    for (size_t i = 0; i < inst_count; ++i) {
        uint8_t op = insts[i * 16U];
        if (op < 0x40U) {
            c0++;
        } else if (op < 0x60U) {
            c1++;
        } else if (op < 0x80U) {
            c2++;
        } else {
            c3++;
        }
    }

    out_counts[0] = c0;
    out_counts[1] = c1;
    out_counts[2] = c2;
    out_counts[3] = c3;
}

void hef_ref_vec4_f32_add(float dst[4], const float a[4], const float b[4]) {
    for (size_t i = 0; i < 4U; ++i) {
        dst[i] = a[i] + b[i];
    }
}

void hef_ref_vec4_f32_mul(float dst[4], const float a[4], const float b[4]) {
    for (size_t i = 0; i < 4U; ++i) {
        dst[i] = a[i] * b[i];
    }
}

uint32_t hef_ref_xor_fold32(const uint8_t *data, size_t len) {
    uint32_t acc = UINT32_C(0x811C9DC5) ^ (uint32_t)len;
    size_t   i   = 0U;

    while (len - i >= 4U) {
        uint32_t w = hef_read_u32_le(data + i);
        acc ^= w;
        acc = hef_rotl32(acc, 5U);
        acc += UINT32_C(0x9E3779B9);
        i += 4U;
    }

    while (i < len) {
        acc ^= (uint32_t)data[i];
        acc *= UINT32_C(0x01000193);
        i++;
    }

    acc ^= (acc >> 16U);
    acc *= UINT32_C(0x85EBCA6B);
    acc ^= (acc >> 13U);
    return acc;
}

bool hef_asm_is_active(void) {
#if HEF_HAS_ASM_KERNELS
    return true;
#else
    return false;
#endif
}

uint64_t hef_hla_checksum(const uint8_t *insts, size_t inst_count, uint64_t seed) {
    if (insts == NULL && inst_count > 0U) {
        return seed;
    }
#if HEF_HAS_ASM_KERNELS
    return hef_asm_hla_checksum(insts, inst_count, seed);
#else
    return hef_ref_hla_checksum(insts, inst_count, seed);
#endif
}

void hef_scan_opcodes(const uint8_t *insts, size_t inst_count, uint32_t out_counts[4]) {
    if (out_counts == NULL) {
        return;
    }
    if (insts == NULL || inst_count == 0U) {
        memset(out_counts, 0, sizeof(uint32_t) * 4U);
        return;
    }
#if HEF_HAS_ASM_KERNELS
    hef_asm_scan_opcodes(insts, inst_count, out_counts);
#else
    hef_ref_scan_opcodes(insts, inst_count, out_counts);
#endif
}

void hef_vec4_f32_add(float dst[4], const float a[4], const float b[4]) {
#if HEF_HAS_ASM_KERNELS
    hef_asm_vec4_f32_add(dst, a, b);
#else
    hef_ref_vec4_f32_add(dst, a, b);
#endif
}

void hef_vec4_f32_mul(float dst[4], const float a[4], const float b[4]) {
#if HEF_HAS_ASM_KERNELS
    hef_asm_vec4_f32_mul(dst, a, b);
#else
    hef_ref_vec4_f32_mul(dst, a, b);
#endif
}

uint32_t hef_xor_fold32(const uint8_t *data, size_t len) {
    if (data == NULL && len > 0U) {
        return 0U;
    }
#if HEF_HAS_ASM_KERNELS
    return hef_asm_xor_fold32(data, len);
#else
    return hef_ref_xor_fold32(data, len);
#endif
}
