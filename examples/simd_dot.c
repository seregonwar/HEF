/* HEF Portable C Example: 4-wide IEEE-754 float32 Vector Kernel (SIMD vs Scalar parity).
 * Compiles cleanly with BOTH `gcc -O2 -Iinclude` AND `hef compile`.
 * Exercises hef_vec4_add_mem, hef_vec4_mul_mem, hef_vec4_fma_mem, and hef_vec4_dot_mem
 * on deterministic exact IEEE-754 binary32 values (no rounding ambiguity across ISAs).
 */
#include "hef/sdk.h"

#define VEC_COUNT 16

/* Exact binary32 IEEE-754 bit patterns:
 *   0x3F800000 = 1.0f
 *   0x3FC00000 = 1.5f
 *   0x40000000 = 2.0f
 *   0x40200000 = 2.5f
 *   0x3F000000 = 0.5f
 *   0x3E800000 = 0.25f
 *   0xBF800000 = -1.0f
 *   0x40800000 = 4.0f
 */
static void init_vec4(int64_t vec_slot, uint32_t b0, uint32_t b1, uint32_t b2, uint32_t b3) {
    int64_t base = vec_slot * 4;
    hef_mem_store_f32_bits(base + 0, b0);
    hef_mem_store_f32_bits(base + 1, b1);
    hef_mem_store_f32_bits(base + 2, b2);
    hef_mem_store_f32_bits(base + 3, b3);
}

int main(void) {
    hef_print_str("HEF simd_dot\n");

    /* Vector banks in scratch memory:
     *   [0..15]  : A[i]
     *   [16..31] : B[i]
     *   [32..47] : ACC[i]
     *   [48..63] : TMP[i]
     */
    int64_t i = 0;
    for (i = 0; i < VEC_COUNT; i++) {
        if ((i & 1) == 0) {
            init_vec4(i, 0x3F800000U, 0x3FC00000U, 0x40000000U, 0x40200000U);
            init_vec4(16 + i, 0x40000000U, 0x3F000000U, 0x3E800000U, 0x40800000U);
        } else {
            init_vec4(i, 0x40200000U, 0xBF800000U, 0x3FC00000U, 0x3F000000U);
            init_vec4(16 + i, 0x3F800000U, 0x40000000U, 0x40800000U, 0x40000000U);
        }
        init_vec4(32 + i, 0x3F000000U, 0x3F000000U, 0x3F000000U, 0x3F000000U);
    }

    uint64_t lane_hash = 0xCBF29CE484222325ULL;
    uint64_t dot_hash  = 0x84222325CBF29CE4ULL;

    for (i = 0; i < VEC_COUNT; i++) {
        /* TMP[i] = A[i] + B[i] */
        hef_vec4_add_mem(48 + i, i, 16 + i);
        /* ACC[i] = ACC[i] + TMP[i] * B[i] */
        hef_vec4_fma_mem(32 + i, 48 + i, 16 + i);
        /* TMP[i] = A[i] * B[i] */
        hef_vec4_mul_mem(48 + i, i, 16 + i);

        uint32_t dot_bits = hef_vec4_dot_mem(32 + i, 48 + i);
        dot_hash ^= (uint64_t)dot_bits;
        dot_hash *= 0x100000001B3ULL;

        int64_t lane = 0;
        for (lane = 0; lane < 4; lane++) {
            uint32_t bits = hef_mem_load_f32_bits((32 + i) * 4 + lane);
            lane_hash ^= (uint64_t)bits;
            lane_hash *= 0x100000001B3ULL;
        }
    }

    uint32_t first_dot = hef_vec4_dot_mem(32, 48);
    hef_print_u64((uint64_t)first_dot);
    hef_print_u64(dot_hash);
    hef_print_u64(lane_hash);
    return 0;
}
