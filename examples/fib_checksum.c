/* HEF Portable C Example: Recursive + Iterative Fibonacci & Deterministic Checksum.
 * Compiles cleanly with BOTH `gcc -O2 -Iinclude` AND `hef compile`, producing
 * byte-identical stdout across x86-64 and ARM64 (SIMD and scalar profiles).
 */
#include "hef/sdk.h"

#define FIB_REC_N   20
#define FIB_ITER_N  45
#define TABLE_SLOTS 32

static int64_t fib_rec(int64_t n) {
    if (n <= 1) {
        return n;
    }
    return fib_rec(n - 1) + fib_rec(n - 2);
}

static int64_t fib_iter(int64_t n) {
    int64_t a = 0;
    int64_t b = 1;
    int64_t i = 0;
    for (i = 0; i < n; i++) {
        int64_t next = a + b;
        a = b;
        b = next;
    }
    return a;
}

static uint64_t mix_step(uint64_t acc, uint64_t val) {
    acc ^= val + 0x9E3779B97F4A7C15ULL;
    acc = (acc << 13) ^ (acc >> 7);
    acc *= 0xBF58476D1CE4E5B9ULL;
    return acc ^ (acc >> 31);
}

int main(void) {
    hef_print_str("HEF fib_checksum\n");

    int64_t r20 = fib_rec(FIB_REC_N);
    int64_t i45 = fib_iter(FIB_ITER_N);

    hef_print_i64(r20);
    hef_print_i64(i45);

    int64_t k = 0;
    for (k = 0; k < TABLE_SLOTS; k++) {
        int64_t v = fib_iter(k);
        hef_mem_store64(k, v);
    }

    hef_fence();

    uint64_t checksum = 0x123456789ABCDEF0ULL;
    int64_t  min_v    = 999999999LL;
    int64_t  max_v    = -999999999LL;

    for (k = 0; k < TABLE_SLOTS; k++) {
        int64_t v = hef_mem_load64(k);
        min_v     = hef_min_i64(min_v, v);
        max_v     = hef_max_i64(max_v, v);
        checksum  = mix_step(checksum, (uint64_t)v);
    }

    hef_print_i64(min_v);
    hef_print_i64(max_v);
    hef_print_u64(checksum);
    return 0;
}
