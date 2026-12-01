/* HEF SDK v1 - Portable C API for dual native (GCC/Clang) & HEF compilation.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 *
 * Programs including "hef/sdk.h" compile cleanly with standard C11 compilers
 * (gcc -O2 / clang -O2) AND with `hef compile`, producing bit-identical results
 * across x86-64 and ARM64 (both SIMD and scalar profiles).
 */
#ifndef HEF_SDK_H
#define HEF_SDK_H

#ifndef __HEF_COMPILER__

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#define HEF_SDK_SCRATCH_BYTES 65536U
#define HEF_SDK_I64_SLOTS     (HEF_SDK_SCRATCH_BYTES / 8U)
#define HEF_SDK_F32_SLOTS     (HEF_SDK_SCRATCH_BYTES / 4U)
#define HEF_SDK_VEC4_SLOTS    (HEF_SDK_SCRATCH_BYTES / 16U)

static uint8_t hef_sdk_scratch_mem_[HEF_SDK_SCRATCH_BYTES];

static inline void hef_print_i64(int64_t val) {
    (void)printf("%" PRId64 "\n", val);
    (void)fflush(stdout);
}

static inline void hef_print_u64(uint64_t val) {
    (void)printf("%" PRIu64 "\n", val);
    (void)fflush(stdout);
}

static inline void hef_print_str(const char *s) {
    if (s != NULL) {
        (void)fputs(s, stdout);
        (void)fflush(stdout);
    }
}

static inline int64_t hef_clock_ns(void) {
#if defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
#endif
    return 0;
}

static inline int64_t hef_mem_load64(int64_t index) {
    uint64_t off = ((uint64_t)index & (HEF_SDK_I64_SLOTS - 1U)) * 8U;
    int64_t  v   = 0;
    memcpy(&v, &hef_sdk_scratch_mem_[off], sizeof(v));
    return v;
}

static inline void hef_mem_store64(int64_t index, int64_t val) {
    uint64_t off = ((uint64_t)index & (HEF_SDK_I64_SLOTS - 1U)) * 8U;
    memcpy(&hef_sdk_scratch_mem_[off], &val, sizeof(val));
}

static inline uint32_t hef_mem_load_f32_bits(int64_t elem_index) {
    uint64_t off = ((uint64_t)elem_index & (HEF_SDK_F32_SLOTS - 1U)) * 4U;
    uint32_t v   = 0;
    memcpy(&v, &hef_sdk_scratch_mem_[off], sizeof(v));
    return v;
}

static inline void hef_mem_store_f32_bits(int64_t elem_index, uint32_t bits) {
    uint64_t off = ((uint64_t)elem_index & (HEF_SDK_F32_SLOTS - 1U)) * 4U;
    memcpy(&hef_sdk_scratch_mem_[off], &bits, sizeof(bits));
}

static inline void hef_vec4_add_mem(int64_t dst_idx, int64_t a_idx, int64_t b_idx) {
    uint64_t doff = ((uint64_t)dst_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t aoff = ((uint64_t)a_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t boff = ((uint64_t)b_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    float a[4], b[4], c[4];
    memcpy(a, &hef_sdk_scratch_mem_[aoff], 16U);
    memcpy(b, &hef_sdk_scratch_mem_[boff], 16U);
    for (int i = 0; i < 4; ++i) {
        c[i] = a[i] + b[i];
    }
    memcpy(&hef_sdk_scratch_mem_[doff], c, 16U);
}

static inline void hef_vec4_mul_mem(int64_t dst_idx, int64_t a_idx, int64_t b_idx) {
    uint64_t doff = ((uint64_t)dst_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t aoff = ((uint64_t)a_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t boff = ((uint64_t)b_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    float a[4], b[4], c[4];
    memcpy(a, &hef_sdk_scratch_mem_[aoff], 16U);
    memcpy(b, &hef_sdk_scratch_mem_[boff], 16U);
    for (int i = 0; i < 4; ++i) {
        c[i] = a[i] * b[i];
    }
    memcpy(&hef_sdk_scratch_mem_[doff], c, 16U);
}

static inline void hef_vec4_fma_mem(int64_t acc_idx, int64_t a_idx, int64_t b_idx) {
    uint64_t doff = ((uint64_t)acc_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t aoff = ((uint64_t)a_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t boff = ((uint64_t)b_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    float acc[4], a[4], b[4], p[4];
    memcpy(acc, &hef_sdk_scratch_mem_[doff], 16U);
    memcpy(a, &hef_sdk_scratch_mem_[aoff], 16U);
    memcpy(b, &hef_sdk_scratch_mem_[boff], 16U);
    for (int i = 0; i < 4; ++i) {
        p[i]   = a[i] * b[i];
        acc[i] = acc[i] + p[i];
    }
    memcpy(&hef_sdk_scratch_mem_[doff], acc, 16U);
}

static inline uint32_t hef_vec4_dot_mem(int64_t a_idx, int64_t b_idx) {
    uint64_t aoff = ((uint64_t)a_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    uint64_t boff = ((uint64_t)b_idx & (HEF_SDK_VEC4_SLOTS - 1U)) * 16U;
    float a[4], b[4], p[4];
    memcpy(a, &hef_sdk_scratch_mem_[aoff], 16U);
    memcpy(b, &hef_sdk_scratch_mem_[boff], 16U);
    for (int i = 0; i < 4; ++i) {
        p[i] = a[i] * b[i];
    }
    float    s01 = p[0] + p[1];
    float    s23 = p[2] + p[3];
    float    sum = s01 + s23;
    uint32_t bits = 0;
    memcpy(&bits, &sum, sizeof(bits));
    return bits;
}

static inline int64_t hef_min_i64(int64_t a, int64_t b) {
    return (a < b) ? a : b;
}

static inline int64_t hef_max_i64(int64_t a, int64_t b) {
    return (a > b) ? a : b;
}

static inline void hef_fence(void) {
#if defined(__clang__) || defined(__GNUC__)
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
#endif
}

/* HEF SDK ABI v1.1 Portable Host Info & Desktop UI stubs for native C compilation.
 * Compiled natively via `hef compile`, these lower directly to HEF_SDK_UI_* hostcalls. */
static inline int64_t hef_host_info(int64_t query_id) {
    (void)query_id;
    return 0;
}

static inline int64_t hef_ui_open(const char *title, int64_t w, int64_t h) {
    (void)title; (void)w; (void)h;
    return 0;
}

static inline int64_t hef_ui_poll(void) { return 0; }
static inline int64_t hef_ui_mouse_packed(void) { return 0; }
static inline void    hef_ui_clear(int64_t rgb) { (void)rgb; }
static inline void    hef_ui_rect(int64_t x, int64_t y, int64_t w, int64_t h,
                                  int64_t rgb, int64_t style) {
    (void)x; (void)y; (void)w; (void)h; (void)rgb; (void)style;
}
static inline void    hef_ui_line(int64_t x0, int64_t y0, int64_t x1, int64_t y1,
                                  int64_t rgb, int64_t thickness) {
    (void)x0; (void)y0; (void)x1; (void)y1; (void)rgb; (void)thickness;
}
static inline void    hef_ui_circle(int64_t cx, int64_t cy, int64_t radius,
                                    int64_t rgb, int64_t filled) {
    (void)cx; (void)cy; (void)radius; (void)rgb; (void)filled;
}
static inline void    hef_ui_text(int64_t x, int64_t y, const char *s,
                                  int64_t rgb, int64_t scale) {
    (void)x; (void)y; (void)s; (void)rgb; (void)scale;
}
static inline void    hef_ui_text_i64(int64_t x, int64_t y, int64_t val,
                                      int64_t rgb, int64_t scale, int64_t base) {
    (void)x; (void)y; (void)val; (void)rgb; (void)scale; (void)base;
}
static inline void    hef_ui_text_host(int64_t x, int64_t y, int64_t field_id,
                                       int64_t rgb, int64_t scale) {
    (void)x; (void)y; (void)field_id; (void)rgb; (void)scale;
}
static inline int64_t hef_ui_present(int64_t target_fps) {
    (void)target_fps;
    return 16667;
}
static inline void    hef_ui_close(void) {}

/* HEF SDK ABI v1.2: Wall Time, Embedded Resources, Sandboxed KV Store & Signature Query */
static inline int64_t hef_time_ms(void) {
    return (int64_t)time(NULL) * 1000LL;
}
static inline int64_t hef_res_count(void) { return 0; }
static inline int64_t hef_res_size(int64_t idx) { (void)idx; return -1; }
static inline int64_t hef_res_read(int64_t idx, int64_t res_off,
                                   int64_t scratch_dst, int64_t len) {
    (void)idx; (void)res_off; (void)scratch_dst; (void)len;
    return -1;
}
static inline int64_t hef_kv_get(int64_t key_id, int64_t default_val) {
    (void)key_id;
    return default_val;
}
static inline int64_t hef_kv_set(int64_t key_id, int64_t val) {
    (void)key_id; (void)val;
    return 0;
}
static inline int64_t hef_sig_info(int64_t query) {
    (void)query;
    return 0;
}

#endif /* !__HEF_COMPILER__ */
#endif /* HEF_SDK_H */
