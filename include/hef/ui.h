/* HEF - Portable Desktop Framebuffer, Embedded Pixel Font & Native UI Backend ABI.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_UI_H
#define HEF_UI_H

#include "hef/types.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HEF_UI_MIN_DIM  160U
#define HEF_UI_MAX_W    2560U
#define HEF_UI_MAX_H    1600U

/* Input flags packed into HEF_SDK_UI_POLL return value */
#define HEF_UI_POLL_OPEN       (1LL << 0)
#define HEF_UI_POLL_MOUSE_DOWN (1LL << 1)
#define HEF_UI_POLL_CLICKED    (1LL << 2)
#define HEF_UI_POLL_KEY_SHIFT  3

/* Style flags for HEF_SDK_UI_RECT */
#define HEF_UI_STYLE_RADIUS_MASK 0xFFLL
#define HEF_UI_STYLE_OUTLINE     (1LL << 8)
#define HEF_UI_STYLE_GRADIENT_V  (1LL << 9)

/* Host metadata fields for HEF_SDK_UI_TEXT_HOST */
typedef enum {
    HEF_UI_HOST_OS_ARCH   = 0,
    HEF_UI_HOST_CACHE     = 1,
    HEF_UI_HOST_BLAKE3    = 2,
    HEF_UI_HOST_APP_ID    = 3,
    HEF_UI_HOST_RUNTIME   = 4,
    HEF_UI_HOST_SIGNATURE = 5,
    HEF_UI_HOST_RESOURCE0 = 6
} hef_ui_host_field_t;

/* Host info query IDs for HEF_SDK_HOST_INFO */
typedef enum {
    HEF_HOST_Q_OS_ID      = 0, /* 1=Linux, 2=macOS, 3=Windows */
    HEF_HOST_Q_ISA_ID     = 1, /* 1=x86_64, 2=aarch64 */
    HEF_HOST_Q_CACHE_HIT  = 2, /* 0=cold, 1=warm hit */
    HEF_HOST_Q_CPU_CORES  = 3
} hef_host_query_t;

typedef struct {
    uint32_t    *pixels;          /* 0x00RRGGBB (BGRA little-endian: B, G, R, 0) */
    uint32_t     width;
    uint32_t     height;
    uint64_t     frame_count;
    fci_digest_t last_frame_hash;
    uint64_t     last_non_black;
} hef_ui_fb_t;

typedef struct {
    bool    open;
    bool    mouse_down;
    bool    mouse_clicked;
    int32_t mouse_x;
    int32_t mouse_y;
    uint8_t last_key;
} hef_ui_input_t;

typedef struct {
    char    os_arch_label[64];
    char    cache_label[64];
    char    blake3_short[32];
    char    app_id[HEF_MAX_APP_ID];
    char    runtime_label[96];
    char    sig_label[96];
    char    res0_label[96];
    int64_t os_id;
    int64_t isa_id;
    int64_t cache_hit;
    int64_t cpu_cores;
} hef_ui_host_meta_t;

typedef struct hef_ui_backend {
    void *ctx;
    bool     (*open)(void *ctx, const char *title, uint32_t w, uint32_t h, hef_err_t *err);
    void     (*poll)(void *ctx, hef_ui_input_t *in);
    uint64_t (*present)(void *ctx, const hef_ui_fb_t *fb, uint32_t target_fps);
    void     (*close)(void *ctx);
    void     (*destroy)(void *ctx);
} hef_ui_backend_t;

/* Software framebuffer lifecycle & drawing primitives */
hef_status_t hef_ui_fb_init(hef_ui_fb_t *fb, uint32_t width, uint32_t height, hef_err_t *err);
void         hef_ui_fb_free(hef_ui_fb_t *fb);
void         hef_ui_fb_clear(hef_ui_fb_t *fb, uint32_t rgb);
void         hef_ui_fb_pixel(hef_ui_fb_t *fb, int32_t x, int32_t y, uint32_t rgb);
void         hef_ui_fb_rect(hef_ui_fb_t *fb, int32_t x, int32_t y, int32_t w, int32_t h,
                            uint32_t rgb, int64_t style);
void         hef_ui_fb_line(hef_ui_fb_t *fb, int32_t x0, int32_t y0, int32_t x1, int32_t y1,
                            uint32_t rgb, int32_t thickness);
void         hef_ui_fb_circle(hef_ui_fb_t *fb, int32_t cx, int32_t cy, int32_t radius,
                              uint32_t rgb, bool filled);
void         hef_ui_fb_text(hef_ui_fb_t *fb, int32_t x, int32_t y,
                            const char *text, size_t len, uint32_t rgb, int32_t scale);
void         hef_ui_fb_text_z(hef_ui_fb_t *fb, int32_t x, int32_t y,
                              const char *text, uint32_t rgb, int32_t scale);
void         hef_ui_fb_text_i64(hef_ui_fb_t *fb, int32_t x, int32_t y,
                                int64_t val, uint32_t rgb, int32_t scale, int32_t base);
void         hef_ui_fb_hash(hef_ui_fb_t *fb);

/* Built-in window backends */
hef_status_t hef_ui_backend_headless_create(hef_ui_backend_t *out, uint32_t max_frames,
                                            hef_err_t *err);
hef_status_t hef_ui_backend_native_create(hef_ui_backend_t *out, hef_err_t *err);
void         hef_ui_backend_destroy(hef_ui_backend_t *backend);

/* Helper for OS desktop file picker (used by hef-launcher when launched with no file) */
bool         hef_ui_pick_file_dialog(char *out_path, size_t out_cap);

/* Helper for native OS alert box on fatal launcher error (fallback to native error window) */
void         hef_ui_show_native_alert(const char *title, const char *message);

/* Populate host metadata struct for HEF_SDK_HOST_INFO and HEF_SDK_UI_TEXT_HOST */
void         hef_ui_fill_host_meta(hef_ui_host_meta_t *meta,
                                   const char *app_id,
                                   const fci_digest_t *hef_digest,
                                   bool cache_hit);

#endif /* HEF_UI_H */
