/* HEF - Deterministic Headless UI Backend (CI Verification & No-Display Fallback).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/ui.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    uint32_t width;
    uint32_t height;
    uint32_t max_frames;
    uint32_t frame;
    bool     open;
} hef_headless_ctx_t;

static bool headless_open(void *vctx, const char *title, uint32_t w, uint32_t h, hef_err_t *err) {
    (void)title;
    (void)err;
    hef_headless_ctx_t *ctx = (hef_headless_ctx_t *)vctx;
    ctx->width  = w;
    ctx->height = h;
    ctx->frame  = 0U;
    ctx->open   = true;
    return true;
}

static void headless_poll(void *vctx, hef_ui_input_t *in) {
    hef_headless_ctx_t *ctx = (hef_headless_ctx_t *)vctx;
    if (ctx->frame >= ctx->max_frames) {
        ctx->open = false;
    }
    in->open          = ctx->open;
    in->mouse_down    = false;
    in->mouse_clicked = false;
    in->mouse_x       = (int32_t)(ctx->width / 2U);
    in->mouse_y       = (int32_t)(ctx->height / 2U);
    in->last_key      = 0U;
}

static uint64_t headless_present(void *vctx, const hef_ui_fb_t *fb, uint32_t target_fps) {
    (void)fb;
    hef_headless_ctx_t *ctx = (hef_headless_ctx_t *)vctx;
    ctx->frame++;
    if (ctx->frame >= ctx->max_frames) {
        ctx->open = false;
    }
    return (target_fps > 0U) ? (1000000ULL / (uint64_t)target_fps) : 16667ULL;
}

static void headless_close(void *vctx) {
    hef_headless_ctx_t *ctx = (hef_headless_ctx_t *)vctx;
    ctx->open = false;
}

static void headless_destroy(void *vctx) {
    free(vctx);
}

hef_status_t hef_ui_backend_headless_create(hef_ui_backend_t *out, uint32_t max_frames,
                                            hef_err_t *err) {
    if (out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL backend pointer");
    }
    memset(out, 0, sizeof(*out));
    hef_headless_ctx_t *ctx = (hef_headless_ctx_t *)calloc(1U, sizeof(hef_headless_ctx_t));
    if (ctx == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating headless UI backend");
    }
    ctx->max_frames = (max_frames > 0U) ? max_frames : 3U;

    out->ctx     = ctx;
    out->open    = headless_open;
    out->poll    = headless_poll;
    out->present = headless_present;
    out->close   = headless_close;
    out->destroy = headless_destroy;
    return HEF_OK;
}

#if !defined(HEF_HAS_NATIVE_UI)
hef_status_t hef_ui_backend_native_create(hef_ui_backend_t *out, hef_err_t *err) {
    return hef_ui_backend_headless_create(out, 3U, err);
}

bool hef_ui_pick_file_dialog(char *out_path, size_t out_cap) {
    (void)out_path;
    (void)out_cap;
    return false;
}

void hef_ui_show_native_alert(const char *title, const char *message) {
    fprintf(stderr, "[HEF] %s: %s\n",
            title ? title : "Error", message ? message : "");
}
#endif
