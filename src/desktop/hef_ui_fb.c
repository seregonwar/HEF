/* HEF - Portable 32-bit BGRA Software Framebuffer & Embedded 5x7 Pixel Font.
 * Pixel format 0x00RRGGBB (LE bytes B, G, R, 0) maps natively to Win32 DIB,
 * macOS CoreGraphics (32Little|NoneSkipFirst), and Linux X11 24/32bpp ZPixmap.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/ui.h"

#include "fastci/cpu.h"
#include "fastci/hash.h"
#include "fastci/os.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Compact 5x7 bitmap font covering printable ASCII 32 (' ') through 126 ('~').
 * Each glyph has 5 columns; bit 0 = top pixel (row 0), bit 6 = bottom pixel (row 6). */
static const uint8_t g_hef_font5x7[95][5] = {
    {0x00,0x00,0x00,0x00,0x00}, /* ' ' 32 */
    {0x00,0x00,0x5F,0x00,0x00}, /* '!' 33 */
    {0x00,0x07,0x00,0x07,0x00}, /* '"' 34 */
    {0x14,0x7F,0x14,0x7F,0x14}, /* '#' 35 */
    {0x24,0x2A,0x7F,0x2A,0x12}, /* '$' 36 */
    {0x23,0x13,0x08,0x64,0x62}, /* '%' 37 */
    {0x36,0x49,0x55,0x22,0x50}, /* '&' 38 */
    {0x00,0x05,0x03,0x00,0x00}, /* ''' 39 */
    {0x00,0x1C,0x22,0x41,0x00}, /* '(' 40 */
    {0x00,0x41,0x22,0x1C,0x00}, /* ')' 41 */
    {0x14,0x08,0x3E,0x08,0x14}, /* '*' 42 */
    {0x08,0x08,0x3E,0x08,0x08}, /* '+' 43 */
    {0x00,0x50,0x30,0x00,0x00}, /* ',' 44 */
    {0x08,0x08,0x08,0x08,0x08}, /* '-' 45 */
    {0x00,0x60,0x60,0x00,0x00}, /* '.' 46 */
    {0x20,0x10,0x08,0x04,0x02}, /* '/' 47 */
    {0x3E,0x51,0x49,0x45,0x3E}, /* '0' 48 */
    {0x00,0x42,0x7F,0x40,0x00}, /* '1' 49 */
    {0x42,0x61,0x51,0x49,0x46}, /* '2' 50 */
    {0x21,0x41,0x45,0x4B,0x31}, /* '3' 51 */
    {0x18,0x14,0x12,0x7F,0x10}, /* '4' 52 */
    {0x27,0x45,0x45,0x45,0x39}, /* '5' 53 */
    {0x3C,0x4A,0x49,0x49,0x30}, /* '6' 54 */
    {0x01,0x71,0x09,0x05,0x03}, /* '7' 55 */
    {0x36,0x49,0x49,0x49,0x36}, /* '8' 56 */
    {0x06,0x49,0x49,0x29,0x1E}, /* '9' 57 */
    {0x00,0x36,0x36,0x00,0x00}, /* ':' 58 */
    {0x00,0x56,0x36,0x00,0x00}, /* ';' 59 */
    {0x08,0x14,0x22,0x41,0x00}, /* '<' 60 */
    {0x14,0x14,0x14,0x14,0x14}, /* '=' 61 */
    {0x00,0x41,0x22,0x14,0x08}, /* '>' 62 */
    {0x02,0x01,0x51,0x09,0x06}, /* '?' 63 */
    {0x32,0x49,0x79,0x41,0x3E}, /* '@' 64 */
    {0x7E,0x11,0x11,0x11,0x7E}, /* 'A' 65 */
    {0x7F,0x49,0x49,0x49,0x36}, /* 'B' 66 */
    {0x3E,0x41,0x41,0x41,0x22}, /* 'C' 67 */
    {0x7F,0x41,0x41,0x22,0x1C}, /* 'D' 68 */
    {0x7F,0x49,0x49,0x49,0x41}, /* 'E' 69 */
    {0x7F,0x09,0x09,0x09,0x01}, /* 'F' 70 */
    {0x3E,0x41,0x49,0x49,0x7A}, /* 'G' 71 */
    {0x7F,0x08,0x08,0x08,0x7F}, /* 'H' 72 */
    {0x00,0x41,0x7F,0x41,0x00}, /* 'I' 73 */
    {0x20,0x40,0x41,0x3F,0x01}, /* 'J' 74 */
    {0x7F,0x08,0x14,0x22,0x41}, /* 'K' 75 */
    {0x7F,0x40,0x40,0x40,0x40}, /* 'L' 76 */
    {0x7F,0x02,0x0C,0x02,0x7F}, /* 'M' 77 */
    {0x7F,0x04,0x08,0x10,0x7F}, /* 'N' 78 */
    {0x3E,0x41,0x41,0x41,0x3E}, /* 'O' 79 */
    {0x7F,0x09,0x09,0x09,0x06}, /* 'P' 80 */
    {0x3E,0x41,0x51,0x21,0x5E}, /* 'Q' 81 */
    {0x7F,0x09,0x19,0x29,0x46}, /* 'R' 82 */
    {0x46,0x49,0x49,0x49,0x31}, /* 'S' 83 */
    {0x01,0x01,0x7F,0x01,0x01}, /* 'T' 84 */
    {0x3F,0x40,0x40,0x40,0x3F}, /* 'U' 85 */
    {0x1F,0x20,0x40,0x20,0x1F}, /* 'V' 86 */
    {0x3F,0x40,0x38,0x40,0x3F}, /* 'W' 87 */
    {0x63,0x14,0x08,0x14,0x63}, /* 'X' 88 */
    {0x07,0x08,0x70,0x08,0x07}, /* 'Y' 89 */
    {0x61,0x51,0x49,0x45,0x43}, /* 'Z' 90 */
    {0x00,0x7F,0x41,0x41,0x00}, /* '[' 91 */
    {0x02,0x04,0x08,0x10,0x20}, /* '\' 92 */
    {0x00,0x41,0x41,0x7F,0x00}, /* ']' 93 */
    {0x04,0x02,0x01,0x02,0x04}, /* '^' 94 */
    {0x40,0x40,0x40,0x40,0x40}, /* '_' 95 */
    {0x00,0x01,0x02,0x04,0x00}, /* '`' 96 */
    {0x20,0x54,0x54,0x54,0x78}, /* 'a' 97 */
    {0x7F,0x48,0x44,0x44,0x38}, /* 'b' 98 */
    {0x38,0x44,0x44,0x44,0x20}, /* 'c' 99 */
    {0x38,0x44,0x44,0x48,0x7F}, /* 'd' 100 */
    {0x38,0x54,0x54,0x54,0x18}, /* 'e' 101 */
    {0x08,0x7E,0x09,0x01,0x02}, /* 'f' 102 */
    {0x0C,0x52,0x52,0x52,0x3E}, /* 'g' 103 */
    {0x7F,0x08,0x04,0x04,0x78}, /* 'h' 104 */
    {0x00,0x44,0x7D,0x40,0x00}, /* 'i' 105 */
    {0x20,0x40,0x44,0x3D,0x00}, /* 'j' 106 */
    {0x7F,0x10,0x28,0x44,0x00}, /* 'k' 107 */
    {0x00,0x41,0x7F,0x40,0x00}, /* 'l' 108 */
    {0x7C,0x04,0x18,0x04,0x78}, /* 'm' 109 */
    {0x7C,0x08,0x04,0x04,0x78}, /* 'n' 110 */
    {0x38,0x44,0x44,0x44,0x38}, /* 'o' 111 */
    {0x7C,0x14,0x14,0x14,0x08}, /* 'p' 112 */
    {0x08,0x14,0x14,0x18,0x7C}, /* 'q' 113 */
    {0x7C,0x08,0x04,0x04,0x08}, /* 'r' 114 */
    {0x48,0x54,0x54,0x54,0x20}, /* 's' 115 */
    {0x04,0x3F,0x44,0x40,0x20}, /* 't' 116 */
    {0x3C,0x40,0x40,0x20,0x7C}, /* 'u' 117 */
    {0x1C,0x20,0x40,0x20,0x1C}, /* 'v' 118 */
    {0x3C,0x40,0x30,0x40,0x3C}, /* 'w' 119 */
    {0x44,0x28,0x10,0x28,0x44}, /* 'x' 120 */
    {0x0C,0x50,0x50,0x50,0x3C}, /* 'y' 121 */
    {0x44,0x64,0x54,0x4C,0x44}, /* 'z' 122 */
    {0x00,0x08,0x36,0x41,0x00}, /* '{' 123 */
    {0x00,0x00,0x7F,0x00,0x00}, /* '|' 124 */
    {0x00,0x41,0x36,0x08,0x00}, /* '}' 125 */
    {0x10,0x08,0x08,0x10,0x08}  /* '~' 126 */
};

hef_status_t hef_ui_fb_init(hef_ui_fb_t *fb, uint32_t width, uint32_t height, hef_err_t *err) {
    if (fb == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL framebuffer pointer");
    }
    memset(fb, 0, sizeof(*fb));
    if (width < HEF_UI_MIN_DIM) width = HEF_UI_MIN_DIM;
    if (height < HEF_UI_MIN_DIM) height = HEF_UI_MIN_DIM;
    if (width > HEF_UI_MAX_W) width = HEF_UI_MAX_W;
    if (height > HEF_UI_MAX_H) height = HEF_UI_MAX_H;

    size_t count = (size_t)width * (size_t)height;
    fb->pixels = (uint32_t *)calloc(count, sizeof(uint32_t));
    if (fb->pixels == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating %ux%u framebuffer", width, height);
    }
    fb->width  = width;
    fb->height = height;
    return HEF_OK;
}

void hef_ui_fb_free(hef_ui_fb_t *fb) {
    if (fb == NULL) return;
    free(fb->pixels);
    memset(fb, 0, sizeof(*fb));
}

void hef_ui_fb_clear(hef_ui_fb_t *fb, uint32_t rgb) {
    if (fb == NULL || fb->pixels == NULL) return;
    uint32_t c = rgb & 0x00FFFFFFU;
    size_t count = (size_t)fb->width * (size_t)fb->height;
    for (size_t i = 0U; i < count; ++i) {
        fb->pixels[i] = c;
    }
}

void hef_ui_fb_pixel(hef_ui_fb_t *fb, int32_t x, int32_t y, uint32_t rgb) {
    if (fb == NULL || fb->pixels == NULL) return;
    if (x < 0 || y < 0 || (uint32_t)x >= fb->width || (uint32_t)y >= fb->height) return;
    fb->pixels[(size_t)(uint32_t)y * (size_t)fb->width + (size_t)(uint32_t)x] = rgb & 0x00FFFFFFU;
}

static uint32_t shade_rgb(uint32_t rgb, int32_t delta) {
    int32_t r = (int32_t)((rgb >> 16) & 0xFFU) + delta;
    int32_t g = (int32_t)((rgb >> 8)  & 0xFFU) + delta;
    int32_t b = (int32_t)(rgb & 0xFFU) + delta;
    if (r < 0) r = 0; else if (r > 255) r = 255;
    if (g < 0) g = 0; else if (g > 255) g = 255;
    if (b < 0) b = 0; else if (b > 255) b = 255;
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | (uint32_t)b;
}

static bool point_in_rounded_rect(int32_t lx, int32_t ly, int32_t w, int32_t h, int32_t rad) {
    if (rad <= 0) return true;
    int32_t cx = 0, cy = 0;
    bool corner = false;
    if (lx < rad && ly < rad) {
        cx = rad - 1; cy = rad - 1; corner = true;
    } else if (lx >= w - rad && ly < rad) {
        cx = w - rad; cy = rad - 1; corner = true;
    } else if (lx < rad && ly >= h - rad) {
        cx = rad - 1; cy = h - rad; corner = true;
    } else if (lx >= w - rad && ly >= h - rad) {
        cx = w - rad; cy = h - rad; corner = true;
    }
    if (!corner) return true;
    int32_t dx = lx - cx;
    int32_t dy = ly - cy;
    return (dx * dx + dy * dy) <= (rad * rad);
}

void hef_ui_fb_rect(hef_ui_fb_t *fb, int32_t x, int32_t y, int32_t w, int32_t h,
                    uint32_t rgb, int64_t style) {
    if (fb == NULL || fb->pixels == NULL || w <= 0 || h <= 0) return;

    int32_t rad = (int32_t)(style & HEF_UI_STYLE_RADIUS_MASK);
    if (rad > w / 2) rad = w / 2;
    if (rad > h / 2) rad = h / 2;
    bool outline  = (style & HEF_UI_STYLE_OUTLINE) != 0;
    bool gradient = (style & HEF_UI_STYLE_GRADIENT_V) != 0;

    int32_t x0 = x < 0 ? 0 : x;
    int32_t y0 = y < 0 ? 0 : y;
    int32_t x1 = (x + w > (int32_t)fb->width)  ? (int32_t)fb->width  : (x + w);
    int32_t y1 = (y + h > (int32_t)fb->height) ? (int32_t)fb->height : (y + h);
    if (x0 >= x1 || y0 >= y1) return;

    uint32_t base = rgb & 0x00FFFFFFU;
    for (int32_t py = y0; py < y1; ++py) {
        int32_t ly = py - y;
        uint32_t row_col = base;
        if (gradient && h > 1) {
            int32_t delta = 16 - ((ly * 32) / (h - 1));
            row_col = shade_rgb(base, delta);
        }
        uint32_t *row = fb->pixels + (size_t)(uint32_t)py * (size_t)fb->width;
        for (int32_t px = x0; px < x1; ++px) {
            int32_t lx = px - x;
            if (!point_in_rounded_rect(lx, ly, w, h, rad)) continue;
            if (outline) {
                bool inner = (lx >= 1 && lx < w - 1 && ly >= 1 && ly < h - 1) &&
                             point_in_rounded_rect(lx - 1, ly - 1, w - 2, h - 2,
                                                   rad > 1 ? rad - 1 : 0);
                if (inner) continue;
            }
            row[(uint32_t)px] = row_col;
        }
    }
}

void hef_ui_fb_line(hef_ui_fb_t *fb, int32_t x0, int32_t y0, int32_t x1, int32_t y1,
                    uint32_t rgb, int32_t thickness) {
    if (fb == NULL || fb->pixels == NULL) return;
    if (thickness < 1) thickness = 1;
    if (thickness > 16) thickness = 16;

    int32_t dx = x1 - x0;
    if (dx < 0) dx = -dx;
    int32_t sx = (x0 < x1) ? 1 : -1;
    int32_t dy = y1 - y0;
    if (dy > 0) dy = -dy;
    int32_t sy = (y0 < y1) ? 1 : -1;
    int32_t err = dx + dy;
    int32_t r = thickness / 2;

    for (;;) {
        if (thickness == 1) {
            hef_ui_fb_pixel(fb, x0, y0, rgb);
        } else {
            hef_ui_fb_rect(fb, x0 - r, y0 - r, thickness, thickness, rgb, 0);
        }
        if (x0 == x1 && y0 == y1) break;
        int32_t e2 = 2 * err;
        if (e2 >= dy) {
            if (x0 == x1) break;
            err += dy;
            x0 += sx;
        }
        if (e2 <= dx) {
            if (y0 == y1) break;
            err += dx;
            y0 += sy;
        }
    }
}

void hef_ui_fb_circle(hef_ui_fb_t *fb, int32_t cx, int32_t cy, int32_t radius,
                      uint32_t rgb, bool filled) {
    if (fb == NULL || fb->pixels == NULL || radius < 0) return;
    if (radius == 0) {
        hef_ui_fb_pixel(fb, cx, cy, rgb);
        return;
    }
    if (radius > 1024) radius = 1024;
    int32_t r2 = radius * radius;
    int32_t ri2 = (radius > 1) ? ((radius - 1) * (radius - 1)) : 0;

    int32_t y0 = cy - radius;
    int32_t y1 = cy + radius;
    int32_t x0 = cx - radius;
    int32_t x1 = cx + radius;
    if (y0 < 0) y0 = 0;
    if (x0 < 0) x0 = 0;
    if (y1 >= (int32_t)fb->height) y1 = (int32_t)fb->height - 1;
    if (x1 >= (int32_t)fb->width)  x1 = (int32_t)fb->width - 1;

    uint32_t c = rgb & 0x00FFFFFFU;
    for (int32_t py = y0; py <= y1; ++py) {
        int32_t dy = py - cy;
        int32_t dy2 = dy * dy;
        uint32_t *row = fb->pixels + (size_t)(uint32_t)py * (size_t)fb->width;
        for (int32_t px = x0; px <= x1; ++px) {
            int32_t dx = px - cx;
            int32_t d2 = dx * dx + dy2;
            if (d2 <= r2 && (filled || d2 >= ri2)) {
                row[(uint32_t)px] = c;
            }
        }
    }
}

void hef_ui_fb_text(hef_ui_fb_t *fb, int32_t x, int32_t y,
                    const char *text, size_t len, uint32_t rgb, int32_t scale) {
    if (fb == NULL || fb->pixels == NULL || text == NULL || len == 0U) return;
    if (scale < 1) scale = 1;
    if (scale > 8) scale = 8;

    int32_t cur_x = x;
    int32_t cur_y = y;
    int32_t adv_x = 6 * scale;
    int32_t adv_y = 9 * scale;

    for (size_t i = 0U; i < len; ++i) {
        unsigned char ch = (unsigned char)text[i];
        if (ch == '\n') {
            cur_x = x;
            cur_y += adv_y;
            continue;
        }
        if (ch == '\r') continue;
        if (ch == '\t') {
            cur_x += adv_x * 4;
            continue;
        }
        if (ch < 32U || ch > 126U) ch = (unsigned char)'?';
        const uint8_t *cols = g_hef_font5x7[ch - 32U];
        for (int32_t col = 0; col < 5; ++col) {
            uint8_t bits = cols[col];
            if (bits == 0U) continue;
            for (int32_t row = 0; row < 7; ++row) {
                if ((bits & (1U << (unsigned)row)) != 0U) {
                    if (scale == 1) {
                        hef_ui_fb_pixel(fb, cur_x + col, cur_y + row, rgb);
                    } else {
                        hef_ui_fb_rect(fb, cur_x + col * scale, cur_y + row * scale,
                                       scale, scale, rgb, 0);
                    }
                }
            }
        }
        cur_x += adv_x;
    }
}

void hef_ui_fb_text_z(hef_ui_fb_t *fb, int32_t x, int32_t y,
                      const char *text, uint32_t rgb, int32_t scale) {
    if (text == NULL) return;
    hef_ui_fb_text(fb, x, y, text, strlen(text), rgb, scale);
}

void hef_ui_fb_text_i64(hef_ui_fb_t *fb, int32_t x, int32_t y,
                        int64_t val, uint32_t rgb, int32_t scale, int32_t base) {
    char buf[48];
    if (base == 16) {
        snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)(uint64_t)val);
    } else {
        snprintf(buf, sizeof(buf), "%lld", (long long)val);
    }
    hef_ui_fb_text_z(fb, x, y, buf, rgb, scale);
}

void hef_ui_fb_hash(hef_ui_fb_t *fb) {
    if (fb == NULL || fb->pixels == NULL) return;
    size_t count = (size_t)fb->width * (size_t)fb->height;
    fci_blake3_hash((const uint8_t *)fb->pixels, count * sizeof(uint32_t), &fb->last_frame_hash);
    uint64_t non_black = 0ULL;
    for (size_t i = 0U; i < count; ++i) {
        if ((fb->pixels[i] & 0x00FFFFFFU) != 0U) {
            non_black++;
        }
    }
    fb->last_non_black = non_black;
}

void hef_ui_backend_destroy(hef_ui_backend_t *backend) {
    if (backend == NULL) return;
    if (backend->close != NULL) {
        backend->close(backend->ctx);
    }
    if (backend->destroy != NULL) {
        backend->destroy(backend->ctx);
    }
    memset(backend, 0, sizeof(*backend));
}

void hef_ui_fill_host_meta(hef_ui_host_meta_t *meta,
                           const char *app_id,
                           const fci_digest_t *hef_digest,
                           bool cache_hit) {
    if (meta == NULL) return;
    memset(meta, 0, sizeof(*meta));

#if defined(_WIN32)
    const char *os_name = "Windows";
    meta->os_id = 3;
#elif defined(__APPLE__)
    const char *os_name = "macOS";
    meta->os_id = 2;
#else
    const char *os_name = "Linux";
    meta->os_id = 1;
#endif

    hef_isa_t isa = hef_host_isa();
    const char *arch_name = (isa == HEF_ISA_AARCH64) ? "arm64"
                          : (isa == HEF_ISA_X86_64)  ? "x86_64" : "unknown";
    meta->isa_id    = (int64_t)isa;
    meta->cache_hit = cache_hit ? 1 : 0;
    meta->cpu_cores = (int64_t)fci_os_cpu_count();

    snprintf(meta->os_arch_label, sizeof(meta->os_arch_label), "%s %s (%lld cores)",
             os_name, arch_name, (long long)meta->cpu_cores);
    snprintf(meta->cache_label, sizeof(meta->cache_label), "%s",
             cache_hit ? "FastCi CAS: WARM HIT" : "FastCi CAS: VERIFIED & CACHED");
    if (hef_digest != NULL) {
        char full[FCI_BLAKE3_HEX_LEN + 1U];
        fci_digest_to_hex(hef_digest, full);
        snprintf(meta->blake3_short, sizeof(meta->blake3_short), "%.16s...", full);
    } else {
        snprintf(meta->blake3_short, sizeof(meta->blake3_short), "unverified");
    }
    snprintf(meta->app_id, sizeof(meta->app_id), "%s",
             (app_id != NULL && app_id[0] != '\0') ? app_id : "hef.app");
    snprintf(meta->runtime_label, sizeof(meta->runtime_label),
             "HEF v%s | Canonical HLA%s",
             HEF_VERSION_STRING, HEF_IS_FILC ? " (Fil-C)" : "");
    snprintf(meta->sig_label, sizeof(meta->sig_label), "UNSIGNED");
    meta->res0_label[0] = '\0';
}
