/* HEF Portable Desktop Showcase - Single `.hef` binary for Windows, macOS, and Linux.
 *
 * Compiles with `hef compile examples/hef_showcase.c -o hef-showcase.hef --app-id io.seregonwar.hef.showcase`
 * and launches natively via double-click through `hef-launcher` on Windows, macOS, and Linux.
 *
 * Features:
 *  - 3 interactive real-time graphics modes (Plasma Wave, Gravity Orbits, Live Julia Fractal)
 *  - Mouse hover/click interaction + keyboard shortcuts (1/2/3, Space pause, R reset, Esc quit)
 *  - Live host telemetry (OS/ISA, CPU cores, FastCi CAS cache status, container BLAKE3 digest)
 *  - Deterministic Canonical HLA + 4-wide IEEE-754 SIMD benchmark proving bit-exact cross-OS parity
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/sdk.h"

#define WIN_W 960
#define WIN_H 620

/* Style flags (matching include/hef/ui.h) */
#define STYLE_FLAT      0
#define STYLE_R6        6
#define STYLE_R8        8
#define STYLE_R10       10
#define STYLE_OUTLINE8  264
#define STYLE_OUTLINE10 266
#define STYLE_GRAD8     520
#define STYLE_GRAD10    522

/* Palette */
#define COL_BG          0x090D16
#define COL_SURFACE     0x111827
#define COL_CARD        0x151E30
#define COL_BORDER      0x26344D
#define COL_CYAN        0x38BDF8
#define COL_EMERALD     0x34D399
#define COL_AMBER       0xFBBF24
#define COL_ROSE        0xFB7185
#define COL_INDIGO      0x818CF8
#define COL_TEXT        0xF1F5F9
#define COL_MUTED       0x94A3B8
#define COL_DIM         0x475569

/* Viewport geometry */
#define VP_X 20
#define VP_Y 124
#define VP_W 596
#define VP_H 416

/* Host info query IDs */
#define HOST_Q_OS       0
#define HOST_Q_ISA      1
#define HOST_Q_CACHE    2
#define HOST_Q_CORES    3

/* Host text field IDs */
#define HOST_F_OS_ARCH  0
#define HOST_F_CACHE    1
#define HOST_F_BLAKE3   2
#define HOST_F_APP_ID   3
#define HOST_F_RUNTIME  4

static int64_t clamp_i64(int64_t v, int64_t lo, int64_t hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

/* Smooth deterministic fixed-point sine: input degrees (any integer), output -256..+256 */
static int64_t sin_q8(int64_t deg) {
    int64_t a = deg % 360;
    if (a < 0) a += 360;
    int64_t sign = 1;
    if (a >= 180) {
        a -= 180;
        sign = -1;
    }
    /* Bhaskara-inspired parabola: 4*a*(180-a) / (40500 - a*(180-a)) scaled to 256 */
    int64_t p = a * (180 - a);
    int64_t num = 1024 * p;
    int64_t den = 40500 - p;
    if (den <= 0) den = 1;
    int64_t val = num / den;
    return sign * val;
}

static int64_t cos_q8(int64_t deg) {
    return sin_q8(deg + 90);
}

static int64_t pack_rgb(int64_t r, int64_t g, int64_t b) {
    int64_t rc = clamp_i64(r, 0, 255);
    int64_t gc = clamp_i64(g, 0, 255);
    int64_t bc = clamp_i64(b, 0, 255);
    return (rc << 16) | (gc << 8) | bc;
}

/* Rich cyber-aurora gradient palette from phase 0..359 */
static int64_t aurora_color(int64_t phase) {
    int64_t r = 110 + (sin_q8(phase) * 115) / 256;
    int64_t g = 135 + (sin_q8(phase + 110) * 110) / 256;
    int64_t b = 170 + (sin_q8(phase + 220) * 85) / 256;
    return pack_rgb(r, g, b);
}

static void init_vec4_slot(int64_t slot, uint32_t b0, uint32_t b1, uint32_t b2, uint32_t b3) {
    int64_t base = slot * 4;
    hef_mem_store_f32_bits(base + 0, b0);
    hef_mem_store_f32_bits(base + 1, b1);
    hef_mem_store_f32_bits(base + 2, b2);
    hef_mem_store_f32_bits(base + 3, b3);
}

static int64_t compute_fib(int64_t n) {
    int64_t a = 0;
    int64_t b = 1;
    int64_t i = 0;
    for (i = 0; i < n; i++) {
        int64_t c = a + b;
        a = b;
        b = c;
    }
    return a;
}

/* Deterministic 4-wide IEEE-754 SIMD benchmark stored into scratch slots 200..202:
 *   mem64[200] = first dot f32 bit pattern
 *   mem64[201] = FNV-1a checksum across all 16 vector dot products + lanes
 *   mem64[202] = fib(42)
 */
static void run_deterministic_bench(void) {
    int64_t i = 0;
    for (i = 0; i < 16; i++) {
        if ((i & 1) == 0) {
            init_vec4_slot(i,      0x3F800000U, 0x3FC00000U, 0x40000000U, 0x40200000U);
            init_vec4_slot(16 + i, 0x40000000U, 0x3F000000U, 0x3E800000U, 0x40800000U);
        } else {
            init_vec4_slot(i,      0x40200000U, 0xBF800000U, 0x3FC00000U, 0x3F000000U);
            init_vec4_slot(16 + i, 0x3F800000U, 0x40000000U, 0x40800000U, 0x40000000U);
        }
        init_vec4_slot(32 + i, 0x3F000000U, 0x3F000000U, 0x3F000000U, 0x3F000000U);
    }

    uint64_t hash = 0xCBF29CE484222325ULL;
    for (i = 0; i < 16; i++) {
        hef_vec4_add_mem(48 + i, i, 16 + i);
        hef_vec4_fma_mem(32 + i, 48 + i, 16 + i);
        hef_vec4_mul_mem(48 + i, i, 16 + i);
        uint32_t dot_bits = hef_vec4_dot_mem(32 + i, 48 + i);
        hash ^= (uint64_t)dot_bits;
        hash *= 0x100000001B3ULL;
    }

    uint32_t dot0 = hef_vec4_dot_mem(32, 48);
    int64_t fib42 = compute_fib(42);
    hef_mem_store64(200, (int64_t)dot0);
    hef_mem_store64(201, (int64_t)hash);
    hef_mem_store64(202, fib42);
}

static void draw_hex_emblem(int64_t cx, int64_t cy, int64_t r, int64_t col) {
    int64_t dx = (r * 866) / 1000;
    int64_t dy = r / 2;
    hef_ui_line(cx,      cy - r,  cx + dx, cy - dy, col, 3);
    hef_ui_line(cx + dx, cy - dy, cx + dx, cy + dy, col, 3);
    hef_ui_line(cx + dx, cy + dy, cx,      cy + r,  col, 3);
    hef_ui_line(cx,      cy + r,  cx - dx, cy + dy, col, 3);
    hef_ui_line(cx - dx, cy + dy, cx - dx, cy - dy, col, 3);
    hef_ui_line(cx - dx, cy - dy, cx,      cy - r,  col, 3);
}

static void render_mode_plasma(int64_t tick, int64_t mx, int64_t my, int64_t m_in) {
    /* 36 x 24 mosaic inside 596 x 416 viewport */
    int64_t cols = 36;
    int64_t rows = 24;
    int64_t cw   = 16;
    int64_t ch   = 16;
    int64_t ox   = VP_X + 10;
    int64_t oy   = VP_Y + 12;

    int64_t gx = (mx - ox) / cw;
    int64_t gy = (my - oy) / ch;

    int64_t r = 0;
    for (r = 0; r < rows; r++) {
        int64_t wy = sin_q8(r * 17 - tick * 3);
        int64_t c = 0;
        for (c = 0; c < cols; c++) {
            int64_t wx = sin_q8(c * 14 + tick * 4);
            int64_t wd = sin_q8((c + r) * 11 + tick * 2);
            int64_t ripple = 0;
            if (m_in != 0) {
                int64_t ddx = c - gx;
                int64_t ddy = r - gy;
                int64_t d2  = ddx * ddx + ddy * ddy;
                if (d2 < 81) {
                    ripple = sin_q8(d2 * 18 - tick * 10);
                }
            }
            int64_t sum = wx + wy + wd + ripple;
            int64_t phase = 180 + (sum * 180) / 512 + tick;
            int64_t col = aurora_color(phase);
            hef_ui_rect(ox + c * cw, oy + r * ch, cw - 2, ch - 2, col, 3);
        }
    }
}

static void render_mode_orbits(int64_t tick, int64_t mx, int64_t my, int64_t m_in) {
    int64_t cx = VP_X + VP_W / 2;
    int64_t cy = VP_Y + VP_H / 2 - 4;

    /* Subtle starfield */
    int64_t s = 0;
    for (s = 0; s < 28; s++) {
        int64_t sx = VP_X + 18 + ((s * 97 + 31) % (VP_W - 36));
        int64_t sy = VP_Y + 18 + ((s * 61 + 17) % (VP_H - 54));
        int64_t tw = ((s + tick / 6) & 3) == 0 ? 0xCBD5E1 : 0x334155;
        hef_ui_rect(sx, sy, 2, 2, tw, STYLE_FLAT);
    }

    /* Interactive gravity shift when cursor is inside canvas */
    int64_t pull_x = 0;
    int64_t pull_y = 0;
    if (m_in != 0) {
        pull_x = (mx - cx) / 7;
        pull_y = (my - cy) / 7;
        hef_ui_circle(mx, my, 18, 0x38BDF8, 0);
        hef_ui_circle(mx, my, 4,  0x38BDF8, 1);
    }

    /* Central HEF core star */
    hef_ui_circle(cx, cy, 28, 0x1E293B, 1);
    hef_ui_circle(cx, cy, 22, 0x0EA5E9, 0);
    hef_ui_circle(cx, cy, 14, 0xFBBF24, 1);
    hef_ui_circle(cx, cy, 7,  0xFEF3C7, 1);

    /* 6 harmonic orbiting bodies with trails */
    int64_t p = 0;
    for (p = 0; p < 6; p++) {
        int64_t rx = 56 + p * 38;
        int64_t ry = 38 + p * 24;
        hef_ui_circle(cx, cy, ry, 0x1E293B, 0);

        int64_t speed = 7 - p;
        int64_t base_ang = tick * speed + p * 57;
        int64_t pcol = aurora_color(p * 58 + 30);

        /* 4 trailing tail ghosts */
        int64_t t = 4;
        for (t = 4; t >= 1; t--) {
            int64_t ta = base_ang - t * speed * 3;
            int64_t tx = cx + (cos_q8(ta) * rx) / 256 + (pull_x * p) / 6;
            int64_t ty = cy + (sin_q8(ta) * ry) / 256 + (pull_y * p) / 6;
            hef_ui_circle(tx, ty, 6 - t, 0x1E3A5F, 1);
        }

        int64_t px = cx + (cos_q8(base_ang) * rx) / 256 + (pull_x * p) / 6;
        int64_t py = cy + (sin_q8(base_ang) * ry) / 256 + (pull_y * p) / 6;
        if (m_in != 0) {
            hef_ui_line(px, py, mx, my, 0x1E293B, 1);
        }
        hef_ui_circle(px, py, 8 + (p & 1) * 2, pcol, 1);
        hef_ui_circle(px - 2, py - 2, 2, 0xFFFFFF, 1);
    }
}

static void render_mode_julia(int64_t tick, int64_t mx, int64_t my, int64_t m_in) {
    /* Fixed-point Q8 Julia set (256 = 1.0) on a 44 x 28 grid */
    int64_t cols = 44;
    int64_t rows = 28;
    int64_t cw   = 13;
    int64_t ch   = 13;
    int64_t ox   = VP_X + 12;
    int64_t oy   = VP_Y + 14;

    int64_t jc_x = (cos_q8(tick * 2) * 195) / 256;
    int64_t jc_y = (sin_q8(tick * 3) * 195) / 256;
    if (m_in != 0) {
        jc_x = ((mx - (VP_X + VP_W / 2)) * 240) / (VP_W / 2);
        jc_y = ((my - (VP_Y + VP_H / 2)) * 240) / (VP_H / 2);
    }

    int64_t r = 0;
    for (r = 0; r < rows; r++) {
        int64_t zy0 = ((r - 14) * 320) / 14;
        int64_t c = 0;
        for (c = 0; c < cols; c++) {
            int64_t zx = ((c - 22) * 410) / 22;
            int64_t zy = zy0;
            int64_t iter = 0;
            while (iter < 14) {
                int64_t zx2 = (zx * zx) >> 8;
                int64_t zy2 = (zy * zy) >> 8;
                if (zx2 + zy2 > 1024) {
                    break;
                }
                int64_t nzy = ((zx * zy) >> 7) + jc_y;
                zx = zx2 - zy2 + jc_x;
                zy = nzy;
                iter++;
            }
            int64_t col = 0x0B1220;
            if (iter < 14) {
                col = aurora_color(iter * 26 + tick * 2);
            }
            hef_ui_rect(ox + c * cw, oy + r * ch, cw - 1, ch - 1, col, 2);
        }
    }
}

static int64_t in_rect(int64_t x, int64_t y, int64_t rx, int64_t ry, int64_t rw, int64_t rh) {
    if (x >= rx && x < rx + rw && y >= ry && y < ry + rh) return 1;
    return 0;
}

static void draw_tab_button(int64_t x, int64_t y, int64_t w, int64_t active, int64_t hover,
                            int64_t accent) {
    int64_t bg = COL_CARD;
    if (active != 0) bg = 0x1A2E44;
    else if (hover != 0) bg = 0x1E293B;
    hef_ui_rect(x, y, w, 34, bg, STYLE_GRAD8);
    hef_ui_rect(x, y, w, 34, active != 0 ? accent : (hover != 0 ? COL_MUTED : COL_BORDER), STYLE_OUTLINE8);
}

int main(void) {
    /* 1. Execute deterministic HLA + SIMD benchmark and log parity proof */
    uint64_t t0 = hef_clock_ns();
    run_deterministic_bench();
    uint64_t t1 = hef_clock_ns();
    int64_t bench_us = (int64_t)((t1 - t0) / 1000ULL);
    if (bench_us < 1) bench_us = 1;

    int64_t dot0  = hef_mem_load64(200);
    int64_t hash  = hef_mem_load64(201);
    int64_t fib42 = hef_mem_load64(202);

    hef_print_str("HEF_SHOWCASE_BENCH\n");
    hef_print_i64(fib42);
    hef_print_u64((uint64_t)dot0);
    hef_print_u64((uint64_t)hash);

    /* 2. Open portable native GUI window */
    if (hef_ui_open("HEF Portable Showcase - Single Binary Across Windows / macOS / Linux",
                    WIN_W, WIN_H) == 0) {
        return 0;
    }

    int64_t mode      = 0; /* 0 = Plasma, 1 = Orbits, 2 = Julia */
    int64_t paused    = 0;
    int64_t tick      = 0;
    int64_t frame_num = 0;
    int64_t fps_est   = 60;
    int64_t cache_hit = hef_host_info(HOST_Q_CACHE);
    int64_t cpu_cores = hef_host_info(HOST_Q_CORES);

    for (;;) {
        int64_t ev = hef_ui_poll();
        if ((ev & 1) == 0) {
            break;
        }
        int64_t clicked = (ev & 4) != 0 ? 1 : 0;
        int64_t key     = (ev >> 3) & 255;

        uint64_t mp = (uint64_t)hef_ui_mouse_packed();
        int64_t mx = (int64_t)(mp & 0xFFFFULL);
        int64_t my = (int64_t)((mp >> 32) & 0xFFFFULL);
        int64_t m_in_vp = in_rect(mx, my, VP_X, VP_Y, VP_W, VP_H - 28);

        /* Keyboard controls */
        if (key == '1') mode = 0;
        else if (key == '2') mode = 1;
        else if (key == '3') mode = 2;
        else if (key == ' ') paused = (paused == 0) ? 1 : 0;
        else if (key == 'r' || key == 'R') { tick = 0; paused = 0; }

        /* Tab & action button hitboxes */
        int64_t h_tab0  = in_rect(mx, my, 20,  76, 152, 34);
        int64_t h_tab1  = in_rect(mx, my, 180, 76, 162, 34);
        int64_t h_tab2  = in_rect(mx, my, 350, 76, 156, 34);
        int64_t h_pause = in_rect(mx, my, 514, 76, 102, 34);
        int64_t h_bench = in_rect(mx, my, 650, 492, 272, 34);
        int64_t h_exit  = in_rect(mx, my, 842, 560, 98,  34);

        if (clicked != 0) {
            if (h_tab0 != 0) mode = 0;
            else if (h_tab1 != 0) mode = 1;
            else if (h_tab2 != 0) mode = 2;
            else if (h_pause != 0) paused = (paused == 0) ? 1 : 0;
            else if (h_bench != 0) {
                uint64_t bt0 = hef_clock_ns();
                run_deterministic_bench();
                uint64_t bt1 = hef_clock_ns();
                bench_us = (int64_t)((bt1 - bt0) / 1000ULL);
                if (bench_us < 1) bench_us = 1;
                dot0  = hef_mem_load64(200);
                hash  = hef_mem_load64(201);
                fib42 = hef_mem_load64(202);
            } else if (h_exit != 0) {
                break;
            }
        }

        /* ---- Frame Rendering ---- */
        hef_ui_clear(COL_BG);

        /* Header bar */
        hef_ui_rect(0, 0, WIN_W, 64, 0x0E1627, STYLE_GRAD8);
        hef_ui_line(0, 64, WIN_W, 64, COL_CYAN, 2);
        draw_hex_emblem(40, 32, 18, COL_CYAN);
        hef_ui_text(70, 14, "HEF PORTABLE SHOWCASE", COL_TEXT, 2);
        hef_ui_text(70, 38, "HETEROGENEOUS EXECUTABLE FORMAT  |  SDK ABI V1.1", COL_MUTED, 1);

        /* Live OS + CAS status pills on top right */
        hef_ui_rect(560, 14, 210, 36, 0x132038, STYLE_R8);
        hef_ui_rect(560, 14, 210, 36, COL_CYAN, STYLE_OUTLINE8);
        hef_ui_text_host(574, 26, HOST_F_OS_ARCH, COL_CYAN, 1);

        int64_t cas_col = (cache_hit != 0) ? COL_EMERALD : COL_AMBER;
        hef_ui_rect(780, 14, 160, 36, 0x132038, STYLE_R8);
        hef_ui_rect(780, 14, 160, 36, cas_col, STYLE_OUTLINE8);
        hef_ui_text_host(792, 26, HOST_F_CACHE, cas_col, 1);

        /* Mode Tabs */
        draw_tab_button(20,  76, 152, mode == 0 ? 1 : 0, h_tab0,  COL_CYAN);
        hef_ui_text(34, 88, "[1] PLASMA WAVE", mode == 0 ? COL_CYAN : COL_TEXT, 1);

        draw_tab_button(180, 76, 162, mode == 1 ? 1 : 0, h_tab1,  COL_EMERALD);
        hef_ui_text(194, 88, "[2] GRAVITY ORBITS", mode == 1 ? COL_EMERALD : COL_TEXT, 1);

        draw_tab_button(350, 76, 156, mode == 2 ? 1 : 0, h_tab2,  COL_INDIGO);
        hef_ui_text(364, 88, "[3] JULIA FRACTAL", mode == 2 ? COL_INDIGO : COL_TEXT, 1);

        draw_tab_button(514, 76, 102, paused != 0 ? 1 : 0, h_pause, COL_AMBER);
        if (paused != 0) {
            hef_ui_text(534, 88, "RESUME", COL_AMBER, 1);
        } else {
            hef_ui_text(538, 88, "PAUSE", COL_TEXT, 1);
        }

        /* Mode status header above right panel */
        hef_ui_rect(632, 76, 308, 34, COL_CARD, STYLE_R8);
        hef_ui_rect(632, 76, 308, 34, COL_BORDER, STYLE_OUTLINE8);
        hef_ui_text(646, 88, "LIVE TELEMETRY & PORTABILITY", COL_EMERALD, 1);

        /* Left Main Viewport Frame */
        hef_ui_rect(VP_X, VP_Y, VP_W, VP_H, 0x070B14, STYLE_R10);
        if (mode == 0) {
            render_mode_plasma(tick, mx, my, m_in_vp);
        } else if (mode == 1) {
            render_mode_orbits(tick, mx, my, m_in_vp);
        } else {
            render_mode_julia(tick, mx, my, m_in_vp);
        }
        hef_ui_rect(VP_X, VP_Y, VP_W, VP_H, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_rect(VP_X + 2, VP_Y + VP_H - 26, VP_W - 4, 24, 0x0C1322, STYLE_FLAT);
        hef_ui_text(VP_X + 12, VP_Y + VP_H - 18,
                    "MOVE MOUSE IN CANVAS TO INTERACT  |  KEYS 1-3 MODE  |  SPACE PAUSE  |  ESC QUIT",
                    COL_MUTED, 1);

        /* Right Panel - Card 1: Host Runtime */
        hef_ui_rect(632, 124, 308, 126, COL_CARD, STYLE_GRAD10);
        hef_ui_rect(632, 124, 308, 126, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_text(648, 138, "HOST ENVIRONMENT", COL_CYAN, 1);
        hef_ui_line(648, 152, 924, 152, COL_BORDER, 1);

        hef_ui_text(648, 162, "PLATFORM:", COL_MUTED, 1);
        hef_ui_text_host(724, 162, HOST_F_OS_ARCH, COL_TEXT, 1);

        hef_ui_text(648, 182, "ENGINE:", COL_MUTED, 1);
        hef_ui_text_host(724, 182, HOST_F_RUNTIME, COL_TEXT, 1);

        hef_ui_text(648, 202, "FASTCI:", COL_MUTED, 1);
        hef_ui_text_host(724, 202, HOST_F_CACHE, cas_col, 1);

        hef_ui_text(648, 222, "CORES:", COL_MUTED, 1);
        hef_ui_text_i64(724, 222, cpu_cores, COL_TEXT, 1, 10);
        hef_ui_text(780, 222, "FPS:", COL_MUTED, 1);
        hef_ui_text_i64(820, 222, fps_est, COL_EMERALD, 1, 10);

        /* Right Panel - Card 2: Container Integrity */
        hef_ui_rect(632, 262, 308, 92, COL_CARD, STYLE_GRAD10);
        hef_ui_rect(632, 262, 308, 92, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_text(648, 276, "VERIFIED .HEF CONTAINER", COL_EMERALD, 1);
        hef_ui_line(648, 290, 924, 290, COL_BORDER, 1);

        hef_ui_text(648, 300, "APP ID:", COL_MUTED, 1);
        hef_ui_text_host(710, 300, HOST_F_APP_ID, COL_TEXT, 1);

        hef_ui_text(648, 322, "BLAKE3:", COL_MUTED, 1);
        hef_ui_text_host(710, 322, HOST_F_BLAKE3, COL_CYAN, 1);

        /* Right Panel - Card 3: Deterministic HLA + SIMD Benchmark */
        hef_ui_rect(632, 366, 308, 174, COL_CARD, STYLE_GRAD10);
        hef_ui_rect(632, 366, 308, 174, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_text(648, 380, "BIT-EXACT HLA + SIMD PROOF", COL_AMBER, 1);
        hef_ui_line(648, 394, 924, 394, COL_BORDER, 1);

        hef_ui_text(648, 404, "FIB(42):", COL_MUTED, 1);
        hef_ui_text_i64(724, 404, fib42, COL_TEXT, 1, 10);

        hef_ui_text(648, 424, "SIMD DOT:", COL_MUTED, 1);
        hef_ui_text_i64(724, 424, dot0, COL_CYAN, 1, 16);

        hef_ui_text(648, 444, "CHECKSUM:", COL_MUTED, 1);
        hef_ui_text_i64(724, 444, hash, COL_EMERALD, 1, 16);

        hef_ui_text(648, 464, "BENCH US:", COL_MUTED, 1);
        hef_ui_text_i64(724, 464, bench_us, COL_AMBER, 1, 10);
        hef_ui_text(792, 464, "FRAME:", COL_MUTED, 1);
        hef_ui_text_i64(844, 464, frame_num, COL_TEXT, 1, 10);

        /* Re-run Benchmark Button */
        hef_ui_rect(650, 492, 272, 34, h_bench != 0 ? 0x0EA5E9 : 0x0369A1, STYLE_GRAD8);
        hef_ui_rect(650, 492, 272, 34, COL_CYAN, STYLE_OUTLINE8);
        hef_ui_text(702, 504, "RE-RUN SIMD BENCHMARK", 0xFFFFFF, 1);

        /* Footer */
        hef_ui_rect(20, 556, 810, 42, COL_SURFACE, STYLE_R8);
        hef_ui_rect(20, 556, 810, 42, COL_BORDER, STYLE_OUTLINE8);
        hef_ui_text(36, 572,
                    "ONE PORTABLE .HEF FILE  ->  ZERO RECOMPILE ON WINDOWS, MACOS & LINUX",
                    COL_TEXT, 1);

        hef_ui_rect(842, 560, 98, 34, h_exit != 0 ? 0xDC2626 : 0x991B1B, STYLE_R8);
        hef_ui_rect(842, 560, 98, 34, COL_ROSE, STYLE_OUTLINE8);
        hef_ui_text(874, 572, "EXIT", 0xFFFFFF, 1);

        int64_t dt_us = hef_ui_present(60);
        if (dt_us > 1000) {
            fps_est = clamp_i64(1000000 / dt_us, 1, 120);
        }

        frame_num++;
        if (paused == 0) {
            tick++;
        }
    }

    hef_ui_close();
    return 0;
}
