/* HEF Portable Desktop Showcase - Single `.hef` binary for Windows, macOS, and Linux.
 *
 * Compiles with:
 *   hef compile examples/hef_showcase.c -o hef-showcase.hef \
 *       --app-id io.seregonwar.hef.showcase \
 *       --resource meta=assets/showcase_meta.txt
 * and launches natively via double-click through `hef-launcher` on Windows, macOS, and Linux.
 *
 * Features (HEF v0.2.0 / SDK ABI v1.2):
 *  - 4 interactive real-time graphics modes:
 *      [1] Plasma Wave, [2] Gravity Orbits, [3] Live Julia Fractal, [4] 3D Wireframe Cube
 *  - Mouse hover/click interaction + keyboard shortcuts (1-4, Space pause, R reset, Esc quit)
 *  - Sandboxed per-app persistent KV state (remembers active mode & launch count)
 *  - Embedded HRES indexed resource bundle inspection + Ed25519 cryptographic signature badge
 *  - Live host telemetry (OS/ISA, CPU cores, FastCi CAS cache status, container BLAKE3 digest)
 *  - Deterministic Canonical HLA + 4-wide IEEE-754 SIMD benchmark proving bit-exact cross-OS parity
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/sdk.h"

#define WIN_W 960
#define WIN_H 640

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
#define VP_H 436

/* Host info query IDs */
#define HOST_Q_OS       0
#define HOST_Q_ISA      1
#define HOST_Q_CACHE    2
#define HOST_Q_CORES    3

/* Host text field IDs (SDK ABI v1.2) */
#define HOST_F_OS_ARCH    0
#define HOST_F_CACHE      1
#define HOST_F_BLAKE3     2
#define HOST_F_APP_ID     3
#define HOST_F_RUNTIME    4
#define HOST_F_SIGNATURE  5
#define HOST_F_RESOURCE0  6

/* Sandboxed KV Store keys */
#define KV_KEY_MODE       1
#define KV_KEY_RUNS       2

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

static void project_3d_point(int64_t slot, int64_t vx, int64_t vy, int64_t vz,
                             int64_t ay, int64_t ax) {
    int64_t sy = sin_q8(ay);
    int64_t cy = cos_q8(ay);
    int64_t sx = sin_q8(ax);
    int64_t cx = cos_q8(ax);

    /* Rotate around Y axis */
    int64_t x1 = (vx * cy + vz * sy) / 256;
    int64_t z1 = (vz * cy - vx * sy) / 256;
    /* Rotate around X axis */
    int64_t y2 = (vy * cx - z1 * sx) / 256;
    int64_t z2 = (vy * sx + z1 * cx) / 256;

    /* Perspective projection into viewport center */
    int64_t dist = 420 + z2;
    if (dist < 120) dist = 120;
    int64_t px = (VP_X + VP_W / 2) + (x1 * 340) / dist;
    int64_t py = (VP_Y + VP_H / 2 - 6) + (y2 * 340) / dist;

    hef_mem_store64(slot + 0, px);
    hef_mem_store64(slot + 1, py);
    hef_mem_store64(slot + 2, z2);
}

static void draw_projected_edge(int64_t base_slot, int64_t a, int64_t b,
                                int64_t col_near, int64_t col_far, int64_t thick) {
    int64_t x0 = hef_mem_load64(base_slot + a * 3 + 0);
    int64_t y0 = hef_mem_load64(base_slot + a * 3 + 1);
    int64_t z0 = hef_mem_load64(base_slot + a * 3 + 2);
    int64_t x1 = hef_mem_load64(base_slot + b * 3 + 0);
    int64_t y1 = hef_mem_load64(base_slot + b * 3 + 1);
    int64_t z1 = hef_mem_load64(base_slot + b * 3 + 2);
    int64_t col = ((z0 + z1) < 0) ? col_near : col_far;
    hef_ui_line(x0, y0, x1, y1, col, thick);
}

static void render_mode_cube3d(int64_t tick, int64_t mx, int64_t my, int64_t m_in) {
    /* Subtle 3D perspective grid horizon */
    int64_t g = 0;
    do {
        int64_t gy = VP_Y + 34 + g * 48;
        hef_ui_line(VP_X + 16, gy, VP_X + VP_W - 16, gy, 0x111C2F, 1);
        g++;
    } while (g < 8);

    int64_t ay = tick * 2;
    int64_t ax = 24 + (sin_q8(tick) * 28) / 256;
    if (m_in != 0) {
        ay = ((mx - (VP_X + VP_W / 2)) * 180) / (VP_W / 2) + tick;
        ax = ((my - (VP_Y + VP_H / 2)) * 90) / (VP_H / 2);
    }

    /* Project 8 outer cube vertices into scratchpad slots 300..323 */
    int64_t s = 115;
    int64_t vi = 0;
    for (vi = 0; vi < 8; vi++) {
        int64_t vx = ((vi & 1) != 0) ? s : -s;
        int64_t vy = ((vi & 2) != 0) ? s : -s;
        int64_t vz = ((vi & 4) != 0) ? s : -s;
        project_3d_point(300 + vi * 3, vx, vy, vz, ay, ax);
    }

    /* Outer cube 12 edges */
    draw_projected_edge(300, 0, 1, COL_CYAN, 0x1E3A5F, 3);
    draw_projected_edge(300, 2, 3, COL_CYAN, 0x1E3A5F, 3);
    draw_projected_edge(300, 4, 5, COL_CYAN, 0x1E3A5F, 3);
    draw_projected_edge(300, 6, 7, COL_CYAN, 0x1E3A5F, 3);
    draw_projected_edge(300, 0, 2, COL_EMERALD, 0x164E63, 3);
    draw_projected_edge(300, 1, 3, COL_EMERALD, 0x164E63, 3);
    draw_projected_edge(300, 4, 6, COL_EMERALD, 0x164E63, 3);
    draw_projected_edge(300, 5, 7, COL_EMERALD, 0x164E63, 3);
    draw_projected_edge(300, 0, 4, COL_INDIGO, 0x312E81, 3);
    draw_projected_edge(300, 1, 5, COL_INDIGO, 0x312E81, 3);
    draw_projected_edge(300, 2, 6, COL_INDIGO, 0x312E81, 3);
    draw_projected_edge(300, 3, 7, COL_INDIGO, 0x312E81, 3);

    /* Glowing cube vertex joints */
    for (vi = 0; vi < 8; vi++) {
        int64_t px = hef_mem_load64(300 + vi * 3 + 0);
        int64_t py = hef_mem_load64(300 + vi * 3 + 1);
        int64_t pz = hef_mem_load64(300 + vi * 3 + 2);
        int64_t rad = (pz < 0) ? 6 : 4;
        hef_ui_circle(px, py, rad, (pz < 0) ? COL_CYAN : COL_INDIGO, 1);
        hef_ui_circle(px, py, 2, 0xFFFFFF, 1);
    }

    /* Counter-rotating inner octahedron (6 vertices in slots 330..347) */
    int64_t r2  = 78;
    int64_t ay2 = -ay * 2;
    int64_t ax2 = -ax;
    project_3d_point(330 + 0 * 3,  r2,   0,   0, ay2, ax2);
    project_3d_point(330 + 1 * 3, -r2,   0,   0, ay2, ax2);
    project_3d_point(330 + 2 * 3,   0,  r2,   0, ay2, ax2);
    project_3d_point(330 + 3 * 3,   0, -r2,   0, ay2, ax2);
    project_3d_point(330 + 4 * 3,   0,   0,  r2, ay2, ax2);
    project_3d_point(330 + 5 * 3,   0,   0, -r2, ay2, ax2);

    draw_projected_edge(330, 0, 2, COL_AMBER, 0x78350F, 2);
    draw_projected_edge(330, 0, 3, COL_AMBER, 0x78350F, 2);
    draw_projected_edge(330, 0, 4, COL_ROSE,  0x881337, 2);
    draw_projected_edge(330, 0, 5, COL_ROSE,  0x881337, 2);
    draw_projected_edge(330, 1, 2, COL_AMBER, 0x78350F, 2);
    draw_projected_edge(330, 1, 3, COL_AMBER, 0x78350F, 2);
    draw_projected_edge(330, 1, 4, COL_ROSE,  0x881337, 2);
    draw_projected_edge(330, 1, 5, COL_ROSE,  0x881337, 2);
    draw_projected_edge(330, 2, 4, COL_AMBER, 0x78350F, 2);
    draw_projected_edge(330, 2, 5, COL_AMBER, 0x78350F, 2);
    draw_projected_edge(330, 3, 4, COL_ROSE,  0x881337, 2);
    draw_projected_edge(330, 3, 5, COL_ROSE,  0x881337, 2);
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

    /* 2. Query SDK ABI v1.2 features: HRES resources, Ed25519 signature & sandboxed KV store */
    int64_t res_count  = hef_res_count();
    int64_t res0_bytes = (res_count > 0) ? hef_res_size(0) : 0;
    if (res_count > 0 && res0_bytes > 0) {
        (void)hef_res_read(0, 0, 4096, 64);
    }
    int64_t sig_ok     = hef_sig_info(0);
    int64_t saved_mode = hef_kv_get(KV_KEY_MODE, 0);
    if (saved_mode < 0 || saved_mode > 3) saved_mode = 0;
    int64_t run_count  = hef_kv_get(KV_KEY_RUNS, 0) + 1;
    (void)hef_kv_set(KV_KEY_RUNS, run_count);

    /* 3. Open portable native GUI window */
    if (hef_ui_open("HEF v0.2.0 Portable Showcase - Single Binary Across Windows / macOS / Linux",
                    WIN_W, WIN_H) == 0) {
        return 0;
    }

    int64_t mode      = saved_mode; /* 0 = Plasma, 1 = Orbits, 2 = Julia, 3 = 3D Cube */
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

        int64_t prev_mode = mode;

        /* Keyboard controls */
        if (key == '1') mode = 0;
        else if (key == '2') mode = 1;
        else if (key == '3') mode = 2;
        else if (key == '4') mode = 3;
        else if (key == ' ') paused = (paused == 0) ? 1 : 0;
        else if (key == 'r' || key == 'R') { tick = 0; paused = 0; }

        /* Tab & action button hitboxes (4 mode tabs + pause across 596px) */
        int64_t h_tab0  = in_rect(mx, my, 20,  76, 118, 34);
        int64_t h_tab1  = in_rect(mx, my, 144, 76, 118, 34);
        int64_t h_tab2  = in_rect(mx, my, 268, 76, 118, 34);
        int64_t h_tab3  = in_rect(mx, my, 392, 76, 126, 34);
        int64_t h_pause = in_rect(mx, my, 524, 76, 92,  34);
        int64_t h_bench = in_rect(mx, my, 650, 514, 272, 34);
        int64_t h_exit  = in_rect(mx, my, 842, 582, 98,  34);

        if (clicked != 0) {
            if (h_tab0 != 0) mode = 0;
            else if (h_tab1 != 0) mode = 1;
            else if (h_tab2 != 0) mode = 2;
            else if (h_tab3 != 0) mode = 3;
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

        if (mode != prev_mode) {
            (void)hef_kv_set(KV_KEY_MODE, mode);
        }

        /* ---- Frame Rendering ---- */
        hef_ui_clear(COL_BG);

        /* Header bar */
        hef_ui_rect(0, 0, WIN_W, 64, 0x0E1627, STYLE_GRAD8);
        hef_ui_line(0, 64, WIN_W, 64, COL_CYAN, 2);
        draw_hex_emblem(40, 32, 18, COL_CYAN);
        hef_ui_text(70, 14, "HEF PORTABLE SHOWCASE", COL_TEXT, 2);
        hef_ui_text(70, 38, "HETEROGENEOUS EXECUTABLE FORMAT  |  SDK ABI V1.2", COL_MUTED, 1);

        /* Live OS + CAS status pills on top right */
        hef_ui_rect(560, 14, 210, 36, 0x132038, STYLE_R8);
        hef_ui_rect(560, 14, 210, 36, COL_CYAN, STYLE_OUTLINE8);
        hef_ui_text_host(574, 26, HOST_F_OS_ARCH, COL_CYAN, 1);

        int64_t cas_col = (cache_hit != 0) ? COL_EMERALD : COL_AMBER;
        hef_ui_rect(780, 14, 160, 36, 0x132038, STYLE_R8);
        hef_ui_rect(780, 14, 160, 36, cas_col, STYLE_OUTLINE8);
        hef_ui_text_host(792, 26, HOST_F_CACHE, cas_col, 1);

        /* Mode Tabs */
        draw_tab_button(20,  76, 118, mode == 0 ? 1 : 0, h_tab0,  COL_CYAN);
        hef_ui_text(30, 88, "[1] PLASMA", mode == 0 ? COL_CYAN : COL_TEXT, 1);

        draw_tab_button(144, 76, 118, mode == 1 ? 1 : 0, h_tab1,  COL_EMERALD);
        hef_ui_text(154, 88, "[2] ORBITS", mode == 1 ? COL_EMERALD : COL_TEXT, 1);

        draw_tab_button(268, 76, 118, mode == 2 ? 1 : 0, h_tab2,  COL_INDIGO);
        hef_ui_text(282, 88, "[3] JULIA", mode == 2 ? COL_INDIGO : COL_TEXT, 1);

        draw_tab_button(392, 76, 126, mode == 3 ? 1 : 0, h_tab3,  COL_ROSE);
        hef_ui_text(402, 88, "[4] 3D CUBE", mode == 3 ? COL_ROSE : COL_TEXT, 1);

        draw_tab_button(524, 76, 92, paused != 0 ? 1 : 0, h_pause, COL_AMBER);
        if (paused != 0) {
            hef_ui_text(538, 88, "RESUME", COL_AMBER, 1);
        } else {
            hef_ui_text(544, 88, "PAUSE", COL_TEXT, 1);
        }

        /* Mode status header above right panel */
        hef_ui_rect(632, 76, 308, 34, COL_CARD, STYLE_R8);
        hef_ui_rect(632, 76, 308, 34, COL_BORDER, STYLE_OUTLINE8);
        hef_ui_text(646, 88, "LIVE TELEMETRY & TRUST", COL_EMERALD, 1);

        /* Left Main Viewport Frame */
        hef_ui_rect(VP_X, VP_Y, VP_W, VP_H, 0x070B14, STYLE_R10);
        switch (mode) {
        case 0:
            render_mode_plasma(tick, mx, my, m_in_vp);
            break;
        case 1:
            render_mode_orbits(tick, mx, my, m_in_vp);
            break;
        case 2:
            render_mode_julia(tick, mx, my, m_in_vp);
            break;
        default:
            render_mode_cube3d(tick, mx, my, m_in_vp);
            break;
        }
        hef_ui_rect(VP_X, VP_Y, VP_W, VP_H, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_rect(VP_X + 2, VP_Y + VP_H - 26, VP_W - 4, 24, 0x0C1322, STYLE_FLAT);
        hef_ui_text(VP_X + 12, VP_Y + VP_H - 18,
                    "MOVE MOUSE TO INTERACT  |  KEYS 1-4 MODE  |  SPACE PAUSE  |  ESC QUIT",
                    COL_MUTED, 1);

        /* Right Panel - Card 1: Host Runtime */
        hef_ui_rect(632, 124, 308, 122, COL_CARD, STYLE_GRAD10);
        hef_ui_rect(632, 124, 308, 122, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_text(648, 136, "HOST ENVIRONMENT", COL_CYAN, 1);
        hef_ui_line(648, 150, 924, 150, COL_BORDER, 1);

        hef_ui_text(648, 160, "PLATFORM:", COL_MUTED, 1);
        hef_ui_text_host(724, 160, HOST_F_OS_ARCH, COL_TEXT, 1);

        hef_ui_text(648, 180, "ENGINE:", COL_MUTED, 1);
        hef_ui_text_host(724, 180, HOST_F_RUNTIME, COL_TEXT, 1);

        hef_ui_text(648, 200, "FASTCI:", COL_MUTED, 1);
        hef_ui_text_host(724, 200, HOST_F_CACHE, cas_col, 1);

        hef_ui_text(648, 220, "CORES:", COL_MUTED, 1);
        hef_ui_text_i64(702, 220, cpu_cores, COL_TEXT, 1, 10);
        hef_ui_text(742, 220, "FPS:", COL_MUTED, 1);
        hef_ui_text_i64(778, 220, fps_est, COL_EMERALD, 1, 10);
        hef_ui_text(824, 220, "RUNS:", COL_MUTED, 1);
        hef_ui_text_i64(868, 220, run_count, COL_AMBER, 1, 10);

        /* Right Panel - Card 2: Container Integrity, Ed25519 Signature & Embedded HRES */
        hef_ui_rect(632, 256, 308, 126, COL_CARD, STYLE_GRAD10);
        hef_ui_rect(632, 256, 308, 126, sig_ok != 0 ? COL_EMERALD : COL_BORDER, STYLE_OUTLINE10);
        hef_ui_text(648, 268, "CONTAINER TRUST & HRES", sig_ok != 0 ? COL_EMERALD : COL_AMBER, 1);
        hef_ui_line(648, 282, 924, 282, COL_BORDER, 1);

        hef_ui_text(648, 292, "APP ID:", COL_MUTED, 1);
        hef_ui_text_host(710, 292, HOST_F_APP_ID, COL_TEXT, 1);

        hef_ui_text(648, 312, "BLAKE3:", COL_MUTED, 1);
        hef_ui_text_host(710, 312, HOST_F_BLAKE3, COL_CYAN, 1);

        hef_ui_text(648, 332, "SIGN:", COL_MUTED, 1);
        hef_ui_text_host(710, 332, HOST_F_SIGNATURE, sig_ok != 0 ? COL_EMERALD : COL_AMBER, 1);

        hef_ui_text(648, 352, "HRES:", COL_MUTED, 1);
        if (res_count > 0) {
            hef_ui_text_host(710, 352, HOST_F_RESOURCE0, COL_TEXT, 1);
        } else {
            hef_ui_text(710, 352, "0 EMBEDDED ASSETS", COL_DIM, 1);
        }

        /* Right Panel - Card 3: Deterministic HLA + SIMD Benchmark */
        hef_ui_rect(632, 392, 308, 168, COL_CARD, STYLE_GRAD10);
        hef_ui_rect(632, 392, 308, 168, COL_BORDER, STYLE_OUTLINE10);
        hef_ui_text(648, 404, "BIT-EXACT HLA + SIMD PROOF", COL_AMBER, 1);
        hef_ui_line(648, 418, 924, 418, COL_BORDER, 1);

        hef_ui_text(648, 428, "FIB(42):", COL_MUTED, 1);
        hef_ui_text_i64(724, 428, fib42, COL_TEXT, 1, 10);

        hef_ui_text(648, 448, "SIMD DOT:", COL_MUTED, 1);
        hef_ui_text_i64(724, 448, dot0, COL_CYAN, 1, 16);

        hef_ui_text(648, 468, "CHECKSUM:", COL_MUTED, 1);
        hef_ui_text_i64(724, 468, hash, COL_EMERALD, 1, 16);

        hef_ui_text(648, 488, "BENCH US:", COL_MUTED, 1);
        hef_ui_text_i64(724, 488, bench_us, COL_AMBER, 1, 10);
        hef_ui_text(792, 488, "FRAME:", COL_MUTED, 1);
        hef_ui_text_i64(844, 488, frame_num, COL_TEXT, 1, 10);

        /* Re-run Benchmark Button */
        hef_ui_rect(650, 514, 272, 34, h_bench != 0 ? 0x0EA5E9 : 0x0369A1, STYLE_GRAD8);
        hef_ui_rect(650, 514, 272, 34, COL_CYAN, STYLE_OUTLINE8);
        hef_ui_text(702, 526, "RE-RUN SIMD BENCHMARK", 0xFFFFFF, 1);

        /* Footer */
        hef_ui_rect(20, 578, 810, 42, COL_SURFACE, STYLE_R8);
        hef_ui_rect(20, 578, 810, 42, COL_BORDER, STYLE_OUTLINE8);
        hef_ui_text(36, 594,
                    "ONE SIGNED .HEF BINARY  ->  ZERO RECOMPILE ON WINDOWS, MACOS & LINUX",
                    COL_TEXT, 1);

        hef_ui_rect(842, 582, 98, 34, h_exit != 0 ? 0xDC2626 : 0x991B1B, STYLE_R8);
        hef_ui_rect(842, 582, 98, 34, COL_ROSE, STYLE_OUTLINE8);
        hef_ui_text(874, 594, "EXIT", 0xFFFFFF, 1);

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
