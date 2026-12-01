/* HEF - Native Desktop Launcher (`hef-launcher`) for Double-Click `.hef` / `.self` UX.
 *
 * Experience goals:
 *  - Double-clicking a GUI `.hef` opens its native window immediately (no terminal flash).
 *  - Double-clicking a CLI `.hef` executes it and displays a native HEF Output Viewer window.
 *  - Right-click "Inspect HEF" (`--inspect`) shows a native Container Inspector with a Run button.
 *  - Corrupt or tampered `.hef` files display a clear verification error dialog/window.
 *  - Uses a persistent per-OS FastCi CAS cache directory for warm instant relaunches.
 *
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/format.h"
#include "hef/runtime.h"
#include "hef/ui.h"

#include "fastci/hash.h"
#include "fastci/os.h"

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__APPLE__)
extern bool hef_macos_consume_opened_file(char *out_path, size_t out_cap);
#endif

static void hef_desktop_cache_dir(char out[FCI_MAX_PATH]) {
#if defined(_WIN32)
    const char *base = fci_getenv("LOCALAPPDATA");
    if (base != NULL && base[0] != '\0') {
        snprintf(out, FCI_MAX_PATH, "%s\\HEF\\cache", base);
        return;
    }
#elif defined(__APPLE__)
    const char *home = fci_getenv("HOME");
    if (home != NULL && home[0] != '\0') {
        snprintf(out, FCI_MAX_PATH, "%s/Library/Caches/HEF", home);
        return;
    }
#else
    const char *xdg = fci_getenv("XDG_CACHE_HOME");
    if (xdg != NULL && xdg[0] != '\0') {
        snprintf(out, FCI_MAX_PATH, "%s/hef", xdg);
        return;
    }
    const char *home = fci_getenv("HOME");
    if (home != NULL && home[0] != '\0') {
        snprintf(out, FCI_MAX_PATH, "%s/.cache/hef", home);
        return;
    }
#endif
    snprintf(out, FCI_MAX_PATH, "%s/hef-desktop-cache", hef_temp_dir());
}

static bool create_viewer_backend(uint32_t headless_frames, hef_ui_backend_t *be, hef_err_t *err) {
    if (headless_frames > 0U) {
        return hef_ui_backend_headless_create(be, headless_frames, err) == HEF_OK;
    }
    return hef_ui_backend_native_create(be, err) == HEF_OK;
}

static void show_error_window(const char *path, const char *headline, const char *detail,
                              uint32_t headless_frames) {
    fprintf(stderr, "HEF Launcher Error [%s]: %s (%s)\n",
            headline ? headline : "Error", detail ? detail : "", path ? path : "");

    hef_ui_backend_t be;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    if (!create_viewer_backend(headless_frames, &be, &err)) {
        if (headless_frames == 0U) {
            hef_ui_show_native_alert(headline, detail);
        }
        return;
    }

    hef_ui_fb_t fb;
    if (hef_ui_fb_init(&fb, 760U, 300U, &err) != HEF_OK) {
        hef_ui_backend_destroy(&be);
        return;
    }
    if (!be.open(be.ctx, "HEF Security & Format Verification", fb.width, fb.height, &err)) {
        hef_ui_fb_free(&fb);
        hef_ui_backend_destroy(&be);
        if (headless_frames == 0U) {
            hef_ui_show_native_alert(headline, detail);
        }
        return;
    }

    hef_ui_input_t in;
    memset(&in, 0, sizeof(in));
    in.open = true;

    while (in.open) {
        be.poll(be.ctx, &in);
        if (!in.open) break;

        hef_ui_fb_clear(&fb, 0x0D1117U);
        hef_ui_fb_rect(&fb, 18, 18, 724, 264, 0x161B22U, 12 | HEF_UI_STYLE_GRADIENT_V);
        hef_ui_fb_rect(&fb, 18, 18, 724, 264, 0xF85149U, 12 | HEF_UI_STYLE_OUTLINE);
        hef_ui_fb_rect(&fb, 34, 34, 692, 42, 0x3B1418U, 8);
        hef_ui_fb_text_z(&fb, 50, 48, headline ? headline : "HEF VERIFICATION FAILED", 0xFF7B72U, 2);

        hef_ui_fb_text_z(&fb, 40, 96,  "FILE:", 0x8B949EU, 2);
        hef_ui_fb_text_z(&fb, 120, 96, path ? path : "(none)", 0xE6EDF3U, 2);
        hef_ui_fb_text_z(&fb, 40, 134, "DETAIL:", 0x8B949EU, 2);
        hef_ui_fb_text_z(&fb, 40, 160, detail ? detail : "Unknown error", 0xFFA657U, 2);

        /* Close button */
        bool hover = (in.mouse_x >= 590 && in.mouse_x <= 720 && in.mouse_y >= 224 && in.mouse_y <= 262);
        hef_ui_fb_rect(&fb, 590, 224, 130, 38, hover ? 0xDA3633U : 0xB62324U, 8);
        hef_ui_fb_text_z(&fb, 624, 236, "CLOSE", 0xFFFFFFU, 2);
        if ((hover && in.mouse_clicked) || in.last_key == (uint8_t)'\r' || in.last_key == (uint8_t)' ') {
            break;
        }

        fb.frame_count++;
        (void)be.present(be.ctx, &fb, 30U);
    }

    hef_ui_fb_free(&fb);
    hef_ui_backend_destroy(&be);
}

static void show_cli_output_window(const char *path, const hef_container_t *cont,
                                   const hef_run_result_t *res, uint32_t headless_frames) {
    hef_ui_backend_t be;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    if (!create_viewer_backend(headless_frames, &be, &err)) {
        return;
    }

    hef_ui_fb_t fb;
    if (hef_ui_fb_init(&fb, 860U, 540U, &err) != HEF_OK) {
        hef_ui_backend_destroy(&be);
        return;
    }

    char win_title[192];
    snprintf(win_title, sizeof(win_title), "HEF Runner - %s",
             cont->app_id[0] != '\0' ? cont->app_id : path);

    if (!be.open(be.ctx, win_title, fb.width, fb.height, &err)) {
        hef_ui_fb_free(&fb);
        hef_ui_backend_destroy(&be);
        return;
    }

    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&res->hef_digest, hex);
    char meta_line[256];
    snprintf(meta_line, sizeof(meta_line), "App: %s  |  BLAKE3: %.16s...  |  Exit: %d",
             cont->app_id, hex, res->exit_code);
    char perf_line[256];
    snprintf(perf_line, sizeof(perf_line), "Cache: %s  |  Total: %.2f ms  |  Mode: %s",
             res->cache_hit ? "WARM HIT (FastCi CAS)" : "COLD VERIFIED & CACHED",
             (double)res->total_ns / 1e6,
             res->used_vm
                 ? "Canonical HLA VM"
                 : (res->exe_format == HEF_EXE_MACHO64
                        ? "Native W^X Mach-O64"
                        : (res->exe_format == HEF_EXE_PE64
                               ? "Native W^X PE32+"
                               : "Native W^X ELF64")));

    hef_ui_input_t in;
    memset(&in, 0, sizeof(in));
    in.open = true;

    while (in.open) {
        be.poll(be.ctx, &in);
        if (!in.open) break;

        hef_ui_fb_clear(&fb, 0x0B0F17U);
        hef_ui_fb_rect(&fb, 16, 16, 828, 76, 0x161E2EU, 10 | HEF_UI_STYLE_GRADIENT_V);
        hef_ui_fb_rect(&fb, 16, 16, 828, 76, 0x38BDF8U, 10 | HEF_UI_STYLE_OUTLINE);
        hef_ui_fb_text_z(&fb, 32, 28, meta_line, 0xF8FAFCU, 2);
        hef_ui_fb_text_z(&fb, 32, 58, perf_line, res->cache_hit ? 0x34D399U : 0xFBBF24U, 2);

        /* Output terminal box */
        hef_ui_fb_rect(&fb, 16, 106, 828, 368, 0x070A10U, 8);
        hef_ui_fb_rect(&fb, 16, 106, 828, 368, 0x334155U, 8 | HEF_UI_STYLE_OUTLINE);
        if (res->stdout_buf != NULL && res->stdout_len > 0U) {
            hef_ui_fb_text(&fb, 30, 122, res->stdout_buf, res->stdout_len, 0xD1FAE5U, 2);
        } else {
            hef_ui_fb_text_z(&fb, 30, 122, "(Program produced no stdout output)", 0x64748BU, 2);
        }

        bool hover = (in.mouse_x >= 704 && in.mouse_x <= 844 && in.mouse_y >= 486 && in.mouse_y <= 524);
        hef_ui_fb_rect(&fb, 704, 486, 140, 38, hover ? 0x0284C7U : 0x0369A1U, 8);
        hef_ui_fb_text_z(&fb, 744, 498, "CLOSE", 0xFFFFFFU, 2);
        hef_ui_fb_text_z(&fb, 20, 498, "Press ESC or click CLOSE to exit", 0x94A3B8U, 2);

        if ((hover && in.mouse_clicked) || in.last_key == (uint8_t)'\r' || in.last_key == (uint8_t)' ') {
            break;
        }

        fb.frame_count++;
        (void)be.present(be.ctx, &fb, 30U);
    }

    hef_ui_fb_free(&fb);
    hef_ui_backend_destroy(&be);
}

/* Returns true if user clicked "RUN APP" inside Inspector */
static bool show_inspector_window(const char *path, const hef_container_t *cont,
                                  const fci_digest_t *dig, bool was_self,
                                  uint32_t headless_frames) {
    hef_ui_backend_t be;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    if (!create_viewer_backend(headless_frames, &be, &err)) {
        return false;
    }

    hef_ui_fb_t fb;
    if (hef_ui_fb_init(&fb, 860U, 580U, &err) != HEF_OK) {
        hef_ui_backend_destroy(&be);
        return false;
    }

    if (!be.open(be.ctx, "HEF Container Inspector", fb.width, fb.height, &err)) {
        hef_ui_fb_free(&fb);
        hef_ui_backend_destroy(&be);
        return false;
    }

    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(dig, hex);

    char line_fmt[128], line_fpm[160], line_caps[160], line_sig[160], line_res[192];
    snprintf(line_fmt, sizeof(line_fmt), "HEF v%u.%u (%s)  |  Sections: %u  |  %s",
             (unsigned)cont->format_major, (unsigned)cont->format_minor,
             cont->source_mode == HEF_HLA_MODE_SUPERSET ? "Superset -> Canonical" : "Classic Canonical",
             cont->section_count, was_self ? ".self Wrapper" : "Raw .hef");
    snprintf(line_fpm, sizeof(line_fpm), "Funcs: %u  |  Insts: %u  |  BBs: %u  |  Rodata: %u B",
             cont->fpm.func_count, cont->fpm.total_insts,
             cont->fpm.bb_boundary_count, cont->prog.rodata_len);
    snprintf(line_caps, sizeof(line_caps), "Caps: %s%s%s%s%s%s(0x%llX)",
             (cont->fpm.mandatory_caps & HEF_CAP_UI)         ? "UI " : "",
             (cont->fpm.optional_hw_caps & HEF_CAP_SIMD_F32) ? "SIMD-F32 " : "",
             (cont->fpm.mandatory_caps & HEF_CAP_MEMORY)     ? "MEM " : "",
             (cont->fpm.mandatory_caps & HEF_CAP_HOSTCALL)   ? "SDK " : "",
             (cont->fpm.mandatory_caps & HEF_CAP_RESOURCES)  ? "RES " : "",
             (cont->fpm.mandatory_caps & HEF_CAP_KV_STORE)   ? "KV " : "",
             (unsigned long long)(cont->fpm.mandatory_caps | cont->fpm.optional_hw_caps));
    if (cont->has_signature && cont->signature_valid) {
        snprintf(line_sig, sizeof(line_sig), "ED25519 VERIFIED  |  Signer: %s  |  FP: %s",
                 cont->sig_signer[0] ? cont->sig_signer : "valid", cont->sig_fingerprint);
    } else {
        snprintf(line_sig, sizeof(line_sig), "UNSIGNED CONTAINER (no Ed25519 signature section)");
    }
    if (cont->res_count > 0U && cont->res_entries != NULL) {
        snprintf(line_res, sizeof(line_res), "HRES Bundle: %u item(s)  |  [0] %s (%llu B)",
                 cont->res_count, cont->res_entries[0].name,
                 (unsigned long long)cont->res_entries[0].size);
    } else if (cont->resources_len > 0U) {
        snprintf(line_res, sizeof(line_res), "Legacy slibz resources: %zu bytes", cont->resources_len);
    } else {
        snprintf(line_res, sizeof(line_res), "None (0 embedded resources)");
    }

    hef_ui_input_t in;
    memset(&in, 0, sizeof(in));
    in.open = true;
    bool run_requested = false;

    while (in.open) {
        be.poll(be.ctx, &in);
        if (!in.open) break;

        hef_ui_fb_clear(&fb, 0x0B0F17U);
        hef_ui_fb_rect(&fb, 20, 20, 820, 68, 0x172554U, 12 | HEF_UI_STYLE_GRADIENT_V);
        hef_ui_fb_rect(&fb, 20, 20, 820, 68, 0x60A5FAU, 12 | HEF_UI_STYLE_OUTLINE);
        hef_ui_fb_text_z(&fb, 38, 34, "HEF EXECUTABLE INSPECTOR", 0x93C5FDU, 2);
        hef_ui_fb_text_z(&fb, 38, 60, cont->app_id[0] ? cont->app_id : path, 0xFFFFFFU, 2);

        hef_ui_fb_rect(&fb, 20, 104, 820, 404, 0x111827U, 10);
        hef_ui_fb_rect(&fb, 20, 104, 820, 404, 0x334155U, 10 | HEF_UI_STYLE_OUTLINE);

        hef_ui_fb_text_z(&fb, 38, 122, "VERIFIED BLAKE3-256:", 0x34D399U, 2);
        hef_ui_fb_text_z(&fb, 38, 146, hex, 0xE2E8F0U, 2);

        hef_ui_fb_text_z(&fb, 38, 180, "CODE SIGNATURE:",
                         cont->signature_valid ? 0x34D399U : 0xFBBF24U, 2);
        hef_ui_fb_text_z(&fb, 38, 204, line_sig,
                         cont->signature_valid ? 0x6EE7B7U : 0xFDE68AU, 2);

        hef_ui_fb_text_z(&fb, 38, 238, "FORMAT:", 0x38BDF8U, 2);
        hef_ui_fb_text_z(&fb, 38, 262, line_fmt, 0xE2E8F0U, 2);

        hef_ui_fb_text_z(&fb, 38, 296, "FAST PATH MAP:", 0x38BDF8U, 2);
        hef_ui_fb_text_z(&fb, 38, 320, line_fpm, 0xE2E8F0U, 2);

        hef_ui_fb_text_z(&fb, 38, 354, "EMBEDDED RESOURCES:", 0x38BDF8U, 2);
        hef_ui_fb_text_z(&fb, 38, 378, line_res, 0xE2E8F0U, 2);

        hef_ui_fb_text_z(&fb, 38, 412, "CAPABILITIES & POLICY:", 0x38BDF8U, 2);
        hef_ui_fb_text_z(&fb, 38, 436, line_caps, 0xFDE68AU, 2);
        hef_ui_fb_text_z(&fb, 38, 464, cont->security_policy, 0x94A3B8U, 2);

        hef_ui_fb_text_z(&fb, 38, 490, "PATH:", 0x94A3B8U, 1);
        hef_ui_fb_text_z(&fb, 76, 490, path, 0xCBD5E1U, 1);

        bool hover_run = (in.mouse_x >= 520 && in.mouse_x <= 680 && in.mouse_y >= 522 && in.mouse_y <= 562);
        bool hover_cls = (in.mouse_x >= 700 && in.mouse_x <= 840 && in.mouse_y >= 522 && in.mouse_y <= 562);

        hef_ui_fb_rect(&fb, 520, 522, 160, 40, hover_run ? 0x10B981U : 0x059669U, 8);
        hef_ui_fb_text_z(&fb, 548, 536, "RUN APP", 0xFFFFFFU, 2);

        hef_ui_fb_rect(&fb, 700, 522, 140, 40, hover_cls ? 0x475569U : 0x334155U, 8);
        hef_ui_fb_text_z(&fb, 740, 536, "CLOSE", 0xFFFFFFU, 2);

        if (hover_run && in.mouse_clicked) {
            run_requested = true;
            break;
        }
        if ((hover_cls && in.mouse_clicked) || in.last_key == (uint8_t)'q') {
            break;
        }

        fb.frame_count++;
        (void)be.present(be.ctx, &fb, 30U);
    }

    hef_ui_fb_free(&fb);
    hef_ui_backend_destroy(&be);
    return run_requested;
}

static int run_launcher(int argc, char **argv) {
    const char *file_path       = NULL;
    const char *cache_override  = NULL;
    const char *pubkey_path     = NULL;
    bool        inspect_only    = false;
    bool        require_sig     = false;
    uint32_t    headless_frames = 0U;

    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--inspect") == 0) {
            inspect_only = true;
        } else if (strcmp(argv[i], "--require-sig") == 0) {
            require_sig = true;
        } else if (strcmp(argv[i], "--pubkey") == 0 && i + 1 < argc) {
            pubkey_path = argv[++i];
            require_sig = true;
        } else if (strcmp(argv[i], "--cache") == 0 && i + 1 < argc) {
            cache_override = argv[++i];
        } else if (strcmp(argv[i], "--headless-frames") == 0 && i + 1 < argc) {
            long n = strtol(argv[++i], NULL, 10);
            if (n > 0) headless_frames = (uint32_t)n;
        } else if (strcmp(argv[i], "--version") == 0 || strcmp(argv[i], "-v") == 0) {
            printf("hef-launcher %s (%s)\n", HEF_VERSION_STRING, hef_isa_name(hef_host_isa()));
            return 0;
        } else if (strncmp(argv[i], "-psn_", 5U) == 0) {
            /* macOS LaunchServices passes -psn_* on Finder launch; ignore */
        } else if (argv[i][0] != '-' && file_path == NULL) {
            file_path = argv[i];
        }
    }

    char picked_path[FCI_MAX_PATH];
    picked_path[0] = '\0';

#if defined(__APPLE__)
    if (file_path == NULL && headless_frames == 0U) {
        if (hef_macos_consume_opened_file(picked_path, sizeof(picked_path))) {
            file_path = picked_path;
        }
    }
#endif

    if (file_path == NULL) {
        if (headless_frames == 0U && hef_ui_pick_file_dialog(picked_path, sizeof(picked_path))) {
            file_path = picked_path;
        } else {
            return 0;
        }
    }

    /* Load and verify container first for metadata, UI detection, and Inspector */
    uint8_t  *raw = NULL;
    size_t    raw_len = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(file_path, HEF_MAX_CONTAINER_BYTES * 2U, &raw, &raw_len, &ferr) != FCI_OK) {
        show_error_window(file_path, "UNABLE TO OPEN FILE", ferr.msg, headless_frames);
        return 1;
    }

    bool was_self = hef_is_self_buffer(raw, raw_len);
    hef_container_t cont;
    fci_digest_t dig;
    memset(&cont, 0, sizeof(cont));
    memset(&dig, 0, sizeof(dig));
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st;

    if (was_self) {
        free(raw);
        uint8_t *inner = NULL;
        size_t   ilen  = 0U;
        st = hef_self_unwrap_to_mem(file_path, &inner, &ilen, NULL, 0U, &dig, &err);
        if (st == HEF_OK) {
            st = hef_container_decode(inner, ilen, &cont, &err);
            free(inner);
        }
    } else {
        fci_blake3_hash(raw, raw_len, &dig);
        st = hef_container_decode(raw, raw_len, &cont, &err);
        free(raw);
    }

    if (st != HEF_OK) {
        show_error_window(file_path, "INVALID OR TAMPERED .HEF BINARY", err.msg, headless_frames);
        return 1;
    }

    if (inspect_only) {
        bool want_run = show_inspector_window(file_path, &cont, &dig, was_self, headless_frames);
        if (!want_run) {
            hef_container_free(&cont);
            return 0;
        }
    }

    bool has_ui = (cont.fpm.mandatory_caps & HEF_CAP_UI) != 0U;

    char cache_dir[FCI_MAX_PATH];
    if (cache_override != NULL && cache_override[0] != '\0') {
        snprintf(cache_dir, sizeof(cache_dir), "%s", cache_override);
    } else {
        hef_desktop_cache_dir(cache_dir);
    }

    hef_run_opts_t ropts;
    memset(&ropts, 0, sizeof(ropts));
    ropts.cache_dir       = cache_dir;
    ropts.profile         = HEF_PROFILE_SIMD;
    ropts.capture_output  = !has_ui;
    ropts.headless_frames = headless_frames;
    ropts.require_sig     = require_sig;
    if (pubkey_path != NULL) {
        if (hef_key_load_hex(pubkey_path, ropts.expected_pubkey,
                             sizeof(ropts.expected_pubkey), &err) != HEF_OK) {
            hef_container_free(&cont);
            show_error_window(file_path, "INVALID TRUSTED PUBLIC KEY", err.msg, headless_frames);
            return 1;
        }
        ropts.has_expected_pubkey = true;
    }

    hef_run_result_t rres;
    st = hef_runtime_run_file(file_path, &ropts, &rres, &err);
    if (st != HEF_OK) {
        hef_container_free(&cont);
        show_error_window(file_path, "HEF RUNTIME ERROR", err.msg, headless_frames);
        return 1;
    }

    if (!has_ui) {
        show_cli_output_window(file_path, &cont, &rres, headless_frames);
    }

    int code = rres.exit_code;
    hef_run_result_free(&rres);
    hef_container_free(&cont);
    return code;
}

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nCmdShow) {
    (void)hInstance;
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;

    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv == NULL || wargc <= 0) {
        return run_launcher(0, NULL);
    }

    char **argv = (char **)calloc((size_t)wargc + 1U, sizeof(char *));
    if (argv == NULL) {
        LocalFree(wargv);
        return 1;
    }
    for (int i = 0; i < wargc; ++i) {
        int needed = WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, NULL, 0, NULL, NULL);
        if (needed <= 0) needed = 1;
        argv[i] = (char *)calloc((size_t)needed, 1U);
        if (argv[i] != NULL) {
            (void)WideCharToMultiByte(CP_UTF8, 0, wargv[i], -1, argv[i], needed, NULL, NULL);
        }
    }

    int rc = run_launcher(wargc, argv);

    for (int i = 0; i < wargc; ++i) free(argv[i]);
    free(argv);
    LocalFree(wargv);
    return rc;
}
#else
int main(int argc, char **argv) {
    return run_launcher(argc, argv);
}
#endif
