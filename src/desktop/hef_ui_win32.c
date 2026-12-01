/* HEF - Native Windows (Win32) Desktop Window & File Dialog Backend.
 * Renders HEF's 32bpp BGRA framebuffer directly via StretchDIBits with zero
 * third-party GUI toolkits, zero JIT allocations, and native dark titlebar.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#if defined(_WIN32)

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commdlg.h>

#include "hef/ui.h"
#include "fastci/os.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEF_WIN32_CLASS_NAME "HEFDesktopWindowClass"
#define HEF_WIN32_ICON_ID    101

typedef HRESULT (WINAPI *pfn_dwm_set_attr_t)(HWND, DWORD, LPCVOID, DWORD);

typedef struct {
    HWND        hwnd;
    HDC         hdc;
    uint32_t    width;
    uint32_t    height;
    bool        open;
    bool        mouse_down;
    bool        mouse_clicked;
    int32_t     mouse_x;
    int32_t     mouse_y;
    uint8_t     last_key;
    uint64_t    last_present_ns;
    BITMAPINFO  bmi;
    const uint32_t *last_pixels;
    uint32_t    last_fb_w;
    uint32_t    last_fb_h;
} hef_win32_ctx_t;

static void win32_enable_dark_titlebar(HWND hwnd) {
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    if (dwm == NULL) return;
    FARPROC raw_fn = GetProcAddress(dwm, "DwmSetWindowAttribute");
    if (raw_fn != NULL) {
        pfn_dwm_set_attr_t set_attr = NULL;
        memcpy(&set_attr, &raw_fn, sizeof(set_attr));
        BOOL dark = TRUE;
        /* 20 = DWMWA_USE_IMMERSIVE_DARK_MODE (Win11 / Win10 20H1+), 19 = older Win10 */
        if (FAILED(set_attr(hwnd, 20U, &dark, (DWORD)sizeof(dark)))) {
            (void)set_attr(hwnd, 19U, &dark, (DWORD)sizeof(dark));
        }
    }
    FreeLibrary(dwm);
}

static LRESULT CALLBACK hef_win32_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    hef_win32_ctx_t *ctx = (hef_win32_ctx_t *)(void *)GetWindowLongPtrA(hwnd, GWLP_USERDATA);
    if (ctx == NULL) {
        return DefWindowProcA(hwnd, msg, wp, lp);
    }

    switch (msg) {
    case WM_CLOSE:
        ctx->open = false;
        DestroyWindow(hwnd);
        return 0;

    case WM_DESTROY:
        ctx->open = false;
        ctx->hwnd = NULL;
        return 0;

    case WM_MOUSEMOVE:
        ctx->mouse_x = (int32_t)(short)LOWORD(lp);
        ctx->mouse_y = (int32_t)(short)HIWORD(lp);
        return 0;

    case WM_LBUTTONDOWN:
        ctx->mouse_x       = (int32_t)(short)LOWORD(lp);
        ctx->mouse_y       = (int32_t)(short)HIWORD(lp);
        ctx->mouse_down    = true;
        ctx->mouse_clicked = true;
        SetCapture(hwnd);
        return 0;

    case WM_LBUTTONUP:
        ctx->mouse_x    = (int32_t)(short)LOWORD(lp);
        ctx->mouse_y    = (int32_t)(short)HIWORD(lp);
        ctx->mouse_down = false;
        ReleaseCapture();
        return 0;

    case WM_KEYDOWN:
        if (wp == VK_ESCAPE) {
            ctx->open = false;
            DestroyWindow(hwnd);
            return 0;
        }
        if (wp == VK_SPACE)  ctx->last_key = (uint8_t)' ';
        if (wp == VK_RETURN) ctx->last_key = (uint8_t)'\r';
        if (wp == VK_LEFT)   ctx->last_key = (uint8_t)'[';
        if (wp == VK_RIGHT)  ctx->last_key = (uint8_t)']';
        return 0;

    case WM_CHAR:
        if (wp >= 32U && wp <= 126U) {
            ctx->last_key = (uint8_t)wp;
        }
        return 0;

    case WM_ERASEBKGND:
        return 1;

    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        if (ctx->last_pixels != NULL && ctx->last_fb_w > 0U && ctx->last_fb_h > 0U) {
            (void)StretchDIBits(dc,
                                0, 0, (int)ctx->width, (int)ctx->height,
                                0, 0, (int)ctx->last_fb_w, (int)ctx->last_fb_h,
                                ctx->last_pixels, &ctx->bmi, DIB_RGB_COLORS, SRCCOPY);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }

    default:
        return DefWindowProcA(hwnd, msg, wp, lp);
    }
}

static bool win32_open(void *vctx, const char *title, uint32_t w, uint32_t h, hef_err_t *err) {
    hef_win32_ctx_t *ctx = (hef_win32_ctx_t *)vctx;
    HINSTANCE hinst = GetModuleHandleA(NULL);

    WNDCLASSEXA wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize        = (UINT)sizeof(wc);
    wc.style         = CS_OWNDC | CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc   = hef_win32_wndproc;
    wc.hInstance     = hinst;
    wc.hCursor       = LoadCursorA(NULL, IDC_ARROW);
    wc.hIcon         = LoadIconA(hinst, MAKEINTRESOURCEA(HEF_WIN32_ICON_ID));
    wc.hIconSm       = wc.hIcon;
    wc.lpszClassName = HEF_WIN32_CLASS_NAME;
    (void)RegisterClassExA(&wc);

    DWORD style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    RECT rc = { 0, 0, (LONG)w, (LONG)h };
    AdjustWindowRect(&rc, style, FALSE);
    int win_w = (int)(rc.right - rc.left);
    int win_h = (int)(rc.bottom - rc.top);

    int scr_w = GetSystemMetrics(SM_CXSCREEN);
    int scr_h = GetSystemMetrics(SM_CYSCREEN);
    int pos_x = (scr_w > win_w) ? ((scr_w - win_w) / 2) : CW_USEDEFAULT;
    int pos_y = (scr_h > win_h) ? ((scr_h - win_h) / 2) : CW_USEDEFAULT;

    HWND hwnd = CreateWindowExA(
        0, HEF_WIN32_CLASS_NAME, title ? title : "HEF Application",
        style, pos_x, pos_y, win_w, win_h,
        NULL, NULL, hinst, NULL);
    if (hwnd == NULL) {
        (void)hef_err_set(err, HEF_ERR_RUNTIME, "Win32 CreateWindowExA failed (%lu)",
                          (unsigned long)GetLastError());
        return false;
    }

    ctx->hwnd  = hwnd;
    ctx->hdc   = GetDC(hwnd);
    ctx->width = w;
    ctx->height = h;
    ctx->open  = true;
    ctx->last_present_ns = fci_now_ns();

    memset(&ctx->bmi, 0, sizeof(ctx->bmi));
    ctx->bmi.bmiHeader.biSize        = (DWORD)sizeof(BITMAPINFOHEADER);
    ctx->bmi.bmiHeader.biWidth       = (LONG)w;
    ctx->bmi.bmiHeader.biHeight      = -(LONG)h; /* Top-down DIB */
    ctx->bmi.bmiHeader.biPlanes      = 1;
    ctx->bmi.bmiHeader.biBitCount    = 32;
    ctx->bmi.bmiHeader.biCompression = BI_RGB;

    SetWindowLongPtrA(hwnd, GWLP_USERDATA, (LONG_PTR)(void *)ctx);
    win32_enable_dark_titlebar(hwnd);
    ShowWindow(hwnd, SW_SHOWNORMAL);
    UpdateWindow(hwnd);
    SetForegroundWindow(hwnd);
    return true;
}

static void win32_poll(void *vctx, hef_ui_input_t *in) {
    hef_win32_ctx_t *ctx = (hef_win32_ctx_t *)vctx;
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0U, 0U, PM_REMOVE)) {
        if (msg.message == WM_QUIT) {
            ctx->open = false;
            break;
        }
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }

    in->open          = ctx->open && (ctx->hwnd != NULL);
    in->mouse_down    = ctx->mouse_down;
    in->mouse_clicked = ctx->mouse_clicked;
    in->mouse_x       = ctx->mouse_x;
    in->mouse_y       = ctx->mouse_y;
    in->last_key      = ctx->last_key;

    ctx->mouse_clicked = false;
    ctx->last_key      = 0U;
}

static uint64_t win32_present(void *vctx, const hef_ui_fb_t *fb, uint32_t target_fps) {
    hef_win32_ctx_t *ctx = (hef_win32_ctx_t *)vctx;
    if (ctx->hwnd != NULL && ctx->hdc != NULL && fb != NULL && fb->pixels != NULL) {
        ctx->last_pixels = fb->pixels;
        ctx->last_fb_w   = fb->width;
        ctx->last_fb_h   = fb->height;
        ctx->bmi.bmiHeader.biWidth  = (LONG)fb->width;
        ctx->bmi.bmiHeader.biHeight = -(LONG)fb->height;
        (void)StretchDIBits(ctx->hdc,
                            0, 0, (int)ctx->width, (int)ctx->height,
                            0, 0, (int)fb->width, (int)fb->height,
                            fb->pixels, &ctx->bmi, DIB_RGB_COLORS, SRCCOPY);
    }

    uint64_t now = fci_now_ns();
    uint64_t target_ns = (target_fps > 0U) ? (1000000000ULL / (uint64_t)target_fps) : 16666667ULL;
    uint64_t elapsed   = now - ctx->last_present_ns;
    if (elapsed < target_ns) {
        DWORD sleep_ms = (DWORD)((target_ns - elapsed) / 1000000ULL);
        if (sleep_ms > 0U) {
            Sleep(sleep_ms);
        }
        now = fci_now_ns();
        elapsed = now - ctx->last_present_ns;
    }
    ctx->last_present_ns = now;
    return elapsed / 1000ULL;
}

static void win32_close(void *vctx) {
    hef_win32_ctx_t *ctx = (hef_win32_ctx_t *)vctx;
    ctx->open = false;
    ctx->last_pixels = NULL;
    if (ctx->hwnd != NULL) {
        if (ctx->hdc != NULL) {
            ReleaseDC(ctx->hwnd, ctx->hdc);
            ctx->hdc = NULL;
        }
        DestroyWindow(ctx->hwnd);
        ctx->hwnd = NULL;
    }
}

static void win32_destroy(void *vctx) {
    win32_close(vctx);
    free(vctx);
}

hef_status_t hef_ui_backend_native_create(hef_ui_backend_t *out, hef_err_t *err) {
    if (out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL backend pointer");
    }
    memset(out, 0, sizeof(*out));
    hef_win32_ctx_t *ctx = (hef_win32_ctx_t *)calloc(1U, sizeof(hef_win32_ctx_t));
    if (ctx == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating Win32 UI backend");
    }
    out->ctx     = ctx;
    out->open    = win32_open;
    out->poll    = win32_poll;
    out->present = win32_present;
    out->close   = win32_close;
    out->destroy = win32_destroy;
    return HEF_OK;
}

bool hef_ui_pick_file_dialog(char *out_path, size_t out_cap) {
    if (out_path == NULL || out_cap < 4U) return false;
    char buf[MAX_PATH];
    memset(buf, 0, sizeof(buf));

    OPENFILENAMEA ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = (DWORD)sizeof(ofn);
    ofn.lpstrFilter = "HEF Executables (*.hef;*.self)\0*.hef;*.self\0All Files (*.*)\0*.*\0";
    ofn.lpstrFile   = buf;
    ofn.nMaxFile    = (DWORD)sizeof(buf);
    ofn.lpstrTitle  = "Open HEF Executable";
    ofn.Flags       = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;

    if (!GetOpenFileNameA(&ofn)) {
        return false;
    }
    snprintf(out_path, out_cap, "%s", buf);
    return true;
}

void hef_ui_show_native_alert(const char *title, const char *message) {
    MessageBoxA(NULL, message ? message : "HEF execution failed.",
                title ? title : "HEF Runner", MB_OK | MB_ICONERROR);
}

#endif /* _WIN32 */
