/* HEF - Native Linux X11 Desktop Window Backend (works on X11 & Wayland/XWayland).
 * Gracefully falls back to headless mode if DISPLAY is unavailable (CI / SSH).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#if defined(__linux__) && defined(HEF_HAS_X11)

#define _POSIX_C_SOURCE 200809L
#include "hef/ui.h"
#include "fastci/os.h"

#include <X11/Xlib.h>
#include <X11/Xutil.h>
#include <X11/keysym.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    Display  *dpy;
    int       screen;
    Window    win;
    GC        gc;
    Atom      wm_delete;
    XImage   *ximg;
    uint32_t *img_buf;
    uint32_t  width;
    uint32_t  height;
    bool      open;
    bool      mouse_down;
    bool      mouse_clicked;
    int32_t   mouse_x;
    int32_t   mouse_y;
    uint8_t   last_key;
    uint64_t  last_present_ns;
} hef_x11_ctx_t;

static void x11_sleep_ns(uint64_t ns) {
    struct timespec ts;
    ts.tv_sec  = (time_t)(ns / 1000000000ULL);
    ts.tv_nsec = (long)(ns % 1000000000ULL);
    (void)nanosleep(&ts, NULL);
}

static bool x11_open(void *vctx, const char *title, uint32_t w, uint32_t h, hef_err_t *err) {
    hef_x11_ctx_t *ctx = (hef_x11_ctx_t *)vctx;
    ctx->dpy = XOpenDisplay(NULL);
    if (ctx->dpy == NULL) {
        (void)hef_err_set(err, HEF_ERR_RUNTIME,
                          "cannot open X11 display (set DISPLAY or use --headless-frames)");
        return false;
    }

    ctx->screen = DefaultScreen(ctx->dpy);
    Window root = RootWindow(ctx->dpy, ctx->screen);
    Visual *vis = DefaultVisual(ctx->dpy, ctx->screen);
    int depth   = DefaultDepth(ctx->dpy, ctx->screen);

    ctx->win = XCreateSimpleWindow(ctx->dpy, root, 80, 80, w, h, 0U,
                                   BlackPixel(ctx->dpy, ctx->screen),
                                   BlackPixel(ctx->dpy, ctx->screen));

    XStoreName(ctx->dpy, ctx->win, title ? title : "HEF Application");

    XSizeHints *hints = XAllocSizeHints();
    if (hints != NULL) {
        hints->flags      = PMinSize | PMaxSize;
        hints->min_width  = (int)w;
        hints->min_height = (int)h;
        hints->max_width  = (int)w;
        hints->max_height = (int)h;
        XSetWMNormalHints(ctx->dpy, ctx->win, hints);
        XFree(hints);
    }

    ctx->wm_delete = XInternAtom(ctx->dpy, "WM_DELETE_WINDOW", False);
    XSetWMProtocols(ctx->dpy, ctx->win, &ctx->wm_delete, 1);

    XSelectInput(ctx->dpy, ctx->win,
                 ExposureMask | KeyPressMask | ButtonPressMask | ButtonReleaseMask |
                 PointerMotionMask | StructureNotifyMask);

    ctx->gc = XCreateGC(ctx->dpy, ctx->win, 0UL, NULL);

    ctx->img_buf = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
    if (ctx->img_buf == NULL) {
        XDestroyWindow(ctx->dpy, ctx->win);
        XCloseDisplay(ctx->dpy);
        ctx->dpy = NULL;
        (void)hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating X11 framebuffer");
        return false;
    }

    ctx->ximg = XCreateImage(ctx->dpy, vis, (unsigned int)depth, ZPixmap, 0,
                             (char *)ctx->img_buf, w, h, 32, (int)(w * 4U));
    if (ctx->ximg == NULL) {
        free(ctx->img_buf);
        ctx->img_buf = NULL;
        XDestroyWindow(ctx->dpy, ctx->win);
        XCloseDisplay(ctx->dpy);
        ctx->dpy = NULL;
        (void)hef_err_set(err, HEF_ERR_RUNTIME, "XCreateImage failed");
        return false;
    }

    ctx->width           = w;
    ctx->height          = h;
    ctx->open            = true;
    ctx->last_present_ns = fci_now_ns();

    XMapWindow(ctx->dpy, ctx->win);
    XFlush(ctx->dpy);
    return true;
}

static void x11_poll(void *vctx, hef_ui_input_t *in) {
    hef_x11_ctx_t *ctx = (hef_x11_ctx_t *)vctx;
    while (ctx->dpy != NULL && XPending(ctx->dpy) > 0) {
        XEvent ev;
        XNextEvent(ctx->dpy, &ev);
        switch (ev.type) {
        case ClientMessage:
            if ((Atom)ev.xclient.data.l[0] == ctx->wm_delete) {
                ctx->open = false;
            }
            break;
        case DestroyNotify:
            ctx->open = false;
            break;
        case MotionNotify:
            ctx->mouse_x = ev.xmotion.x;
            ctx->mouse_y = ev.xmotion.y;
            break;
        case ButtonPress:
            if (ev.xbutton.button == Button1) {
                ctx->mouse_x       = ev.xbutton.x;
                ctx->mouse_y       = ev.xbutton.y;
                ctx->mouse_down    = true;
                ctx->mouse_clicked = true;
            }
            break;
        case ButtonRelease:
            if (ev.xbutton.button == Button1) {
                ctx->mouse_x    = ev.xbutton.x;
                ctx->mouse_y    = ev.xbutton.y;
                ctx->mouse_down = false;
            }
            break;
        case KeyPress: {
            char kbuf[8];
            KeySym ks = NoSymbol;
            int n = XLookupString(&ev.xkey, kbuf, (int)sizeof(kbuf), &ks, NULL);
            if (ks == XK_Escape) {
                ctx->open = false;
            } else if (n > 0 && (unsigned char)kbuf[0] >= 32U && (unsigned char)kbuf[0] <= 126U) {
                ctx->last_key = (uint8_t)kbuf[0];
            } else if (ks == XK_Return) {
                ctx->last_key = (uint8_t)'\r';
            }
            break;
        }
        default:
            break;
        }
    }

    in->open          = ctx->open;
    in->mouse_down    = ctx->mouse_down;
    in->mouse_clicked = ctx->mouse_clicked;
    in->mouse_x       = ctx->mouse_x;
    in->mouse_y       = ctx->mouse_y;
    in->last_key      = ctx->last_key;

    ctx->mouse_clicked = false;
    ctx->last_key      = 0U;
}

static uint64_t x11_present(void *vctx, const hef_ui_fb_t *fb, uint32_t target_fps) {
    hef_x11_ctx_t *ctx = (hef_x11_ctx_t *)vctx;
    if (ctx->open && ctx->dpy != NULL && ctx->ximg != NULL && ctx->img_buf != NULL &&
        fb != NULL && fb->pixels != NULL && fb->width == ctx->width && fb->height == ctx->height) {
        memcpy(ctx->img_buf, fb->pixels, (size_t)fb->width * (size_t)fb->height * 4U);
        XPutImage(ctx->dpy, ctx->win, ctx->gc, ctx->ximg, 0, 0, 0, 0, ctx->width, ctx->height);
        XFlush(ctx->dpy);
    }

    uint64_t now = fci_now_ns();
    uint64_t target_ns = (target_fps > 0U) ? (1000000000ULL / (uint64_t)target_fps) : 16666667ULL;
    uint64_t elapsed   = now - ctx->last_present_ns;
    if (elapsed < target_ns) {
        x11_sleep_ns(target_ns - elapsed);
        now = fci_now_ns();
        elapsed = now - ctx->last_present_ns;
    }
    ctx->last_present_ns = now;
    return elapsed / 1000ULL;
}

static void x11_close(void *vctx) {
    hef_x11_ctx_t *ctx = (hef_x11_ctx_t *)vctx;
    ctx->open = false;
    if (ctx->ximg != NULL) {
        ctx->ximg->data = NULL; /* we own img_buf directly */
        XDestroyImage(ctx->ximg);
        ctx->ximg = NULL;
    }
    free(ctx->img_buf);
    ctx->img_buf = NULL;
    if (ctx->dpy != NULL) {
        if (ctx->gc != NULL) {
            XFreeGC(ctx->dpy, ctx->gc);
            ctx->gc = NULL;
        }
        if (ctx->win != 0UL) {
            XDestroyWindow(ctx->dpy, ctx->win);
            ctx->win = 0UL;
        }
        XCloseDisplay(ctx->dpy);
        ctx->dpy = NULL;
    }
}

static void x11_destroy(void *vctx) {
    x11_close(vctx);
    free(vctx);
}

hef_status_t hef_ui_backend_native_create(hef_ui_backend_t *out, hef_err_t *err) {
    if (out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL backend pointer");
    }
    const char *disp = fci_getenv("DISPLAY");
    if (disp == NULL || disp[0] == '\0') {
        return hef_ui_backend_headless_create(out, 3U, err);
    }

    memset(out, 0, sizeof(*out));
    hef_x11_ctx_t *ctx = (hef_x11_ctx_t *)calloc(1U, sizeof(hef_x11_ctx_t));
    if (ctx == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating X11 UI backend");
    }
    out->ctx     = ctx;
    out->open    = x11_open;
    out->poll    = x11_poll;
    out->present = x11_present;
    out->close   = x11_close;
    out->destroy = x11_destroy;
    return HEF_OK;
}

bool hef_ui_pick_file_dialog(char *out_path, size_t out_cap) {
    if (out_path == NULL || out_cap < 4U) return false;
    const char *disp = fci_getenv("DISPLAY");
    if (disp == NULL || disp[0] == '\0') return false;

    const char *argv[] = {
        "zenity", "--file-selection",
        "--title=Open HEF Executable",
        "--file-filter=HEF Executables | *.hef *.self",
        NULL
    };
    fci_proc_spec_t spec;
    memset(&spec, 0, sizeof(spec));
    spec.argv             = argv;
    spec.argc             = 4U;
    spec.timeout_ms       = 120000ULL;
    spec.max_output_bytes = 4096U;
    spec.inherit_stdio    = false;

    fci_proc_result_t pres;
    memset(&pres, 0, sizeof(pres));
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_proc_run(&spec, &pres, &ferr) == FCI_OK &&
        pres.exit_code == 0 && pres.stdout_buf != NULL && pres.stdout_len > 0U) {
        size_t len = pres.stdout_len;
        while (len > 0U && (pres.stdout_buf[len - 1U] == '\n' || pres.stdout_buf[len - 1U] == '\r')) {
            len--;
        }
        if (len > 0U) {
            size_t cp = len < (out_cap - 1U) ? len : (out_cap - 1U);
            memcpy(out_path, pres.stdout_buf, cp);
            out_path[cp] = '\0';
            fci_proc_result_free(&pres);
            return true;
        }
    }
    fci_proc_result_free(&pres);
    return false;
}

void hef_ui_show_native_alert(const char *title, const char *message) {
    fprintf(stderr, "[HEF] %s: %s\n",
            title ? title : "HEF Runner", message ? message : "Execution failed.");
}

#endif /* __linux__ && HEF_HAS_X11 */
