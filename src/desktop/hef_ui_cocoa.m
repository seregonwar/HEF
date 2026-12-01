/* HEF - Native macOS (Cocoa / CoreGraphics) Desktop Window & Finder Open Backend.
 * Renders HEF's 32bpp BGRA framebuffer directly via CGImageCreate with zero
 * pixel conversion, and supports Finder double-click via application:openURLs:.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#if defined(__APPLE__)

#import <Cocoa/Cocoa.h>
#include "hef/ui.h"
#include "fastci/os.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static char g_macos_opened_file[FCI_MAX_PATH];
static bool g_macos_has_opened_file = false;
static bool g_macos_app_bootstrapped = false;

@interface HefAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation HefAppDelegate
- (void)application:(NSApplication *)application openURLs:(NSArray<NSURL *> *)urls {
    (void)application;
    for (NSURL *url in urls) {
        if ([url isFileURL]) {
            const char *p = [[url path] UTF8String];
            if (p != NULL && p[0] != '\0') {
                snprintf(g_macos_opened_file, sizeof(g_macos_opened_file), "%s", p);
                g_macos_has_opened_file = true;
                break;
            }
        }
    }
}

- (BOOL)application:(NSApplication *)sender openFile:(NSString *)filename {
    (void)sender;
    const char *p = [filename UTF8String];
    if (p != NULL && p[0] != '\0') {
        snprintf(g_macos_opened_file, sizeof(g_macos_opened_file), "%s", p);
        g_macos_has_opened_file = true;
        return YES;
    }
    return NO;
}
@end

static HefAppDelegate *g_app_delegate = nil;

static void macos_bootstrap_app(void) {
    if (g_macos_app_bootstrapped) return;
    @autoreleasepool {
        NSApplication *app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        g_app_delegate = [[HefAppDelegate alloc] init];
        [app setDelegate:g_app_delegate];
        [app finishLaunching];
    }
    g_macos_app_bootstrapped = true;
}

/* Exposed for hef_launcher.c to retrieve a .hef file double-clicked in Finder */
bool hef_macos_consume_opened_file(char *out_path, size_t out_cap);

bool hef_macos_consume_opened_file(char *out_path, size_t out_cap) {
    macos_bootstrap_app();
    @autoreleasepool {
        /* Pump Apple Events briefly (up to 150ms) so Finder openURLs arrives */
        for (int i = 0; i < 15 && !g_macos_has_opened_file; ++i) {
            NSEvent *ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                             untilDate:[NSDate dateWithTimeIntervalSinceNow:0.01]
                                                inMode:NSDefaultRunLoopMode
                                               dequeue:YES];
            if (ev != nil) {
                [NSApp sendEvent:ev];
            }
        }
    }
    if (g_macos_has_opened_file && out_path != NULL && out_cap > 0U) {
        snprintf(out_path, out_cap, "%s", g_macos_opened_file);
        g_macos_has_opened_file = false;
        return true;
    }
    return false;
}

typedef struct {
    void        *window;    /* retained NSWindow* via CFBridgingRetain */
    void        *view;      /* retained HefCanvasView* via CFBridgingRetain */
    void        *wdelegate; /* retained HefWindowDelegate* via CFBridgingRetain */
    uint32_t    *pixel_copy;
    uint32_t     width;
    uint32_t     height;
    bool         open;
    bool         mouse_down;
    bool         mouse_clicked;
    int32_t      mouse_x;
    int32_t      mouse_y;
    uint8_t      last_key;
    uint64_t     last_present_ns;
} hef_cocoa_ctx_t;

@interface HefCanvasView : NSView
@property (nonatomic, assign) hef_cocoa_ctx_t *hefCtx;
@end

@implementation HefCanvasView
- (BOOL)isFlipped { return YES; }
- (BOOL)acceptsFirstResponder { return YES; }

- (void)drawRect:(NSRect)dirtyRect {
    (void)dirtyRect;
    hef_cocoa_ctx_t *ctx = self.hefCtx;
    if (ctx == NULL || ctx->pixel_copy == NULL || ctx->width == 0U || ctx->height == 0U) return;

    CGColorSpaceRef cs = CGColorSpaceCreateDeviceRGB();
    size_t bytes = (size_t)ctx->width * (size_t)ctx->height * 4U;
    CGDataProviderRef prov = CGDataProviderCreateWithData(NULL, ctx->pixel_copy, bytes, NULL);
    CGBitmapInfo info = (CGBitmapInfo)((uint32_t)kCGBitmapByteOrder32Little |
                                       (uint32_t)kCGImageAlphaNoneSkipFirst);
    CGImageRef img = CGImageCreate(ctx->width, ctx->height, 8U, 32U,
                                   (size_t)ctx->width * 4U, cs, info, prov,
                                   NULL, false, kCGRenderingIntentDefault);
    if (img != NULL) {
        CGContextRef cg = [[NSGraphicsContext currentContext] CGContext];
        CGContextSaveGState(cg);
        CGContextTranslateCTM(cg, 0.0, (CGFloat)self.bounds.size.height);
        CGContextScaleCTM(cg, 1.0, -1.0);
        CGContextDrawImage(cg, CGRectMake(0.0, 0.0, self.bounds.size.width, self.bounds.size.height), img);
        CGContextRestoreGState(cg);
        CGImageRelease(img);
    }
    CGDataProviderRelease(prov);
    CGColorSpaceRelease(cs);
}

- (void)updateMouseFromEvent:(NSEvent *)ev {
    hef_cocoa_ctx_t *ctx = self.hefCtx;
    if (ctx == NULL) return;
    NSPoint pt = [self convertPoint:[ev locationInWindow] fromView:nil];
    ctx->mouse_x = (int32_t)pt.x;
    ctx->mouse_y = (int32_t)pt.y;
}

- (void)mouseMoved:(NSEvent *)ev   { [self updateMouseFromEvent:ev]; }
- (void)mouseDragged:(NSEvent *)ev { [self updateMouseFromEvent:ev]; }

- (void)mouseDown:(NSEvent *)ev {
    [self updateMouseFromEvent:ev];
    if (self.hefCtx != NULL) {
        self.hefCtx->mouse_down    = true;
        self.hefCtx->mouse_clicked = true;
    }
}

- (void)mouseUp:(NSEvent *)ev {
    [self updateMouseFromEvent:ev];
    if (self.hefCtx != NULL) {
        self.hefCtx->mouse_down = false;
    }
}

- (void)keyDown:(NSEvent *)ev {
    hef_cocoa_ctx_t *ctx = self.hefCtx;
    if (ctx == NULL) return;
    NSString *chars = [ev characters];
    if ([chars length] > 0U) {
        unichar ch = [chars characterAtIndex:0U];
        if (ch == 27U) { /* ESC */
            ctx->open = false;
            return;
        }
        if (ch >= 32U && ch <= 126U) {
            ctx->last_key = (uint8_t)ch;
        } else if (ch == 13U || ch == 10U) {
            ctx->last_key = (uint8_t)'\r';
        }
    }
}
@end

@interface HefWindowDelegate : NSObject <NSWindowDelegate>
@property (nonatomic, assign) hef_cocoa_ctx_t *hefCtx;
@end

@implementation HefWindowDelegate
- (BOOL)windowShouldClose:(NSWindow *)sender {
    (void)sender;
    if (self.hefCtx != NULL) {
        self.hefCtx->open = false;
    }
    return YES;
}
@end

static bool cocoa_open(void *vctx, const char *title, uint32_t w, uint32_t h, hef_err_t *err) {
    hef_cocoa_ctx_t *ctx = (hef_cocoa_ctx_t *)vctx;
    macos_bootstrap_app();

    ctx->pixel_copy = (uint32_t *)calloc((size_t)w * (size_t)h, sizeof(uint32_t));
    if (ctx->pixel_copy == NULL) {
        (void)hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating Cocoa backing buffer");
        return false;
    }
    ctx->width  = w;
    ctx->height = h;
    ctx->open   = true;
    ctx->last_present_ns = fci_now_ns();

    @autoreleasepool {
        NSRect rect = NSMakeRect(0.0, 0.0, (CGFloat)w, (CGFloat)h);
        NSWindowStyleMask mask = NSWindowStyleMaskTitled |
                                 NSWindowStyleMaskClosable |
                                 NSWindowStyleMaskMiniaturizable;
        NSWindow *win = [[NSWindow alloc] initWithContentRect:rect
                                                    styleMask:mask
                                                      backing:NSBackingStoreBuffered
                                                        defer:NO];
        NSString *nsTitle = [NSString stringWithUTF8String:(title ? title : "HEF Application")];
        [win setTitle:nsTitle];
        [win setAcceptsMouseMovedEvents:YES];
        [win setAppearance:[NSAppearance appearanceNamed:NSAppearanceNameDarkAqua]];
        [win center];

        HefCanvasView *view = [[HefCanvasView alloc] initWithFrame:rect];
        view.hefCtx = ctx;
        [win setContentView:view];
        [win makeFirstResponder:view];

        HefWindowDelegate *wdel = [[HefWindowDelegate alloc] init];
        wdel.hefCtx = ctx;
        [win setDelegate:wdel];

        [win makeKeyAndOrderFront:nil];
        [NSApp activateIgnoringOtherApps:YES];

        ctx->window    = (void *)CFBridgingRetain(win);
        ctx->view      = (void *)CFBridgingRetain(view);
        ctx->wdelegate = (void *)CFBridgingRetain(wdel);
    }
    return true;
}

static void cocoa_poll(void *vctx, hef_ui_input_t *in) {
    hef_cocoa_ctx_t *ctx = (hef_cocoa_ctx_t *)vctx;
    @autoreleasepool {
        for (;;) {
            NSEvent *ev = [NSApp nextEventMatchingMask:NSEventMaskAny
                                             untilDate:[NSDate distantPast]
                                                inMode:NSDefaultRunLoopMode
                                               dequeue:YES];
            if (ev == nil) break;
            [NSApp sendEvent:ev];
        }
        [NSApp updateWindows];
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

static uint64_t cocoa_present(void *vctx, const hef_ui_fb_t *fb, uint32_t target_fps) {
    hef_cocoa_ctx_t *ctx = (hef_cocoa_ctx_t *)vctx;
    if (ctx->open && ctx->pixel_copy != NULL && ctx->view != NULL && fb != NULL &&
        fb->pixels != NULL && fb->width == ctx->width && fb->height == ctx->height) {
        memcpy(ctx->pixel_copy, fb->pixels, (size_t)fb->width * (size_t)fb->height * 4U);
        @autoreleasepool {
            NSView *v = (__bridge NSView *)ctx->view;
            [v setNeedsDisplay:YES];
            [v displayIfNeeded];
        }
    }

    uint64_t now = fci_now_ns();
    uint64_t target_ns = (target_fps > 0U) ? (1000000000ULL / (uint64_t)target_fps) : 16666667ULL;
    uint64_t elapsed   = now - ctx->last_present_ns;
    if (elapsed < target_ns) {
        uint64_t rem_us = (target_ns - elapsed) / 1000ULL;
        if (rem_us > 500ULL) {
            usleep((useconds_t)rem_us);
        }
        now = fci_now_ns();
        elapsed = now - ctx->last_present_ns;
    }
    ctx->last_present_ns = now;
    return elapsed / 1000ULL;
}

static void cocoa_close(void *vctx) {
    hef_cocoa_ctx_t *ctx = (hef_cocoa_ctx_t *)vctx;
    ctx->open = false;
    @autoreleasepool {
        if (ctx->window != NULL) {
            NSWindow *win = (NSWindow *)CFBridgingRelease(ctx->window);
            ctx->window = NULL;
            [win setDelegate:nil];
            [win orderOut:nil];
            [win close];
        }
        if (ctx->view != NULL) {
            (void)CFBridgingRelease(ctx->view);
            ctx->view = NULL;
        }
        if (ctx->wdelegate != NULL) {
            (void)CFBridgingRelease(ctx->wdelegate);
            ctx->wdelegate = NULL;
        }
    }
}

static void cocoa_destroy(void *vctx) {
    hef_cocoa_ctx_t *ctx = (hef_cocoa_ctx_t *)vctx;
    cocoa_close(vctx);
    free(ctx->pixel_copy);
    free(ctx);
}

hef_status_t hef_ui_backend_native_create(hef_ui_backend_t *out, hef_err_t *err) {
    if (out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL backend pointer");
    }
    memset(out, 0, sizeof(*out));
    hef_cocoa_ctx_t *ctx = (hef_cocoa_ctx_t *)calloc(1U, sizeof(hef_cocoa_ctx_t));
    if (ctx == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating Cocoa UI backend");
    }
    out->ctx     = ctx;
    out->open    = cocoa_open;
    out->poll    = cocoa_poll;
    out->present = cocoa_present;
    out->close   = cocoa_close;
    out->destroy = cocoa_destroy;
    return HEF_OK;
}

bool hef_ui_pick_file_dialog(char *out_path, size_t out_cap) {
    if (out_path == NULL || out_cap < 4U) return false;
    macos_bootstrap_app();
    bool ok = false;
    @autoreleasepool {
        [NSApp activateIgnoringOtherApps:YES];
        NSOpenPanel *panel = [NSOpenPanel openPanel];
        [panel setTitle:@"Open HEF Executable"];
        [panel setCanChooseFiles:YES];
        [panel setCanChooseDirectories:NO];
        [panel setAllowsMultipleSelection:NO];
        if ([panel runModal] == NSModalResponseOK) {
            NSURL *url = [[panel URLs] firstObject];
            const char *p = [[url path] UTF8String];
            if (p != NULL && p[0] != '\0') {
                snprintf(out_path, out_cap, "%s", p);
                ok = true;
            }
        }
    }
    return ok;
}

void hef_ui_show_native_alert(const char *title, const char *message) {
    macos_bootstrap_app();
    @autoreleasepool {
        [NSApp activateIgnoringOtherApps:YES];
        NSAlert *alert = [[NSAlert alloc] init];
        [alert setAlertStyle:NSAlertStyleCritical];
        [alert setMessageText:[NSString stringWithUTF8String:(title ? title : "HEF Runner")]];
        [alert setInformativeText:[NSString stringWithUTF8String:(message ? message : "Execution error.")]];
        [alert runModal];
    }
}

#endif /* __APPLE__ */
