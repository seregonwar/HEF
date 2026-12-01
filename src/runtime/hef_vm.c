/* HEF - Canonical HLA Deterministic Virtual Machine (Cross-Platform & GUI Runtime).
 * Executes verified Canonical HLA bytecode on Windows, macOS, and Linux with exact
 * 64-bit wraparound arithmetic, HEF_TRAP_DIV_ZERO=136 parity, IEEE-754 f32x4 SIMD,
 * sandboxed 64 KiB scratchpad, and portable HEF SDK ABI v1.1/v1.2 hostcalls.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/vm.h"

#include "fastci/hash.h"
#include "fastci/os.h"
#include "hef/asm_kernels.h"
#include "json_pal.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEF_VM_MAX_DEPTH        512U
#define HEF_VM_MAX_TOTAL_FRAME  (8U * 1024U * 1024U)
#define HEF_VM_MAX_STDOUT       (4U * 1024U * 1024U)
#define HEF_VM_MAX_KV_ENTRIES   64U

typedef struct {
    const hef_hla_prog_t *prog;
    const hef_vm_opts_t  *opts;
    uint8_t              *scratch;
    uint32_t              depth;
    size_t                frame_bytes_used;
    uint64_t              insts;
    uint64_t              start_ns;
    uint64_t              deadline_ns;
    bool                  halted;
    bool                  trapped;
    int                   exit_code;

    /* Captured stdout when capture_output == true */
    char                 *out_buf;
    size_t                out_len;
    size_t                out_cap;

    /* Sandboxed per-app persistent KV store (SDK ABI v1.2) */
    bool                  kv_loaded;
    uint32_t              kv_count;
    int64_t               kv_keys[HEF_VM_MAX_KV_ENTRIES];
    int64_t               kv_vals[HEF_VM_MAX_KV_ENTRIES];

    /* Optional GUI window state (initialized lazily on HEF_SDK_UI_OPEN) */
    bool                  ui_used;
    bool                  ui_open;
    bool                  owns_backend;
    hef_ui_backend_t      ui_backend;
    hef_ui_fb_t           fb;
    hef_ui_input_t        input;
} hef_vm_t;

void hef_vm_result_free(hef_vm_result_t *res) {
    if (res == NULL) return;
    free(res->stdout_buf);
    memset(res, 0, sizeof(*res));
}

static void vm_emit_bytes(hef_vm_t *vm, const char *data, size_t len) {
    if (data == NULL || len == 0U) return;
    if (vm->opts != NULL && vm->opts->capture_output) {
        if (vm->out_len >= HEF_VM_MAX_STDOUT) return;
        size_t avail = HEF_VM_MAX_STDOUT - vm->out_len;
        if (len > avail) len = avail;
        if (vm->out_len + len + 1U > vm->out_cap) {
            size_t ncap = vm->out_cap == 0U ? 1024U : vm->out_cap * 2U;
            while (ncap < vm->out_len + len + 1U) ncap *= 2U;
            if (ncap > HEF_VM_MAX_STDOUT + 1U) ncap = HEF_VM_MAX_STDOUT + 1U;
            char *nb = (char *)realloc(vm->out_buf, ncap);
            if (nb == NULL) return;
            vm->out_buf = nb;
            vm->out_cap = ncap;
        }
        memcpy(vm->out_buf + vm->out_len, data, len);
        vm->out_len += len;
        vm->out_buf[vm->out_len] = '\0';
    } else {
        (void)fwrite(data, 1U, len, stdout);
        (void)fflush(stdout);
    }
}

static int64_t vm_wall_time_ms(void) {
    return fci_wall_time_ms();
}

static bool vm_kv_build_path(const hef_vm_t *vm, char out_path[FCI_MAX_PATH]) {
    if (vm->opts == NULL || vm->opts->state_dir == NULL || vm->opts->state_dir[0] == '\0') {
        return false;
    }
    const char *app_id = "hef.anonymous";
    if (vm->opts->container != NULL && vm->opts->container->app_id[0] != '\0') {
        app_id = vm->opts->container->app_id;
    } else if (vm->opts->host_meta.app_id[0] != '\0') {
        app_id = vm->opts->host_meta.app_id;
    }
    fci_digest_t dig;
    fci_blake3_hash((const uint8_t *)app_id, strlen(app_id), &dig);
    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&dig, hex);
    char fname[64];
    snprintf(fname, sizeof(fname), "%.32s.json", hex);
    return fci_path_join(out_path, FCI_MAX_PATH, vm->opts->state_dir, fname) == FCI_OK;
}

static void vm_kv_ensure_loaded(hef_vm_t *vm) {
    if (vm->kv_loaded) return;
    vm->kv_loaded = true;
    vm->kv_count  = 0U;

    char path[FCI_MAX_PATH];
    if (!vm_kv_build_path(vm, path)) return;

    uint8_t  *buf = NULL;
    size_t    len = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(path, 256U * 1024U, &buf, &len, &ferr) != FCI_OK) {
        return;
    }

    JsonArena *ja = json_arena_create(NULL, 32U * 1024U);
    if (ja != NULL) {
        JsonError jerr = JSON_OK;
        JsonValue *root = json_parse(ja, (const char *)buf, len, &jerr);
        if (root != NULL && jerr == JSON_OK && json_is_object(root)) {
            JsonValue *entries = NULL;
            if (json_obj_get(root, "entries", &entries) == JSON_OK &&
                json_is_array(entries)) {
                for (uint32_t i = 0U; i < HEF_VM_MAX_KV_ENTRIES; ++i) {
                    JsonValue *item = NULL;
                    if (json_arr_get(entries, i, &item) != JSON_OK) break;
                    if (!json_is_object(item)) continue;
                    JsonValue *jk = NULL;
                    JsonValue *jv = NULL;
                    int64_t kv_k = 0;
                    int64_t kv_v = 0;
                    if (json_obj_get(item, "k", &jk) == JSON_OK &&
                        json_obj_get(item, "v", &jv) == JSON_OK &&
                        json_get_int(jk, &kv_k) == JSON_OK &&
                        json_get_int(jv, &kv_v) == JSON_OK) {
                        vm->kv_keys[vm->kv_count] = kv_k;
                        vm->kv_vals[vm->kv_count] = kv_v;
                        vm->kv_count++;
                    }
                }
            }
        }
        json_arena_destroy(ja);
    }
    free(buf);
}

static bool vm_kv_flush(const hef_vm_t *vm) {
    char path[FCI_MAX_PATH];
    if (!vm_kv_build_path(vm, path)) {
        return true; /* In-memory only when state_dir is unset */
    }
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_mkdir_p(vm->opts->state_dir, &ferr) != FCI_OK) {
        return false;
    }
    JsonArena *ja = json_arena_create(NULL, 32U * 1024U);
    if (ja == NULL) return false;

    JsonValue *root = json_make_object(ja);
    const char *app_id = (vm->opts->container != NULL && vm->opts->container->app_id[0] != '\0')
                             ? vm->opts->container->app_id
                             : vm->opts->host_meta.app_id;
    (void)json_obj_setz(root, ja, "schema", json_make_stringz(ja, "hef.kv.v1"));
    (void)json_obj_setz(root, ja, "app_id", json_make_stringz(ja, app_id));

    JsonValue *arr = json_make_array(ja);
    for (uint32_t i = 0U; i < vm->kv_count; ++i) {
        JsonValue *it = json_make_object(ja);
        (void)json_obj_setz(it, ja, "k", json_make_int(ja, vm->kv_keys[i]));
        (void)json_obj_setz(it, ja, "v", json_make_int(ja, vm->kv_vals[i]));
        (void)json_arr_push(arr, ja, it);
    }
    (void)json_obj_setz(root, ja, "entries", arr);

    char  *jtxt = NULL;
    size_t jlen = 0U;
    JsonWriteOpts wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.trailing_nl = true;
    JsonError jerr = json_write_arena(root, ja, &jtxt, &jlen, &wopts);
    bool ok = false;
    if (jerr == JSON_OK && jtxt != NULL) {
        ok = (fci_write_file_atomic(path, jtxt, jlen, 0600U, &ferr) == FCI_OK);
    }
    json_arena_destroy(ja);
    return ok;
}

static uint32_t vm_rd32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t vm_rd64(const uint8_t *p) {
    return (uint64_t)vm_rd32(p) | ((uint64_t)vm_rd32(p + 4U) << 32);
}

static void vm_wr32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8) & 0xFFU);
    p[2] = (uint8_t)((v >> 16) & 0xFFU);
    p[3] = (uint8_t)((v >> 24) & 0xFFU);
}

static void vm_wr64(uint8_t *p, uint64_t v) {
    vm_wr32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    vm_wr32(p + 4U, (uint32_t)(v >> 32));
}

static hef_status_t vm_handle_hostcall(hef_vm_t *vm, int64_t id, int64_t regs[HEF_NUM_SCALAR_REGS],
                                       hef_err_t *err) {
    switch ((hef_sdk_call_t)id) {
    case HEF_SDK_WRITE:
    case HEF_SDK_PRINT_STR: {
        uint64_t off = (uint64_t)regs[0];
        uint64_t len = (uint64_t)regs[1];
        if (vm->prog->rodata != NULL && off <= (uint64_t)vm->prog->rodata_len &&
            len <= (uint64_t)vm->prog->rodata_len - off) {
            vm_emit_bytes(vm, (const char *)(vm->prog->rodata + off), (size_t)len);
            regs[0] = (int64_t)len;
        } else {
            regs[0] = 0;
        }
        return HEF_OK;
    }

    case HEF_SDK_PRINT_I64: {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "%lld\n", (long long)regs[0]);
        if (n > 0) vm_emit_bytes(vm, buf, (size_t)n);
        regs[0] = 0;
        return HEF_OK;
    }

    case HEF_SDK_PRINT_U64: {
        char buf[32];
        int n = snprintf(buf, sizeof(buf), "%llu\n", (unsigned long long)(uint64_t)regs[0]);
        if (n > 0) vm_emit_bytes(vm, buf, (size_t)n);
        regs[0] = 0;
        return HEF_OK;
    }

    case HEF_SDK_CLOCK_NS:
        regs[0] = (int64_t)fci_now_ns();
        return HEF_OK;

    case HEF_SDK_EXIT:
        vm->exit_code = (int)(regs[0] & 0xFFLL);
        vm->halted    = true;
        return HEF_OK;

    case HEF_SDK_MEM_SIZE:
        regs[0] = (int64_t)HEF_SCRATCH_MEM_BYTES;
        return HEF_OK;

    case HEF_SDK_HOST_INFO: {
        const hef_ui_host_meta_t *m = &vm->opts->host_meta;
        switch ((hef_host_query_t)regs[0]) {
        case HEF_HOST_Q_OS_ID:     regs[0] = m->os_id; break;
        case HEF_HOST_Q_ISA_ID:    regs[0] = m->isa_id; break;
        case HEF_HOST_Q_CACHE_HIT: regs[0] = m->cache_hit; break;
        case HEF_HOST_Q_CPU_CORES: regs[0] = m->cpu_cores; break;
        default:                   regs[0] = 0; break;
        }
        return HEF_OK;
    }

    case HEF_SDK_UI_OPEN: {
        uint64_t off = (uint64_t)regs[0];
        uint64_t len = (uint64_t)regs[1];
        uint32_t w   = (regs[2] > 0 && regs[2] <= (int64_t)HEF_UI_MAX_W)
                           ? (uint32_t)regs[2] : 960U;
        uint32_t h   = (regs[3] > 0 && regs[3] <= (int64_t)HEF_UI_MAX_H)
                           ? (uint32_t)regs[3] : 640U;

        char title[128];
        if (vm->prog->rodata != NULL && off <= (uint64_t)vm->prog->rodata_len &&
            len <= (uint64_t)vm->prog->rodata_len - off && len > 0U) {
            size_t cp = (size_t)len < (sizeof(title) - 1U) ? (size_t)len : (sizeof(title) - 1U);
            memcpy(title, vm->prog->rodata + off, cp);
            title[cp] = '\0';
        } else {
            snprintf(title, sizeof(title), "%s",
                     vm->opts->host_meta.app_id[0] != '\0' ? vm->opts->host_meta.app_id : "HEF App");
        }

        if (vm->ui_open) {
            if (vm->ui_backend.close != NULL) vm->ui_backend.close(vm->ui_backend.ctx);
            hef_ui_fb_free(&vm->fb);
            vm->ui_open = false;
        }

        hef_status_t st = hef_ui_fb_init(&vm->fb, w, h, err);
        if (st != HEF_OK) {
            regs[0] = 0;
            return st;
        }

        if (!vm->ui_used) {
            if (vm->opts != NULL && vm->opts->ui_backend != NULL) {
                vm->ui_backend   = *vm->opts->ui_backend;
                vm->owns_backend = false;
            } else if (vm->opts != NULL && vm->opts->headless_frames > 0U) {
                st = hef_ui_backend_headless_create(&vm->ui_backend, vm->opts->headless_frames, err);
                if (st != HEF_OK) {
                    hef_ui_fb_free(&vm->fb);
                    return st;
                }
                vm->owns_backend = true;
            } else {
                st = hef_ui_backend_native_create(&vm->ui_backend, err);
                if (st != HEF_OK) {
                    hef_ui_fb_free(&vm->fb);
                    return st;
                }
                vm->owns_backend = true;
            }
            vm->ui_used = true;
        }

        if (vm->ui_backend.open == NULL ||
            !vm->ui_backend.open(vm->ui_backend.ctx, title, vm->fb.width, vm->fb.height, err)) {
            hef_ui_fb_free(&vm->fb);
            regs[0] = 0;
            return HEF_ERR_RUNTIME;
        }

        vm->ui_open     = true;
        vm->input.open  = true;
        /* Interactive GUI apps run until closed by the user unless timeout explicitly set */
        if (vm->opts == NULL || vm->opts->timeout_ms == 0ULL) {
            vm->deadline_ns = 0ULL;
        }
        regs[0] = 1;
        return HEF_OK;
    }

    case HEF_SDK_UI_POLL: {
        if (!vm->ui_open) {
            regs[0] = 0;
            return HEF_OK;
        }
        vm->input.mouse_clicked = false;
        vm->input.last_key      = 0U;
        if (vm->ui_backend.poll != NULL) {
            vm->ui_backend.poll(vm->ui_backend.ctx, &vm->input);
        }
        int64_t packed = 0;
        if (vm->input.open)          packed |= HEF_UI_POLL_OPEN;
        if (vm->input.mouse_down)    packed |= HEF_UI_POLL_MOUSE_DOWN;
        if (vm->input.mouse_clicked) packed |= HEF_UI_POLL_CLICKED;
        packed |= ((int64_t)vm->input.last_key << HEF_UI_POLL_KEY_SHIFT);
        regs[0] = packed;
        return HEF_OK;
    }

    case HEF_SDK_UI_MOUSE: {
        uint64_t ux = (uint64_t)(uint32_t)vm->input.mouse_x;
        uint64_t uy = (uint64_t)(uint32_t)vm->input.mouse_y;
        regs[0] = (int64_t)(ux | (uy << 32));
        return HEF_OK;
    }

    case HEF_SDK_UI_CLEAR:
        if (vm->ui_open) hef_ui_fb_clear(&vm->fb, (uint32_t)regs[0]);
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_RECT:
        if (vm->ui_open) {
            hef_ui_fb_rect(&vm->fb, (int32_t)regs[0], (int32_t)regs[1],
                           (int32_t)regs[2], (int32_t)regs[3],
                           (uint32_t)regs[4], regs[5]);
        }
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_LINE:
        if (vm->ui_open) {
            hef_ui_fb_line(&vm->fb, (int32_t)regs[0], (int32_t)regs[1],
                           (int32_t)regs[2], (int32_t)regs[3],
                           (uint32_t)regs[4], (int32_t)regs[5]);
        }
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_CIRCLE:
        if (vm->ui_open) {
            hef_ui_fb_circle(&vm->fb, (int32_t)regs[0], (int32_t)regs[1],
                             (int32_t)regs[2], (uint32_t)regs[3], regs[4] != 0);
        }
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_TEXT:
        if (vm->ui_open) {
            uint64_t off = (uint64_t)regs[2];
            uint64_t len = (uint64_t)regs[3];
            if (vm->prog->rodata != NULL && off <= (uint64_t)vm->prog->rodata_len &&
                len <= (uint64_t)vm->prog->rodata_len - off) {
                hef_ui_fb_text(&vm->fb, (int32_t)regs[0], (int32_t)regs[1],
                               (const char *)(vm->prog->rodata + off), (size_t)len,
                               (uint32_t)regs[4], (int32_t)regs[5]);
            }
        }
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_TEXT_I64:
        if (vm->ui_open) {
            hef_ui_fb_text_i64(&vm->fb, (int32_t)regs[0], (int32_t)regs[1],
                               regs[2], (uint32_t)regs[3], (int32_t)regs[4], (int32_t)regs[5]);
        }
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_TEXT_HOST:
        if (vm->ui_open) {
            const hef_ui_host_meta_t *m = &vm->opts->host_meta;
            const char *txt = "";
            switch ((hef_ui_host_field_t)regs[2]) {
            case HEF_UI_HOST_OS_ARCH:   txt = m->os_arch_label; break;
            case HEF_UI_HOST_CACHE:     txt = m->cache_label; break;
            case HEF_UI_HOST_BLAKE3:    txt = m->blake3_short; break;
            case HEF_UI_HOST_APP_ID:    txt = m->app_id; break;
            case HEF_UI_HOST_RUNTIME:   txt = m->runtime_label; break;
            case HEF_UI_HOST_SIGNATURE: txt = m->sig_label; break;
            case HEF_UI_HOST_RESOURCE0: txt = m->res0_label; break;
            default:                    txt = ""; break;
            }
            hef_ui_fb_text_z(&vm->fb, (int32_t)regs[0], (int32_t)regs[1],
                             txt, (uint32_t)regs[3], (int32_t)regs[4]);
        }
        regs[0] = 0;
        return HEF_OK;

    case HEF_SDK_UI_PRESENT: {
        if (!vm->ui_open) {
            regs[0] = 0;
            return HEF_OK;
        }
        uint32_t fps = (regs[0] > 0 && regs[0] <= 240) ? (uint32_t)regs[0] : 60U;
        vm->fb.frame_count++;
        hef_ui_fb_hash(&vm->fb);
        uint64_t dt_us = 16667ULL;
        if (vm->ui_backend.present != NULL) {
            dt_us = vm->ui_backend.present(vm->ui_backend.ctx, &vm->fb, fps);
        }
        regs[0] = (int64_t)dt_us;
        return HEF_OK;
    }

    case HEF_SDK_UI_CLOSE:
        if (vm->ui_open) {
            if (vm->ui_backend.close != NULL) vm->ui_backend.close(vm->ui_backend.ctx);
            vm->ui_open    = false;
            vm->input.open = false;
        }
        regs[0] = 0;
        return HEF_OK;

    /* ---- SDK ABI v1.2 Hostcalls (Wall-Clock, HRES Resources, Sandboxed KV, Ed25519 Info) ---- */
    case HEF_SDK_TIME_MS:
        regs[0] = vm_wall_time_ms();
        return HEF_OK;

    case HEF_SDK_RES_COUNT:
        if (vm->opts != NULL && vm->opts->container != NULL) {
            regs[0] = (int64_t)vm->opts->container->res_count;
        } else {
            regs[0] = 0;
        }
        return HEF_OK;

    case HEF_SDK_RES_SIZE: {
        if (vm->opts == NULL || vm->opts->container == NULL || regs[0] < 0) {
            regs[0] = -1;
            return HEF_OK;
        }
        size_t rlen = 0U;
        if (!hef_res_get_entry(vm->opts->container, (uint32_t)regs[0], NULL, &rlen, NULL)) {
            regs[0] = -1;
        } else {
            regs[0] = (int64_t)rlen;
        }
        return HEF_OK;
    }

    case HEF_SDK_RES_READ: {
        if (vm->opts == NULL || vm->opts->container == NULL ||
            regs[0] < 0 || regs[1] < 0 || regs[2] < 0 || regs[3] < 0) {
            regs[0] = -1;
            return HEF_OK;
        }
        const uint8_t *rdata = NULL;
        size_t         rlen  = 0U;
        if (!hef_res_get_entry(vm->opts->container, (uint32_t)regs[0],
                               &rdata, &rlen, NULL)) {
            regs[0] = -1;
            return HEF_OK;
        }
        uint64_t roff = (uint64_t)regs[1];
        uint64_t sdst = (uint64_t)regs[2];
        uint64_t req  = (uint64_t)regs[3];
        if (roff >= (uint64_t)rlen || sdst >= (uint64_t)HEF_SCRATCH_MEM_BYTES) {
            regs[0] = 0;
            return HEF_OK;
        }
        uint64_t avail_r = (uint64_t)rlen - roff;
        uint64_t avail_s = (uint64_t)HEF_SCRATCH_MEM_BYTES - sdst;
        uint64_t to_copy = req;
        if (to_copy > avail_r) to_copy = avail_r;
        if (to_copy > avail_s) to_copy = avail_s;
        if (to_copy > 0U && rdata != NULL) {
            memcpy(vm->scratch + (size_t)sdst, rdata + (size_t)roff, (size_t)to_copy);
        }
        regs[0] = (int64_t)to_copy;
        return HEF_OK;
    }

    case HEF_SDK_KV_GET: {
        vm_kv_ensure_loaded(vm);
        int64_t key = regs[0];
        int64_t def = regs[1];
        for (uint32_t i = 0U; i < vm->kv_count; ++i) {
            if (vm->kv_keys[i] == key) {
                regs[0] = vm->kv_vals[i];
                return HEF_OK;
            }
        }
        regs[0] = def;
        return HEF_OK;
    }

    case HEF_SDK_KV_SET: {
        vm_kv_ensure_loaded(vm);
        int64_t key = regs[0];
        int64_t val = regs[1];
        bool updated = false;
        for (uint32_t i = 0U; i < vm->kv_count; ++i) {
            if (vm->kv_keys[i] == key) {
                vm->kv_vals[i] = val;
                updated = true;
                break;
            }
        }
        if (!updated) {
            if (vm->kv_count >= HEF_VM_MAX_KV_ENTRIES) {
                regs[0] = -1;
                return HEF_OK;
            }
            vm->kv_keys[vm->kv_count] = key;
            vm->kv_vals[vm->kv_count] = val;
            vm->kv_count++;
        }
        regs[0] = vm_kv_flush(vm) ? 0 : -1;
        return HEF_OK;
    }

    case HEF_SDK_SIG_INFO: {
        const hef_container_t *c = (vm->opts != NULL) ? vm->opts->container : NULL;
        bool valid = (c != NULL && c->has_signature && c->signature_valid);
        if (regs[0] == 0) {
            regs[0] = valid ? 1 : 0;
        } else if (regs[0] == 1 && valid) {
            uint64_t fp = 0U;
            for (int k = 0; k < 8; ++k) {
                fp |= ((uint64_t)c->sig_pubkey[k] << (k * 8));
            }
            regs[0] = (int64_t)fp;
        } else {
            regs[0] = 0;
        }
        return HEF_OK;
    }

    default:
        return hef_err_set(err, HEF_ERR_RUNTIME, "unknown hostcall %lld in VM", (long long)id);
    }
}

static hef_status_t vm_exec_func(hef_vm_t *vm, uint32_t func_id,
                                 const int64_t args[HEF_MAX_CALL_ARGS],
                                 int64_t *ret_out, hef_err_t *err) {
    if (func_id >= vm->prog->func_count) {
        return hef_err_set(err, HEF_ERR_RUNTIME, "VM call target %u out of range", func_id);
    }
    if (vm->depth >= HEF_VM_MAX_DEPTH) {
        return hef_err_set(err, HEF_ERR_LIMIT, "VM recursion depth exceeded (%u)", HEF_VM_MAX_DEPTH);
    }

    const hef_hla_func_t *fn = &vm->prog->funcs[func_id];
    size_t fsz = (size_t)fn->frame_size;
    if (fsz > HEF_MAX_FRAME_BYTES || vm->frame_bytes_used + fsz > HEF_VM_MAX_TOTAL_FRAME) {
        return hef_err_set(err, HEF_ERR_LIMIT, "VM stack frame memory limit exceeded");
    }

    uint8_t *frame = NULL;
    if (fsz > 0U) {
        frame = (uint8_t *)calloc(1U, fsz);
        if (frame == NULL) {
            return hef_err_set(err, HEF_ERR_NOMEM, "VM OOM allocating frame for '%s'", fn->name);
        }
    }

    vm->depth++;
    vm->frame_bytes_used += fsz;

    int64_t regs[HEF_NUM_SCALAR_REGS];
    float   vregs[HEF_NUM_VEC_REGS][4];
    memset(regs, 0, sizeof(regs));
    memset(vregs, 0, sizeof(vregs));

    uint32_t pcnt = fn->param_count <= HEF_MAX_CALL_ARGS ? fn->param_count : HEF_MAX_CALL_ARGS;
    for (uint32_t i = 0U; i < pcnt; ++i) {
        regs[i] = args[i];
    }

    uint32_t pc = 0U;
    hef_status_t st = HEF_OK;

    while (pc < fn->inst_count && !vm->halted) {
        if ((vm->insts & 0x3FFFFULL) == 0ULL && vm->deadline_ns != 0ULL) {
            if (fci_now_ns() > vm->deadline_ns) {
                st = hef_err_set(err, HEF_ERR_RUNTIME, "HEF VM execution timed out");
                break;
            }
        }
        vm->insts++;

        const hef_hla_inst_t *in = &fn->insts[pc];
        uint32_t next_pc = pc + 1U;

        switch ((hef_hla_op_t)in->opcode) {
        case HLA_OP_NOP:
        case HLA_OP_FENCE:
            break;

        case HLA_OP_MOVI:
            regs[in->dst] = in->imm;
            break;

        case HLA_OP_MOV:
            regs[in->dst] = regs[in->src1];
            break;

        case HLA_OP_ADD:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] + (uint64_t)regs[in->src2]);
            break;

        case HLA_OP_SUB:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] - (uint64_t)regs[in->src2]);
            break;

        case HLA_OP_MUL:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] * (uint64_t)regs[in->src2]);
            break;

        case HLA_OP_SDIV: {
            int64_t a = regs[in->src1];
            int64_t b = regs[in->src2];
            if (b == 0) {
                vm->trapped   = true;
                vm->halted    = true;
                vm->exit_code = HEF_TRAP_DIV_ZERO;
                break;
            }
            if (a == INT64_MIN && b == -1) {
                regs[in->dst] = INT64_MIN;
            } else {
                regs[in->dst] = a / b;
            }
            break;
        }

        case HLA_OP_UDIV: {
            uint64_t a = (uint64_t)regs[in->src1];
            uint64_t b = (uint64_t)regs[in->src2];
            if (b == 0ULL) {
                vm->trapped   = true;
                vm->halted    = true;
                vm->exit_code = HEF_TRAP_DIV_ZERO;
                break;
            }
            regs[in->dst] = (int64_t)(a / b);
            break;
        }

        case HLA_OP_SREM: {
            int64_t a = regs[in->src1];
            int64_t b = regs[in->src2];
            if (b == 0) {
                vm->trapped   = true;
                vm->halted    = true;
                vm->exit_code = HEF_TRAP_DIV_ZERO;
                break;
            }
            if (a == INT64_MIN && b == -1) {
                regs[in->dst] = 0;
            } else {
                regs[in->dst] = a % b;
            }
            break;
        }

        case HLA_OP_UREM: {
            uint64_t a = (uint64_t)regs[in->src1];
            uint64_t b = (uint64_t)regs[in->src2];
            if (b == 0ULL) {
                vm->trapped   = true;
                vm->halted    = true;
                vm->exit_code = HEF_TRAP_DIV_ZERO;
                break;
            }
            regs[in->dst] = (int64_t)(a % b);
            break;
        }

        case HLA_OP_AND:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] & (uint64_t)regs[in->src2]);
            break;

        case HLA_OP_OR:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] | (uint64_t)regs[in->src2]);
            break;

        case HLA_OP_XOR:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] ^ (uint64_t)regs[in->src2]);
            break;

        case HLA_OP_SHL: {
            unsigned sh = (unsigned)((uint64_t)regs[in->src2] & 63ULL);
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] << sh);
            break;
        }

        case HLA_OP_SHR: {
            unsigned sh = (unsigned)((uint64_t)regs[in->src2] & 63ULL);
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] >> sh);
            break;
        }

        case HLA_OP_SAR: {
            unsigned sh = (unsigned)((uint64_t)regs[in->src2] & 63ULL);
            uint64_t ua = (uint64_t)regs[in->src1];
            uint64_t res = (regs[in->src1] < 0 && sh > 0U) ? (~((~ua) >> sh)) : (ua >> sh);
            regs[in->dst] = (int64_t)res;
            break;
        }

        case HLA_OP_NEG:
            regs[in->dst] = (int64_t)(0ULL - (uint64_t)regs[in->src1]);
            break;

        case HLA_OP_NOT:
            regs[in->dst] = (int64_t)(~(uint64_t)regs[in->src1]);
            break;

        case HLA_OP_ADDI:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] + (uint64_t)in->imm);
            break;

        case HLA_OP_MULI:
            regs[in->dst] = (int64_t)((uint64_t)regs[in->src1] * (uint64_t)in->imm);
            break;

        case HLA_OP_CMP_EQ:  regs[in->dst] = (regs[in->src1] == regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_NE:  regs[in->dst] = (regs[in->src1] != regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_LT:  regs[in->dst] = (regs[in->src1] <  regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_LE:  regs[in->dst] = (regs[in->src1] <= regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_GT:  regs[in->dst] = (regs[in->src1] >  regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_GE:  regs[in->dst] = (regs[in->src1] >= regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_ULT: regs[in->dst] = ((uint64_t)regs[in->src1] <  (uint64_t)regs[in->src2]) ? 1 : 0; break;
        case HLA_OP_CMP_ULE: regs[in->dst] = ((uint64_t)regs[in->src1] <= (uint64_t)regs[in->src2]) ? 1 : 0; break;

        case HLA_OP_LOAD64: {
            size_t off = (size_t)(uint64_t)in->imm;
            if (frame != NULL && off + 8U <= fsz) {
                regs[in->dst] = (int64_t)vm_rd64(frame + off);
            } else {
                regs[in->dst] = 0;
            }
            break;
        }

        case HLA_OP_STORE64: {
            size_t off = (size_t)(uint64_t)in->imm;
            if (frame != NULL && off + 8U <= fsz) {
                vm_wr64(frame + off, (uint64_t)regs[in->src1]);
            }
            break;
        }

        case HLA_OP_LOAD32: {
            size_t off = (size_t)(uint64_t)in->imm;
            if (frame != NULL && off + 4U <= fsz) {
                regs[in->dst] = (int64_t)(uint64_t)vm_rd32(frame + off);
            } else {
                regs[in->dst] = 0;
            }
            break;
        }

        case HLA_OP_STORE32: {
            size_t off = (size_t)(uint64_t)in->imm;
            if (frame != NULL && off + 4U <= fsz) {
                vm_wr32(frame + off, (uint32_t)(uint64_t)regs[in->src1]);
            }
            break;
        }

        case HLA_OP_GLOAD64: {
            size_t off = (size_t)((uint64_t)regs[in->src1] & (uint64_t)(HEF_SCRATCH_MEM_BYTES - 8U));
            regs[in->dst] = (int64_t)vm_rd64(vm->scratch + off);
            break;
        }

        case HLA_OP_GSTORE64: {
            size_t off = (size_t)((uint64_t)regs[in->src1] & (uint64_t)(HEF_SCRATCH_MEM_BYTES - 8U));
            vm_wr64(vm->scratch + off, (uint64_t)regs[in->src2]);
            break;
        }

        case HLA_OP_GLOAD32: {
            size_t off = (size_t)((uint64_t)regs[in->src1] & (uint64_t)(HEF_SCRATCH_MEM_BYTES - 4U));
            regs[in->dst] = (int64_t)(uint64_t)vm_rd32(vm->scratch + off);
            break;
        }

        case HLA_OP_GSTORE32: {
            size_t off = (size_t)((uint64_t)regs[in->src1] & (uint64_t)(HEF_SCRATCH_MEM_BYTES - 4U));
            vm_wr32(vm->scratch + off, (uint32_t)(uint64_t)regs[in->src2]);
            break;
        }

        case HLA_OP_LEA_RO:
            regs[in->dst] = in->imm;
            break;

        case HLA_OP_JMP:
            next_pc = (uint32_t)in->imm;
            break;

        case HLA_OP_JZ:
            if (regs[in->src1] == 0) next_pc = (uint32_t)in->imm;
            break;

        case HLA_OP_JNZ:
            if (regs[in->src1] != 0) next_pc = (uint32_t)in->imm;
            break;

        case HLA_OP_CALL: {
            int64_t cargs[HEF_MAX_CALL_ARGS];
            for (uint32_t i = 0U; i < HEF_MAX_CALL_ARGS; ++i) {
                cargs[i] = regs[i];
            }
            int64_t cret = 0;
            st = vm_exec_func(vm, (uint32_t)in->imm, cargs, &cret, err);
            if (st != HEF_OK) {
                vm->halted = true;
            } else {
                regs[0] = cret;
            }
            break;
        }

        case HLA_OP_RET:
            if (ret_out != NULL) *ret_out = regs[in->src1];
            goto done;

        case HLA_OP_HOSTCALL:
            st = vm_handle_hostcall(vm, in->imm, regs, err);
            if (st != HEF_OK) {
                vm->halted = true;
            }
            break;

        case HLA_OP_VEC_SPLAT_F32: {
            uint32_t bits = (uint32_t)(uint64_t)in->imm;
            float f = 0.0f;
            memcpy(&f, &bits, sizeof(f));
            for (int k = 0; k < 4; ++k) vregs[in->dst][k] = f;
            break;
        }

        case HLA_OP_VEC_LOAD_F32: {
            size_t off = (size_t)((uint64_t)regs[in->src1] & (uint64_t)(HEF_SCRATCH_MEM_BYTES - 16U));
            for (int k = 0; k < 4; ++k) {
                uint32_t bits = vm_rd32(vm->scratch + off + (size_t)k * 4U);
                memcpy(&vregs[in->dst][k], &bits, sizeof(float));
            }
            break;
        }

        case HLA_OP_VEC_STORE_F32: {
            size_t off = (size_t)((uint64_t)regs[in->src1] & (uint64_t)(HEF_SCRATCH_MEM_BYTES - 16U));
            for (int k = 0; k < 4; ++k) {
                uint32_t bits = 0U;
                memcpy(&bits, &vregs[in->src2][k], sizeof(bits));
                vm_wr32(vm->scratch + off + (size_t)k * 4U, bits);
            }
            break;
        }

        case HLA_OP_VEC_ADD_F32: {
            float tmp[4];
            hef_vec4_f32_add(tmp, vregs[in->src1], vregs[in->src2]);
            memcpy(vregs[in->dst], tmp, sizeof(tmp));
            break;
        }

        case HLA_OP_VEC_SUB_F32: {
            float tmp[4];
            for (int k = 0; k < 4; ++k) {
                tmp[k] = vregs[in->src1][k] - vregs[in->src2][k];
            }
            memcpy(vregs[in->dst], tmp, sizeof(tmp));
            break;
        }

        case HLA_OP_VEC_MUL_F32: {
            float tmp[4];
            hef_vec4_f32_mul(tmp, vregs[in->src1], vregs[in->src2]);
            memcpy(vregs[in->dst], tmp, sizeof(tmp));
            break;
        }

        case HLA_OP_VEC_EXTRACT_BITS: {
            uint32_t bits = 0U;
            memcpy(&bits, &vregs[in->src1][in->aux & 3U], sizeof(bits));
            regs[in->dst] = (int64_t)(uint64_t)bits;
            break;
        }

        case HLA_OP_VEC_INSERT_BITS: {
            uint32_t bits = (uint32_t)(uint64_t)regs[in->src2];
            memcpy(vregs[in->dst], vregs[in->src1], sizeof(vregs[in->dst]));
            memcpy(&vregs[in->dst][in->aux & 3U], &bits, sizeof(float));
            break;
        }

        default:
            st = hef_err_set(err, HEF_ERR_RUNTIME,
                             "non-canonical opcode 0x%02x in VM at %s[%u]",
                             in->opcode, fn->name, pc);
            vm->halted = true;
            break;
        }

        pc = next_pc;
    }

done:
    free(frame);
    vm->depth--;
    vm->frame_bytes_used -= fsz;
    return st;
}

hef_status_t hef_vm_execute(const hef_hla_prog_t *prog,
                            const hef_vm_opts_t *opts,
                            hef_vm_result_t *res,
                            hef_err_t *err) {
    if (prog == NULL || res == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_vm_execute");
    }
    memset(res, 0, sizeof(*res));

    hef_status_t vst = hef_hla_verify(prog, true, err);
    if (vst != HEF_OK) {
        return vst;
    }

    hef_vm_opts_t def_opts;
    memset(&def_opts, 0, sizeof(def_opts));
    const hef_vm_opts_t *eff = (opts != NULL) ? opts : &def_opts;

    hef_vm_t vm;
    memset(&vm, 0, sizeof(vm));
    vm.prog     = prog;
    vm.opts     = eff;
    vm.start_ns = fci_now_ns();
    if (eff->timeout_ms > 0ULL) {
        vm.deadline_ns = vm.start_ns + (eff->timeout_ms * 1000000ULL);
    }

    vm.scratch = (uint8_t *)calloc(1U, HEF_SCRATCH_MEM_BYTES);
    if (vm.scratch == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "VM OOM allocating scratchpad memory");
    }

    int64_t entry_args[HEF_MAX_CALL_ARGS];
    memset(entry_args, 0, sizeof(entry_args));
    int64_t entry_ret = 0;

    hef_status_t st = vm_exec_func(&vm, prog->entry_func, entry_args, &entry_ret, err);

    if (vm.ui_used) {
        res->ui_used          = true;
        res->frames_rendered  = vm.fb.frame_count;
        res->non_black_pixels = vm.fb.last_non_black;
        res->last_frame_hash  = vm.fb.last_frame_hash;
        if (vm.owns_backend) {
            hef_ui_backend_destroy(&vm.ui_backend);
        } else if (vm.ui_open && vm.ui_backend.close != NULL) {
            vm.ui_backend.close(vm.ui_backend.ctx);
        }
        hef_ui_fb_free(&vm.fb);
    }

    free(vm.scratch);

    res->executed_insts = vm.insts;
    res->trapped        = vm.trapped;
    res->exit_code      = vm.halted ? vm.exit_code : (int)(entry_ret & 0xFFLL);
    res->stdout_buf     = vm.out_buf;
    res->stdout_len     = vm.out_len;
    return st;
}
