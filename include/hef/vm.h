/* HEF - Canonical HLA Deterministic Virtual Machine (Cross-Platform & GUI Runtime).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_VM_H
#define HEF_VM_H

#include "hef/format.h"
#include "hef/hla.h"
#include "hef/types.h"
#include "hef/ui.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    bool                   capture_output;
    uint64_t               timeout_ms;        /* 0 = unlimited for interactive UI, 30000 for CLI */
    uint32_t               headless_frames;   /* >0 forces headless UI backend for N frames */
    hef_ui_backend_t      *ui_backend;        /* Optional caller-supplied UI backend */
    hef_ui_host_meta_t     host_meta;
    const hef_container_t *container;         /* Optional container for HRES resources & Ed25519 info */
    const char            *state_dir;         /* Optional sandboxed KV directory (<cache_dir>/state) */
} hef_vm_opts_t;

typedef struct {
    int          exit_code;
    bool         trapped;
    bool         ui_used;
    uint64_t     executed_insts;
    uint64_t     frames_rendered;
    uint64_t     non_black_pixels;
    fci_digest_t last_frame_hash;
    char        *stdout_buf;
    size_t       stdout_len;
} hef_vm_result_t;

void hef_vm_result_free(hef_vm_result_t *res);

/* Execute a strictly verified Canonical HLA program deterministically.
 * Preserves exact 64-bit wraparound arithmetic, HEF_TRAP_DIV_ZERO=136 semantics,
 * IEEE-754 f32x4 SIMD parity, and sandboxed 64 KiB scratchpad memory. */
hef_status_t hef_vm_execute(const hef_hla_prog_t *prog,
                            const hef_vm_opts_t *opts,
                            hef_vm_result_t *res,
                            hef_err_t *err);

#endif /* HEF_VM_H */
