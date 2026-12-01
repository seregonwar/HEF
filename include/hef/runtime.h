/* HEF - Host Runtime, FastCi CAS Persistent Cache, and Execution Telemetry.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_RUNTIME_H
#define HEF_RUNTIME_H

#include "fastci/cas.h"
#include "hef/backend.h"
#include "hef/format.h"
#include "hef/types.h"
#include "hef/ui.h"

typedef struct {
    fci_cas_t cas;
    char      root_dir[FCI_MAX_PATH];
} hef_cache_t;

typedef struct {
    fci_digest_t      executable_hash;
    uint16_t          hla_major;
    uint16_t          hla_minor;
    const char       *compiler_version;
    const char       *backend_version;
    hef_isa_t         target_isa;
    uint64_t          cpu_features;
    const char       *os_abi;
    const char       *runtime_abi;
    hef_opt_profile_t profile;
} hef_cache_key_inputs_t;

typedef struct {
    const char       *cache_dir;         /* NULL -> ".hef-cache" */
    hef_opt_profile_t profile;           /* SIMD (default) or scalar */
    bool              disable_cache;     /* Force translation without reading/writing cache */
    bool              strict_cache;      /* Fail with HEF_ERR_CACHE_TAMPER instead of healing */
    bool              capture_output;    /* Capture child stdout/stderr in result */
    bool              force_vm;          /* Force Canonical HLA VM execution even on native hosts */
    bool              require_sig;       /* Reject unsigned .hef containers (HEF_ERR_SIG) */
    bool              has_expected_pubkey;
    uint8_t           expected_pubkey[HEF_ED25519_PUB_BYTES];
    uint32_t          headless_frames;   /* If >0, run GUI via deterministic headless backend */
    hef_ui_backend_t *ui_backend;        /* Optional custom UI backend override */
    const char       *emit_native_path;  /* Optional: also write materialized native binary to path */
    uint64_t          timeout_ms;        /* 0 = default 30s (unlimited for interactive UI) */
} hef_run_opts_t;

typedef struct {
    bool             cache_hit;
    bool             cache_healed;
    bool             used_vm;
    bool             ui_used;
    bool             signed_valid;
    hef_exe_format_t exe_format;
    int              exit_code;
    uint32_t         translated_insts;   /* 0 on warm cache hit! */
    uint32_t         native_code_bytes;
    uint32_t         native_elf_bytes;
    uint32_t         resource_count;
    uint64_t         ui_frames_rendered;
    uint64_t         ui_non_black_pixels;
    uint64_t         load_verify_ns;
    uint64_t         cache_lookup_ns;
    uint64_t         translate_ns;       /* 0 on warm cache hit! */
    uint64_t         exec_ns;
    uint64_t         total_ns;
    hef_isa_t        host_isa;
    fci_digest_t     hef_digest;
    fci_digest_t     cache_key;
    fci_digest_t     native_digest;
    fci_digest_t     ui_frame_digest;
    char             signer[64];
    char             sig_fingerprint[17];
    uint8_t          signer_pubkey[HEF_ED25519_PUB_BYTES];
    char            *stdout_buf;
    size_t           stdout_len;
    char            *stderr_buf;
    size_t           stderr_len;
} hef_run_result_t;

void hef_run_result_free(hef_run_result_t *res);

/* Deterministic composite BLAKE3-256 cache key (Section 7.1 of HEF specification) */
void hef_cache_compute_key(const hef_cache_key_inputs_t *in, fci_digest_t *out_key);

/* Persistent FastCi-backed Native Code Cache operations */
hef_status_t hef_cache_open(hef_cache_t *cache, const char *root_dir, hef_err_t *err);
hef_status_t hef_cache_lookup(const hef_cache_t *cache,
                              const fci_digest_t *cache_key,
                              char *out_exec_path, size_t out_exec_cap,
                              fci_digest_t *out_native_digest,
                              uint32_t *out_code_bytes,
                              uint32_t *out_elf_bytes,
                              bool *out_hit,
                              hef_err_t *err);
hef_status_t hef_cache_store(const hef_cache_t *cache,
                             const fci_digest_t *cache_key,
                             const fci_digest_t *hef_digest,
                             const hef_native_artifact_t *art,
                             char *out_exec_path, size_t out_exec_cap,
                             hef_err_t *err);
hef_status_t hef_cache_vm_lookup(const hef_cache_t *cache,
                                 const fci_digest_t *cache_key,
                                 fci_digest_t *out_code_digest,
                                 uint32_t *out_code_bytes,
                                 bool *out_hit,
                                 hef_err_t *err);
hef_status_t hef_cache_vm_store(const hef_cache_t *cache,
                                const fci_digest_t *cache_key,
                                const fci_digest_t *hef_digest,
                                const uint8_t *code_bytes, size_t code_len,
                                uint32_t inst_count,
                                fci_digest_t *out_code_digest,
                                hef_err_t *err);
hef_status_t hef_cache_stats(const hef_cache_t *cache, fci_cas_stats_t *out, hef_err_t *err);
hef_status_t hef_cache_gc(const hef_cache_t *cache, uint64_t max_bytes,
                          fci_cas_stats_t *out, hef_err_t *err);
hef_status_t hef_cache_clear(const hef_cache_t *cache, hef_err_t *err);

/* Detect active host hardware features for cache key & instruction selection */
uint64_t hef_detect_hw_features(hef_isa_t isa, hef_opt_profile_t profile);

/* Execute a .hef or .self file via the HEF Host Runtime (cold translate + cache, warm reuse) */
hef_status_t hef_runtime_run_file(const char *path,
                                  const hef_run_opts_t *opts,
                                  hef_run_result_t *res,
                                  hef_err_t *err);

/* Format run telemetry as deterministic sJson document */
hef_status_t hef_run_result_to_json(const hef_run_result_t *res,
                                    char **out_json, size_t *out_len,
                                    hef_err_t *err);

#endif /* HEF_RUNTIME_H */
