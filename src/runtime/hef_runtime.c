/* HEF - Host Runtime Execution Pipeline (Cold Translate + FastCi CAS Warm Reuse).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/runtime.h"
#include "hef/vm.h"

#include "fastci/cpu.h"
#include "fastci/hash.h"
#include "fastci/os.h"
#include "json_pal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void hef_run_result_free(hef_run_result_t *res) {
    if (res == NULL) {
        return;
    }
    free(res->stdout_buf);
    free(res->stderr_buf);
    memset(res, 0, sizeof(*res));
}

uint64_t hef_detect_hw_features(hef_isa_t isa, hef_opt_profile_t profile) {
    if (profile == HEF_PROFILE_SCALAR) {
        return 0ULL; /* Scalar profile deliberately disables SIMD feature bits */
    }
    const fci_cpu_caps_t *caps = fci_cpu_caps();
    uint64_t feat = 0ULL;
    if (isa == HEF_ISA_X86_64) {
        if (caps->has_sse2)  feat |= HEF_HW_FEAT_SSE2;
        if (caps->has_sse42) feat |= HEF_HW_FEAT_SSE42;
        if (caps->has_avx2)  feat |= HEF_HW_FEAT_AVX2;
        if (feat == 0ULL)    feat |= HEF_HW_FEAT_SSE2; /* SSE2 is architectural on x86-64 */
    } else if (isa == HEF_ISA_AARCH64) {
        if (caps->has_neon)      feat |= HEF_HW_FEAT_NEON;
        if (caps->has_arm_crc32) feat |= HEF_HW_FEAT_ARM_CRC;
        if (feat == 0ULL)        feat |= HEF_HW_FEAT_NEON; /* AdvSIMD is architectural on AArch64 */
    }
    return feat;
}

hef_status_t hef_runtime_run_file(const char *path,
                                  const hef_run_opts_t *opts,
                                  hef_run_result_t *res,
                                  hef_err_t *err) {
    if (path == NULL || res == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_runtime_run_file");
    }
    memset(res, 0, sizeof(*res));

    hef_run_opts_t eff;
    memset(&eff, 0, sizeof(eff));
    if (opts != NULL) {
        eff = *opts;
    }
    if (eff.cache_dir == NULL || eff.cache_dir[0] == '\0') {
        eff.cache_dir = ".hef-cache";
    }
    if (eff.timeout_ms == 0ULL) {
        eff.timeout_ms = 30000ULL;
    }

    uint64_t t_total_start = fci_now_ns();
    uint64_t t_load_start  = t_total_start;

    hef_isa_t host_isa = hef_host_isa();
    res->host_isa = host_isa;
    if (host_isa == HEF_ISA_UNKNOWN) {
        return hef_err_set(err, HEF_ERR_UNSUP, "unsupported host ISA for native execution");
    }

    /* 1. Load file; auto-unwrap outer .self wrapper if detected */
    uint8_t  *file_bytes = NULL;
    size_t    file_len   = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(path, HEF_MAX_CONTAINER_BYTES * 2U, &file_bytes, &file_len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed reading '%s': %s", path, ferr.msg);
    }

    uint8_t *hef_bytes = file_bytes;
    size_t   hef_len   = file_len;
    if (hef_is_self_buffer(file_bytes, file_len)) {
        free(file_bytes);
        hef_bytes = NULL;
        hef_len   = 0U;
        hef_status_t ust = hef_self_unwrap_to_mem(path, &hef_bytes, &hef_len,
                                                  NULL, 0U, NULL, err);
        if (ust != HEF_OK) {
            return ust;
        }
    }

    fci_blake3_hash(hef_bytes, hef_len, &res->hef_digest);

    /* 2. Decode and strictly verify container + Fast Path Map + Canonical HLA */
    hef_container_t cont;
    hef_status_t st = hef_container_decode(hef_bytes, hef_len, &cont, err);
    free(hef_bytes);
    if (st != HEF_OK) {
        return st;
    }
    res->load_verify_ns = fci_now_ns() - t_load_start;

    /* 3. Choose execution path:
     *    - Linux CLI .hef (no HEF_CAP_UI, !force_vm): W^X static Linux ELF64 backend + FastCi CAS
     *    - GUI .hef (all OSes), Windows/macOS CLI .hef, or force_vm: Canonical HLA VM + FastCi CAS */
    bool has_ui = (cont.fpm.mandatory_caps & HEF_CAP_UI) != 0U;
    bool use_vm = has_ui || eff.force_vm;
#if !defined(__linux__)
    use_vm = true;
#endif
    res->used_vm = use_vm;

    /* Compute deterministic composite cache key (Section 7.1) */
    uint64_t hw_feats = hef_detect_hw_features(host_isa, eff.profile);
    hef_cache_key_inputs_t kin;
    memset(&kin, 0, sizeof(kin));
    kin.executable_hash  = res->hef_digest;
    kin.hla_major        = cont.format_major;
    kin.hla_minor        = cont.format_minor;
    kin.compiler_version = "hef/" HEF_VERSION_STRING;
    kin.backend_version  = use_vm ? "hef-vm-v1" : hef_backend_version_str(host_isa);
    kin.target_isa       = host_isa;
    kin.cpu_features     = hw_feats;
    kin.os_abi           = fci_os_host_name();
    kin.runtime_abi      = HEF_RUNTIME_ABI_STRING;
    kin.profile          = eff.profile;
    hef_cache_compute_key(&kin, &res->cache_key);

    if (use_vm) {
        hef_cache_t vm_cache;
        bool vm_cache_opened = false;

        if (!eff.disable_cache) {
            uint64_t t_lk = fci_now_ns();
            st = hef_cache_open(&vm_cache, eff.cache_dir, err);
            if (st != HEF_OK) {
                hef_container_free(&cont);
                return st;
            }
            vm_cache_opened = true;

            bool hit = false;
            hef_err_t lk_err;
            memset(&lk_err, 0, sizeof(lk_err));
            st = hef_cache_vm_lookup(&vm_cache, &res->cache_key,
                                     &res->native_digest,
                                     &res->native_code_bytes,
                                     &hit, &lk_err);
            res->cache_lookup_ns = fci_now_ns() - t_lk;

            if (st == HEF_ERR_CACHE_TAMPER) {
                if (eff.strict_cache) {
                    hef_container_free(&cont);
                    if (err != NULL) *err = lk_err;
                    return HEF_ERR_CACHE_TAMPER;
                }
                res->cache_healed = true;
                hit = false;
            } else if (st != HEF_OK) {
                hef_container_free(&cont);
                if (err != NULL) *err = lk_err;
                return st;
            }

            if (hit) {
                res->cache_hit        = true;
                res->translated_insts = 0U;
                res->translate_ns     = 0ULL;
            }
        }

        if (!res->cache_hit) {
            uint64_t t_tr = fci_now_ns();
            uint8_t *cbuf = NULL;
            size_t   clen = 0U;
            st = hef_hla_serialize_code(&cont.prog, &cbuf, &clen, err);
            res->translate_ns = fci_now_ns() - t_tr;
            if (st != HEF_OK) {
                hef_container_free(&cont);
                return st;
            }
            res->translated_insts  = cont.fpm.total_insts;
            res->native_code_bytes = (uint32_t)clen;

            if (vm_cache_opened) {
                st = hef_cache_vm_store(&vm_cache, &res->cache_key, &res->hef_digest,
                                        cbuf, clen, cont.fpm.total_insts,
                                        &res->native_digest, err);
                free(cbuf);
                if (st != HEF_OK) {
                    hef_container_free(&cont);
                    return st;
                }
            } else {
                fci_blake3_hash(cbuf, clen, &res->native_digest);
                free(cbuf);
            }
        }

        hef_vm_opts_t vopts;
        memset(&vopts, 0, sizeof(vopts));
        vopts.capture_output  = eff.capture_output;
        vopts.timeout_ms      = has_ui ? (opts != NULL ? opts->timeout_ms : 0ULL) : eff.timeout_ms;
        vopts.headless_frames = eff.headless_frames;
        vopts.ui_backend      = eff.ui_backend;
        hef_ui_fill_host_meta(&vopts.host_meta, cont.app_id, &res->hef_digest, res->cache_hit);

        hef_vm_result_t vres;
        uint64_t t_ex = fci_now_ns();
        st = hef_vm_execute(&cont.prog, &vopts, &vres, err);
        res->exec_ns  = fci_now_ns() - t_ex;
        res->total_ns = fci_now_ns() - t_total_start;
        hef_container_free(&cont);

        if (st != HEF_OK) {
            hef_vm_result_free(&vres);
            return st;
        }

        res->exit_code           = vres.exit_code;
        res->ui_used             = vres.ui_used;
        res->ui_frames_rendered  = vres.frames_rendered;
        res->ui_non_black_pixels = vres.non_black_pixels;
        res->ui_frame_digest     = vres.last_frame_hash;
        res->stdout_buf          = vres.stdout_buf;
        res->stdout_len          = vres.stdout_len;
        vres.stdout_buf          = NULL;
        hef_vm_result_free(&vres);
        return HEF_OK;
    }

    char exec_path[FCI_MAX_PATH];
    exec_path[0] = '\0';
    bool temp_exec = false;

    hef_cache_t cache;
    bool cache_opened = false;

    /* 4. Persistent FastCi CAS lookup (Warm Path) */
    if (!eff.disable_cache) {
        uint64_t t_lk = fci_now_ns();
        st = hef_cache_open(&cache, eff.cache_dir, err);
        if (st != HEF_OK) {
            hef_container_free(&cont);
            return st;
        }
        cache_opened = true;

        bool hit = false;
        hef_err_t lk_err;
        memset(&lk_err, 0, sizeof(lk_err));
        st = hef_cache_lookup(&cache, &res->cache_key,
                              exec_path, sizeof(exec_path),
                              &res->native_digest,
                              &res->native_code_bytes,
                              &res->native_elf_bytes,
                              &hit, &lk_err);
        res->cache_lookup_ns = fci_now_ns() - t_lk;

        if (st == HEF_ERR_CACHE_TAMPER) {
            if (eff.strict_cache) {
                hef_container_free(&cont);
                if (err != NULL) *err = lk_err;
                return HEF_ERR_CACHE_TAMPER;
            }
            /* Auto-heal: retranslate and overwrite tampered cache entry */
            res->cache_healed = true;
            hit = false;
        } else if (st != HEF_OK) {
            hef_container_free(&cont);
            if (err != NULL) *err = lk_err;
            return st;
        }

        if (hit) {
            res->cache_hit        = true;
            res->translated_insts = 0U;
            res->translate_ns     = 0ULL;
            if (eff.emit_native_path != NULL && eff.emit_native_path[0] != '\0') {
                (void)fci_copy_file(exec_path, eff.emit_native_path, NULL);
            }
        }
    }

    /* 5. Cold Path: translate Canonical HLA -> W^X native ELF64 and store in FastCi CAS */
    if (!res->cache_hit) {
        uint64_t t_tr = fci_now_ns();
        hef_native_artifact_t art;
        st = hef_backend_compile(host_isa, &cont.prog, &cont.fpm, eff.profile, &art, err);
        res->translate_ns = fci_now_ns() - t_tr;
        if (st != HEF_OK) {
            hef_container_free(&cont);
            return st;
        }

        res->translated_insts  = art.translated_insts;
        res->native_code_bytes = art.code_bytes;
        res->native_elf_bytes  = (uint32_t)art.elf_len;
        res->native_digest     = art.elf_blake3;

        if (eff.emit_native_path != NULL && eff.emit_native_path[0] != '\0') {
            if (fci_write_file_atomic(eff.emit_native_path, art.elf_bytes, art.elf_len,
                                      0755U, &ferr) != FCI_OK) {
                hef_native_artifact_free(&art);
                hef_container_free(&cont);
                return hef_err_set(err, HEF_ERR_IO, "failed writing --emit-native '%s': %s",
                                   eff.emit_native_path, ferr.msg);
            }
        }

        if (cache_opened) {
            st = hef_cache_store(&cache, &res->cache_key, &res->hef_digest, &art,
                                 exec_path, sizeof(exec_path), err);
            hef_native_artifact_free(&art);
            if (st != HEF_OK) {
                hef_container_free(&cont);
                return st;
            }
        } else {
            const char *tmp_root = hef_temp_dir();
            snprintf(exec_path, sizeof(exec_path), "%s/hef-exec-%llu.elf",
                     tmp_root, (unsigned long long)fci_now_ns());
            if (fci_write_file_atomic(exec_path, art.elf_bytes, art.elf_len, 0700U, &ferr) != FCI_OK) {
                hef_native_artifact_free(&art);
                hef_container_free(&cont);
                return hef_err_set(err, HEF_ERR_IO, "failed staging temp ELF64: %s", ferr.msg);
            }
            hef_native_artifact_free(&art);
            temp_exec = true;
        }
    }

    hef_container_free(&cont);

    /* 6. Execute verified immutable W^X ELF64 binary via FastCi OS subprocess PAL */
    const char *argv[2] = { exec_path, NULL };
    fci_proc_spec_t pspec;
    memset(&pspec, 0, sizeof(pspec));
    pspec.argv             = argv;
    pspec.argc             = 1U;
    pspec.timeout_ms       = eff.timeout_ms;
    pspec.max_output_bytes = 4U * 1024U * 1024U;
    pspec.inherit_stdio    = !eff.capture_output;

    fci_proc_result_t pres;
    memset(&pres, 0, sizeof(pres));
    uint64_t t_ex = fci_now_ns();
    fci_status_t pst = fci_proc_run(&pspec, &pres, &ferr);
    res->exec_ns  = fci_now_ns() - t_ex;
    res->total_ns = fci_now_ns() - t_total_start;

    if (temp_exec) {
        (void)fci_remove_file(exec_path);
    }

    if (pst != FCI_OK) {
        fci_proc_result_free(&pres);
        return hef_err_set(err, HEF_ERR_RUNTIME, "failed executing native artifact '%s': %s",
                           exec_path, ferr.msg);
    }

    if (pres.timed_out) {
        fci_proc_result_free(&pres);
        return hef_err_set(err, HEF_ERR_RUNTIME, "native artifact timed out after %llu ms",
                           (unsigned long long)eff.timeout_ms);
    }

    res->exit_code = (pres.term_signal != 0) ? (128 + pres.term_signal) : pres.exit_code;
    if (eff.capture_output) {
        if (pres.stdout_buf != NULL && pres.stdout_len > 0U) {
            res->stdout_buf = (char *)malloc(pres.stdout_len + 1U);
            if (res->stdout_buf != NULL) {
                memcpy(res->stdout_buf, pres.stdout_buf, pres.stdout_len);
                res->stdout_buf[pres.stdout_len] = '\0';
                res->stdout_len = pres.stdout_len;
            }
        }
        if (pres.stderr_buf != NULL && pres.stderr_len > 0U) {
            res->stderr_buf = (char *)malloc(pres.stderr_len + 1U);
            if (res->stderr_buf != NULL) {
                memcpy(res->stderr_buf, pres.stderr_buf, pres.stderr_len);
                res->stderr_buf[pres.stderr_len] = '\0';
                res->stderr_len = pres.stderr_len;
            }
        }
    }
    fci_proc_result_free(&pres);
    return HEF_OK;
}

hef_status_t hef_run_result_to_json(const hef_run_result_t *res,
                                    char **out_json, size_t *out_len,
                                    hef_err_t *err) {
    if (res == NULL || out_json == NULL || out_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_run_result_to_json");
    }

    char hef_hex[FCI_BLAKE3_HEX_LEN + 1U];
    char key_hex[FCI_BLAKE3_HEX_LEN + 1U];
    char nat_hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&res->hef_digest, hef_hex);
    fci_digest_to_hex(&res->cache_key, key_hex);
    fci_digest_to_hex(&res->native_digest, nat_hex);

    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena");
    }
    JsonValue *root = json_make_object(ja);
    (void)json_obj_setz(root, ja, "schema", json_make_stringz(ja, "hef.run.v1"));
    (void)json_obj_setz(root, ja, "hef_version", json_make_stringz(ja, HEF_VERSION_STRING));
    (void)json_obj_setz(root, ja, "filc_runtime", json_make_bool(ja, HEF_IS_FILC != 0));
    (void)json_obj_setz(root, ja, "host_isa", json_make_stringz(ja, hef_isa_name(res->host_isa)));
    (void)json_obj_setz(root, ja, "execution_mode",
                        json_make_stringz(ja, res->used_vm ? "canonical-vm" : "native-elf64"));
    (void)json_obj_setz(root, ja, "ui_used", json_make_bool(ja, res->ui_used));
    (void)json_obj_setz(root, ja, "ui_frames_rendered",
                        json_make_int(ja, (int64_t)res->ui_frames_rendered));
    (void)json_obj_setz(root, ja, "ui_non_black_pixels",
                        json_make_int(ja, (int64_t)res->ui_non_black_pixels));
    if (res->ui_used) {
        char fhex[FCI_BLAKE3_HEX_LEN + 1U];
        fci_digest_to_hex(&res->ui_frame_digest, fhex);
        (void)json_obj_setz(root, ja, "ui_frame_blake3", json_make_stringz(ja, fhex));
    }
    (void)json_obj_setz(root, ja, "cache_hit", json_make_bool(ja, res->cache_hit));
    (void)json_obj_setz(root, ja, "cache_healed", json_make_bool(ja, res->cache_healed));
    (void)json_obj_setz(root, ja, "exit_code", json_make_int(ja, (int64_t)res->exit_code));
    (void)json_obj_setz(root, ja, "translated_insts", json_make_int(ja, (int64_t)res->translated_insts));
    (void)json_obj_setz(root, ja, "native_code_bytes", json_make_int(ja, (int64_t)res->native_code_bytes));
    (void)json_obj_setz(root, ja, "native_elf_bytes", json_make_int(ja, (int64_t)res->native_elf_bytes));
    (void)json_obj_setz(root, ja, "load_verify_ns", json_make_int(ja, (int64_t)res->load_verify_ns));
    (void)json_obj_setz(root, ja, "cache_lookup_ns", json_make_int(ja, (int64_t)res->cache_lookup_ns));
    (void)json_obj_setz(root, ja, "translate_ns", json_make_int(ja, (int64_t)res->translate_ns));
    (void)json_obj_setz(root, ja, "exec_ns", json_make_int(ja, (int64_t)res->exec_ns));
    (void)json_obj_setz(root, ja, "total_ns", json_make_int(ja, (int64_t)res->total_ns));
    (void)json_obj_setz(root, ja, "hef_blake3", json_make_stringz(ja, hef_hex));
    (void)json_obj_setz(root, ja, "cache_key", json_make_stringz(ja, key_hex));
    (void)json_obj_setz(root, ja, "native_blake3", json_make_stringz(ja, nat_hex));

    char  *txt = NULL;
    size_t len = 0U;
    JsonWriteOpts wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.trailing_nl = true;
    JsonError jerr = json_write_arena(root, ja, &txt, &len, &wopts);
    if (jerr != JSON_OK || txt == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_FORMAT, "sJson failed serializing run telemetry");
    }

    char *owned = (char *)malloc(len + 1U);
    if (owned == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM copying run JSON");
    }
    memcpy(owned, txt, len);
    owned[len] = '\0';
    json_arena_destroy(ja);

    *out_json = owned;
    *out_len  = len;
    return HEF_OK;
}
