/* HEF - Heterogeneous Executable Format CLI.
 * Commands: version, compile, run, inspect, verify, keygen, sign, wrap, unwrap, cache, bench, doctor.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/asm_kernels.h"
#include "hef/backend.h"
#include "hef/compiler.h"
#include "hef/crypto.h"
#include "hef/format.h"
#include "hef/hla.h"
#include "hef/runtime.h"
#include "hef/types.h"

#include "fastci/cpu.h"
#include "fastci/hash.h"
#include "fastci/os.h"
#include "json_pal.h"
#include "slz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(void) {
    printf(
        "hef %s - Heterogeneous Executable Format toolchain & runtime\n"
        "\n"
        "Usage:\n"
        "  hef version\n"
        "  hef compile <input.c|input.hla> -o <out.hef> [--app-id ID]\n"
        "              [--resource [NAME=]PATH]... [--resources PATH]\n"
        "              [--sign-key KEY.key] [--signer NAME] [--policy P] [--no-opt]\n"
        "  hef run <file.hef|file.self> [--cache-dir DIR] [--profile simd|scalar] [--vm]\n"
        "          [--require-sig] [--pubkey KEY.pub] [--headless-frames N]\n"
        "          [--no-cache] [--strict-cache] [--emit-native PATH] [--json] [--report PATH]\n"
        "  hef inspect <file.hef|file.self> [--json]\n"
        "  hef verify <file.hef|file.self> [--require-sig] [--pubkey KEY.pub]\n"
        "  hef keygen -o <prefix> | -o <secret.key> --pub <public.pub>\n"
        "  hef sign <in.hef> -k <secret.key> [-o <out.hef>] [--signer NAME]\n"
        "  hef wrap <in.hef> -o <out.self> [--policy P]\n"
        "  hef unwrap <in.self> -o <out.hef>\n"
        "  hef cache <stats|gc|clear> [--cache-dir DIR] [--max-bytes N]\n"
        "  hef bench <file.hef> [--iters N] [--cache-dir DIR] [--profile simd|scalar] [--json]\n"
        "  hef doctor [--json]\n",
        HEF_VERSION_STRING);
}

static int cmd_version(void) {
    printf("hef %s (%s, %s, asm=%s, slibz=%s, sJson=%s)\n",
           HEF_VERSION_STRING,
           hef_isa_name(hef_host_isa()),
           HEF_IS_FILC ? "fil-c" : "native-c",
           hef_asm_is_active() ? "sarcasm" : "c11-ref",
           slz_version_string(),
           SJSON_VERSION);
    return 0;
}

static const char *path_basename_local(const char *p) {
    const char *s1 = strrchr(p, '/');
    const char *s2 = strrchr(p, '\\');
    const char *s  = (s1 != NULL && s2 != NULL) ? (s1 > s2 ? s1 : s2) : (s1 != NULL ? s1 : s2);
    return (s != NULL && s[1] != '\0') ? (s + 1) : p;
}

static int cmd_compile(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "hef compile: missing input file (.c or .hla)\n");
        return 2;
    }
    const char *in_path        = NULL;
    const char *out_path       = NULL;
    const char *resources_path = NULL;
    const char *sec_policy     = NULL;
    const char *sign_key_path  = NULL;
    const char *signer_name    = NULL;
    const char *res_specs[HEF_MAX_RESOURCES];
    uint32_t    res_spec_count = 0U;

    hef_compile_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.enable_opt = true;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--app-id") == 0 && i + 1 < argc) {
            opts.app_id = argv[++i];
        } else if (strcmp(argv[i], "--resources") == 0 && i + 1 < argc) {
            resources_path = argv[++i];
        } else if (strcmp(argv[i], "--resource") == 0 && i + 1 < argc) {
            if (res_spec_count >= HEF_MAX_RESOURCES) {
                fprintf(stderr, "hef compile: too many --resource entries (max %u)\n",
                        HEF_MAX_RESOURCES);
                return 2;
            }
            res_specs[res_spec_count++] = argv[++i];
        } else if (strcmp(argv[i], "--sign-key") == 0 && i + 1 < argc) {
            sign_key_path = argv[++i];
        } else if (strcmp(argv[i], "--signer") == 0 && i + 1 < argc) {
            signer_name = argv[++i];
        } else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) {
            sec_policy = argv[++i];
        } else if (strcmp(argv[i], "--no-opt") == 0) {
            opts.enable_opt = false;
        } else if (argv[i][0] != '-' && in_path == NULL) {
            in_path = argv[i];
        } else {
            fprintf(stderr, "hef compile: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }

    if (in_path == NULL || out_path == NULL) {
        fprintf(stderr, "hef compile: requires <input> and -o <output.hef>\n");
        return 2;
    }

    fci_digest_t dig;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = HEF_OK;

    if (res_spec_count > 0U) {
        /* Compile source to Canonical HLA, pack indexed HRES bundle, write container */
        uint8_t  *src_buf = NULL;
        size_t    src_len = 0U;
        fci_err_t ferr;
        memset(&ferr, 0, sizeof(ferr));
        if (fci_read_file(in_path, HEF_MAX_CONTAINER_BYTES, &src_buf, &src_len, &ferr) != FCI_OK) {
            fprintf(stderr, "hef compile error [io]: failed reading '%s': %s\n", in_path, ferr.msg);
            return 1;
        }

        hef_hla_prog_t prog;
        size_t plen = strlen(in_path);
        bool is_hla = (plen >= 4U && strcmp(in_path + plen - 4U, ".hla") == 0);
        if (is_hla) {
            st = hef_hla_assemble((const char *)src_buf, src_len, opts.app_id, &prog, &err);
            if (st == HEF_OK) {
                st = hef_hla_lower_to_canonical(&prog, &err);
                if (st == HEF_OK && opts.enable_opt) {
                    st = hef_hla_optimize(&prog, NULL, &err);
                }
                if (st == HEF_OK) {
                    st = hef_hla_verify(&prog, true, &err);
                }
            }
        } else {
            st = hef_compile_c_source((const char *)src_buf, src_len, &opts, &prog, NULL, &err);
        }
        free(src_buf);
        if (st != HEF_OK) {
            fprintf(stderr, "hef compile error [%s]: %s\n", hef_status_str(st), err.msg);
            return 1;
        }

        hef_resource_input_t inputs[HEF_MAX_RESOURCES];
        uint8_t *loaded_bufs[HEF_MAX_RESOURCES];
        char     loaded_names[HEF_MAX_RESOURCES][HEF_MAX_RES_NAME];
        memset(inputs, 0, sizeof(inputs));
        memset(loaded_bufs, 0, sizeof(loaded_bufs));

        for (uint32_t k = 0U; k < res_spec_count; ++k) {
            const char *eq = strchr(res_specs[k], '=');
            const char *rpath = res_specs[k];
            if (eq != NULL && eq != res_specs[k] && eq[1] != '\0') {
                size_t nlen = (size_t)(eq - res_specs[k]);
                if (nlen >= HEF_MAX_RES_NAME) nlen = HEF_MAX_RES_NAME - 1U;
                memcpy(loaded_names[k], res_specs[k], nlen);
                loaded_names[k][nlen] = '\0';
                rpath = eq + 1;
            } else {
                snprintf(loaded_names[k], sizeof(loaded_names[k]), "%s", path_basename_local(rpath));
            }
            size_t rsz = 0U;
            if (fci_read_file(rpath, HEF_MAX_CONTAINER_BYTES, &loaded_bufs[k], &rsz, &ferr) != FCI_OK) {
                fprintf(stderr, "hef compile error [io]: failed reading resource '%s': %s\n",
                        rpath, ferr.msg);
                for (uint32_t j = 0U; j < k; ++j) free(loaded_bufs[j]);
                hef_hla_prog_free(&prog);
                return 1;
            }
            inputs[k].name = loaded_names[k];
            inputs[k].data = loaded_bufs[k];
            inputs[k].size = rsz;
        }

        uint8_t *hres_buf = NULL;
        size_t   hres_len = 0U;
        st = hef_res_pack_bundle(inputs, res_spec_count, &hres_buf, &hres_len, &err);
        for (uint32_t k = 0U; k < res_spec_count; ++k) free(loaded_bufs[k]);
        if (st == HEF_OK) {
            st = hef_container_write_file_ex(out_path, &prog, hres_buf, hres_len,
                                             sec_policy, &dig, &err);
        }
        free(hres_buf);
        hef_hla_prog_free(&prog);
    } else {
        st = hef_compile_file_to_hef(in_path, out_path, &opts,
                                     resources_path, sec_policy,
                                     &dig, &err);
    }

    if (st != HEF_OK) {
        fprintf(stderr, "hef compile error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    bool signed_ok = false;
    if (sign_key_path != NULL) {
        uint8_t sec_key[HEF_ED25519_SEC_BYTES];
        st = hef_key_load_hex(sign_key_path, sec_key, sizeof(sec_key), &err);
        if (st != HEF_OK) {
            fprintf(stderr, "hef compile sign key error [%s]: %s\n", hef_status_str(st), err.msg);
            return 1;
        }
        st = hef_container_sign_file(out_path, out_path, sec_key, signer_name, &err);
        hef_secure_zero(sec_key, sizeof(sec_key));
        if (st != HEF_OK) {
            fprintf(stderr, "hef compile sign error [%s]: %s\n", hef_status_str(st), err.msg);
            return 1;
        }
        /* Recompute final BLAKE3 of the signed container */
        uint8_t  *fbuf = NULL;
        size_t    flen = 0U;
        fci_err_t ferr;
        memset(&ferr, 0, sizeof(ferr));
        if (fci_read_file(out_path, HEF_MAX_CONTAINER_BYTES, &fbuf, &flen, &ferr) == FCI_OK) {
            fci_blake3_hash(fbuf, flen, &dig);
            free(fbuf);
        }
        signed_ok = true;
    }

    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&dig, hex);
    printf("compiled %s -> %s (blake3=%.16s...%s%s)\n",
           in_path, out_path, hex,
           res_spec_count > 0U ? ", HRES" : "",
           signed_ok ? ", Ed25519 signed" : "");
    return 0;
}

static int cmd_run(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "hef run: missing <file.hef|file.self>\n");
        return 2;
    }
    const char *path        = NULL;
    const char *report_path = NULL;
    bool        as_json     = false;

    hef_run_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.profile = HEF_PROFILE_SIMD;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--cache-dir") == 0 && i + 1 < argc) {
            opts.cache_dir = argv[++i];
        } else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            if (strcmp(p, "simd") == 0) opts.profile = HEF_PROFILE_SIMD;
            else if (strcmp(p, "scalar") == 0) opts.profile = HEF_PROFILE_SCALAR;
            else { fprintf(stderr, "hef run: unknown profile '%s'\n", p); return 2; }
        } else if (strcmp(argv[i], "--no-cache") == 0) {
            opts.disable_cache = true;
        } else if (strcmp(argv[i], "--strict-cache") == 0) {
            opts.strict_cache = true;
        } else if (strcmp(argv[i], "--vm") == 0) {
            opts.force_vm = true;
        } else if (strcmp(argv[i], "--require-sig") == 0) {
            opts.require_sig = true;
        } else if (strcmp(argv[i], "--pubkey") == 0 && i + 1 < argc) {
            hef_err_t kerr;
            memset(&kerr, 0, sizeof(kerr));
            if (hef_key_load_hex(argv[++i], opts.expected_pubkey,
                                 sizeof(opts.expected_pubkey), &kerr) != HEF_OK) {
                fprintf(stderr, "hef run: failed loading --pubkey: %s\n", kerr.msg);
                return 2;
            }
            opts.has_expected_pubkey = true;
            opts.require_sig         = true;
        } else if (strcmp(argv[i], "--headless-frames") == 0 && i + 1 < argc) {
            long n = strtol(argv[++i], NULL, 10);
            if (n <= 0 || n > 100000L) {
                fprintf(stderr, "hef run: invalid --headless-frames value\n");
                return 2;
            }
            opts.headless_frames = (uint32_t)n;
        } else if (strcmp(argv[i], "--emit-native") == 0 && i + 1 < argc) {
            opts.emit_native_path = argv[++i];
        } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
            report_path = argv[++i];
        } else if (strcmp(argv[i], "--json") == 0) {
            as_json = true;
        } else if (argv[i][0] != '-' && path == NULL) {
            path = argv[i];
        } else {
            fprintf(stderr, "hef run: unknown argument '%s'\n", argv[i]);
            return 2;
        }
    }
    if (path == NULL) {
        fprintf(stderr, "hef run: missing executable path\n");
        return 2;
    }

    /* When --json is requested, keep program stdout untouched if report goes to stderr/file;
     * when --json without --report, capture output so stdout stays clean JSON or emit JSON to stderr. */
    opts.capture_output = as_json;

    hef_run_result_t res;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = hef_runtime_run_file(path, &opts, &res, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef run error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    if (report_path != NULL || as_json) {
        char  *jtxt = NULL;
        size_t jlen = 0U;
        if (hef_run_result_to_json(&res, &jtxt, &jlen, &err) == HEF_OK && jtxt != NULL) {
            if (report_path != NULL) {
                fci_err_t ferr;
                memset(&ferr, 0, sizeof(ferr));
                (void)fci_write_file_atomic(report_path, jtxt, jlen, 0644U, &ferr);
            }
            if (as_json) {
                fwrite(jtxt, 1U, jlen, stdout);
            }
            free(jtxt);
        }
    }

    int code = res.exit_code;
    hef_run_result_free(&res);
    return code;
}

static hef_status_t load_any_container(const char *path, hef_container_t *cont,
                                       fci_digest_t *digest_out, bool *was_self,
                                       hef_err_t *err) {
    uint8_t  *raw = NULL;
    size_t    len = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(path, HEF_MAX_CONTAINER_BYTES * 2U, &raw, &len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed reading '%s': %s", path, ferr.msg);
    }
    if (hef_is_self_buffer(raw, len)) {
        free(raw);
        if (was_self != NULL) *was_self = true;
        uint8_t *inner = NULL;
        size_t   ilen  = 0U;
        hef_status_t ust = hef_self_unwrap_to_mem(path, &inner, &ilen, NULL, 0U, digest_out, err);
        if (ust != HEF_OK) return ust;
        hef_status_t dst = hef_container_decode(inner, ilen, cont, err);
        free(inner);
        return dst;
    }
    if (was_self != NULL) *was_self = false;
    if (digest_out != NULL) fci_blake3_hash(raw, len, digest_out);
    hef_status_t dst = hef_container_decode(raw, len, cont, err);
    free(raw);
    return dst;
}

static int cmd_inspect(int argc, char **argv) {
    const char *path = NULL;
    bool as_json = false;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (argv[i][0] != '-' && path == NULL) path = argv[i];
        else { fprintf(stderr, "hef inspect: unknown arg '%s'\n", argv[i]); return 2; }
    }
    if (path == NULL) {
        fprintf(stderr, "hef inspect: missing <file.hef|file.self>\n");
        return 2;
    }

    hef_container_t cont;
    fci_digest_t dig;
    bool was_self = false;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = load_any_container(path, &cont, &dig, &was_self, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef inspect error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&dig, hex);

    if (as_json) {
        JsonArena *ja = json_arena_create(NULL, 32U * 1024U);
        JsonValue *root = json_make_object(ja);
        (void)json_obj_setz(root, ja, "app_id", json_make_stringz(ja, cont.app_id));
        (void)json_obj_setz(root, ja, "wrapped_self", json_make_bool(ja, was_self));
        (void)json_obj_setz(root, ja, "format_major", json_make_int(ja, cont.format_major));
        (void)json_obj_setz(root, ja, "format_minor", json_make_int(ja, cont.format_minor));
        (void)json_obj_setz(root, ja, "source_mode",
                            json_make_stringz(ja, cont.source_mode == HEF_HLA_MODE_SUPERSET
                                                      ? "superset" : "classic"));
        (void)json_obj_setz(root, ja, "security_policy", json_make_stringz(ja, cont.security_policy));
        (void)json_obj_setz(root, ja, "hef_blake3", json_make_stringz(ja, hex));
        (void)json_obj_setz(root, ja, "sections", json_make_int(ja, (int64_t)cont.section_count));
        (void)json_obj_setz(root, ja, "func_count", json_make_int(ja, (int64_t)cont.prog.func_count));
        (void)json_obj_setz(root, ja, "total_insts", json_make_int(ja, (int64_t)cont.fpm.total_insts));
        (void)json_obj_setz(root, ja, "rodata_bytes", json_make_int(ja, (int64_t)cont.prog.rodata_len));
        (void)json_obj_setz(root, ja, "resources_bytes", json_make_int(ja, (int64_t)cont.resources_len));
        (void)json_obj_setz(root, ja, "resource_count", json_make_int(ja, (int64_t)cont.res_count));
        (void)json_obj_setz(root, ja, "signed", json_make_bool(ja, cont.has_signature && cont.signature_valid));
        if (cont.has_signature) {
            char pk_hex[HEF_ED25519_PUB_BYTES * 2U + 1U];
            hef_hex_encode(cont.sig_pubkey, HEF_ED25519_PUB_BYTES, pk_hex);
            (void)json_obj_setz(root, ja, "signer", json_make_stringz(ja, cont.sig_signer));
            (void)json_obj_setz(root, ja, "sig_fingerprint", json_make_stringz(ja, cont.sig_fingerprint));
            (void)json_obj_setz(root, ja, "sig_pubkey", json_make_stringz(ja, pk_hex));
        }
        (void)json_obj_setz(root, ja, "mandatory_caps", json_make_int(ja, (int64_t)cont.fpm.mandatory_caps));
        (void)json_obj_setz(root, ja, "optional_hw_caps", json_make_int(ja, (int64_t)cont.fpm.optional_hw_caps));
        (void)json_obj_setz(root, ja, "fpm_checksum", json_make_int(ja, (int64_t)cont.fpm.struct_checksum));
        char *txt = NULL; size_t len = 0U;
        JsonWriteOpts wopts; memset(&wopts, 0, sizeof(wopts)); wopts.trailing_nl = true;
        if (json_write_arena(root, ja, &txt, &len, &wopts) == JSON_OK && txt != NULL) {
            fwrite(txt, 1U, len, stdout);
        }
        json_arena_destroy(ja);
    } else {
        printf("HEF Container : %s%s\n", path, was_self ? " (.self wrapped)" : "");
        printf("  App ID      : %s\n", cont.app_id);
        printf("  Format      : v%u.%u (%s -> canonical HLA)\n",
               (unsigned)cont.format_major, (unsigned)cont.format_minor,
               cont.source_mode == HEF_HLA_MODE_SUPERSET ? "superset" : "classic");
        printf("  BLAKE3-256  : %s\n", hex);
        if (cont.has_signature && cont.signature_valid) {
            printf("  Signature   : ED25519 VALID (signer=%s, fp=%s)\n",
                   cont.sig_signer[0] ? cont.sig_signer : "unnamed", cont.sig_fingerprint);
        } else {
            printf("  Signature   : unsigned\n");
        }
        printf("  Policy/ABI  : %s | %s\n", cont.security_policy, cont.required_abi);
        printf("  Sections    : %u (rodata=%u B, resources=%zu B, hres_items=%u)\n",
               cont.section_count, cont.prog.rodata_len, cont.resources_len, cont.res_count);
        for (uint32_t ri = 0U; ri < cont.res_count; ++ri) {
            printf("    res[%u] %-24s size=%llu B crc32c=0x%08x\n",
                   ri, cont.res_entries[ri].name,
                   (unsigned long long)cont.res_entries[ri].size,
                   cont.res_entries[ri].crc32c);
        }
        printf("  FastPathMap : %u funcs, %u insts, %u BBs, %u call edges, fold32=0x%08x\n",
               cont.fpm.func_count, cont.fpm.total_insts,
               cont.fpm.bb_boundary_count, cont.fpm.call_edge_count,
               cont.fpm.struct_checksum);
        printf("  Caps        : mandatory=0x%llx optional_hw=0x%llx\n",
               (unsigned long long)cont.fpm.mandatory_caps,
               (unsigned long long)cont.fpm.optional_hw_caps);
        for (uint32_t i = 0; i < cont.fpm.func_count; ++i) {
            const hef_fpm_func_t *f = &cont.fpm.funcs[i];
            printf("    func[%u] %-16s insts=%u bbs=%u startup=%u ops=[alu:%u mem:%u ctrl:%u simd:%u]\n",
                   i, cont.prog.funcs[i].name, f->inst_count, f->bb_count,
                   (unsigned)f->startup_priority,
                   f->op_counts[0], f->op_counts[1], f->op_counts[2], f->op_counts[3]);
        }
    }
    hef_container_free(&cont);
    return 0;
}

static int cmd_verify(int argc, char **argv) {
    const char *path = NULL;
    bool require_sig = false;
    bool has_pub     = false;
    uint8_t expected_pub[HEF_ED25519_PUB_BYTES];
    hef_err_t err;
    memset(&err, 0, sizeof(err));

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--require-sig") == 0) {
            require_sig = true;
        } else if (strcmp(argv[i], "--pubkey") == 0 && i + 1 < argc) {
            if (hef_key_load_hex(argv[++i], expected_pub, sizeof(expected_pub), &err) != HEF_OK) {
                fprintf(stderr, "hef verify: failed loading --pubkey: %s\n", err.msg);
                return 2;
            }
            has_pub     = true;
            require_sig = true;
        } else if (argv[i][0] != '-' && path == NULL) {
            path = argv[i];
        } else {
            fprintf(stderr, "hef verify: unknown arg '%s'\n", argv[i]);
            return 2;
        }
    }
    if (path == NULL) {
        fprintf(stderr, "hef verify: missing <file.hef|file.self>\n");
        return 2;
    }

    hef_container_t cont;
    fci_digest_t dig;
    bool was_self = false;
    hef_status_t st = load_any_container(path, &cont, &dig, &was_self, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "VERIFY FAILED [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }
    if (require_sig && !(cont.has_signature && cont.signature_valid)) {
        fprintf(stderr, "VERIFY FAILED [sig]: container is unsigned (--require-sig active)\n");
        hef_container_free(&cont);
        return 1;
    }
    if (has_pub && !hef_container_matches_pubkey(&cont, expected_pub)) {
        fprintf(stderr, "VERIFY FAILED [sig]: signer Ed25519 public key mismatch\n");
        hef_container_free(&cont);
        return 1;
    }
    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&dig, hex);
    if (cont.has_signature && cont.signature_valid) {
        printf("OK %s%s (blake3=%s, funcs=%u, insts=%u, sig=ed25519:%s:%s)\n",
               path, was_self ? " [.self]" : "", hex,
               cont.prog.func_count, cont.fpm.total_insts,
               cont.sig_signer[0] ? cont.sig_signer : "valid", cont.sig_fingerprint);
    } else {
        printf("OK %s%s (blake3=%s, funcs=%u, insts=%u, sig=unsigned)\n",
               path, was_self ? " [.self]" : "", hex,
               cont.prog.func_count, cont.fpm.total_insts);
    }
    hef_container_free(&cont);
    return 0;
}

static int cmd_keygen(int argc, char **argv) {
    const char *prefix   = NULL;
    const char *pub_out  = NULL;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            prefix = argv[++i];
        } else if ((strcmp(argv[i], "--pub") == 0 || strcmp(argv[i], "--pubkey") == 0) &&
                   i + 1 < argc) {
            pub_out = argv[++i];
        } else if (argv[i][0] != '-' && prefix == NULL) {
            prefix = argv[i];
        } else {
            fprintf(stderr, "hef keygen: unknown arg '%s'\n", argv[i]);
            return 2;
        }
    }
    if (prefix == NULL || prefix[0] == '\0') {
        fprintf(stderr, "hef keygen: requires -o <prefix> (or -o <secret.key> --pub <public.pub>)\n");
        return 2;
    }

    uint8_t pub[HEF_ED25519_PUB_BYTES];
    uint8_t sec[HEF_ED25519_SEC_BYTES];
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = hef_ed25519_keygen(pub, sec, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef keygen error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    char sec_path[FCI_MAX_PATH];
    char pub_path[FCI_MAX_PATH];
    if (pub_out != NULL && pub_out[0] != '\0') {
        snprintf(sec_path, sizeof(sec_path), "%s", prefix);
        snprintf(pub_path, sizeof(pub_path), "%s", pub_out);
    } else {
        snprintf(sec_path, sizeof(sec_path), "%s.key", prefix);
        snprintf(pub_path, sizeof(pub_path), "%s.pub", prefix);
    }

    st = hef_key_save_hex(sec_path, sec, sizeof(sec),
                          "# HEF Ed25519 Secret Key (keep private)", &err);
    hef_secure_zero(sec, sizeof(sec));
    if (st != HEF_OK) {
        fprintf(stderr, "hef keygen error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }
    st = hef_key_save_hex(pub_path, pub, sizeof(pub),
                          "# HEF Ed25519 Public Key", &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef keygen error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    uint8_t fp[HEF_SHA256_BYTES];
    char    fp_hex[17];
    hef_sha256(pub, sizeof(pub), fp);
    hef_hex_encode(fp, 8U, fp_hex);
    printf("generated Ed25519 keypair:\n  secret : %s\n  public : %s\n  fp     : %s\n",
           sec_path, pub_path, fp_hex);
    return 0;
}

static int cmd_sign(int argc, char **argv) {
    const char *in_path  = NULL;
    const char *out_path = NULL;
    const char *key_path = NULL;
    const char *signer   = NULL;

    for (int i = 0; i < argc; ++i) {
        if ((strcmp(argv[i], "-k") == 0 || strcmp(argv[i], "--key") == 0) && i + 1 < argc) {
            key_path = argv[++i];
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strcmp(argv[i], "--signer") == 0 && i + 1 < argc) {
            signer = argv[++i];
        } else if (argv[i][0] != '-' && in_path == NULL) {
            in_path = argv[i];
        } else {
            fprintf(stderr, "hef sign: unknown arg '%s'\n", argv[i]);
            return 2;
        }
    }
    if (in_path == NULL || key_path == NULL) {
        fprintf(stderr, "hef sign: requires <in.hef> -k <secret.key> [-o <out.hef>] [--signer NAME]\n");
        return 2;
    }
    if (out_path == NULL) out_path = in_path;

    uint8_t sec[HEF_ED25519_SEC_BYTES];
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = hef_key_load_hex(key_path, sec, sizeof(sec), &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef sign key error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    uint8_t fp[HEF_SHA256_BYTES];
    char    fp_hex[17];
    hef_sha256(sec + HEF_ED25519_SEED_BYTES, HEF_ED25519_PUB_BYTES, fp);
    hef_hex_encode(fp, 8U, fp_hex);

    st = hef_container_sign_file(in_path, out_path, sec, signer, &err);
    hef_secure_zero(sec, sizeof(sec));
    if (st != HEF_OK) {
        fprintf(stderr, "hef sign error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }

    printf("signed %s -> %s (ed25519 fp=%s, signer=%s)\n",
           in_path, out_path, fp_hex, (signer != NULL && signer[0] != '\0') ? signer : "default");
    return 0;
}

static int cmd_wrap(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    const char *policy = NULL;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) policy = argv[++i];
        else if (argv[i][0] != '-' && in_path == NULL) in_path = argv[i];
        else { fprintf(stderr, "hef wrap: unknown arg '%s'\n", argv[i]); return 2; }
    }
    if (in_path == NULL || out_path == NULL) {
        fprintf(stderr, "hef wrap: requires <in.hef> -o <out.self>\n");
        return 2;
    }
    fci_digest_t dig;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = hef_self_wrap(in_path, out_path, policy, &dig, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef wrap error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }
    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&dig, hex);
    printf("wrapped %s -> %s (inner blake3=%.16s...)\n", in_path, out_path, hex);
    return 0;
}

static int cmd_unwrap(int argc, char **argv) {
    const char *in_path = NULL;
    const char *out_path = NULL;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) out_path = argv[++i];
        else if (argv[i][0] != '-' && in_path == NULL) in_path = argv[i];
        else { fprintf(stderr, "hef unwrap: unknown arg '%s'\n", argv[i]); return 2; }
    }
    if (in_path == NULL || out_path == NULL) {
        fprintf(stderr, "hef unwrap: requires <in.self> -o <out.hef>\n");
        return 2;
    }
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = hef_self_unwrap_to_file(in_path, out_path, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef unwrap error [%s]: %s\n", hef_status_str(st), err.msg);
        return 1;
    }
    printf("unwrapped %s -> %s\n", in_path, out_path);
    return 0;
}

static int cmd_cache(int argc, char **argv) {
    if (argc < 1) {
        fprintf(stderr, "hef cache: requires subcommand (stats|gc|clear)\n");
        return 2;
    }
    const char *sub       = argv[0];
    const char *cache_dir = ".hef-cache";
    uint64_t    max_bytes = 256ULL * 1024ULL * 1024ULL;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--cache-dir") == 0 && i + 1 < argc) cache_dir = argv[++i];
        else if (strcmp(argv[i], "--max-bytes") == 0 && i + 1 < argc) {
            max_bytes = (uint64_t)strtoull(argv[++i], NULL, 10);
        }
    }

    hef_cache_t cache;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_status_t st = hef_cache_open(&cache, cache_dir, &err);
    if (st != HEF_OK) {
        fprintf(stderr, "hef cache error: %s\n", err.msg);
        return 1;
    }

    if (strcmp(sub, "stats") == 0) {
        fci_cas_stats_t cst;
        memset(&cst, 0, sizeof(cst));
        st = hef_cache_stats(&cache, &cst, &err);
        if (st != HEF_OK) { fprintf(stderr, "hef cache stats error: %s\n", err.msg); return 1; }
        printf("HEF Cache (%s)\n", cache.root_dir);
        printf("  Entries       : %llu\n", (unsigned long long)cst.entry_count);
        printf("  Archive bytes : %llu\n", (unsigned long long)cst.total_archive_bytes);
        printf("  Meta bytes    : %llu\n", (unsigned long long)cst.total_meta_bytes);
        printf("  Native bytes  : %llu\n", (unsigned long long)cst.total_logical_bytes);
        return 0;
    }
    if (strcmp(sub, "gc") == 0) {
        fci_cas_stats_t cst;
        memset(&cst, 0, sizeof(cst));
        st = hef_cache_gc(&cache, max_bytes, &cst, &err);
        if (st != HEF_OK) { fprintf(stderr, "hef cache gc error: %s\n", err.msg); return 1; }
        printf("evicted %llu entries (%llu bytes reclaimed)\n",
               (unsigned long long)cst.evicted_entries,
               (unsigned long long)cst.reclaimed_bytes);
        return 0;
    }
    if (strcmp(sub, "clear") == 0) {
        st = hef_cache_clear(&cache, &err);
        if (st != HEF_OK) { fprintf(stderr, "hef cache clear error: %s\n", err.msg); return 1; }
        printf("cleared cache at %s\n", cache.root_dir);
        return 0;
    }
    fprintf(stderr, "hef cache: unknown subcommand '%s'\n", sub);
    return 2;
}

static int cmd_bench(int argc, char **argv) {
    const char *path      = NULL;
    const char *cache_dir = ".hef-cache-bench";
    uint32_t    iters     = 5U;
    bool        as_json   = false;
    hef_opt_profile_t prof = HEF_PROFILE_SIMD;

    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--iters") == 0 && i + 1 < argc) iters = (uint32_t)strtoul(argv[++i], NULL, 10);
        else if (strcmp(argv[i], "--cache-dir") == 0 && i + 1 < argc) cache_dir = argv[++i];
        else if (strcmp(argv[i], "--profile") == 0 && i + 1 < argc) {
            const char *p = argv[++i];
            prof = (strcmp(p, "scalar") == 0) ? HEF_PROFILE_SCALAR : HEF_PROFILE_SIMD;
        } else if (strcmp(argv[i], "--json") == 0) as_json = true;
        else if (argv[i][0] != '-' && path == NULL) path = argv[i];
    }
    if (path == NULL) {
        fprintf(stderr, "hef bench: missing <file.hef>\n");
        return 2;
    }
    if (iters == 0U) iters = 1U;

    hef_cache_t cache;
    hef_err_t err;
    memset(&err, 0, sizeof(err));
    if (hef_cache_open(&cache, cache_dir, &err) != HEF_OK ||
        hef_cache_clear(&cache, &err) != HEF_OK) {
        fprintf(stderr, "hef bench cache init error: %s\n", err.msg);
        return 1;
    }

    hef_run_opts_t ropts;
    memset(&ropts, 0, sizeof(ropts));
    ropts.cache_dir      = cache_dir;
    ropts.profile        = prof;
    ropts.capture_output = true;

    hef_run_result_t cold;
    if (hef_runtime_run_file(path, &ropts, &cold, &err) != HEF_OK) {
        fprintf(stderr, "hef bench cold run error: %s\n", err.msg);
        return 1;
    }

    uint64_t warm_sum_ns = 0ULL;
    uint32_t warm_hits   = 0U;
    for (uint32_t i = 0; i < iters; ++i) {
        hef_run_result_t warm;
        if (hef_runtime_run_file(path, &ropts, &warm, &err) != HEF_OK) {
            hef_run_result_free(&cold);
            fprintf(stderr, "hef bench warm run error: %s\n", err.msg);
            return 1;
        }
        warm_sum_ns += warm.total_ns;
        if (warm.cache_hit && warm.translated_insts == 0U) warm_hits++;
        hef_run_result_free(&warm);
    }

    double cold_ms = (double)cold.total_ns / 1e6;
    double tr_ms   = (double)cold.translate_ns / 1e6;
    double warm_ms = ((double)warm_sum_ns / (double)iters) / 1e6;

    if (as_json) {
        JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
        JsonValue *root = json_make_object(ja);
        (void)json_obj_setz(root, ja, "host_isa", json_make_stringz(ja, hef_isa_name(cold.host_isa)));
        (void)json_obj_setz(root, ja, "profile", json_make_stringz(ja, hef_profile_name(prof)));
        (void)json_obj_setz(root, ja, "cold_total_ms", json_make_float(ja, cold_ms));
        (void)json_obj_setz(root, ja, "cold_translate_ms", json_make_float(ja, tr_ms));
        (void)json_obj_setz(root, ja, "warm_avg_ms", json_make_float(ja, warm_ms));
        (void)json_obj_setz(root, ja, "warm_hits", json_make_int(ja, (int64_t)warm_hits));
        (void)json_obj_setz(root, ja, "warm_iters", json_make_int(ja, (int64_t)iters));
        (void)json_obj_setz(root, ja, "translated_insts", json_make_int(ja, (int64_t)cold.translated_insts));
        (void)json_obj_setz(root, ja, "native_code_bytes", json_make_int(ja, (int64_t)cold.native_code_bytes));
        char *txt = NULL; size_t len = 0U;
        JsonWriteOpts wopts; memset(&wopts, 0, sizeof(wopts)); wopts.trailing_nl = true;
        if (json_write_arena(root, ja, &txt, &len, &wopts) == JSON_OK && txt != NULL) {
            fwrite(txt, 1U, len, stdout);
        }
        json_arena_destroy(ja);
    } else {
        printf("HEF Bench (%s, isa=%s, profile=%s)\n",
               path, hef_isa_name(cold.host_isa), hef_profile_name(prof));
        printf("  Cold total  : %.3f ms (translate=%.3f ms, insts=%u, native=%u B)\n",
               cold_ms, tr_ms, cold.translated_insts, cold.native_code_bytes);
        printf("  Warm avg    : %.3f ms (%u/%u cache hits, 0 translated insts)\n",
               warm_ms, warm_hits, iters);
    }

    hef_run_result_free(&cold);
    return 0;
}

static int cmd_doctor(int argc, char **argv) {
    bool as_json = (argc > 0 && strcmp(argv[0], "--json") == 0);
    const fci_cpu_caps_t *caps = fci_cpu_caps();
    hef_isa_t isa = hef_host_isa();

    if (as_json) {
        JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
        JsonValue *root = json_make_object(ja);
        (void)json_obj_setz(root, ja, "hef_version", json_make_stringz(ja, HEF_VERSION_STRING));
        (void)json_obj_setz(root, ja, "host", json_make_stringz(ja, fci_os_host_name()));
        (void)json_obj_setz(root, ja, "isa", json_make_stringz(ja, hef_isa_name(isa)));
        (void)json_obj_setz(root, ja, "backend",
                            json_make_stringz(ja, hef_backend_version_str_ex(isa, hef_host_exe_format())));
        (void)json_obj_setz(root, ja, "filc_runtime", json_make_bool(ja, HEF_IS_FILC != 0));
        (void)json_obj_setz(root, ja, "sarcasm_kernels", json_make_bool(ja, hef_asm_is_active()));
        (void)json_obj_setz(root, ja, "ed25519", json_make_bool(ja, true));
        (void)json_obj_setz(root, ja, "sdk_abi", json_make_stringz(ja, "1.2"));
        (void)json_obj_setz(root, ja, "sse2", json_make_bool(ja, caps->has_sse2));
        (void)json_obj_setz(root, ja, "avx2", json_make_bool(ja, caps->has_avx2));
        (void)json_obj_setz(root, ja, "neon", json_make_bool(ja, caps->has_neon));
        (void)json_obj_setz(root, ja, "slibz_version", json_make_stringz(ja, slz_version_string()));
        (void)json_obj_setz(root, ja, "sjson_version", json_make_stringz(ja, SJSON_VERSION));
        (void)json_obj_setz(root, ja, "cpus", json_make_int(ja, (int64_t)fci_os_cpu_count()));
        (void)json_obj_setz(root, ja, "ram_mb", json_make_int(ja, (int64_t)fci_os_total_ram_mb()));
        char *txt = NULL; size_t len = 0U;
        JsonWriteOpts wopts; memset(&wopts, 0, sizeof(wopts)); wopts.trailing_nl = true;
        if (json_write_arena(root, ja, &txt, &len, &wopts) == JSON_OK && txt != NULL) {
            fwrite(txt, 1U, len, stdout);
        }
        json_arena_destroy(ja);
    } else {
        printf("HEF Doctor %s\n", HEF_VERSION_STRING);
        printf("  Host        : %s (%s, %u CPUs, %llu MiB RAM)\n",
               fci_os_host_name(), hef_isa_name(isa),
               fci_os_cpu_count(), (unsigned long long)fci_os_total_ram_mb());
        printf("  Runtime     : %s\n", HEF_IS_FILC ? "Fil-C (InvisiCaps + FUGC)" : "Native C11");
        printf("  SaRCAsm     : %s\n", hef_asm_is_active() ? "active (assembly kernels)" : "C11 fallback");
        printf("  Backend     : %s (strict W^X %s)\n",
               hef_backend_version_str_ex(isa, hef_host_exe_format()),
               hef_host_exe_format() == HEF_EXE_MACHO64
                   ? "Mach-O64"
                   : (hef_host_exe_format() == HEF_EXE_PE64 ? "PE32+" : "ELF64"));
        printf("  Security    : Ed25519 (RFC 8032) + BLAKE3-256 + CRC32C + SDK ABI v1.2\n");
        printf("  CPU SIMD    : sse2=%d avx2=%d neon=%d\n",
               caps->has_sse2 ? 1 : 0, caps->has_avx2 ? 1 : 0, caps->has_neon ? 1 : 0);
        printf("  Ecosystem   : FastCi CAS + slibz %s + sJson %s\n",
               slz_version_string(), SJSON_VERSION);
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 0;
    }
    const char *cmd = argv[1];
    if (strcmp(cmd, "version") == 0 || strcmp(cmd, "--version") == 0 || strcmp(cmd, "-V") == 0) {
        return cmd_version();
    }
    if (strcmp(cmd, "help") == 0 || strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0) {
        print_usage();
        return 0;
    }
    if (strcmp(cmd, "compile") == 0) return cmd_compile(argc - 2, argv + 2);
    if (strcmp(cmd, "run") == 0)     return cmd_run(argc - 2, argv + 2);
    if (strcmp(cmd, "inspect") == 0) return cmd_inspect(argc - 2, argv + 2);
    if (strcmp(cmd, "verify") == 0)  return cmd_verify(argc - 2, argv + 2);
    if (strcmp(cmd, "keygen") == 0)  return cmd_keygen(argc - 2, argv + 2);
    if (strcmp(cmd, "sign") == 0)    return cmd_sign(argc - 2, argv + 2);
    if (strcmp(cmd, "wrap") == 0)    return cmd_wrap(argc - 2, argv + 2);
    if (strcmp(cmd, "unwrap") == 0)  return cmd_unwrap(argc - 2, argv + 2);
    if (strcmp(cmd, "cache") == 0)   return cmd_cache(argc - 2, argv + 2);
    if (strcmp(cmd, "bench") == 0)   return cmd_bench(argc - 2, argv + 2);
    if (strcmp(cmd, "doctor") == 0)  return cmd_doctor(argc - 2, argv + 2);

    fprintf(stderr, "hef: unknown command '%s'\n", cmd);
    print_usage();
    return 2;
}
