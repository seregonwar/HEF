/* HEF - Persistent Native Code Cache backed by FastCi CAS (slibz + sJson + BLAKE3-256).
 * Implements deterministic composite cache keying (Section 7.1) and tamper detection.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/runtime.h"

#include "fastci/cas.h"
#include "fastci/hash.h"
#include "fastci/os.h"
#include "json_pal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void hef_cache_compute_key(const hef_cache_key_inputs_t *in, fci_digest_t *out_key) {
    fci_blake3_t h;
    fci_blake3_init(&h);
    fci_blake3_update_str(&h, "hef.cache.key.v1");
    fci_blake3_update_bytes(&h, in->executable_hash.bytes, FCI_BLAKE3_OUT_LEN);
    fci_blake3_update_u64(&h, (uint64_t)in->hla_major);
    fci_blake3_update_u64(&h, (uint64_t)in->hla_minor);
    fci_blake3_update_str(&h, in->compiler_version ? in->compiler_version : "");
    fci_blake3_update_str(&h, in->backend_version ? in->backend_version : "");
    fci_blake3_update_u64(&h, (uint64_t)in->target_isa);
    fci_blake3_update_u64(&h, in->cpu_features);
    fci_blake3_update_str(&h, in->os_abi ? in->os_abi : "");
    fci_blake3_update_str(&h, in->runtime_abi ? in->runtime_abi : "");
    fci_blake3_update_u64(&h, (uint64_t)in->profile);
    fci_blake3_final(&h, out_key);
}

static void cache_paths(const hef_cache_t *cache, const fci_digest_t *key,
                        char meta_path[FCI_MAX_PATH], char bin_path[FCI_MAX_PATH]) {
    char hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(key, hex);
    char rel_meta[128];
    char rel_bin[128];
    snprintf(rel_meta, sizeof(rel_meta), "hef-meta/%s.json", hex);
#if defined(__APPLE__)
    snprintf(rel_bin, sizeof(rel_bin), "bin/%s.macho", hex);
#elif defined(_WIN32)
    snprintf(rel_bin, sizeof(rel_bin), "bin/%s.exe", hex);
#else
    snprintf(rel_bin, sizeof(rel_bin), "bin/%s.elf", hex);
#endif
    (void)fci_path_join(meta_path, FCI_MAX_PATH, cache->root_dir, rel_meta);
    (void)fci_path_join(bin_path, FCI_MAX_PATH, cache->root_dir, rel_bin);
}

hef_status_t hef_cache_open(hef_cache_t *cache, const char *root_dir, hef_err_t *err) {
    if (cache == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL cache pointer");
    }
    memset(cache, 0, sizeof(*cache));
    const char *dir = (root_dir != NULL && root_dir[0] != '\0') ? root_dir : ".hef-cache";
    snprintf(cache->root_dir, sizeof(cache->root_dir), "%s", dir);

    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_cas_open(&cache->cas, cache->root_dir, 1U, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed opening FastCi CAS at '%s': %s",
                           cache->root_dir, ferr.msg);
    }

    char meta_dir[FCI_MAX_PATH];
    char bin_dir[FCI_MAX_PATH];
    (void)fci_path_join(meta_dir, sizeof(meta_dir), cache->root_dir, "hef-meta");
    (void)fci_path_join(bin_dir, sizeof(bin_dir), cache->root_dir, "bin");
    if (fci_mkdir_p(meta_dir, &ferr) != FCI_OK || fci_mkdir_p(bin_dir, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed creating HEF cache directories: %s",
                           ferr.msg);
    }
    return HEF_OK;
}

hef_status_t hef_cache_store(const hef_cache_t *cache,
                             const fci_digest_t *cache_key,
                             const fci_digest_t *hef_digest,
                             const hef_native_artifact_t *art,
                             char *out_exec_path, size_t out_exec_cap,
                             hef_err_t *err) {
    if (cache == NULL || cache_key == NULL || hef_digest == NULL || art == NULL ||
        art->elf_bytes == NULL || art->elf_len == 0U) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_cache_store");
    }

    char meta_path[FCI_MAX_PATH];
    char bin_path[FCI_MAX_PATH];
    cache_paths(cache, cache_key, meta_path, bin_path);

    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));

    /* 1. Store compressed/deduplicated native ELF64 blob in FastCi CAS */
    if (fci_cas_put_blob_mem(&cache->cas, cache_key, art->elf_bytes, art->elf_len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "FastCi CAS blob store failed: %s", ferr.msg);
    }

    /* 2. Materialize immutable executable ELF64 atomically with strict 0700 perms */
    if (fci_write_file_atomic(bin_path, art->elf_bytes, art->elf_len, 0700U, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed writing cached executable '%s': %s",
                           bin_path, ferr.msg);
    }

    /* 3. Write deterministic sJson metadata record with BLAKE3-256 verification hash */
    char key_hex[FCI_BLAKE3_HEX_LEN + 1U];
    char hef_hex[FCI_BLAKE3_HEX_LEN + 1U];
    char nat_hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(cache_key, key_hex);
    fci_digest_to_hex(hef_digest, hef_hex);
    fci_digest_to_hex(&art->elf_blake3, nat_hex);

    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena for cache meta");
    }
    JsonValue *root = json_make_object(ja);
    (void)json_obj_setz(root, ja, "schema", json_make_stringz(ja, "hef.cache.v1"));
    (void)json_obj_setz(root, ja, "cache_key", json_make_stringz(ja, key_hex));
    (void)json_obj_setz(root, ja, "hef_blake3", json_make_stringz(ja, hef_hex));
    (void)json_obj_setz(root, ja, "native_blake3", json_make_stringz(ja, nat_hex));
    (void)json_obj_setz(root, ja, "isa", json_make_stringz(ja, hef_isa_name(art->isa)));
    (void)json_obj_setz(root, ja, "profile", json_make_stringz(ja, hef_profile_name(art->profile)));
    (void)json_obj_setz(root, ja, "hw_features", json_make_int(ja, (int64_t)art->hw_features));
    (void)json_obj_setz(root, ja, "code_bytes", json_make_int(ja, (int64_t)art->code_bytes));
    (void)json_obj_setz(root, ja, "elf_bytes", json_make_int(ja, (int64_t)art->elf_len));
    (void)json_obj_setz(root, ja, "translated_insts", json_make_int(ja, (int64_t)art->translated_insts));
    (void)json_obj_setz(root, ja, "codegen_ns", json_make_int(ja, (int64_t)art->codegen_ns));
    (void)json_obj_setz(root, ja, "timestamp_ms", json_make_int(ja, fci_wall_time_ms()));

    char  *jtxt = NULL;
    size_t jlen = 0U;
    JsonWriteOpts wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.trailing_nl = true;
    JsonError jerr = json_write_arena(root, ja, &jtxt, &jlen, &wopts);
    if (jerr != JSON_OK || jtxt == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_FORMAT, "sJson failed serializing cache metadata");
    }

    if (fci_write_file_atomic(meta_path, jtxt, jlen, 0644U, &ferr) != FCI_OK) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_IO, "failed writing cache metadata '%s': %s",
                           meta_path, ferr.msg);
    }
    json_arena_destroy(ja);

    if (out_exec_path != NULL && out_exec_cap > 0U) {
        snprintf(out_exec_path, out_exec_cap, "%s", bin_path);
    }
    return HEF_OK;
}

hef_status_t hef_cache_lookup(const hef_cache_t *cache,
                              const fci_digest_t *cache_key,
                              char *out_exec_path, size_t out_exec_cap,
                              fci_digest_t *out_native_digest,
                              uint32_t *out_code_bytes,
                              uint32_t *out_elf_bytes,
                              bool *out_hit,
                              hef_err_t *err) {
    if (cache == NULL || cache_key == NULL || out_hit == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_cache_lookup");
    }
    *out_hit = false;

    char meta_path[FCI_MAX_PATH];
    char bin_path[FCI_MAX_PATH];
    cache_paths(cache, cache_key, meta_path, bin_path);

    if (!fci_file_exists(meta_path)) {
        return HEF_OK; /* Clean cache miss */
    }

    uint8_t  *mdata = NULL;
    size_t    mlen  = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(meta_path, 256U * 1024U, &mdata, &mlen, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "unreadable cache metadata '%s'", meta_path);
    }

    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        free(mdata);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena for cache lookup");
    }
    JsonError jerr = JSON_OK;
    JsonValue *root = json_parse(ja, (const char *)mdata, mlen, &jerr);
    free(mdata);
    if (root == NULL || jerr != JSON_OK || !json_is_object(root)) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "corrupt sJson in cache metadata '%s'", meta_path);
    }

    JsonValue  *v = NULL;
    const char *exp_hex = NULL;
    uint32_t    exp_len = 0U;
    int64_t     code_b  = 0;
    int64_t     elf_b   = 0;
    if (json_obj_get(root, "native_blake3", &v) != JSON_OK ||
        json_get_string(v, &exp_hex, &exp_len) != JSON_OK ||
        exp_len != FCI_BLAKE3_HEX_LEN) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "cache metadata missing native_blake3");
    }
    char hex_buf[FCI_BLAKE3_HEX_LEN + 1U];
    memcpy(hex_buf, exp_hex, FCI_BLAKE3_HEX_LEN);
    hex_buf[FCI_BLAKE3_HEX_LEN] = '\0';
    fci_digest_t expected_dig;
    if (!fci_digest_from_hex(hex_buf, &expected_dig)) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "cache metadata invalid native_blake3");
    }
    if (json_obj_get(root, "code_bytes", &v) == JSON_OK) (void)json_get_int(v, &code_b);
    if (json_obj_get(root, "elf_bytes", &v) == JSON_OK)  (void)json_get_int(v, &elf_b);
    json_arena_destroy(ja);

    /* Verify materialized executable or rehydrate from FastCi CAS */
    if (fci_file_exists(bin_path)) {
        fci_digest_t actual_dig;
        uint64_t fbytes = 0ULL;
        if (fci_blake3_file(bin_path, &actual_dig, &fbytes, &ferr) != FCI_OK) {
            return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "failed hashing cached ELF64 '%s'", bin_path);
        }
        if (!fci_digest_eq(&actual_dig, &expected_dig)) {
            return hef_err_set(err, HEF_ERR_CACHE_TAMPER,
                               "tampered native cache binary detected at '%s' (BLAKE3 mismatch)",
                               bin_path);
        }
    } else {
        uint8_t *blob = NULL;
        size_t   blen = 0U;
        bool     bhit = false;
        if (fci_cas_read_blob(&cache->cas, cache_key, HEF_MAX_CONTAINER_BYTES,
                              &blob, &blen, &bhit, &ferr) != FCI_OK || !bhit || blob == NULL) {
            free(blob);
            return hef_err_set(err, HEF_ERR_CACHE_TAMPER,
                               "cached binary missing from both bin/ and FastCi CAS");
        }
        fci_digest_t actual_dig;
        fci_blake3_hash(blob, blen, &actual_dig);
        if (!fci_digest_eq(&actual_dig, &expected_dig)) {
            free(blob);
            return hef_err_set(err, HEF_ERR_CACHE_TAMPER,
                               "FastCi CAS blob BLAKE3 mismatch (tampered CAS object)");
        }
        if (fci_write_file_atomic(bin_path, blob, blen, 0700U, &ferr) != FCI_OK) {
            free(blob);
            return hef_err_set(err, HEF_ERR_IO, "failed rematerializing cached ELF64: %s",
                               ferr.msg);
        }
        free(blob);
    }

    if (out_exec_path != NULL && out_exec_cap > 0U) {
        snprintf(out_exec_path, out_exec_cap, "%s", bin_path);
    }
    if (out_native_digest != NULL) *out_native_digest = expected_dig;
    if (out_code_bytes != NULL)    *out_code_bytes    = (uint32_t)(code_b > 0 ? code_b : 0);
    if (out_elf_bytes != NULL)     *out_elf_bytes     = (uint32_t)(elf_b > 0 ? elf_b : 0);
    *out_hit = true;
    return HEF_OK;
}

hef_status_t hef_cache_vm_store(const hef_cache_t *cache,
                                const fci_digest_t *cache_key,
                                const fci_digest_t *hef_digest,
                                const uint8_t *code_bytes, size_t code_len,
                                uint32_t inst_count,
                                fci_digest_t *out_code_digest,
                                hef_err_t *err) {
    if (cache == NULL || cache_key == NULL || hef_digest == NULL ||
        code_bytes == NULL || code_len == 0U) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_cache_vm_store");
    }

    fci_digest_t code_dig;
    fci_blake3_hash(code_bytes, code_len, &code_dig);
    if (out_code_digest != NULL) {
        *out_code_digest = code_dig;
    }

    char meta_path[FCI_MAX_PATH];
    char bin_path[FCI_MAX_PATH];
    cache_paths(cache, cache_key, meta_path, bin_path);

    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_cas_put_blob_mem(&cache->cas, cache_key, code_bytes, code_len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "FastCi CAS VM blob store failed: %s", ferr.msg);
    }

    char key_hex[FCI_BLAKE3_HEX_LEN + 1U];
    char hef_hex[FCI_BLAKE3_HEX_LEN + 1U];
    char code_hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(cache_key, key_hex);
    fci_digest_to_hex(hef_digest, hef_hex);
    fci_digest_to_hex(&code_dig, code_hex);

    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena for VM cache meta");
    }
    JsonValue *root = json_make_object(ja);
    (void)json_obj_setz(root, ja, "schema", json_make_stringz(ja, "hef.cache.vm.v1"));
    (void)json_obj_setz(root, ja, "cache_key", json_make_stringz(ja, key_hex));
    (void)json_obj_setz(root, ja, "hef_blake3", json_make_stringz(ja, hef_hex));
    (void)json_obj_setz(root, ja, "native_blake3", json_make_stringz(ja, code_hex));
    (void)json_obj_setz(root, ja, "code_bytes", json_make_int(ja, (int64_t)code_len));
    (void)json_obj_setz(root, ja, "translated_insts", json_make_int(ja, (int64_t)inst_count));
    (void)json_obj_setz(root, ja, "timestamp_ms", json_make_int(ja, fci_wall_time_ms()));

    char  *jtxt = NULL;
    size_t jlen = 0U;
    JsonWriteOpts wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.trailing_nl = true;
    JsonError jerr = json_write_arena(root, ja, &jtxt, &jlen, &wopts);
    if (jerr != JSON_OK || jtxt == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_FORMAT, "sJson failed serializing VM cache metadata");
    }

    if (fci_write_file_atomic(meta_path, jtxt, jlen, 0644U, &ferr) != FCI_OK) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_IO, "failed writing VM cache metadata '%s': %s",
                           meta_path, ferr.msg);
    }
    json_arena_destroy(ja);
    return HEF_OK;
}

hef_status_t hef_cache_vm_lookup(const hef_cache_t *cache,
                                 const fci_digest_t *cache_key,
                                 fci_digest_t *out_code_digest,
                                 uint32_t *out_code_bytes,
                                 bool *out_hit,
                                 hef_err_t *err) {
    if (cache == NULL || cache_key == NULL || out_hit == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_cache_vm_lookup");
    }
    *out_hit = false;

    char meta_path[FCI_MAX_PATH];
    char bin_path[FCI_MAX_PATH];
    cache_paths(cache, cache_key, meta_path, bin_path);
    if (!fci_file_exists(meta_path)) {
        return HEF_OK;
    }

    uint8_t  *mdata = NULL;
    size_t    mlen  = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(meta_path, 256U * 1024U, &mdata, &mlen, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "unreadable VM cache metadata '%s'", meta_path);
    }

    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        free(mdata);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena for VM cache lookup");
    }
    JsonError jerr = JSON_OK;
    JsonValue *root = json_parse(ja, (const char *)mdata, mlen, &jerr);
    free(mdata);
    if (root == NULL || jerr != JSON_OK || !json_is_object(root)) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "corrupt VM cache metadata '%s'", meta_path);
    }

    JsonValue  *v = NULL;
    const char *exp_hex = NULL;
    uint32_t    exp_len = 0U;
    int64_t     code_b  = 0;
    if (json_obj_get(root, "native_blake3", &v) != JSON_OK ||
        json_get_string(v, &exp_hex, &exp_len) != JSON_OK ||
        exp_len != FCI_BLAKE3_HEX_LEN) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "VM cache metadata missing native_blake3");
    }
    char hex_buf[FCI_BLAKE3_HEX_LEN + 1U];
    memcpy(hex_buf, exp_hex, FCI_BLAKE3_HEX_LEN);
    hex_buf[FCI_BLAKE3_HEX_LEN] = '\0';
    fci_digest_t expected_dig;
    if (!fci_digest_from_hex(hex_buf, &expected_dig)) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "VM cache metadata invalid native_blake3");
    }
    if (json_obj_get(root, "code_bytes", &v) == JSON_OK) (void)json_get_int(v, &code_b);
    json_arena_destroy(ja);

    uint8_t *blob = NULL;
    size_t   blen = 0U;
    bool     bhit = false;
    if (fci_cas_read_blob(&cache->cas, cache_key, HEF_MAX_CONTAINER_BYTES,
                          &blob, &blen, &bhit, &ferr) != FCI_OK || !bhit || blob == NULL) {
        free(blob);
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "cached VM image missing from FastCi CAS");
    }
    fci_digest_t actual_dig;
    fci_blake3_hash(blob, blen, &actual_dig);
    free(blob);
    if (!fci_digest_eq(&actual_dig, &expected_dig)) {
        return hef_err_set(err, HEF_ERR_CACHE_TAMPER, "tampered FastCi CAS VM image detected");
    }

    if (out_code_digest != NULL) *out_code_digest = expected_dig;
    if (out_code_bytes != NULL)  *out_code_bytes  = (uint32_t)(code_b > 0 ? code_b : 0);
    *out_hit = true;
    return HEF_OK;
}

hef_status_t hef_cache_stats(const hef_cache_t *cache, fci_cas_stats_t *out, hef_err_t *err) {
    if (cache == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_cache_stats");
    }
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_cas_stats(&cache->cas, out, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "FastCi CAS stats failed: %s", ferr.msg);
    }

    /* Include HEF's materialized bin/ and hef-meta/ entries in the summary if CAS objects/meta are blob-only */
    char meta_dir[FCI_MAX_PATH];
    char bin_dir[FCI_MAX_PATH];
    (void)fci_path_join(meta_dir, sizeof(meta_dir), cache->root_dir, "hef-meta");
    (void)fci_path_join(bin_dir, sizeof(bin_dir), cache->root_dir, "bin");

    fci_str_list_t fl;
    memset(&fl, 0, sizeof(fl));
    if (fci_is_dir(meta_dir) && fci_walk_files(meta_dir, false, &fl, NULL) == FCI_OK) {
        if (fl.count > out->entry_count) {
            out->entry_count = (uint64_t)fl.count;
        }
        for (size_t i = 0; i < fl.count; ++i) {
            char p[FCI_MAX_PATH];
            fci_stat_t st;
            if (fci_path_join(p, sizeof(p), meta_dir, fl.paths[i]) == FCI_OK &&
                fci_stat(p, &st) == FCI_OK) {
                out->total_meta_bytes += st.size;
            }
        }
        fci_str_list_free(&fl);
    }
    if (fci_is_dir(bin_dir) && fci_walk_files(bin_dir, false, &fl, NULL) == FCI_OK) {
        for (size_t i = 0; i < fl.count; ++i) {
            char p[FCI_MAX_PATH];
            fci_stat_t st;
            if (fci_path_join(p, sizeof(p), bin_dir, fl.paths[i]) == FCI_OK &&
                fci_stat(p, &st) == FCI_OK) {
                out->total_logical_bytes += st.size;
            }
        }
        fci_str_list_free(&fl);
    }
    return HEF_OK;
}

hef_status_t hef_cache_gc(const hef_cache_t *cache, uint64_t max_bytes,
                          fci_cas_stats_t *out, hef_err_t *err) {
    if (cache == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_cache_gc");
    }
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_cas_gc(&cache->cas, max_bytes, out, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "FastCi CAS gc failed: %s", ferr.msg);
    }
    if (max_bytes == 0ULL) {
        return hef_cache_clear(cache, err);
    }
    return HEF_OK;
}

hef_status_t hef_cache_clear(const hef_cache_t *cache, hef_err_t *err) {
    if (cache == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL cache pointer");
    }
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_is_dir(cache->root_dir) && fci_remove_tree(cache->root_dir, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed clearing HEF cache '%s': %s",
                           cache->root_dir, ferr.msg);
    }
    hef_cache_t tmp;
    return hef_cache_open(&tmp, cache->root_dir, err);
}
