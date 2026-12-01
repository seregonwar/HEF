/* HEF - Outer .self distribution wrapper backed by slibz (.slz) + sJson launch policy.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/format.h"

#include "fastci/cas.h"
#include "fastci/hash.h"
#include "fastci/os.h"
#include "json_pal.h"
#include "slz.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_self_tmp_seq = 0ULL;

static void make_tmp_dir_path(char out[FCI_MAX_PATH], const char *tag) {
    const char *tmp_root = fci_getenv("TMPDIR");
    if (tmp_root == NULL || tmp_root[0] == '\0') {
        tmp_root = "/tmp";
    }
    uint64_t seq = ++g_self_tmp_seq;
    snprintf(out, FCI_MAX_PATH, "%s/hef-%s-%llu-%llu",
             tmp_root, tag, (unsigned long long)fci_now_ns(), (unsigned long long)seq);
}

bool hef_is_self_buffer(const uint8_t *buf, size_t len) {
    if (buf == NULL || len < 4U) {
        return false;
    }
    return memcmp(buf, "SLZ\x1a", 4U) == 0;
}

hef_status_t hef_self_wrap(const char *in_hef_path,
                           const char *out_self_path,
                           const char *policy_name,
                           fci_digest_t *inner_digest_out,
                           hef_err_t *err) {
    if (in_hef_path == NULL || out_self_path == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_self_wrap");
    }

    /* Read and strictly validate the inner .hef container first */
    uint8_t  *hef_bytes = NULL;
    size_t    hef_len   = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(in_hef_path, HEF_MAX_CONTAINER_BYTES, &hef_bytes, &hef_len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed reading '%s': %s", in_hef_path, ferr.msg);
    }

    hef_container_t verify_c;
    hef_status_t st = hef_container_decode(hef_bytes, hef_len, &verify_c, err);
    if (st != HEF_OK) {
        free(hef_bytes);
        return st;
    }

    fci_digest_t inner_dig;
    fci_blake3_hash(hef_bytes, hef_len, &inner_dig);
    char inner_hex[FCI_BLAKE3_HEX_LEN + 1U];
    fci_digest_to_hex(&inner_dig, inner_hex);

    const char *eff_policy = (policy_name != NULL && policy_name[0] != '\0')
                                 ? policy_name
                                 : (verify_c.security_policy[0] != '\0'
                                        ? verify_c.security_policy : "strict-wx");

    /* Build sJson launch policy manifest */
    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        hef_container_free(&verify_c);
        free(hef_bytes);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena for .self manifest");
    }
    JsonValue *root = json_make_object(ja);
    (void)json_obj_setz(root, ja, "schema", json_make_stringz(ja, "hef.self.v1"));
    (void)json_obj_setz(root, ja, "app_id", json_make_stringz(ja, verify_c.app_id));
    (void)json_obj_setz(root, ja, "policy", json_make_stringz(ja, eff_policy));
    (void)json_obj_setz(root, ja, "inner_file", json_make_stringz(ja, "payload.hef"));
    (void)json_obj_setz(root, ja, "inner_blake3", json_make_stringz(ja, inner_hex));
    (void)json_obj_setz(root, ja, "inner_bytes", json_make_int(ja, (int64_t)hef_len));
    (void)json_obj_setz(root, ja, "producer", json_make_stringz(ja, "hef/" HEF_VERSION_STRING));

    char  *man_txt = NULL;
    size_t man_len = 0U;
    JsonWriteOpts wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.trailing_nl = true;
    JsonError jerr = json_write_arena(root, ja, &man_txt, &man_len, &wopts);
    hef_container_free(&verify_c);
    if (jerr != JSON_OK || man_txt == NULL) {
        json_arena_destroy(ja);
        free(hef_bytes);
        return hef_err_set(err, HEF_ERR_FORMAT, "sJson failed serializing .self manifest");
    }

    /* Stage <tmp>/hefself/{manifest.self.json, payload.hef} and pack via slibz */
    char stage_root[FCI_MAX_PATH];
    char payload_dir[FCI_MAX_PATH];
    char man_path[FCI_MAX_PATH];
    char pay_path[FCI_MAX_PATH];
    make_tmp_dir_path(stage_root, "self-pack");
    (void)fci_path_join(payload_dir, sizeof(payload_dir), stage_root, "hefself");
    (void)fci_path_join(man_path, sizeof(man_path), payload_dir, "manifest.self.json");
    (void)fci_path_join(pay_path, sizeof(pay_path), payload_dir, "payload.hef");

    if (fci_mkdir_p(payload_dir, &ferr) != FCI_OK ||
        fci_write_file_atomic(man_path, man_txt, man_len, 0644U, &ferr) != FCI_OK ||
        fci_write_file_atomic(pay_path, hef_bytes, hef_len, 0644U, &ferr) != FCI_OK) {
        json_arena_destroy(ja);
        free(hef_bytes);
        (void)fci_remove_tree(stage_root, NULL);
        return hef_err_set(err, HEF_ERR_IO, "failed staging .self payload: %s", ferr.msg);
    }
    json_arena_destroy(ja);
    free(hef_bytes);

    const char *inputs[1] = { payload_dir };
    if (fci_archive_pack(out_self_path, inputs, 1U, 1U, SLZ_CODEC_LZ4,
                         NULL, NULL, NULL, &ferr) != FCI_OK) {
        (void)fci_remove_tree(stage_root, NULL);
        return hef_err_set(err, HEF_ERR_IO, "slibz failed creating .self '%s': %s",
                           out_self_path, ferr.msg);
    }
    (void)fci_remove_tree(stage_root, NULL);

    if (inner_digest_out != NULL) {
        *inner_digest_out = inner_dig;
    }
    return HEF_OK;
}

hef_status_t hef_self_unwrap_to_mem(const char *in_self_path,
                                    uint8_t **out_hef_bytes, size_t *out_hef_len,
                                    char *out_policy, size_t out_policy_cap,
                                    fci_digest_t *inner_digest_out,
                                    hef_err_t *err) {
    if (in_self_path == NULL || out_hef_bytes == NULL || out_hef_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_self_unwrap_to_mem");
    }
    *out_hef_bytes = NULL;
    *out_hef_len   = 0U;

    char unpack_dir[FCI_MAX_PATH];
    make_tmp_dir_path(unpack_dir, "self-unpack");

    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_archive_unpack(in_self_path, unpack_dir, 1U,
                           (uint64_t)HEF_MAX_CONTAINER_BYTES * 2ULL, NULL, &ferr) != FCI_OK) {
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_FORMAT, "slibz failed unpacking .self '%s': %s",
                           in_self_path, ferr.msg);
    }

    char man_path[FCI_MAX_PATH];
    char pay_path[FCI_MAX_PATH];
    char base_dir[FCI_MAX_PATH];
    (void)fci_path_join(base_dir, sizeof(base_dir), unpack_dir, "hefself");
    if (!fci_is_dir(base_dir)) {
        snprintf(base_dir, sizeof(base_dir), "%s", unpack_dir);
    }
    (void)fci_path_join(man_path, sizeof(man_path), base_dir, "manifest.self.json");
    (void)fci_path_join(pay_path, sizeof(pay_path), base_dir, "payload.hef");

    uint8_t *man_data = NULL;
    size_t   man_len  = 0U;
    if (fci_read_file(man_path, 256U * 1024U, &man_data, &man_len, &ferr) != FCI_OK) {
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_FORMAT, "missing manifest.self.json inside .self archive");
    }

    JsonArena *ja = json_arena_create(NULL, 16U * 1024U);
    if (ja == NULL) {
        free(man_data);
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena");
    }
    JsonError jerr = JSON_OK;
    JsonValue *root = json_parse(ja, (const char *)man_data, man_len, &jerr);
    free(man_data);
    if (root == NULL || jerr != JSON_OK || !json_is_object(root)) {
        json_arena_destroy(ja);
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_FORMAT, "invalid sJson in manifest.self.json");
    }

    JsonValue  *v = NULL;
    const char *exp_hex = NULL;
    uint32_t    exp_hlen = 0U;
    if (json_obj_get(root, "inner_blake3", &v) != JSON_OK ||
        json_get_string(v, &exp_hex, &exp_hlen) != JSON_OK ||
        exp_hlen != FCI_BLAKE3_HEX_LEN) {
        json_arena_destroy(ja);
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_FORMAT, ".self manifest missing valid inner_blake3");
    }
    char hex_buf[FCI_BLAKE3_HEX_LEN + 1U];
    memcpy(hex_buf, exp_hex, FCI_BLAKE3_HEX_LEN);
    hex_buf[FCI_BLAKE3_HEX_LEN] = '\0';
    fci_digest_t expected_dig;
    if (!fci_digest_from_hex(hex_buf, &expected_dig)) {
        json_arena_destroy(ja);
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_FORMAT, ".self manifest invalid inner_blake3 hex");
    }

    if (out_policy != NULL && out_policy_cap > 0U) {
        const char *pol = NULL;
        uint32_t plen = 0U;
        if (json_obj_get(root, "policy", &v) == JSON_OK &&
            json_get_string(v, &pol, &plen) == JSON_OK) {
            size_t n = plen < (out_policy_cap - 1U) ? (size_t)plen : (out_policy_cap - 1U);
            memcpy(out_policy, pol, n);
            out_policy[n] = '\0';
        } else {
            snprintf(out_policy, out_policy_cap, "%s", "strict-wx");
        }
    }
    json_arena_destroy(ja);

    uint8_t *pay_data = NULL;
    size_t   pay_len  = 0U;
    if (fci_read_file(pay_path, HEF_MAX_CONTAINER_BYTES, &pay_data, &pay_len, &ferr) != FCI_OK) {
        (void)fci_remove_tree(unpack_dir, NULL);
        return hef_err_set(err, HEF_ERR_FORMAT, "missing payload.hef inside .self archive");
    }
    (void)fci_remove_tree(unpack_dir, NULL);

    fci_digest_t actual_dig;
    fci_blake3_hash(pay_data, pay_len, &actual_dig);
    if (!fci_digest_eq(&actual_dig, &expected_dig)) {
        free(pay_data);
        return hef_err_set(err, HEF_ERR_CORRUPT,
                           ".self inner payload.hef BLAKE3-256 mismatch (tampered wrapper)");
    }

    if (inner_digest_out != NULL) {
        *inner_digest_out = actual_dig;
    }
    *out_hef_bytes = pay_data;
    *out_hef_len   = pay_len;
    return HEF_OK;
}

hef_status_t hef_self_unwrap_to_file(const char *in_self_path,
                                     const char *out_hef_path,
                                     hef_err_t *err) {
    if (in_self_path == NULL || out_hef_path == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_self_unwrap_to_file");
    }
    uint8_t *bytes = NULL;
    size_t   len   = 0U;
    hef_status_t st = hef_self_unwrap_to_mem(in_self_path, &bytes, &len, NULL, 0U, NULL, err);
    if (st != HEF_OK) {
        return st;
    }
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_write_file_atomic(out_hef_path, bytes, len, 0644U, &ferr) != FCI_OK) {
        free(bytes);
        return hef_err_set(err, HEF_ERR_IO, "failed writing unwrapped .hef '%s': %s",
                           out_hef_path, ferr.msg);
    }
    free(bytes);
    return HEF_OK;
}
