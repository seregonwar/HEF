/* HEF - Binary container (.hef) encoder, decoder & cryptographic verifier.
 * Uses FastCi BLAKE3-256 + CRC32C, sJson manifests, and slibz (.slz) resource bundles.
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

#define HEF_CONTAINER_FLAG_HAS_RESOURCES 0x00000001U
#define HEF_CONTAINER_FLAG_WAS_SUPERSET  0x00000002U
#define HEF_CONTAINER_FLAG_SIGNED        0x00000004U
#define HEF_RES_HEADER_SIZE              16U
#define HEF_RES_ENTRY_SIZE               88U

static void wr_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static void wr_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
    p[2] = (uint8_t)((v >> 16U) & 0xFFU);
    p[3] = (uint8_t)((v >> 24U) & 0xFFU);
}

static void wr_u64(uint8_t *p, uint64_t v) {
    wr_u32(p, (uint32_t)(v & 0xFFFFFFFFULL));
    wr_u32(p + 4, (uint32_t)(v >> 32U));
}

static uint16_t rd_u16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

static uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32U);
}

static size_t align8(size_t n) {
    return (n + 7U) & ~7U;
}

static uint32_t compute_header_crc32c(const uint8_t hdr[HEF_HEADER_SIZE]) {
    uint8_t copy[HEF_HEADER_SIZE];
    memcpy(copy, hdr, HEF_HEADER_SIZE);
    wr_u32(copy + 20U, 0U); /* zero header_crc32c slot */
    return fci_crc32c(copy, HEF_HEADER_SIZE);
}

void hef_container_free(hef_container_t *c) {
    if (c == NULL) {
        return;
    }
    free(c->manifest_json);
    free(c->resources_slz);
    free(c->res_entries);
    hef_fpm_free(&c->fpm);
    hef_hla_prog_free(&c->prog);
    memset(c, 0, sizeof(*c));
}

/* Compute canonical 64-byte signing message over all non-signature sections + header metadata */
static void compute_signing_payload(const hef_section_desc_t *secs, uint32_t sec_cnt,
                                    uint16_t format_major, uint16_t format_minor,
                                    uint32_t flags, uint32_t entry_func,
                                    uint8_t out_msg[64]) {
    hef_section_desc_t sorted[HEF_MAX_SECTIONS];
    uint32_t n = 0U;
    for (uint32_t i = 0; i < sec_cnt && n < HEF_MAX_SECTIONS; ++i) {
        if (secs[i].type != HEF_SEC_SIGNATURE) {
            sorted[n++] = secs[i];
        }
    }
    /* Insertion sort by section type for canonical ordering */
    for (uint32_t i = 1U; i < n; ++i) {
        hef_section_desc_t key = sorted[i];
        uint32_t j = i;
        while (j > 0U && sorted[j - 1U].type > key.type) {
            sorted[j] = sorted[j - 1U];
            --j;
        }
        sorted[j] = key;
    }

    uint8_t rec_buf[HEF_MAX_SECTIONS * 52U];
    size_t  rec_len = 0U;
    for (uint32_t i = 0; i < n; ++i) {
        uint8_t *p = rec_buf + rec_len;
        wr_u32(p + 0U,  sorted[i].type);
        wr_u32(p + 4U,  sorted[i].flags);
        wr_u32(p + 8U,  sorted[i].version);
        wr_u64(p + 12U, sorted[i].size);
        memcpy(p + 20U, sorted[i].blake3.bytes, FCI_BLAKE3_OUT_LEN);
        rec_len += 52U;
    }

    fci_digest_t sec_root;
    fci_blake3_hash(rec_buf, rec_len, &sec_root);

    static const uint8_t k_domain[16] = {
        'H','E','F','-','S','I','G','-','V','1', 0, 0, 0, 0, 0, 0
    };
    memcpy(out_msg + 0U, k_domain, 16U);
    memcpy(out_msg + 16U, sec_root.bytes, 32U);
    wr_u32(out_msg + 48U, entry_func);
    wr_u16(out_msg + 52U, format_major);
    wr_u16(out_msg + 54U, format_minor);
    wr_u32(out_msg + 56U, flags & ~HEF_CONTAINER_FLAG_SIGNED);
    wr_u32(out_msg + 60U, 0U);
}

static hef_status_t parse_hres_bundle(const uint8_t *buf, size_t len,
                                      hef_resource_entry_t **out_entries,
                                      uint32_t *out_count,
                                      hef_err_t *err) {
    *out_entries = NULL;
    *out_count   = 0U;
    if (len < HEF_RES_HEADER_SIZE || rd_u32(buf + 0U) != HEF_RES_MAGIC) {
        return HEF_OK; /* Legacy raw .slz resource archive */
    }
    uint32_t ver = rd_u32(buf + 4U);
    uint32_t cnt = rd_u32(buf + 8U);
    if (ver != 1U) {
        return hef_err_set(err, HEF_ERR_FORMAT, "unsupported HRES resource version %u", ver);
    }
    if (cnt > HEF_MAX_RESOURCES) {
        return hef_err_set(err, HEF_ERR_LIMIT, "HRES resource count %u exceeds max %u",
                           cnt, HEF_MAX_RESOURCES);
    }
    if (cnt == 0U) {
        return HEF_OK;
    }
    size_t table_end = HEF_RES_HEADER_SIZE + (size_t)cnt * HEF_RES_ENTRY_SIZE;
    if (table_end > len) {
        return hef_err_set(err, HEF_ERR_CORRUPT, "HRES resource table truncated");
    }

    hef_resource_entry_t *entries = (hef_resource_entry_t *)calloc(cnt, sizeof(*entries));
    if (entries == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM parsing HRES resource entries");
    }
    for (uint32_t i = 0; i < cnt; ++i) {
        const uint8_t *e = buf + HEF_RES_HEADER_SIZE + (size_t)i * HEF_RES_ENTRY_SIZE;
        memcpy(entries[i].name, e, HEF_MAX_RES_NAME);
        entries[i].name[HEF_MAX_RES_NAME - 1U] = '\0';
        entries[i].offset = rd_u64(e + 64U);
        entries[i].size   = rd_u64(e + 72U);
        entries[i].crc32c = rd_u32(e + 80U);
        if (entries[i].offset < (uint64_t)table_end ||
            entries[i].offset > (uint64_t)len ||
            entries[i].size > (uint64_t)len - entries[i].offset) {
            free(entries);
            return hef_err_set(err, HEF_ERR_CORRUPT, "HRES entry %u out of bounds", i);
        }
        uint32_t actual_crc = fci_crc32c(buf + entries[i].offset, (size_t)entries[i].size);
        if (actual_crc != entries[i].crc32c) {
            free(entries);
            return hef_err_set(err, HEF_ERR_CORRUPT, "HRES entry %u CRC32C mismatch", i);
        }
    }
    *out_entries = entries;
    *out_count   = cnt;
    return HEF_OK;
}

static hef_status_t build_manifest_json(const hef_hla_prog_t *prog,
                                        const hef_fpm_t *fpm,
                                        bool has_resources,
                                        const char *security_policy,
                                        char **out_json, size_t *out_len,
                                        hef_err_t *err) {
    JsonArena *ja = json_arena_create(NULL, 32U * 1024U);
    if (ja == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena for HEF manifest");
    }

    JsonValue *root = json_make_object(ja);
    if (root == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating HEF manifest root object");
    }

    (void)json_obj_setz(root, ja, "schema", json_make_stringz(ja, "hef.manifest.v1"));
    (void)json_obj_setz(root, ja, "app_id",
                        json_make_stringz(ja, prog->app_id[0] != '\0' ? prog->app_id : "hef.app"));
    (void)json_obj_setz(root, ja, "format_major", json_make_int(ja, (int64_t)HEF_FORMAT_MAJOR));
    (void)json_obj_setz(root, ja, "format_minor", json_make_int(ja, (int64_t)HEF_FORMAT_MINOR));
    (void)json_obj_setz(root, ja, "hla_version", json_make_stringz(ja, "1.0"));
    (void)json_obj_setz(root, ja, "source_mode",
                        json_make_stringz(ja, prog->source_mode == HEF_HLA_MODE_SUPERSET
                                                  ? "superset" : "classic"));
    (void)json_obj_setz(root, ja, "canonical", json_make_bool(ja, prog->is_canonical));
    (void)json_obj_setz(root, ja, "entry_func", json_make_int(ja, (int64_t)prog->entry_func));
    (void)json_obj_setz(root, ja, "func_count", json_make_int(ja, (int64_t)prog->func_count));
    (void)json_obj_setz(root, ja, "total_insts", json_make_int(ja, (int64_t)fpm->total_insts));
    (void)json_obj_setz(root, ja, "rodata_bytes", json_make_int(ja, (int64_t)prog->rodata_len));
    (void)json_obj_setz(root, ja, "required_abi", json_make_stringz(ja, HEF_RUNTIME_ABI_STRING));
    (void)json_obj_setz(root, ja, "min_runtime_version", json_make_stringz(ja, HEF_VERSION_STRING));
    (void)json_obj_setz(root, ja, "security_policy",
                        json_make_stringz(ja, (security_policy != NULL && security_policy[0] != '\0')
                                                  ? security_policy : "strict-wx"));
    (void)json_obj_setz(root, ja, "mandatory_caps", json_make_int(ja, (int64_t)fpm->mandatory_caps));
    (void)json_obj_setz(root, ja, "optional_hw_caps", json_make_int(ja, (int64_t)fpm->optional_hw_caps));
    (void)json_obj_setz(root, ja, "imports_mask", json_make_int(ja, (int64_t)prog->imports_mask));
    (void)json_obj_setz(root, ja, "has_resources", json_make_bool(ja, has_resources));
    (void)json_obj_setz(root, ja, "producer", json_make_stringz(ja, "hef/" HEF_VERSION_STRING));

    char  *txt = NULL;
    size_t len = 0U;
    JsonWriteOpts wopts;
    memset(&wopts, 0, sizeof(wopts));
    wopts.trailing_nl = true;
    JsonError jerr = json_write_arena(root, ja, &txt, &len, &wopts);
    if (jerr != JSON_OK || txt == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_FORMAT, "sJson failed serializing HEF manifest");
    }

    char *owned = (char *)malloc(len + 1U);
    if (owned == NULL) {
        json_arena_destroy(ja);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM copying manifest JSON");
    }
    memcpy(owned, txt, len);
    owned[len] = '\0';
    json_arena_destroy(ja);

    *out_json = owned;
    *out_len  = len;
    return HEF_OK;
}

typedef struct {
    uint32_t       type;
    uint32_t       flags;
    uint32_t       version;
    const uint8_t *data;
    size_t         size;
    size_t         uncompressed_size;
} sec_input_t;

hef_status_t hef_container_encode(const hef_hla_prog_t *prog,
                                  const uint8_t *resources_slz, size_t resources_len,
                                  const char *security_policy,
                                  uint8_t **out_buf, size_t *out_len,
                                  hef_err_t *err) {
    if (prog == NULL || out_buf == NULL || out_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_encode");
    }
    if (!prog->is_canonical) {
        return hef_err_set(err, HEF_ERR_VERIFY,
                           "hef_container_encode requires canonical HLA program");
    }

    hef_status_t st = hef_hla_verify(prog, true, err);
    if (st != HEF_OK) {
        return st;
    }

    hef_fpm_t fpm;
    st = hef_fpm_build(prog, &fpm, err);
    if (st != HEF_OK) {
        return st;
    }

    uint8_t *fpm_buf = NULL;
    size_t   fpm_len = 0U;
    st = hef_fpm_serialize(&fpm, &fpm_buf, &fpm_len, err);
    if (st != HEF_OK) {
        hef_fpm_free(&fpm);
        return st;
    }

    uint8_t *code_buf = NULL;
    size_t   code_len = 0U;
    st = hef_hla_serialize_code(prog, &code_buf, &code_len, err);
    if (st != HEF_OK) {
        free(fpm_buf);
        hef_fpm_free(&fpm);
        return st;
    }

    bool has_res = (resources_slz != NULL && resources_len > 0U);
    char  *man_buf = NULL;
    size_t man_len = 0U;
    st = build_manifest_json(prog, &fpm, has_res, security_policy, &man_buf, &man_len, err);
    hef_fpm_free(&fpm);
    if (st != HEF_OK) {
        free(fpm_buf);
        free(code_buf);
        return st;
    }

    uint8_t imports_buf[12];
    wr_u32(imports_buf + 0U, (uint32_t)(prog->imports_mask & 0xFFFFFFFFULL));
    wr_u32(imports_buf + 4U, 1U); /* HEF SDK ABI v1 */
    wr_u32(imports_buf + 8U, (uint32_t)(prog->imports_mask >> 32U));

    sec_input_t secs[6];
    uint32_t sec_cnt = 0U;

    secs[sec_cnt++] = (sec_input_t){ HEF_SEC_MANIFEST,      0U, 1U, (const uint8_t *)man_buf, man_len, man_len };
    secs[sec_cnt++] = (sec_input_t){ HEF_SEC_FAST_PATH_MAP, 0U, 1U, fpm_buf, fpm_len, fpm_len };
    secs[sec_cnt++] = (sec_input_t){ HEF_SEC_HLA_CODE,      0U, 1U, code_buf, code_len, code_len };
    secs[sec_cnt++] = (sec_input_t){ HEF_SEC_RODATA,        0U, 1U, prog->rodata, prog->rodata_len, prog->rodata_len };
    secs[sec_cnt++] = (sec_input_t){ HEF_SEC_IMPORTS,       0U, 1U, imports_buf, sizeof(imports_buf), sizeof(imports_buf) };
    if (has_res) {
        secs[sec_cnt++] = (sec_input_t){ HEF_SEC_RESOURCES, 1U, 1U, resources_slz, resources_len, resources_len };
    }

    size_t dir_size = (size_t)sec_cnt * HEF_SECTION_DESC_SIZE;
    size_t cur_off  = align8((size_t)HEF_HEADER_SIZE + dir_size);
    size_t offsets[6];
    for (uint32_t i = 0; i < sec_cnt; ++i) {
        offsets[i] = cur_off;
        cur_off = align8(cur_off + secs[i].size);
    }
    size_t total_size = cur_off;

    if (total_size > HEF_MAX_CONTAINER_BYTES) {
        free(man_buf);
        free(fpm_buf);
        free(code_buf);
        return hef_err_set(err, HEF_ERR_LIMIT, "encoded HEF container exceeds max size");
    }

    uint8_t *buf = (uint8_t *)calloc(1U, total_size);
    if (buf == NULL) {
        free(man_buf);
        free(fpm_buf);
        free(code_buf);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating encoded HEF container");
    }

    /* Populate 64-byte section descriptors & copy section payloads:
     *   [0..3]   type (u32)
     *   [4..7]   flags (u32)
     *   [8..11]  version (u32)
     *   [12..15] reserved (u32)
     *   [16..23] offset (u64)
     *   [24..31] size (u64)
     *   [32..63] blake3 (32 bytes)
     */
    for (uint32_t i = 0; i < sec_cnt; ++i) {
        uint8_t *d = buf + HEF_HEADER_SIZE + ((size_t)i * HEF_SECTION_DESC_SIZE);
        fci_digest_t sdig;
        fci_blake3_hash(secs[i].data != NULL ? secs[i].data : (const uint8_t *)"",
                        secs[i].size, &sdig);
        wr_u32(d + 0U,  secs[i].type);
        wr_u32(d + 4U,  secs[i].flags);
        wr_u32(d + 8U,  secs[i].version);
        wr_u32(d + 12U, 0U);
        wr_u64(d + 16U, (uint64_t)offsets[i]);
        wr_u64(d + 24U, (uint64_t)secs[i].size);
        memcpy(d + 32U, sdig.bytes, FCI_BLAKE3_OUT_LEN);
        if (secs[i].size > 0U && secs[i].data != NULL) {
            memcpy(buf + offsets[i], secs[i].data, secs[i].size);
        }
    }

    /* Container-wide BLAKE3-256 over section table + all section payloads */
    fci_digest_t cdig;
    fci_blake3_hash(buf + HEF_HEADER_SIZE, total_size - HEF_HEADER_SIZE, &cdig);

    uint32_t flags = 0U;
    if (has_res) flags |= HEF_CONTAINER_FLAG_HAS_RESOURCES;
    if (prog->source_mode == HEF_HLA_MODE_SUPERSET) flags |= HEF_CONTAINER_FLAG_WAS_SUPERSET;

    wr_u32(buf + 0U,  HEF_CONTAINER_MAGIC);
    wr_u16(buf + 4U,  HEF_FORMAT_MAJOR);
    wr_u16(buf + 6U,  HEF_FORMAT_MINOR);
    wr_u32(buf + 8U,  flags);
    wr_u32(buf + 12U, sec_cnt);
    wr_u32(buf + 16U, prog->entry_func);
    wr_u32(buf + 20U, 0U);
    wr_u64(buf + 24U, (uint64_t)total_size);
    memcpy(buf + 32U, cdig.bytes, FCI_BLAKE3_OUT_LEN);

    uint32_t hcrc = compute_header_crc32c(buf);
    wr_u32(buf + 20U, hcrc);

    free(man_buf);
    free(fpm_buf);
    free(code_buf);

    *out_buf = buf;
    *out_len = total_size;
    return HEF_OK;
}

hef_status_t hef_container_decode(const uint8_t *buf, size_t len,
                                  hef_container_t *out,
                                  hef_err_t *err) {
    if (buf == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_decode");
    }
    memset(out, 0, sizeof(*out));

    if (len < HEF_HEADER_SIZE || len > HEF_MAX_CONTAINER_BYTES) {
        return hef_err_set(err, HEF_ERR_FORMAT, "invalid HEF container length (%zu)", len);
    }
    if (rd_u32(buf + 0U) != HEF_CONTAINER_MAGIC) {
        return hef_err_set(err, HEF_ERR_FORMAT, "invalid HEF container magic");
    }

    out->format_major  = rd_u16(buf + 4U);
    out->format_minor  = rd_u16(buf + 6U);
    out->flags         = rd_u32(buf + 8U);
    out->section_count = rd_u32(buf + 12U);
    out->entry_func    = rd_u32(buf + 16U);
    out->header_crc32c = rd_u32(buf + 20U);
    uint64_t total_sz  = rd_u64(buf + 24U);
    memcpy(out->container_blake3.bytes, buf + 32U, FCI_BLAKE3_OUT_LEN);

    if (out->format_major != HEF_FORMAT_MAJOR) {
        return hef_err_set(err, HEF_ERR_FORMAT, "unsupported HEF format major %u",
                           (unsigned)out->format_major);
    }
    if (total_sz != (uint64_t)len) {
        return hef_err_set(err, HEF_ERR_CORRUPT,
                           "HEF container size header mismatch (%llu != %zu)",
                           (unsigned long long)total_sz, len);
    }
    if (out->section_count == 0U || out->section_count > HEF_MAX_SECTIONS) {
        return hef_err_set(err, HEF_ERR_FORMAT, "invalid HEF section count %u", out->section_count);
    }

    /* 1. Verify header CRC32C */
    uint32_t actual_hcrc = compute_header_crc32c(buf);
    if (actual_hcrc != out->header_crc32c) {
        return hef_err_set(err, HEF_ERR_CORRUPT,
                           "HEF header CRC32C mismatch (expected 0x%08x, got 0x%08x)",
                           out->header_crc32c, actual_hcrc);
    }

    /* 2. Verify container-wide BLAKE3-256 */
    fci_digest_t actual_cdig;
    fci_blake3_hash(buf + HEF_HEADER_SIZE, len - HEF_HEADER_SIZE, &actual_cdig);
    if (!fci_digest_eq(&actual_cdig, &out->container_blake3)) {
        return hef_err_set(err, HEF_ERR_CORRUPT, "HEF container BLAKE3-256 digest mismatch");
    }

    size_t dir_end = HEF_HEADER_SIZE + ((size_t)out->section_count * HEF_SECTION_DESC_SIZE);
    if (dir_end > len) {
        return hef_err_set(err, HEF_ERR_FORMAT, "HEF section directory truncated");
    }

    const uint8_t *sec_man  = NULL; size_t sec_man_len  = 0U;
    const uint8_t *sec_fpm  = NULL; size_t sec_fpm_len  = 0U;
    const uint8_t *sec_code = NULL; size_t sec_code_len = 0U;
    const uint8_t *sec_ro   = NULL; size_t sec_ro_len   = 0U;
    const uint8_t *sec_imp  = NULL; size_t sec_imp_len  = 0U;
    const uint8_t *sec_res  = NULL; size_t sec_res_len  = 0U;
    const uint8_t *sec_sig  = NULL; size_t sec_sig_len  = 0U;
    uint32_t seen_mask = 0U;

    /* 3. Validate every section descriptor, bounds, overlaps, and per-section BLAKE3 */
    for (uint32_t i = 0; i < out->section_count; ++i) {
        const uint8_t *d = buf + HEF_HEADER_SIZE + ((size_t)i * HEF_SECTION_DESC_SIZE);
        hef_section_desc_t *sd = &out->sections[i];
        sd->type              = rd_u32(d + 0U);
        sd->flags             = rd_u32(d + 4U);
        sd->version           = rd_u32(d + 8U);
        sd->reserved          = rd_u32(d + 12U);
        sd->offset            = rd_u64(d + 16U);
        sd->size              = rd_u64(d + 24U);
        sd->uncompressed_size = sd->size;
        memcpy(sd->blake3.bytes, d + 32U, FCI_BLAKE3_OUT_LEN);

        if (sd->type < HEF_SEC_MANIFEST || sd->type > HEF_SEC_SIGNATURE) {
            return hef_err_set(err, HEF_ERR_FORMAT, "unknown HEF section type %u", sd->type);
        }
        uint32_t bit = 1U << sd->type;
        if ((seen_mask & bit) != 0U) {
            return hef_err_set(err, HEF_ERR_FORMAT, "duplicate HEF section type %u", sd->type);
        }
        seen_mask |= bit;

        if (sd->offset < (uint64_t)dir_end || sd->offset > (uint64_t)len ||
            sd->size > (uint64_t)len - sd->offset) {
            return hef_err_set(err, HEF_ERR_CORRUPT, "HEF section %u out of file bounds", sd->type);
        }

        /* Pairwise non-overlap check */
        for (uint32_t j = 0; j < i; ++j) {
            const hef_section_desc_t *prev = &out->sections[j];
            if (sd->size > 0U && prev->size > 0U) {
                uint64_t a0 = sd->offset, a1 = sd->offset + sd->size;
                uint64_t b0 = prev->offset, b1 = prev->offset + prev->size;
                if (a0 < b1 && b0 < a1) {
                    return hef_err_set(err, HEF_ERR_CORRUPT, "overlapping HEF sections %u and %u",
                                       prev->type, sd->type);
                }
            }
        }

        fci_digest_t sdig;
        fci_blake3_hash(buf + sd->offset, (size_t)sd->size, &sdig);
        if (!fci_digest_eq(&sdig, &sd->blake3)) {
            return hef_err_set(err, HEF_ERR_CORRUPT,
                               "HEF section %u BLAKE3-256 digest mismatch", sd->type);
        }

        switch (sd->type) {
            case HEF_SEC_MANIFEST:      sec_man  = buf + sd->offset; sec_man_len  = (size_t)sd->size; break;
            case HEF_SEC_FAST_PATH_MAP: sec_fpm  = buf + sd->offset; sec_fpm_len  = (size_t)sd->size; break;
            case HEF_SEC_HLA_CODE:      sec_code = buf + sd->offset; sec_code_len = (size_t)sd->size; break;
            case HEF_SEC_RODATA:        sec_ro   = buf + sd->offset; sec_ro_len   = (size_t)sd->size; break;
            case HEF_SEC_IMPORTS:       sec_imp  = buf + sd->offset; sec_imp_len  = (size_t)sd->size; break;
            case HEF_SEC_RESOURCES:     sec_res  = buf + sd->offset; sec_res_len  = (size_t)sd->size; break;
            case HEF_SEC_SIGNATURE:     sec_sig  = buf + sd->offset; sec_sig_len  = (size_t)sd->size; break;
            default: break;
        }
    }

    if (sec_man == NULL || sec_fpm == NULL || sec_code == NULL || sec_ro == NULL || sec_imp == NULL) {
        return hef_err_set(err, HEF_ERR_FORMAT, "HEF container missing mandatory section");
    }

    /* 4. Parse & validate sJson manifest */
    out->manifest_json = (char *)malloc(sec_man_len + 1U);
    if (out->manifest_json == NULL) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM copying manifest JSON");
    }
    memcpy(out->manifest_json, sec_man, sec_man_len);
    out->manifest_json[sec_man_len] = '\0';
    out->manifest_len = sec_man_len;

    JsonArena *ja = json_arena_create(NULL, 32U * 1024U);
    if (ja == NULL) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM creating sJson arena");
    }
    JsonError jerr = JSON_OK;
    JsonValue *root = json_parse(ja, out->manifest_json, out->manifest_len, &jerr);
    if (root == NULL || jerr != JSON_OK || !json_is_object(root)) {
        json_arena_destroy(ja);
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_FORMAT, "invalid sJson in HEF manifest section");
    }

    JsonValue *v = NULL;
    const char *sv = NULL;
    uint32_t sl = 0U;
    if (json_obj_get(root, "app_id", &v) == JSON_OK && json_get_string(v, &sv, &sl) == JSON_OK) {
        size_t n = sl < (sizeof(out->app_id) - 1U) ? (size_t)sl : (sizeof(out->app_id) - 1U);
        memcpy(out->app_id, sv, n);
        out->app_id[n] = '\0';
    }
    if (json_obj_get(root, "min_runtime_version", &v) == JSON_OK &&
        json_get_string(v, &sv, &sl) == JSON_OK) {
        size_t n = sl < (sizeof(out->min_runtime_version) - 1U)
                       ? (size_t)sl : (sizeof(out->min_runtime_version) - 1U);
        memcpy(out->min_runtime_version, sv, n);
        out->min_runtime_version[n] = '\0';
    }
    if (json_obj_get(root, "required_abi", &v) == JSON_OK &&
        json_get_string(v, &sv, &sl) == JSON_OK) {
        size_t n = sl < (sizeof(out->required_abi) - 1U)
                       ? (size_t)sl : (sizeof(out->required_abi) - 1U);
        memcpy(out->required_abi, sv, n);
        out->required_abi[n] = '\0';
    }
    if (json_obj_get(root, "security_policy", &v) == JSON_OK &&
        json_get_string(v, &sv, &sl) == JSON_OK) {
        size_t n = sl < (sizeof(out->security_policy) - 1U)
                       ? (size_t)sl : (sizeof(out->security_policy) - 1U);
        memcpy(out->security_policy, sv, n);
        out->security_policy[n] = '\0';
    }
    out->source_mode = ((out->flags & HEF_CONTAINER_FLAG_WAS_SUPERSET) != 0U)
                           ? HEF_HLA_MODE_SUPERSET : HEF_HLA_MODE_CLASSIC;
    json_arena_destroy(ja);

    /* 5. Decode Canonical HLA code + RODATA + IMPORTS and run strict verifier */
    hef_status_t st = hef_hla_deserialize_code(sec_code, sec_code_len, &out->prog, err);
    if (st != HEF_OK) {
        hef_container_free(out);
        return st;
    }
    if (out->prog.entry_func != out->entry_func) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_CORRUPT, "HEF header entry_func mismatches HLA code");
    }
    if (out->app_id[0] != '\0') {
        snprintf(out->prog.app_id, sizeof(out->prog.app_id), "%s", out->app_id);
    }
    out->prog.source_mode = out->source_mode;

    if (sec_ro_len > HEF_MAX_RODATA_BYTES) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_LIMIT, "HEF rodata section exceeds limit");
    }
    if (sec_ro_len > 0U) {
        out->prog.rodata = (uint8_t *)malloc(sec_ro_len);
        if (out->prog.rodata == NULL) {
            hef_container_free(out);
            return hef_err_set(err, HEF_ERR_NOMEM, "OOM copying HEF rodata");
        }
        memcpy(out->prog.rodata, sec_ro, sec_ro_len);
        out->prog.rodata_len = (uint32_t)sec_ro_len;
        out->prog.rodata_cap = (uint32_t)sec_ro_len;
    }

    if (sec_imp_len < 8U) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_FORMAT, "HEF imports section truncated");
    }
    uint64_t imp_lo = (uint64_t)rd_u32(sec_imp + 0U);
    uint64_t imp_hi = (sec_imp_len >= 12U) ? (uint64_t)rd_u32(sec_imp + 8U) : 0ULL;
    out->prog.imports_mask = imp_lo | (imp_hi << 32U);
    if (rd_u32(sec_imp + 4U) != 1U) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_FORMAT, "unsupported HEF imports ABI version");
    }

    st = hef_hla_verify(&out->prog, true, err);
    if (st != HEF_OK) {
        hef_container_free(out);
        return st;
    }

    /* 6. Decode and cross-verify Fast Path Map against verified HLA code */
    st = hef_fpm_deserialize(sec_fpm, sec_fpm_len, &out->fpm, err);
    if (st != HEF_OK) {
        hef_container_free(out);
        return st;
    }
    st = hef_fpm_verify(&out->fpm, &out->prog, err);
    if (st != HEF_OK) {
        hef_container_free(out);
        return st;
    }

    /* 7. Copy optional resources & parse HRES index if present */
    if (sec_res != NULL && sec_res_len > 0U) {
        out->resources_slz = (uint8_t *)malloc(sec_res_len);
        if (out->resources_slz == NULL) {
            hef_container_free(out);
            return hef_err_set(err, HEF_ERR_NOMEM, "OOM copying HEF resources");
        }
        memcpy(out->resources_slz, sec_res, sec_res_len);
        out->resources_len = sec_res_len;

        st = parse_hres_bundle(out->resources_slz, out->resources_len,
                               &out->res_entries, &out->res_count, err);
        if (st != HEF_OK) {
            hef_container_free(out);
            return st;
        }
    }

    /* 8. Verify optional Ed25519 signature section (strict rejection if invalid) */
    if (sec_sig != NULL) {
        if (sec_sig_len != HEF_SIG_SECTION_BYTES) {
            hef_container_free(out);
            return hef_err_set(err, HEF_ERR_SIG,
                               "HEF signature section has invalid size %zu (expected %u)",
                               sec_sig_len, HEF_SIG_SECTION_BYTES);
        }
        if (rd_u32(sec_sig + 0U) != HEF_SIG_MAGIC ||
            rd_u32(sec_sig + 4U) != HEF_SIG_ALG_ED25519) {
            hef_container_free(out);
            return hef_err_set(err, HEF_ERR_SIG, "unsupported HEF signature magic or algorithm");
        }
        out->has_signature = true;
        memcpy(out->sig_pubkey, sec_sig + 12U, HEF_ED25519_PUB_BYTES);
        memcpy(out->sig_bytes,  sec_sig + 44U, HEF_ED25519_SIG_BYTES);
        memcpy(out->sig_signer, sec_sig + 108U, sizeof(out->sig_signer));
        out->sig_signer[sizeof(out->sig_signer) - 1U] = '\0';

        uint8_t fp_hash[HEF_SHA256_BYTES];
        hef_sha256(out->sig_pubkey, HEF_ED25519_PUB_BYTES, fp_hash);
        hef_hex_encode(fp_hash, 8U, out->sig_fingerprint);

        uint8_t sig_msg[64];
        compute_signing_payload(out->sections, out->section_count,
                                out->format_major, out->format_minor,
                                out->flags, out->entry_func, sig_msg);
        if (!hef_ed25519_verify(sig_msg, sizeof(sig_msg), out->sig_pubkey, out->sig_bytes)) {
            hef_container_free(out);
            return hef_err_set(err, HEF_ERR_SIG,
                               "HEF Ed25519 signature verification failed (tampered container)");
        }
        out->signature_valid = true;
    } else if ((out->flags & HEF_CONTAINER_FLAG_SIGNED) != 0U) {
        hef_container_free(out);
        return hef_err_set(err, HEF_ERR_SIG,
                           "HEF header claims SIGNED but signature section is missing");
    }

    return HEF_OK;
}

hef_status_t hef_container_write_file_ex(const char *path,
                                         const hef_hla_prog_t *prog,
                                         const uint8_t *resources_blob, size_t resources_len,
                                         const char *security_policy,
                                         fci_digest_t *out_digest,
                                         hef_err_t *err) {
    if (path == NULL || prog == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_write_file_ex");
    }
    uint8_t *buf = NULL;
    size_t   len = 0U;
    hef_status_t st = hef_container_encode(prog, resources_blob, resources_len, security_policy,
                                           &buf, &len, err);
    if (st != HEF_OK) {
        return st;
    }
    if (out_digest != NULL) {
        fci_blake3_hash(buf, len, out_digest);
    }
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_write_file_atomic(path, buf, len, 0644U, &ferr) != FCI_OK) {
        free(buf);
        return hef_err_set(err, HEF_ERR_IO, "failed writing HEF container '%s': %s",
                           path, ferr.msg);
    }
    free(buf);
    return HEF_OK;
}

hef_status_t hef_container_write_file(const char *path,
                                      const hef_hla_prog_t *prog,
                                      const char *resource_dir_or_file,
                                      const char *security_policy,
                                      fci_digest_t *out_digest,
                                      hef_err_t *err) {
    if (path == NULL || prog == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_write_file");
    }

    uint8_t *res_buf = NULL;
    size_t   res_len = 0U;
    if (resource_dir_or_file != NULL && resource_dir_or_file[0] != '\0') {
        const char *tmp_root = hef_temp_dir();
        char tmp_slz[FCI_MAX_PATH];
        snprintf(tmp_slz, sizeof(tmp_slz), "%s/hef-res-%llu.slz",
                 tmp_root, (unsigned long long)fci_now_ns());
        const char *inputs[1] = { resource_dir_or_file };
        fci_err_t ferr;
        memset(&ferr, 0, sizeof(ferr));
        if (fci_archive_pack(tmp_slz, inputs, 1U, 1U, SLZ_CODEC_LZ4,
                             NULL, NULL, NULL, &ferr) != FCI_OK) {
            return hef_err_set(err, HEF_ERR_IO, "failed packing HEF resources with slibz: %s",
                               ferr.msg);
        }
        if (fci_read_file(tmp_slz, HEF_MAX_CONTAINER_BYTES, &res_buf, &res_len, &ferr) != FCI_OK) {
            (void)fci_remove_file(tmp_slz);
            return hef_err_set(err, HEF_ERR_IO, "failed reading packed resource slz: %s",
                               ferr.msg);
        }
        (void)fci_remove_file(tmp_slz);
    }

    uint8_t *buf = NULL;
    size_t   len = 0U;
    hef_status_t st = hef_container_encode(prog, res_buf, res_len, security_policy,
                                           &buf, &len, err);
    free(res_buf);
    if (st != HEF_OK) {
        return st;
    }

    if (out_digest != NULL) {
        fci_blake3_hash(buf, len, out_digest);
    }

    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_write_file_atomic(path, buf, len, 0644U, &ferr) != FCI_OK) {
        free(buf);
        return hef_err_set(err, HEF_ERR_IO, "failed writing HEF container '%s': %s",
                           path, ferr.msg);
    }
    free(buf);
    return HEF_OK;
}

hef_status_t hef_container_read_file(const char *path,
                                     hef_container_t *out,
                                     fci_digest_t *out_digest,
                                     hef_err_t *err) {
    if (path == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_read_file");
    }

    uint8_t  *raw = NULL;
    size_t    len = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(path, HEF_MAX_CONTAINER_BYTES, &raw, &len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed reading '%s': %s", path, ferr.msg);
    }

    if (out_digest != NULL) {
        fci_blake3_hash(raw, len, out_digest);
    }

    hef_status_t st = hef_container_decode(raw, len, out, err);
    free(raw);
    return st;
}

/* ============================================================================
 * Indexed HRES Embedded Resource Bundles
 * ============================================================================ */

hef_status_t hef_res_pack_bundle(const hef_resource_input_t *items, uint32_t count,
                                 uint8_t **out_buf, size_t *out_len,
                                 hef_err_t *err) {
    if (out_buf == NULL || out_len == NULL || (count > 0U && items == NULL)) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_res_pack_bundle");
    }
    if (count > HEF_MAX_RESOURCES) {
        return hef_err_set(err, HEF_ERR_LIMIT, "resource count %u exceeds max %u",
                           count, HEF_MAX_RESOURCES);
    }

    size_t table_end = HEF_RES_HEADER_SIZE + (size_t)count * HEF_RES_ENTRY_SIZE;
    size_t cur_off   = align8(table_end);
    size_t offsets[HEF_MAX_RESOURCES];
    for (uint32_t i = 0; i < count; ++i) {
        if (items[i].name == NULL || items[i].name[0] == '\0') {
            return hef_err_set(err, HEF_ERR_INVAL, "resource %u has empty name", i);
        }
        if (items[i].size > 0U && items[i].data == NULL) {
            return hef_err_set(err, HEF_ERR_INVAL, "resource %u has NULL data", i);
        }
        if (items[i].size > HEF_MAX_CONTAINER_BYTES / 2U) {
            return hef_err_set(err, HEF_ERR_LIMIT, "resource '%s' exceeds max size", items[i].name);
        }
        offsets[i] = cur_off;
        cur_off = align8(cur_off + items[i].size);
        if (cur_off > HEF_MAX_CONTAINER_BYTES / 2U) {
            return hef_err_set(err, HEF_ERR_LIMIT, "total resource bundle size exceeds limit");
        }
    }

    uint8_t *buf = (uint8_t *)calloc(1U, cur_off);
    if (buf == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating HRES resource bundle");
    }

    wr_u32(buf + 0U,  HEF_RES_MAGIC);
    wr_u32(buf + 4U,  1U);
    wr_u32(buf + 8U,  count);
    wr_u32(buf + 12U, 0U);

    for (uint32_t i = 0; i < count; ++i) {
        uint8_t *e = buf + HEF_RES_HEADER_SIZE + (size_t)i * HEF_RES_ENTRY_SIZE;
        size_t nlen = strlen(items[i].name);
        if (nlen >= HEF_MAX_RES_NAME) nlen = HEF_MAX_RES_NAME - 1U;
        memcpy(e, items[i].name, nlen);
        wr_u64(e + 64U, (uint64_t)offsets[i]);
        wr_u64(e + 72U, (uint64_t)items[i].size);
        uint32_t crc = fci_crc32c(items[i].data != NULL ? items[i].data : (const uint8_t *)"",
                                  items[i].size);
        wr_u32(e + 80U, crc);
        wr_u32(e + 84U, 0U);
        if (items[i].size > 0U) {
            memcpy(buf + offsets[i], items[i].data, items[i].size);
        }
    }

    *out_buf = buf;
    *out_len = cur_off;
    return HEF_OK;
}

bool hef_res_get_entry(const hef_container_t *c, uint32_t index,
                       const uint8_t **out_data, size_t *out_size,
                       const char **out_name) {
    if (c == NULL || c->resources_slz == NULL || c->res_entries == NULL ||
        index >= c->res_count) {
        return false;
    }
    const hef_resource_entry_t *e = &c->res_entries[index];
    if (e->offset > (uint64_t)c->resources_len ||
        e->size > (uint64_t)c->resources_len - e->offset) {
        return false;
    }
    if (out_data != NULL) *out_data = c->resources_slz + e->offset;
    if (out_size != NULL) *out_size = (size_t)e->size;
    if (out_name != NULL) *out_name = e->name;
    return true;
}

/* ============================================================================
 * Ed25519 Container Code Signing & Key I/O
 * ============================================================================ */

hef_status_t hef_container_sign_bytes(const uint8_t *in_hef, size_t in_len,
                                      const uint8_t sec_key[HEF_ED25519_SEC_BYTES],
                                      const char *signer,
                                      uint8_t **out_hef, size_t *out_len,
                                      hef_err_t *err) {
    if (in_hef == NULL || sec_key == NULL || out_hef == NULL || out_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_sign_bytes");
    }

    /* Validate input container thoroughly before signing */
    hef_container_t c;
    hef_status_t st = hef_container_decode(in_hef, in_len, &c, err);
    if (st != HEF_OK) {
        return st;
    }

    /* Collect all non-SIGNATURE sections verbatim */
    sec_input_t        secs[HEF_MAX_SECTIONS];
    hef_section_desc_t descs[HEF_MAX_SECTIONS];
    uint32_t           sec_cnt = 0U;
    for (uint32_t i = 0; i < c.section_count; ++i) {
        if (c.sections[i].type == HEF_SEC_SIGNATURE) {
            continue;
        }
        if (sec_cnt >= HEF_MAX_SECTIONS - 1U) {
            hef_container_free(&c);
            return hef_err_set(err, HEF_ERR_LIMIT, "too many sections to append signature");
        }
        descs[sec_cnt] = c.sections[i];
        secs[sec_cnt].type              = c.sections[i].type;
        secs[sec_cnt].flags             = c.sections[i].flags;
        secs[sec_cnt].version           = c.sections[i].version;
        secs[sec_cnt].data              = in_hef + c.sections[i].offset;
        secs[sec_cnt].size              = (size_t)c.sections[i].size;
        secs[sec_cnt].uncompressed_size = (size_t)c.sections[i].size;
        ++sec_cnt;
    }

    /* Compute canonical signing payload & Ed25519 signature */
    uint8_t sig_msg[64];
    compute_signing_payload(descs, sec_cnt, c.format_major, c.format_minor,
                            c.flags, c.entry_func, sig_msg);

    uint8_t sig_sec[HEF_SIG_SECTION_BYTES];
    memset(sig_sec, 0, sizeof(sig_sec));
    wr_u32(sig_sec + 0U, HEF_SIG_MAGIC);
    wr_u32(sig_sec + 4U, HEF_SIG_ALG_ED25519);
    wr_u32(sig_sec + 8U, 0U);
    memcpy(sig_sec + 12U, sec_key + HEF_ED25519_SEED_BYTES, HEF_ED25519_PUB_BYTES);
    hef_ed25519_sign(sig_msg, sizeof(sig_msg), sec_key, sig_sec + 44U);
    if (signer != NULL && signer[0] != '\0') {
        size_t slen = strlen(signer);
        if (slen >= 63U) slen = 63U;
        memcpy(sig_sec + 108U, signer, slen);
    }

    secs[sec_cnt].type              = HEF_SEC_SIGNATURE;
    secs[sec_cnt].flags             = 0U;
    secs[sec_cnt].version           = 1U;
    secs[sec_cnt].data              = sig_sec;
    secs[sec_cnt].size              = sizeof(sig_sec);
    secs[sec_cnt].uncompressed_size = sizeof(sig_sec);
    ++sec_cnt;

    size_t dir_size = (size_t)sec_cnt * HEF_SECTION_DESC_SIZE;
    size_t cur_off  = align8((size_t)HEF_HEADER_SIZE + dir_size);
    size_t offsets[HEF_MAX_SECTIONS];
    for (uint32_t i = 0; i < sec_cnt; ++i) {
        offsets[i] = cur_off;
        cur_off = align8(cur_off + secs[i].size);
    }
    size_t total_size = cur_off;

    uint16_t fmaj  = c.format_major;
    uint16_t fmin  = c.format_minor;
    uint32_t flags = c.flags | HEF_CONTAINER_FLAG_SIGNED;
    uint32_t entry = c.entry_func;
    hef_container_free(&c);

    if (total_size > HEF_MAX_CONTAINER_BYTES) {
        return hef_err_set(err, HEF_ERR_LIMIT, "signed HEF container exceeds max size");
    }

    uint8_t *buf = (uint8_t *)calloc(1U, total_size);
    if (buf == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating signed HEF container");
    }

    for (uint32_t i = 0; i < sec_cnt; ++i) {
        uint8_t *d = buf + HEF_HEADER_SIZE + ((size_t)i * HEF_SECTION_DESC_SIZE);
        fci_digest_t sdig;
        fci_blake3_hash(secs[i].data != NULL ? secs[i].data : (const uint8_t *)"",
                        secs[i].size, &sdig);
        wr_u32(d + 0U,  secs[i].type);
        wr_u32(d + 4U,  secs[i].flags);
        wr_u32(d + 8U,  secs[i].version);
        wr_u32(d + 12U, 0U);
        wr_u64(d + 16U, (uint64_t)offsets[i]);
        wr_u64(d + 24U, (uint64_t)secs[i].size);
        memcpy(d + 32U, sdig.bytes, FCI_BLAKE3_OUT_LEN);
        if (secs[i].size > 0U && secs[i].data != NULL) {
            memcpy(buf + offsets[i], secs[i].data, secs[i].size);
        }
    }

    fci_digest_t cdig;
    fci_blake3_hash(buf + HEF_HEADER_SIZE, total_size - HEF_HEADER_SIZE, &cdig);

    wr_u32(buf + 0U,  HEF_CONTAINER_MAGIC);
    wr_u16(buf + 4U,  fmaj);
    wr_u16(buf + 6U,  fmin);
    wr_u32(buf + 8U,  flags);
    wr_u32(buf + 12U, sec_cnt);
    wr_u32(buf + 16U, entry);
    wr_u32(buf + 20U, 0U);
    wr_u64(buf + 24U, (uint64_t)total_size);
    memcpy(buf + 32U, cdig.bytes, FCI_BLAKE3_OUT_LEN);

    uint32_t hcrc = compute_header_crc32c(buf);
    wr_u32(buf + 20U, hcrc);

    *out_hef = buf;
    *out_len = total_size;
    return HEF_OK;
}

hef_status_t hef_container_sign_file(const char *in_path, const char *out_path,
                                     const uint8_t sec_key[HEF_ED25519_SEC_BYTES],
                                     const char *signer,
                                     hef_err_t *err) {
    if (in_path == NULL || out_path == NULL || sec_key == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_container_sign_file");
    }
    uint8_t *raw = NULL;
    size_t   len = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(in_path, HEF_MAX_CONTAINER_BYTES, &raw, &len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed reading '%s': %s", in_path, ferr.msg);
    }

    uint8_t *signed_buf = NULL;
    size_t   signed_len = 0U;
    hef_status_t st = hef_container_sign_bytes(raw, len, sec_key, signer,
                                               &signed_buf, &signed_len, err);
    free(raw);
    if (st != HEF_OK) {
        return st;
    }

    if (fci_write_file_atomic(out_path, signed_buf, signed_len, 0644U, &ferr) != FCI_OK) {
        free(signed_buf);
        return hef_err_set(err, HEF_ERR_IO, "failed writing signed '%s': %s", out_path, ferr.msg);
    }
    free(signed_buf);
    return HEF_OK;
}

bool hef_container_matches_pubkey(const hef_container_t *c,
                                  const uint8_t expected_pub[HEF_ED25519_PUB_BYTES]) {
    if (c == NULL || expected_pub == NULL || !c->has_signature || !c->signature_valid) {
        return false;
    }
    return hef_ct_memeq(c->sig_pubkey, expected_pub, HEF_ED25519_PUB_BYTES);
}

hef_status_t hef_key_save_hex(const char *path, const uint8_t *key, size_t key_len,
                              const char *header_comment, hef_err_t *err) {
    if (path == NULL || key == NULL || key_len == 0U || key_len > 128U) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_key_save_hex");
    }
    char hex[257];
    hef_hex_encode(key, key_len, hex);
    char buf[512];
    int n = 0;
    if (header_comment != NULL && header_comment[0] != '\0') {
        n = snprintf(buf, sizeof(buf), "# %s\n%s\n", header_comment, hex);
    } else {
        n = snprintf(buf, sizeof(buf), "%s\n", hex);
    }
    hef_secure_zero(hex, sizeof(hex));
    if (n <= 0 || (size_t)n >= sizeof(buf)) {
        hef_secure_zero(buf, sizeof(buf));
        return hef_err_set(err, HEF_ERR_FORMAT, "failed formatting key file");
    }
    uint32_t mode = (key_len == HEF_ED25519_SEC_BYTES) ? 0600U : 0644U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    fci_status_t fst = fci_write_file_atomic(path, (const uint8_t *)buf, (size_t)n, mode, &ferr);
    hef_secure_zero(buf, sizeof(buf));
    if (fst != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed writing key file '%s': %s", path, ferr.msg);
    }
    return HEF_OK;
}

hef_status_t hef_key_load_hex(const char *path, uint8_t *out_key, size_t key_len,
                              hef_err_t *err) {
    if (path == NULL || out_key == NULL || key_len == 0U || key_len > 128U) {
        return hef_err_set(err, HEF_ERR_INVAL, "invalid arguments to hef_key_load_hex");
    }
    uint8_t *raw = NULL;
    size_t   len = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(path, 8192U, &raw, &len, &ferr) != FCI_OK) {
        return hef_err_set(err, HEF_ERR_IO, "failed reading key file '%s': %s", path, ferr.msg);
    }
    char *txt = (char *)malloc(len + 1U);
    if (txt == NULL) {
        hef_secure_zero(raw, len);
        free(raw);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM reading key file");
    }
    memcpy(txt, raw, len);
    txt[len] = '\0';
    hef_secure_zero(raw, len);
    free(raw);

    /* Find first non-comment, non-blank line */
    const char *p = txt;
    bool ok = false;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') ++p;
        if (*p == '\0') break;
        if (*p == '#') {
            while (*p != '\0' && *p != '\n') ++p;
            continue;
        }
        const char *line_start = p;
        while (*p != '\0' && *p != '\r' && *p != '\n') ++p;
        size_t llen = (size_t)(p - line_start);
        char line[320];
        if (llen < sizeof(line)) {
            memcpy(line, line_start, llen);
            line[llen] = '\0';
            ok = hef_hex_decode(line, out_key, key_len);
            hef_secure_zero(line, sizeof(line));
        }
        break;
    }
    hef_secure_zero(txt, len);
    free(txt);

    if (!ok) {
        hef_secure_zero(out_key, key_len);
        return hef_err_set(err, HEF_ERR_FORMAT,
                           "key file '%s' does not contain a valid %zu-byte hex key",
                           path, key_len);
    }
    return HEF_OK;
}
