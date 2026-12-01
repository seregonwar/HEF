/* HEF - HLA Program IR lifecycle, fixed-width encoding, and binary section I/O.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/hla.h"

#include <stdlib.h>
#include <string.h>

#define HEF_HLA_CODE_MAGIC 0x31414C48U /* "HLA1" */

void hef_hla_prog_init(hef_hla_prog_t *prog, const char *app_id, hef_hla_mode_t mode) {
    if (prog == NULL) {
        return;
    }
    memset(prog, 0, sizeof(*prog));
    if (app_id != NULL && app_id[0] != '\0') {
        size_t n = strlen(app_id);
        if (n >= sizeof(prog->app_id)) {
            n = sizeof(prog->app_id) - 1U;
        }
        memcpy(prog->app_id, app_id, n);
        prog->app_id[n] = '\0';
    } else {
        memcpy(prog->app_id, "hef.app", 8U);
    }
    prog->source_mode  = mode;
    prog->is_canonical = (mode == HEF_HLA_MODE_CLASSIC);
}

void hef_hla_prog_free(hef_hla_prog_t *prog) {
    if (prog == NULL) {
        return;
    }
    if (prog->funcs != NULL) {
        for (uint32_t i = 0U; i < prog->func_count; ++i) {
            free(prog->funcs[i].insts);
        }
        free(prog->funcs);
    }
    free(prog->rodata);
    memset(prog, 0, sizeof(*prog));
}

hef_status_t hef_hla_add_func(hef_hla_prog_t *prog, const char *name,
                              uint8_t param_count, uint32_t frame_size,
                              uint32_t *out_func_idx, hef_err_t *err) {
    if (prog == NULL || name == NULL || name[0] == '\0') {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "invalid function arguments");
        return HEF_ERR_INVALID_ARG;
    }
    if (prog->func_count >= HEF_MAX_FUNCTIONS) {
        hef_err_set(err, HEF_ERR_LIMIT, "maximum HLA function count exceeded");
        return HEF_ERR_LIMIT;
    }
    if (param_count > HEF_MAX_CALL_ARGS) {
        hef_err_set(err, HEF_ERR_VERIFY, "function '%s' exceeds max %u parameters",
                    name, HEF_MAX_CALL_ARGS);
        return HEF_ERR_VERIFY;
    }
    if (frame_size > HEF_MAX_FRAME_BYTES) {
        hef_err_set(err, HEF_ERR_LIMIT, "function '%s' frame size exceeds limit", name);
        return HEF_ERR_LIMIT;
    }
    if (hef_hla_find_func(prog, name) >= 0) {
        hef_err_set(err, HEF_ERR_PARSE, "duplicate HLA function '%s'", name);
        return HEF_ERR_PARSE;
    }

    if (prog->func_count == prog->func_cap) {
        uint32_t new_cap = (prog->func_cap == 0U) ? 8U : (prog->func_cap * 2U);
        if (new_cap > HEF_MAX_FUNCTIONS) {
            new_cap = HEF_MAX_FUNCTIONS;
        }
        hef_hla_func_t *nf = (hef_hla_func_t *)realloc(prog->funcs,
                                                       (size_t)new_cap * sizeof(hef_hla_func_t));
        if (nf == NULL) {
            hef_err_set(err, HEF_ERR_OOM, "out of memory allocating HLA function table");
            return HEF_ERR_OOM;
        }
        prog->funcs    = nf;
        prog->func_cap = new_cap;
    }

    uint32_t        idx = prog->func_count++;
    hef_hla_func_t *fn  = &prog->funcs[idx];
    memset(fn, 0, sizeof(*fn));

    size_t nlen = strlen(name);
    if (nlen >= sizeof(fn->name)) {
        nlen = sizeof(fn->name) - 1U;
    }
    memcpy(fn->name, name, nlen);
    fn->name[nlen]  = '\0';
    fn->param_count = param_count;
    fn->frame_size  = (frame_size + 15U) & ~15U;

    if (out_func_idx != NULL) {
        *out_func_idx = idx;
    }
    return HEF_OK;
}

hef_status_t hef_hla_emit(hef_hla_func_t *fn, const hef_hla_inst_t *inst, hef_err_t *err) {
    if (fn == NULL || inst == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null function or instruction");
        return HEF_ERR_INVALID_ARG;
    }
    if (fn->inst_count >= HEF_MAX_FUNC_INSTS) {
        hef_err_set(err, HEF_ERR_LIMIT, "function '%s' exceeds instruction limit", fn->name);
        return HEF_ERR_LIMIT;
    }
    if (fn->inst_count == fn->inst_cap) {
        uint32_t new_cap = (fn->inst_cap == 0U) ? 32U : (fn->inst_cap * 2U);
        if (new_cap > HEF_MAX_FUNC_INSTS) {
            new_cap = HEF_MAX_FUNC_INSTS;
        }
        hef_hla_inst_t *ni = (hef_hla_inst_t *)realloc(fn->insts,
                                                       (size_t)new_cap * sizeof(hef_hla_inst_t));
        if (ni == NULL) {
            hef_err_set(err, HEF_ERR_OOM, "out of memory growing HLA instruction stream");
            return HEF_ERR_OOM;
        }
        fn->insts    = ni;
        fn->inst_cap = new_cap;
    }
    fn->insts[fn->inst_count++] = *inst;
    return HEF_OK;
}

hef_status_t hef_hla_add_rodata(hef_hla_prog_t *prog, const void *data, uint32_t len,
                                uint32_t *out_offset, hef_err_t *err) {
    if (prog == NULL || (data == NULL && len > 0U)) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "invalid rodata arguments");
        return HEF_ERR_INVALID_ARG;
    }
    if (len > HEF_MAX_RODATA_BYTES || prog->rodata_len > HEF_MAX_RODATA_BYTES - len) {
        hef_err_set(err, HEF_ERR_LIMIT, "rodata section exceeds %u byte limit",
                    HEF_MAX_RODATA_BYTES);
        return HEF_ERR_LIMIT;
    }
    uint32_t off = prog->rodata_len;
    if (len > 0U) {
        uint32_t need = prog->rodata_len + len;
        if (need > prog->rodata_cap) {
            uint32_t new_cap = (prog->rodata_cap == 0U) ? 256U : prog->rodata_cap;
            while (new_cap < need) {
                if (new_cap > HEF_MAX_RODATA_BYTES / 2U) {
                    new_cap = HEF_MAX_RODATA_BYTES;
                    break;
                }
                new_cap *= 2U;
            }
            uint8_t *nb = (uint8_t *)realloc(prog->rodata, new_cap);
            if (nb == NULL) {
                hef_err_set(err, HEF_ERR_OOM, "out of memory growing rodata");
                return HEF_ERR_OOM;
            }
            prog->rodata     = nb;
            prog->rodata_cap = new_cap;
        }
        memcpy(prog->rodata + off, data, len);
        prog->rodata_len = need;
    }
    if (out_offset != NULL) {
        *out_offset = off;
    }
    return HEF_OK;
}

int32_t hef_hla_find_func(const hef_hla_prog_t *prog, const char *name) {
    if (prog == NULL || name == NULL) {
        return -1;
    }
    for (uint32_t i = 0U; i < prog->func_count; ++i) {
        if (strcmp(prog->funcs[i].name, name) == 0) {
            return (int32_t)i;
        }
    }
    return -1;
}

void hef_hla_inst_encode(const hef_hla_inst_t *inst, uint8_t out16[16]) {
    out16[0] = inst->opcode;
    out16[1] = inst->flags;
    out16[2] = inst->dst;
    out16[3] = inst->src1;
    out16[4] = inst->src2;
    out16[5] = inst->aux;
    hef_write_u16_le(out16 + 6U, inst->extra);
    hef_write_u64_le(out16 + 8U, (uint64_t)inst->imm);
}

void hef_hla_inst_decode(const uint8_t in16[16], hef_hla_inst_t *out) {
    out->opcode = in16[0];
    out->flags  = in16[1];
    out->dst    = in16[2];
    out->src1   = in16[3];
    out->src2   = in16[4];
    out->aux    = in16[5];
    out->extra  = hef_read_u16_le(in16 + 6U);
    out->imm    = (int64_t)hef_read_u64_le(in16 + 8U);
}

hef_status_t hef_hla_serialize_code(const hef_hla_prog_t *prog,
                                    uint8_t **out_buf, size_t *out_len,
                                    hef_err_t *err) {
    if (prog == NULL || out_buf == NULL || out_len == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "invalid serialize arguments");
        return HEF_ERR_INVALID_ARG;
    }

    /* Binary layout:
     *   [0..3]   magic "HLA1"
     *   [4..5]   hla_major (u16)
     *   [6..7]   hla_minor (u16)
     *   [8..11]  func_count (u32)
     *   [12..15] entry_func (u32)
     *   [16..19] imports_mask (u32)
     *   [20..23] flags (bit0 = is_canonical, bits 1..2 = source_mode)
     *   For each function:
     *     name_len (u16), param_count (u8), returns_vec (u8),
     *     frame_size (u32), inst_count (u32), name[name_len], insts[inst_count * 16]
     */
    size_t total = 24U;
    for (uint32_t i = 0U; i < prog->func_count; ++i) {
        const hef_hla_func_t *fn   = &prog->funcs[i];
        size_t                nlen = strlen(fn->name);
        total += 12U + nlen + ((size_t)fn->inst_count * 16U);
    }

    uint8_t *buf = (uint8_t *)malloc(total);
    if (buf == NULL) {
        hef_err_set(err, HEF_ERR_OOM, "out of memory serializing HLA code section");
        return HEF_ERR_OOM;
    }

    size_t   pos   = 0U;
    uint32_t flags = (prog->is_canonical ? 1U : 0U) | (((uint32_t)prog->source_mode & 3U) << 1U);
    hef_write_u32_le(buf + pos, HEF_HLA_CODE_MAGIC);
    pos += 4U;
    hef_write_u16_le(buf + pos, HEF_HLA_VERSION_MAJOR);
    pos += 2U;
    hef_write_u16_le(buf + pos, HEF_HLA_VERSION_MINOR);
    pos += 2U;
    hef_write_u32_le(buf + pos, prog->func_count);
    pos += 4U;
    hef_write_u32_le(buf + pos, prog->entry_func);
    pos += 4U;
    hef_write_u32_le(buf + pos, (uint32_t)(prog->imports_mask & 0xFFFFFFFFULL));
    pos += 4U;
    hef_write_u32_le(buf + pos, flags);
    pos += 4U;

    for (uint32_t i = 0U; i < prog->func_count; ++i) {
        const hef_hla_func_t *fn   = &prog->funcs[i];
        uint16_t              nlen = (uint16_t)strlen(fn->name);
        hef_write_u16_le(buf + pos, nlen);
        pos += 2U;
        buf[pos++] = fn->param_count;
        buf[pos++] = fn->returns_vec;
        hef_write_u32_le(buf + pos, fn->frame_size);
        pos += 4U;
        hef_write_u32_le(buf + pos, fn->inst_count);
        pos += 4U;
        if (nlen > 0U) {
            memcpy(buf + pos, fn->name, nlen);
            pos += nlen;
        }
        for (uint32_t j = 0U; j < fn->inst_count; ++j) {
            hef_hla_inst_encode(&fn->insts[j], buf + pos);
            pos += 16U;
        }
    }

    *out_buf = buf;
    *out_len = pos;
    return HEF_OK;
}

hef_status_t hef_hla_deserialize_code(const uint8_t *buf, size_t len,
                                      hef_hla_prog_t *prog,
                                      hef_err_t *err) {
    if (prog == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null output HLA program");
        return HEF_ERR_INVALID_ARG;
    }
    memset(prog, 0, sizeof(*prog));

    if (buf == NULL || len < 24U) {
        hef_err_set(err, HEF_ERR_FORMAT, "truncated HLA code section");
        return HEF_ERR_FORMAT;
    }

    uint32_t magic = hef_read_u32_le(buf + 0U);
    uint16_t major = hef_read_u16_le(buf + 4U);
    uint16_t minor = hef_read_u16_le(buf + 6U);
    if (magic != HEF_HLA_CODE_MAGIC) {
        hef_err_set(err, HEF_ERR_FORMAT, "invalid HLA code section magic 0x%08x", magic);
        return HEF_ERR_FORMAT;
    }
    if (major != HEF_HLA_VERSION_MAJOR || minor > HEF_HLA_VERSION_MINOR) {
        hef_err_set(err, HEF_ERR_UNSUP, "unsupported HLA version %u.%u", major, minor);
        return HEF_ERR_UNSUP;
    }

    uint32_t func_count   = hef_read_u32_le(buf + 8U);
    uint32_t entry_func   = hef_read_u32_le(buf + 12U);
    uint32_t imports_mask = hef_read_u32_le(buf + 16U);
    uint32_t flags        = hef_read_u32_le(buf + 20U);

    if (func_count == 0U || func_count > HEF_MAX_FUNCTIONS || entry_func >= func_count) {
        hef_err_set(err, HEF_ERR_FORMAT, "invalid HLA function count (%u) or entry (%u)",
                    func_count, entry_func);
        return HEF_ERR_FORMAT;
    }

    prog->entry_func   = entry_func;
    prog->imports_mask = imports_mask;
    prog->is_canonical = ((flags & 1U) != 0U);
    prog->source_mode  = (((flags >> 1U) & 3U) == (uint32_t)HEF_HLA_MODE_SUPERSET)
                             ? HEF_HLA_MODE_SUPERSET
                             : HEF_HLA_MODE_CLASSIC;

    hef_status_t st          = HEF_OK;
    size_t       pos         = 24U;
    uint32_t     total_insts = 0U;

    for (uint32_t i = 0U; i < func_count; ++i) {
        if (len - pos < 12U) {
            hef_err_set(err, HEF_ERR_FORMAT, "truncated HLA function header %u", i);
            st = HEF_ERR_FORMAT;
            goto fail;
        }
        uint16_t nlen        = hef_read_u16_le(buf + pos);
        uint8_t  param_count = buf[pos + 2U];
        uint8_t  returns_vec = buf[pos + 3U];
        uint32_t frame_size  = hef_read_u32_le(buf + pos + 4U);
        uint32_t inst_count  = hef_read_u32_le(buf + pos + 8U);
        pos += 12U;

        if (nlen == 0U || nlen >= HEF_MAX_FUNC_NAME || len - pos < (size_t)nlen) {
            hef_err_set(err, HEF_ERR_FORMAT, "invalid HLA function name length %u", nlen);
            st = HEF_ERR_FORMAT;
            goto fail;
        }
        char name_buf[HEF_MAX_FUNC_NAME];
        memcpy(name_buf, buf + pos, nlen);
        name_buf[nlen] = '\0';
        pos += nlen;

        if (inst_count == 0U || inst_count > HEF_MAX_FUNC_INSTS) {
            hef_err_set(err, HEF_ERR_FORMAT, "invalid instruction count %u in '%s'",
                        inst_count, name_buf);
            st = HEF_ERR_FORMAT;
            goto fail;
        }
        if (total_insts > HEF_MAX_TOTAL_INSTS - inst_count) {
            hef_err_set(err, HEF_ERR_LIMIT, "total HLA instruction count exceeds limit");
            st = HEF_ERR_LIMIT;
            goto fail;
        }
        total_insts += inst_count;

        size_t inst_bytes = (size_t)inst_count * 16U;
        if (len - pos < inst_bytes) {
            hef_err_set(err, HEF_ERR_FORMAT, "truncated instruction stream in '%s'", name_buf);
            st = HEF_ERR_FORMAT;
            goto fail;
        }

        uint32_t fidx = 0U;
        st = hef_hla_add_func(prog, name_buf, param_count, frame_size, &fidx, err);
        if (st != HEF_OK) {
            goto fail;
        }
        hef_hla_func_t *fn = &prog->funcs[fidx];
        fn->returns_vec    = returns_vec;
        fn->insts          = (hef_hla_inst_t *)malloc((size_t)inst_count * sizeof(hef_hla_inst_t));
        if (fn->insts == NULL) {
            hef_err_set(err, HEF_ERR_OOM, "out of memory decoding HLA instructions");
            st = HEF_ERR_OOM;
            goto fail;
        }
        fn->inst_cap   = inst_count;
        fn->inst_count = inst_count;
        for (uint32_t j = 0U; j < inst_count; ++j) {
            hef_hla_inst_decode(buf + pos, &fn->insts[j]);
            pos += 16U;
        }
    }

    if (pos != len) {
        hef_err_set(err, HEF_ERR_FORMAT, "trailing bytes (%zu) in HLA code section", len - pos);
        st = HEF_ERR_FORMAT;
        goto fail;
    }

    return HEF_OK;

fail:
    hef_hla_prog_free(prog);
    return st;
}
