/* HEF - Fast Path Map v1: precomputed CFG, call graph, capability flags & SaRCAsm integrity.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/format.h"
#include "hef/asm_kernels.h"

#include <stdlib.h>
#include <string.h>

/* Serialized FPM v1 fixed layout:
 * Header (48 bytes):
 *   [0..3]   magic           = HEF_FPM_MAGIC ("FPM1")
 *   [4..7]   version         = 1
 *   [8..11]  entry_func
 *   [12..15] func_count
 *   [16..19] total_insts
 *   [20..23] call_edge_count
 *   [24..27] bb_boundary_count
 *   [28..31] struct_checksum (hef_xor_fold32 over bytes [32..end))
 *   [32..39] mandatory_caps
 *   [40..47] optional_hw_caps
 * Function table: func_count * 64 bytes
 * Call edges:     call_edge_count * 4 bytes
 * BB boundaries:  bb_boundary_count * 4 bytes
 */
#define HEF_FPM_HDR_SIZE  48U
#define HEF_FPM_FUNC_SIZE 64U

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

static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

static uint64_t rd_u64(const uint8_t *p) {
    return (uint64_t)rd_u32(p) | ((uint64_t)rd_u32(p + 4) << 32U);
}

void hef_fpm_free(hef_fpm_t *fpm) {
    if (fpm == NULL) {
        return;
    }
    free(fpm->funcs);
    free(fpm->call_edges);
    free(fpm->bb_boundaries);
    memset(fpm, 0, sizeof(*fpm));
}

static bool op_is_ctrl_terminator(uint8_t op) {
    return op == HLA_OP_JMP || op == HLA_OP_JZ || op == HLA_OP_JNZ ||
           op == HLA_OP_RET;
}

static bool op_is_branch(uint8_t op) {
    return op == HLA_OP_JMP || op == HLA_OP_JZ || op == HLA_OP_JNZ;
}

static bool op_uses_vec_dst(uint8_t op) {
    return op == HLA_OP_VEC_LOAD_F32 || op == HLA_OP_VEC_SPLAT_F32 ||
           op == HLA_OP_VEC_ADD_F32 || op == HLA_OP_VEC_SUB_F32 ||
           op == HLA_OP_VEC_MUL_F32 || op == HLA_OP_VEC_INSERT_BITS;
}

static bool op_uses_vec_src(uint8_t op) {
    return op == HLA_OP_VEC_STORE_F32 || op == HLA_OP_VEC_ADD_F32 ||
           op == HLA_OP_VEC_SUB_F32 || op == HLA_OP_VEC_MUL_F32 ||
           op == HLA_OP_VEC_EXTRACT_BITS || op == HLA_OP_VEC_INSERT_BITS;
}

hef_status_t hef_fpm_build(const hef_hla_prog_t *prog, hef_fpm_t *out, hef_err_t *err) {
    if (prog == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_fpm_build");
    }
    memset(out, 0, sizeof(*out));
    if (prog->func_count == 0U || prog->entry_func >= prog->func_count) {
        return hef_err_set(err, HEF_ERR_VERIFY, "program has no valid entry function");
    }

    out->version          = HEF_FPM_VERSION;
    out->entry_func       = prog->entry_func;
    out->func_count       = prog->func_count;
    out->mandatory_caps   = HEF_CAP_NONE;
    out->optional_hw_caps = HEF_CAP_NONE;

    out->funcs = (hef_fpm_func_t *)calloc(prog->func_count, sizeof(hef_fpm_func_t));
    if (out->funcs == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating FPM function table");
    }

    uint32_t edge_cap = 32U;
    uint32_t bb_cap   = 64U;
    out->call_edges    = (uint32_t *)malloc((size_t)edge_cap * sizeof(uint32_t));
    out->bb_boundaries = (uint32_t *)malloc((size_t)bb_cap * sizeof(uint32_t));
    if (out->call_edges == NULL || out->bb_boundaries == NULL) {
        hef_fpm_free(out);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating FPM auxiliary arrays");
    }

    for (uint32_t fi = 0; fi < prog->func_count; ++fi) {
        const hef_hla_func_t *fn = &prog->funcs[fi];
        hef_fpm_func_t *ff = &out->funcs[fi];

        ff->func_id       = fi;
        ff->inst_count    = fn->inst_count;
        ff->frame_size    = fn->frame_size;
        ff->param_count   = fn->param_count;
        ff->callee_offset = out->call_edge_count;
        ff->cap_mask      = HEF_CAP_NONE;
        out->total_insts += fn->inst_count;

        /* Pack instructions in canonical 16-byte LE format for SaRCAsm scan & checksum */
        size_t code_bytes = (size_t)fn->inst_count * HEF_HLA_INST_BYTES;
        uint8_t *raw = NULL;
        if (code_bytes > 0U) {
            raw = (uint8_t *)malloc(code_bytes);
            if (raw == NULL) {
                hef_fpm_free(out);
                return hef_err_set(err, HEF_ERR_NOMEM, "OOM packing function instructions for FPM");
            }
            for (uint32_t pc = 0; pc < fn->inst_count; ++pc) {
                hef_hla_inst_encode(&fn->insts[pc], raw + ((size_t)pc * HEF_HLA_INST_BYTES));
            }
            hef_scan_opcodes(raw, (size_t)fn->inst_count, ff->op_counts);
            ff->code_checksum = hef_hla_checksum(raw, (size_t)fn->inst_count,
                                                 UINT64_C(0x48454646504D3100));
            free(raw);
        }

        uint8_t *is_bb = NULL;
        if (fn->inst_count > 0U) {
            is_bb = (uint8_t *)calloc(fn->inst_count, 1U);
            if (is_bb == NULL) {
                hef_fpm_free(out);
                return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating BB bitmap");
            }
            is_bb[0] = 1U;
        }

        uint8_t max_sr = (fn->param_count > 0U) ? (uint8_t)(fn->param_count - 1U) : 0U;
        uint8_t max_vr = 0U;

        for (uint32_t pc = 0; pc < fn->inst_count; ++pc) {
            const hef_hla_inst_t *in = &fn->insts[pc];
            uint8_t op = in->opcode;

            if (op_uses_vec_dst(op)) {
                if (in->dst < HEF_HLA_NUM_VREGS && in->dst > max_vr) max_vr = in->dst;
            } else if (op != HLA_OP_NOP && op != HLA_OP_FENCE &&
                       op != HLA_OP_JMP && op != HLA_OP_JZ && op != HLA_OP_JNZ &&
                       op != HLA_OP_RET && op != HLA_OP_HOSTCALL && op != HLA_OP_CALL &&
                       op != HLA_OP_STORE64 && op != HLA_OP_STORE32 &&
                       op != HLA_OP_GSTORE64 && op != HLA_OP_GSTORE32 &&
                       op != HLA_OP_VEC_STORE_F32) {
                if (in->dst < HEF_HLA_NUM_REGS && in->dst > max_sr) max_sr = in->dst;
            }
            if (op_uses_vec_src(op)) {
                if (op == HLA_OP_VEC_STORE_F32) {
                    if (in->src2 < HEF_HLA_NUM_VREGS && in->src2 > max_vr) max_vr = in->src2;
                    if (in->src1 < HEF_HLA_NUM_REGS && in->src1 > max_sr) max_sr = in->src1;
                } else if (op == HLA_OP_VEC_INSERT_BITS) {
                    if (in->src1 < HEF_HLA_NUM_VREGS && in->src1 > max_vr) max_vr = in->src1;
                    if (in->src2 < HEF_HLA_NUM_REGS && in->src2 > max_sr) max_sr = in->src2;
                } else {
                    if (in->src1 < HEF_HLA_NUM_VREGS && in->src1 > max_vr) max_vr = in->src1;
                    if (op != HLA_OP_VEC_EXTRACT_BITS &&
                        in->src2 < HEF_HLA_NUM_VREGS && in->src2 > max_vr) {
                        max_vr = in->src2;
                    }
                }
            } else {
                if (in->src1 < HEF_HLA_NUM_REGS && in->src1 > max_sr) max_sr = in->src1;
                if (in->src2 < HEF_HLA_NUM_REGS && in->src2 > max_sr) max_sr = in->src2;
            }

            if (op == HLA_OP_GLOAD64 || op == HLA_OP_GSTORE64 ||
                op == HLA_OP_GLOAD32 || op == HLA_OP_GSTORE32 ||
                op == HLA_OP_VEC_LOAD_F32 || op == HLA_OP_VEC_STORE_F32) {
                ff->cap_mask |= HEF_CAP_MEMORY;
                out->mandatory_caps |= HEF_CAP_MEMORY;
            }
            if (op == HLA_OP_FENCE) {
                ff->cap_mask |= HEF_CAP_FENCE;
                out->mandatory_caps |= HEF_CAP_FENCE;
            }
            if (op >= 0x80U && op <= 0x9FU) {
                ff->cap_mask |= HEF_CAP_SIMD_F32;
                out->optional_hw_caps |= HEF_CAP_SIMD_F32;
            }
            if (op == HLA_OP_HOSTCALL) {
                ff->cap_mask |= HEF_CAP_HOSTCALL;
                out->mandatory_caps |= HEF_CAP_HOSTCALL;
                if (hef_sdk_call_is_ui(in->imm)) {
                    ff->cap_mask |= HEF_CAP_UI;
                    out->mandatory_caps |= HEF_CAP_UI;
                } else if (in->imm >= (int64_t)HEF_SDK_RES_COUNT &&
                           in->imm <= (int64_t)HEF_SDK_RES_READ) {
                    ff->cap_mask |= HEF_CAP_RESOURCES;
                    out->mandatory_caps |= HEF_CAP_RESOURCES;
                } else if (in->imm == (int64_t)HEF_SDK_KV_GET ||
                           in->imm == (int64_t)HEF_SDK_KV_SET) {
                    ff->cap_mask |= HEF_CAP_KV_STORE;
                    out->mandatory_caps |= HEF_CAP_KV_STORE;
                }
            }

            if (op == HLA_OP_CALL) {
                ff->cap_mask |= HEF_CAP_CALLS;
                out->mandatory_caps |= HEF_CAP_CALLS;
                uint32_t callee = (uint32_t)in->imm;
                if (out->call_edge_count == edge_cap) {
                    uint32_t ncap = edge_cap * 2U;
                    uint32_t *ne = (uint32_t *)realloc(out->call_edges, (size_t)ncap * sizeof(uint32_t));
                    if (ne == NULL) {
                        free(is_bb);
                        hef_fpm_free(out);
                        return hef_err_set(err, HEF_ERR_NOMEM, "OOM growing FPM call_edges");
                    }
                    out->call_edges = ne;
                    edge_cap = ncap;
                }
                out->call_edges[out->call_edge_count++] = callee;
                ff->callee_count++;
                if (pc + 1U < fn->inst_count) {
                    is_bb[pc + 1U] = 1U;
                }
            } else if (op_is_branch(op)) {
                if (in->imm >= 0 && (uint64_t)in->imm < (uint64_t)fn->inst_count) {
                    is_bb[(uint32_t)in->imm] = 1U;
                }
                if (pc + 1U < fn->inst_count) {
                    is_bb[pc + 1U] = 1U;
                }
            } else if (op_is_ctrl_terminator(op)) {
                if (pc + 1U < fn->inst_count) {
                    is_bb[pc + 1U] = 1U;
                }
            }
        }

        ff->max_scalar_reg = max_sr;
        ff->max_vec_reg    = max_vr;

        for (uint32_t pc = 0; pc < fn->inst_count; ++pc) {
            if (is_bb != NULL && is_bb[pc] != 0U) {
                ff->bb_count++;
                if (out->bb_boundary_count == bb_cap) {
                    uint32_t ncap = bb_cap * 2U;
                    uint32_t *nb = (uint32_t *)realloc(out->bb_boundaries, (size_t)ncap * sizeof(uint32_t));
                    if (nb == NULL) {
                        free(is_bb);
                        hef_fpm_free(out);
                        return hef_err_set(err, HEF_ERR_NOMEM, "OOM growing FPM bb_boundaries");
                    }
                    out->bb_boundaries = nb;
                    bb_cap = ncap;
                }
                out->bb_boundaries[out->bb_boundary_count++] =
                    ((fi & 0xFFFFU) << 16U) | (pc & 0xFFFFU);
            }
        }
        free(is_bb);
    }

    /* BFS from entry_func to mark startup-reachable functions (startup_priority = 1) */
    uint32_t *queue = (uint32_t *)malloc((size_t)prog->func_count * sizeof(uint32_t));
    if (queue == NULL) {
        hef_fpm_free(out);
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating FPM BFS queue");
    }
    uint32_t qh = 0U, qt = 0U;
    out->funcs[prog->entry_func].startup_priority = 1U;
    queue[qt++] = prog->entry_func;
    while (qh < qt) {
        uint32_t u = queue[qh++];
        const hef_fpm_func_t *fu = &out->funcs[u];
        for (uint32_t ei = 0; ei < fu->callee_count; ++ei) {
            uint32_t v = out->call_edges[fu->callee_offset + ei];
            if (v < prog->func_count && out->funcs[v].startup_priority == 0U) {
                out->funcs[v].startup_priority = 1U;
                queue[qt++] = v;
            }
        }
    }
    free(queue);

    /* Compute struct_checksum over serialized body via SaRCAsm hef_xor_fold32 */
    uint8_t *tmp_buf = NULL;
    size_t   tmp_len = 0U;
    hef_status_t st = hef_fpm_serialize(out, &tmp_buf, &tmp_len, err);
    if (st != HEF_OK) {
        hef_fpm_free(out);
        return st;
    }
    out->struct_checksum = rd_u32(tmp_buf + 28U);
    free(tmp_buf);
    return HEF_OK;
}

hef_status_t hef_fpm_serialize(const hef_fpm_t *fpm, uint8_t **out_buf, size_t *out_len, hef_err_t *err) {
    if (fpm == NULL || out_buf == NULL || out_len == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_fpm_serialize");
    }
    if (fpm->func_count > HEF_MAX_FUNCS) {
        return hef_err_set(err, HEF_ERR_LIMIT, "FPM func_count exceeds limit");
    }

    size_t total = HEF_FPM_HDR_SIZE
                   + ((size_t)fpm->func_count * HEF_FPM_FUNC_SIZE)
                   + ((size_t)fpm->call_edge_count * 4U)
                   + ((size_t)fpm->bb_boundary_count * 4U);
    uint8_t *buf = (uint8_t *)calloc(1U, total);
    if (buf == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM serializing FPM");
    }

    wr_u32(buf + 0U,  HEF_FPM_MAGIC);
    wr_u32(buf + 4U,  fpm->version);
    wr_u32(buf + 8U,  fpm->entry_func);
    wr_u32(buf + 12U, fpm->func_count);
    wr_u32(buf + 16U, fpm->total_insts);
    wr_u32(buf + 20U, fpm->call_edge_count);
    wr_u32(buf + 24U, fpm->bb_boundary_count);
    wr_u32(buf + 28U, 0U); /* placeholder for struct_checksum */
    wr_u64(buf + 32U, fpm->mandatory_caps);
    wr_u64(buf + 40U, fpm->optional_hw_caps);

    size_t off = HEF_FPM_HDR_SIZE;
    for (uint32_t i = 0; i < fpm->func_count; ++i) {
        const hef_fpm_func_t *f = &fpm->funcs[i];
        uint8_t *p = buf + off;
        wr_u32(p + 0U,  f->func_id);
        wr_u32(p + 4U,  f->inst_count);
        wr_u32(p + 8U,  f->bb_count);
        wr_u32(p + 12U, f->callee_offset);
        wr_u32(p + 16U, f->callee_count);
        wr_u32(p + 20U, f->frame_size);
        p[24U] = f->param_count;
        p[25U] = f->max_scalar_reg;
        p[26U] = f->max_vec_reg;
        p[27U] = f->startup_priority;
        wr_u32(p + 28U, f->op_counts[0]);
        wr_u32(p + 32U, f->op_counts[1]);
        wr_u32(p + 36U, f->op_counts[2]);
        wr_u32(p + 40U, f->op_counts[3]);
        wr_u32(p + 44U, 0U);
        wr_u64(p + 48U, f->cap_mask);
        wr_u64(p + 56U, f->code_checksum);
        off += HEF_FPM_FUNC_SIZE;
    }

    for (uint32_t i = 0; i < fpm->call_edge_count; ++i) {
        wr_u32(buf + off, fpm->call_edges[i]);
        off += 4U;
    }
    for (uint32_t i = 0; i < fpm->bb_boundary_count; ++i) {
        wr_u32(buf + off, fpm->bb_boundaries[i]);
        off += 4U;
    }

    uint32_t fold = hef_xor_fold32(buf + 32U, total - 32U);
    wr_u32(buf + 28U, fold);

    *out_buf = buf;
    *out_len = total;
    return HEF_OK;
}

hef_status_t hef_fpm_deserialize(const uint8_t *buf, size_t len, hef_fpm_t *out, hef_err_t *err) {
    if (buf == NULL || out == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_fpm_deserialize");
    }
    memset(out, 0, sizeof(*out));
    if (len < HEF_FPM_HDR_SIZE) {
        return hef_err_set(err, HEF_ERR_FORMAT, "FPM section truncated");
    }
    if (rd_u32(buf + 0U) != HEF_FPM_MAGIC) {
        return hef_err_set(err, HEF_ERR_FORMAT, "invalid FPM magic");
    }
    uint32_t ver = rd_u32(buf + 4U);
    if (ver != 1U) {
        return hef_err_set(err, HEF_ERR_FORMAT, "unsupported FPM version %u", ver);
    }

    out->version           = ver;
    out->entry_func        = rd_u32(buf + 8U);
    out->func_count        = rd_u32(buf + 12U);
    out->total_insts       = rd_u32(buf + 16U);
    out->call_edge_count   = rd_u32(buf + 20U);
    out->bb_boundary_count = rd_u32(buf + 24U);
    out->struct_checksum   = rd_u32(buf + 28U);
    out->mandatory_caps    = rd_u64(buf + 32U);
    out->optional_hw_caps  = rd_u64(buf + 40U);

    if (out->func_count == 0U || out->func_count > HEF_MAX_FUNCS ||
        out->call_edge_count > HEF_MAX_TOTAL_INSTS ||
        out->bb_boundary_count > HEF_MAX_TOTAL_INSTS) {
        return hef_err_set(err, HEF_ERR_LIMIT, "FPM counts exceed limits");
    }

    size_t expected = HEF_FPM_HDR_SIZE
                      + ((size_t)out->func_count * HEF_FPM_FUNC_SIZE)
                      + ((size_t)out->call_edge_count * 4U)
                      + ((size_t)out->bb_boundary_count * 4U);
    if (len != expected) {
        return hef_err_set(err, HEF_ERR_FORMAT, "FPM length mismatch (%zu != %zu)", len, expected);
    }

    uint32_t actual_fold = hef_xor_fold32(buf + 32U, len - 32U);
    if (actual_fold != out->struct_checksum) {
        return hef_err_set(err, HEF_ERR_CORRUPT,
                           "FPM struct checksum mismatch (expected 0x%08x, got 0x%08x)",
                           out->struct_checksum, actual_fold);
    }

    out->funcs = (hef_fpm_func_t *)calloc(out->func_count, sizeof(hef_fpm_func_t));
    if (out->funcs == NULL) {
        return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating FPM funcs");
    }

    size_t off = HEF_FPM_HDR_SIZE;
    for (uint32_t i = 0; i < out->func_count; ++i) {
        hef_fpm_func_t *f = &out->funcs[i];
        const uint8_t *p = buf + off;
        f->func_id          = rd_u32(p + 0U);
        f->inst_count       = rd_u32(p + 4U);
        f->bb_count         = rd_u32(p + 8U);
        f->callee_offset    = rd_u32(p + 12U);
        f->callee_count     = rd_u32(p + 16U);
        f->frame_size       = rd_u32(p + 20U);
        f->param_count      = p[24U];
        f->max_scalar_reg   = p[25U];
        f->max_vec_reg      = p[26U];
        f->startup_priority = p[27U];
        f->op_counts[0]     = rd_u32(p + 28U);
        f->op_counts[1]     = rd_u32(p + 32U);
        f->op_counts[2]     = rd_u32(p + 36U);
        f->op_counts[3]     = rd_u32(p + 40U);
        f->cap_mask         = rd_u64(p + 48U);
        f->code_checksum    = rd_u64(p + 56U);
        if ((uint64_t)f->callee_offset + (uint64_t)f->callee_count > (uint64_t)out->call_edge_count) {
            hef_fpm_free(out);
            return hef_err_set(err, HEF_ERR_CORRUPT, "FPM callee range out of bounds");
        }
        off += HEF_FPM_FUNC_SIZE;
    }

    if (out->call_edge_count > 0U) {
        out->call_edges = (uint32_t *)malloc((size_t)out->call_edge_count * sizeof(uint32_t));
        if (out->call_edges == NULL) {
            hef_fpm_free(out);
            return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating FPM call_edges");
        }
        for (uint32_t i = 0; i < out->call_edge_count; ++i) {
            out->call_edges[i] = rd_u32(buf + off);
            off += 4U;
        }
    }

    if (out->bb_boundary_count > 0U) {
        out->bb_boundaries = (uint32_t *)malloc((size_t)out->bb_boundary_count * sizeof(uint32_t));
        if (out->bb_boundaries == NULL) {
            hef_fpm_free(out);
            return hef_err_set(err, HEF_ERR_NOMEM, "OOM allocating FPM bb_boundaries");
        }
        for (uint32_t i = 0; i < out->bb_boundary_count; ++i) {
            out->bb_boundaries[i] = rd_u32(buf + off);
            off += 4U;
        }
    }

    return HEF_OK;
}

hef_status_t hef_fpm_verify(const hef_fpm_t *fpm, const hef_hla_prog_t *prog, hef_err_t *err) {
    if (fpm == NULL || prog == NULL) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL argument to hef_fpm_verify");
    }

    hef_fpm_t rebuilt;
    hef_status_t st = hef_fpm_build(prog, &rebuilt, err);
    if (st != HEF_OK) {
        return st;
    }

    bool ok = (fpm->version == rebuilt.version) &&
              (fpm->entry_func == rebuilt.entry_func) &&
              (fpm->func_count == rebuilt.func_count) &&
              (fpm->total_insts == rebuilt.total_insts) &&
              (fpm->call_edge_count == rebuilt.call_edge_count) &&
              (fpm->bb_boundary_count == rebuilt.bb_boundary_count) &&
              (fpm->mandatory_caps == rebuilt.mandatory_caps) &&
              (fpm->optional_hw_caps == rebuilt.optional_hw_caps) &&
              (fpm->struct_checksum == rebuilt.struct_checksum);

    for (uint32_t i = 0; ok && i < fpm->func_count; ++i) {
        const hef_fpm_func_t *a = &fpm->funcs[i];
        const hef_fpm_func_t *b = &rebuilt.funcs[i];
        if (a->func_id != b->func_id || a->inst_count != b->inst_count ||
            a->bb_count != b->bb_count || a->callee_offset != b->callee_offset ||
            a->callee_count != b->callee_count || a->frame_size != b->frame_size ||
            a->param_count != b->param_count || a->startup_priority != b->startup_priority ||
            a->op_counts[0] != b->op_counts[0] || a->op_counts[1] != b->op_counts[1] ||
            a->op_counts[2] != b->op_counts[2] || a->op_counts[3] != b->op_counts[3] ||
            a->cap_mask != b->cap_mask || a->code_checksum != b->code_checksum) {
            ok = false;
        }
    }

    hef_fpm_free(&rebuilt);
    if (!ok) {
        return hef_err_set(err, HEF_ERR_CORRUPT,
                           "Fast Path Map does not match verified HLA code section");
    }
    return HEF_OK;
}
