/* HEF - HLA Superset -> Canonical HLA lowering and canonical IR optimizer.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/asm_kernels.h"
#include "hef/hla.h"

#include <stdlib.h>
#include <string.h>

static uint8_t hef_pick_sreg(uint8_t a, uint8_t b, uint8_t c, uint8_t d) {
    for (int r = (int)HEF_HLA_NUM_SREGS - 1; r >= 0; --r) {
        uint8_t u = (uint8_t)r;
        if (u != a && u != b && u != c && u != d) {
            return u;
        }
    }
    return 15U;
}

static uint8_t hef_pick_vreg(uint8_t a, uint8_t b, uint8_t c) {
    for (int r = (int)HEF_HLA_NUM_VREGS - 1; r >= 0; --r) {
        uint8_t u = (uint8_t)r;
        if (u != a && u != b && u != c) {
            return u;
        }
    }
    return 7U;
}

static hef_hla_inst_t hef_mk(uint8_t op, uint8_t dst, uint8_t s1, uint8_t s2,
                             uint8_t aux, int64_t imm) {
    hef_hla_inst_t i;
    memset(&i, 0, sizeof(i));
    i.opcode = op;
    i.dst    = dst;
    i.src1   = s1;
    i.src2   = s2;
    i.aux    = aux;
    i.imm    = imm;
    return i;
}

static hef_status_t hef_lower_func(hef_hla_func_t *fn, hef_err_t *err) {
    bool has_super = false;
    for (uint32_t i = 0U; i < fn->inst_count; ++i) {
        if (fn->insts[i].opcode >= 0xA0U) {
            has_super = true;
            break;
        }
    }
    if (!has_super) {
        return HEF_OK;
    }

    uint32_t *pc_map = (uint32_t *)malloc(((size_t)fn->inst_count + 1U) * sizeof(uint32_t));
    if (pc_map == NULL) {
        hef_err_set(err, HEF_ERR_OOM, "out of memory allocating lowering pc map");
        return HEF_ERR_OOM;
    }

    hef_hla_func_t out;
    memset(&out, 0, sizeof(out));
    memcpy(out.name, fn->name, sizeof(out.name));
    out.param_count = fn->param_count;
    out.returns_vec = fn->returns_vec;
    out.frame_size  = fn->frame_size;

    hef_status_t st = HEF_OK;

    for (uint32_t i = 0U; i < fn->inst_count; ++i) {
        pc_map[i]               = out.inst_count;
        const hef_hla_inst_t in = fn->insts[i];
        hef_hla_inst_t       tmp;

        switch ((hef_hla_op_t)in.opcode) {
        case HLA_OP_SUPER_MADD: {
            uint8_t rt = hef_pick_sreg(in.dst, in.src1, in.src2, 0xFFU);
            tmp = hef_mk(HLA_OP_MUL, rt, in.src1, in.src2, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_ADD, in.dst, in.dst, rt, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            break;
        }
        case HLA_OP_SUPER_MIN_I64:
        case HLA_OP_SUPER_MAX_I64: {
            uint8_t  rt     = hef_pick_sreg(in.dst, in.src1, in.src2, 0xFFU);
            uint8_t  cmp_op = (in.opcode == HLA_OP_SUPER_MIN_I64) ? HLA_OP_CMP_LT : HLA_OP_CMP_GT;
            uint32_t base   = out.inst_count;
            /* base+0: cmp_lt/gt rt, src1, src2
             * base+1: jz rt, base+4
             * base+2: mov dst, src1
             * base+3: jmp base+5
             * base+4: mov dst, src2
             * base+5: nop
             */
            tmp = hef_mk(cmp_op, rt, in.src1, in.src2, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_JZ, 0U, rt, 0U, 0U, (int64_t)(base + 4U));
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_MOV, in.dst, in.src1, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_JMP, 0U, 0U, 0U, 0U, (int64_t)(base + 5U));
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_MOV, in.dst, in.src2, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            break;
        }
        case HLA_OP_SUPER_VEC_FMA: {
            /* Deterministic IEEE-754 mul + add (exact parity across x86-64 SSE2 and ARM64 NEON) */
            uint8_t vt = hef_pick_vreg(in.dst, in.src1, in.src2);
            tmp = hef_mk(HLA_OP_VEC_MUL_F32, vt, in.src1, in.src2, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_ADD_F32, in.dst, in.dst, vt, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            break;
        }
        case HLA_OP_SUPER_VEC_DOT: {
            /* Canonical horizontal dot product: ((p0 + p1) + (p2 + p3)) */
            uint8_t vp  = hef_pick_vreg(in.src1, in.src2, 0xFFU);
            uint8_t vs  = hef_pick_vreg(in.src1, in.src2, vp);
            uint8_t rt0 = hef_pick_sreg(in.dst, 0xFFU, 0xFFU, 0xFFU);
            uint8_t rt1 = hef_pick_sreg(in.dst, rt0, 0xFFU, 0xFFU);

            tmp = hef_mk(HLA_OP_VEC_MUL_F32, vp, in.src1, in.src2, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_EXTRACT_BITS, rt0, vp, 0U, 1U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_EXTRACT_BITS, rt1, vp, 0U, 3U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_SPLAT_F32, vs, 0U, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_INSERT_BITS, vs, vs, rt0, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_INSERT_BITS, vs, vs, rt1, 2U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_ADD_F32, vp, vp, vs, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_EXTRACT_BITS, rt0, vp, 0U, 2U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_INSERT_BITS, vs, vs, rt0, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_ADD_F32, vp, vp, vs, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_VEC_EXTRACT_BITS, in.dst, vp, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            break;
        }
        case HLA_OP_SUPER_MEM_ZERO: {
            if (in.imm < 0 || (in.imm % 8) != 0 || in.imm > (int64_t)HEF_SCRATCH_MEM_BYTES) {
                hef_err_set(err, HEF_ERR_VERIFY,
                            "super_mem_zero size %lld must be multiple of 8 <= %u",
                            (long long)in.imm, HEF_SCRATCH_MEM_BYTES);
                st = HEF_ERR_VERIFY;
                goto fail;
            }
            if (in.imm == 0) {
                tmp = hef_mk(HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
                if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
                break;
            }
            uint8_t  rzero = hef_pick_sreg(in.src1, 0xFFU, 0xFFU, 0xFFU);
            uint8_t  rcnt  = hef_pick_sreg(in.src1, rzero, 0xFFU, 0xFFU);
            uint8_t  rptr  = hef_pick_sreg(in.src1, rzero, rcnt, 0xFFU);
            uint32_t base  = out.inst_count;
            /* base+0: movi rzero, 0
             * base+1: movi rcnt, imm
             * base+2: mov  rptr, src1
             * base+3: jz   rcnt, base+8
             * base+4: gstore64 rptr, rzero, 0
             * base+5: addi rptr, rptr, 8
             * base+6: addi rcnt, rcnt, -8
             * base+7: jmp  base+3
             * base+8: nop
             */
            tmp = hef_mk(HLA_OP_MOVI, rzero, 0U, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_MOVI, rcnt, 0U, 0U, 0U, in.imm);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_MOV, rptr, in.src1, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_JZ, 0U, rcnt, 0U, 0U, (int64_t)(base + 8U));
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_GSTORE64, 0U, rptr, rzero, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_ADDI, rptr, rptr, 0U, 0U, 8);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_ADDI, rcnt, rcnt, 0U, 0U, -8);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_JMP, 0U, 0U, 0U, 0U, (int64_t)(base + 3U));
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            tmp = hef_mk(HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
            if ((st = hef_hla_emit(&out, &tmp, err)) != HEF_OK) goto fail;
            break;
        }
        default: {
            /* Mark original branches with extra=0xFFFF temporarily so we only remap
             * branches that existed in the input (not newly synthesized lowering jumps). */
            hef_hla_inst_t copy = in;
            if (copy.opcode == HLA_OP_JMP || copy.opcode == HLA_OP_JZ || copy.opcode == HLA_OP_JNZ) {
                copy.extra = 0xFFFFU;
            }
            if ((st = hef_hla_emit(&out, &copy, err)) != HEF_OK) goto fail;
            break;
        }
        }
    }
    pc_map[fn->inst_count] = out.inst_count;

    for (uint32_t i = 0U; i < out.inst_count; ++i) {
        hef_hla_inst_t *ci = &out.insts[i];
        if ((ci->opcode == HLA_OP_JMP || ci->opcode == HLA_OP_JZ || ci->opcode == HLA_OP_JNZ) &&
            ci->extra == 0xFFFFU) {
            ci->extra = 0U;
            if (ci->imm < 0 || (uint64_t)ci->imm >= (uint64_t)fn->inst_count) {
                hef_err_set(err, HEF_ERR_VERIFY,
                            "branch target %lld out of range during lowering in '%s'",
                            (long long)ci->imm, fn->name);
                st = HEF_ERR_VERIFY;
                goto fail;
            }
            ci->imm = (int64_t)pc_map[(uint32_t)ci->imm];
        }
    }

    free(pc_map);
    free(fn->insts);
    fn->insts      = out.insts;
    fn->inst_count = out.inst_count;
    fn->inst_cap   = out.inst_cap;
    return HEF_OK;

fail:
    free(pc_map);
    free(out.insts);
    return st;
}

hef_status_t hef_hla_lower_to_canonical(hef_hla_prog_t *prog, hef_err_t *err) {
    if (prog == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null HLA program");
        return HEF_ERR_INVALID_ARG;
    }
    for (uint32_t i = 0U; i < prog->func_count; ++i) {
        hef_status_t st = hef_lower_func(&prog->funcs[i], err);
        if (st != HEF_OK) {
            return st;
        }
    }
    prog->is_canonical = true;
    return HEF_OK;
}

hef_status_t hef_hla_optimize(hef_hla_prog_t *prog, uint32_t *folded_ops_out, hef_err_t *err) {
    if (prog == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null HLA program");
        return HEF_ERR_INVALID_ARG;
    }
    if (!prog->is_canonical) {
        hef_status_t st = hef_hla_lower_to_canonical(prog, err);
        if (st != HEF_OK) {
            return st;
        }
    }

    uint32_t folded = 0U;

    for (uint32_t fi = 0U; fi < prog->func_count; ++fi) {
        hef_hla_func_t *fn = &prog->funcs[fi];
        if (fn->inst_count == 0U) {
            continue;
        }

        uint8_t *is_target = (uint8_t *)calloc(fn->inst_count, 1U);
        if (is_target == NULL) {
            hef_err_set(err, HEF_ERR_OOM, "out of memory allocating optimizer target map");
            return HEF_ERR_OOM;
        }
        for (uint32_t i = 0U; i < fn->inst_count; ++i) {
            uint8_t op = fn->insts[i].opcode;
            if (op == HLA_OP_JMP || op == HLA_OP_JZ || op == HLA_OP_JNZ) {
                if (fn->insts[i].imm >= 0 && (uint64_t)fn->insts[i].imm < fn->inst_count) {
                    is_target[(uint32_t)fn->insts[i].imm] = 1U;
                }
            }
        }

        bool    s_known[HEF_HLA_NUM_SREGS];
        int64_t s_val[HEF_HLA_NUM_SREGS];
        bool    v_known[HEF_HLA_NUM_VREGS];
        float   v_val[HEF_HLA_NUM_VREGS][4];
        memset(s_known, 0, sizeof(s_known));
        memset(s_val, 0, sizeof(s_val));
        memset(v_known, 0, sizeof(v_known));
        memset(v_val, 0, sizeof(v_val));

        for (uint32_t i = 0U; i < fn->inst_count; ++i) {
            if (is_target[i]) {
                memset(s_known, 0, sizeof(s_known));
                memset(v_known, 0, sizeof(v_known));
            }

            hef_hla_inst_t *in = &fn->insts[i];
            switch ((hef_hla_op_t)in->opcode) {
            case HLA_OP_MOVI:
                s_known[in->dst] = true;
                s_val[in->dst]   = in->imm;
                break;

            case HLA_OP_MOV:
                if (in->dst == in->src1) {
                    in->opcode = HLA_OP_NOP;
                    folded++;
                } else if (s_known[in->src1]) {
                    int64_t val      = s_val[in->src1];
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->imm          = val;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = val;
                    folded++;
                } else {
                    s_known[in->dst] = false;
                }
                break;

            case HLA_OP_NEG:
            case HLA_OP_NOT:
                if (s_known[in->src1]) {
                    int64_t res = (in->opcode == HLA_OP_NEG)
                                      ? (int64_t)(0ULL - (uint64_t)s_val[in->src1])
                                      : ~s_val[in->src1];
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->imm          = res;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = res;
                    folded++;
                } else {
                    s_known[in->dst] = false;
                }
                break;

            case HLA_OP_ADDI:
                if (s_known[in->src1]) {
                    int64_t res      = (int64_t)((uint64_t)s_val[in->src1] + (uint64_t)in->imm);
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->imm          = res;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = res;
                    folded++;
                } else if (in->imm == 0 && in->dst == in->src1) {
                    in->opcode = HLA_OP_NOP;
                    folded++;
                } else {
                    s_known[in->dst] = false;
                }
                break;

            case HLA_OP_MULI:
                if (s_known[in->src1]) {
                    int64_t res      = (int64_t)((uint64_t)s_val[in->src1] * (uint64_t)in->imm);
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->imm          = res;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = res;
                    folded++;
                } else if (in->imm == 0) {
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->imm          = 0;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = 0;
                    folded++;
                } else if (in->imm == 1 && in->dst == in->src1) {
                    in->opcode = HLA_OP_NOP;
                    folded++;
                } else {
                    s_known[in->dst] = false;
                }
                break;

            case HLA_OP_ADD:
            case HLA_OP_SUB:
            case HLA_OP_MUL:
            case HLA_OP_AND:
            case HLA_OP_OR:
            case HLA_OP_XOR:
            case HLA_OP_SHL:
            case HLA_OP_SHR:
            case HLA_OP_SAR:
            case HLA_OP_CMP_EQ:
            case HLA_OP_CMP_NE:
            case HLA_OP_CMP_LT:
            case HLA_OP_CMP_LE:
            case HLA_OP_CMP_GT:
            case HLA_OP_CMP_GE:
            case HLA_OP_CMP_ULT:
            case HLA_OP_CMP_ULE:
                if (s_known[in->src1] && s_known[in->src2]) {
                    uint64_t a   = (uint64_t)s_val[in->src1];
                    uint64_t b   = (uint64_t)s_val[in->src2];
                    int64_t  sa  = s_val[in->src1];
                    int64_t  sb  = s_val[in->src2];
                    uint64_t res = 0ULL;
                    unsigned sh  = (unsigned)(b & 63ULL);

                    switch ((hef_hla_op_t)in->opcode) {
                    case HLA_OP_ADD:     res = a + b; break;
                    case HLA_OP_SUB:     res = a - b; break;
                    case HLA_OP_MUL:     res = a * b; break;
                    case HLA_OP_AND:     res = a & b; break;
                    case HLA_OP_OR:      res = a | b; break;
                    case HLA_OP_XOR:     res = a ^ b; break;
                    case HLA_OP_SHL:     res = a << sh; break;
                    case HLA_OP_SHR:     res = a >> sh; break;
                    case HLA_OP_SAR:
                        res = (sa < 0 && sh > 0U) ? (~((~a) >> sh)) : (a >> sh);
                        break;
                    case HLA_OP_CMP_EQ:  res = (a == b) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_NE:  res = (a != b) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_LT:  res = (sa < sb) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_LE:  res = (sa <= sb) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_GT:  res = (sa > sb) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_GE:  res = (sa >= sb) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_ULT: res = (a < b) ? 1ULL : 0ULL; break;
                    case HLA_OP_CMP_ULE: res = (a <= b) ? 1ULL : 0ULL; break;
                    default: break;
                    }
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->src2         = 0U;
                    in->imm          = (int64_t)res;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = (int64_t)res;
                    folded++;
                } else {
                    /* Single-operand algebraic identities & immediate lowering */
                    bool simplified = false;
                    if (in->opcode == HLA_OP_SUB && in->src1 == in->src2) {
                        in->opcode       = HLA_OP_MOVI;
                        in->src1         = 0U;
                        in->src2         = 0U;
                        in->imm          = 0;
                        s_known[in->dst] = true;
                        s_val[in->dst]   = 0;
                        folded++;
                        simplified = true;
                    } else if (in->opcode == HLA_OP_XOR && in->src1 == in->src2) {
                        in->opcode       = HLA_OP_MOVI;
                        in->src1         = 0U;
                        in->src2         = 0U;
                        in->imm          = 0;
                        s_known[in->dst] = true;
                        s_val[in->dst]   = 0;
                        folded++;
                        simplified = true;
                    } else if (in->opcode == HLA_OP_ADD && (s_known[in->src1] || s_known[in->src2])) {
                        uint8_t var_r = s_known[in->src2] ? in->src1 : in->src2;
                        int64_t cval  = s_known[in->src2] ? s_val[in->src2] : s_val[in->src1];
                        if (cval == 0) {
                            if (in->dst == var_r) {
                                in->opcode = HLA_OP_NOP;
                            } else {
                                in->opcode = HLA_OP_MOV;
                                in->src1   = var_r;
                                in->src2   = 0U;
                            }
                        } else {
                            in->opcode = HLA_OP_ADDI;
                            in->src1   = var_r;
                            in->src2   = 0U;
                            in->imm    = cval;
                        }
                        s_known[in->dst] = false;
                        folded++;
                        simplified = true;
                    } else if (in->opcode == HLA_OP_SUB && s_known[in->src2] && s_val[in->src2] == 0) {
                        if (in->dst == in->src1) {
                            in->opcode = HLA_OP_NOP;
                        } else {
                            in->opcode = HLA_OP_MOV;
                            in->src2   = 0U;
                        }
                        s_known[in->dst] = false;
                        folded++;
                        simplified = true;
                    } else if (in->opcode == HLA_OP_MUL && (s_known[in->src1] || s_known[in->src2])) {
                        uint8_t var_r = s_known[in->src2] ? in->src1 : in->src2;
                        int64_t cval  = s_known[in->src2] ? s_val[in->src2] : s_val[in->src1];
                        if (cval == 0) {
                            in->opcode       = HLA_OP_MOVI;
                            in->src1         = 0U;
                            in->src2         = 0U;
                            in->imm          = 0;
                            s_known[in->dst] = true;
                            s_val[in->dst]   = 0;
                        } else if (cval == 1) {
                            if (in->dst == var_r) {
                                in->opcode = HLA_OP_NOP;
                            } else {
                                in->opcode = HLA_OP_MOV;
                                in->src1   = var_r;
                                in->src2   = 0U;
                            }
                            s_known[in->dst] = false;
                        } else {
                            in->opcode       = HLA_OP_MULI;
                            in->src1         = var_r;
                            in->src2         = 0U;
                            in->imm          = cval;
                            s_known[in->dst] = false;
                        }
                        folded++;
                        simplified = true;
                    } else if (in->opcode == HLA_OP_AND &&
                               ((s_known[in->src1] && s_val[in->src1] == 0) ||
                                (s_known[in->src2] && s_val[in->src2] == 0))) {
                        in->opcode       = HLA_OP_MOVI;
                        in->src1         = 0U;
                        in->src2         = 0U;
                        in->imm          = 0;
                        s_known[in->dst] = true;
                        s_val[in->dst]   = 0;
                        folded++;
                        simplified = true;
                    } else if ((in->opcode == HLA_OP_OR || in->opcode == HLA_OP_XOR) &&
                               ((s_known[in->src1] && s_val[in->src1] == 0) ||
                                (s_known[in->src2] && s_val[in->src2] == 0))) {
                        uint8_t var_r = (s_known[in->src2] && s_val[in->src2] == 0)
                                            ? in->src1 : in->src2;
                        if (in->dst == var_r) {
                            in->opcode = HLA_OP_NOP;
                        } else {
                            in->opcode = HLA_OP_MOV;
                            in->src1   = var_r;
                            in->src2   = 0U;
                        }
                        s_known[in->dst] = false;
                        folded++;
                        simplified = true;
                    } else if ((in->opcode == HLA_OP_SHL || in->opcode == HLA_OP_SHR ||
                                in->opcode == HLA_OP_SAR) &&
                               s_known[in->src2] && ((uint64_t)s_val[in->src2] & 63ULL) == 0ULL) {
                        if (in->dst == in->src1) {
                            in->opcode = HLA_OP_NOP;
                        } else {
                            in->opcode = HLA_OP_MOV;
                            in->src2   = 0U;
                        }
                        s_known[in->dst] = false;
                        folded++;
                        simplified = true;
                    }
                    if (!simplified) {
                        s_known[in->dst] = false;
                    }
                }
                break;

            case HLA_OP_SDIV:
            case HLA_OP_UDIV:
            case HLA_OP_SREM:
            case HLA_OP_UREM:
            case HLA_OP_LOAD64:
            case HLA_OP_LOAD32:
            case HLA_OP_GLOAD64:
            case HLA_OP_GLOAD32:
            case HLA_OP_LEA_RO:
                s_known[in->dst] = false;
                break;

            case HLA_OP_VEC_SPLAT_F32: {
                uint32_t bits = (uint32_t)(uint64_t)in->imm;
                float    f    = 0.0f;
                memcpy(&f, &bits, sizeof(f));
                for (int k = 0; k < 4; ++k) {
                    v_val[in->dst][k] = f;
                }
                v_known[in->dst] = true;
                break;
            }
            case HLA_OP_VEC_ADD_F32:
            case HLA_OP_VEC_MUL_F32:
                if (v_known[in->src1] && v_known[in->src2]) {
                    float res[4];
                    if (in->opcode == HLA_OP_VEC_ADD_F32) {
                        hef_vec4_f32_add(res, v_val[in->src1], v_val[in->src2]);
                    } else {
                        hef_vec4_f32_mul(res, v_val[in->src1], v_val[in->src2]);
                    }
                    memcpy(v_val[in->dst], res, sizeof(res));
                    v_known[in->dst] = true;
                    uint32_t b0 = 0U, b1 = 0U, b2 = 0U, b3 = 0U;
                    memcpy(&b0, &res[0], 4U);
                    memcpy(&b1, &res[1], 4U);
                    memcpy(&b2, &res[2], 4U);
                    memcpy(&b3, &res[3], 4U);
                    if (b0 == b1 && b1 == b2 && b2 == b3) {
                        in->opcode = HLA_OP_VEC_SPLAT_F32;
                        in->src1   = 0U;
                        in->src2   = 0U;
                        in->imm    = (int64_t)(uint64_t)b0;
                        folded++;
                    }
                } else {
                    v_known[in->dst] = false;
                }
                break;

            case HLA_OP_VEC_SUB_F32:
            case HLA_OP_VEC_LOAD_F32:
            case HLA_OP_VEC_INSERT_BITS:
                v_known[in->dst] = false;
                break;

            case HLA_OP_VEC_EXTRACT_BITS:
                if (v_known[in->src1]) {
                    uint32_t bits = 0U;
                    memcpy(&bits, &v_val[in->src1][in->aux & 3U], sizeof(bits));
                    in->opcode       = HLA_OP_MOVI;
                    in->src1         = 0U;
                    in->aux          = 0U;
                    in->imm          = (int64_t)(uint64_t)bits;
                    s_known[in->dst] = true;
                    s_val[in->dst]   = in->imm;
                    folded++;
                } else {
                    s_known[in->dst] = false;
                }
                break;

            case HLA_OP_JZ:
            case HLA_OP_JNZ:
                if (s_known[in->src1]) {
                    bool take = (in->opcode == HLA_OP_JZ) ? (s_val[in->src1] == 0)
                                                          : (s_val[in->src1] != 0);
                    if (take) {
                        in->opcode = HLA_OP_JMP;
                        in->src1   = 0U;
                        memset(s_known, 0, sizeof(s_known));
                        memset(v_known, 0, sizeof(v_known));
                    } else {
                        in->opcode = HLA_OP_NOP;
                        in->src1   = 0U;
                        in->imm    = 0;
                    }
                    folded++;
                } else {
                    memset(s_known, 0, sizeof(s_known));
                    memset(v_known, 0, sizeof(v_known));
                }
                break;

            case HLA_OP_CALL:
            case HLA_OP_HOSTCALL:
            case HLA_OP_JMP:
            case HLA_OP_RET:
                memset(s_known, 0, sizeof(s_known));
                memset(v_known, 0, sizeof(v_known));
                break;

            default:
                break;
            }
        }

        free(is_target);

        /* Compact away redundant NOP instructions and remap all branch targets */
        uint32_t nop_count = 0U;
        for (uint32_t i = 0U; i < fn->inst_count; ++i) {
            if (fn->insts[i].opcode == HLA_OP_NOP) {
                nop_count++;
            }
        }
        if (nop_count > 0U && fn->inst_count > 1U) {
            uint32_t *pc_map = (uint32_t *)malloc(((size_t)fn->inst_count + 1U) * sizeof(uint32_t));
            hef_hla_inst_t *comp = (hef_hla_inst_t *)malloc(fn->inst_count * sizeof(hef_hla_inst_t));
            if (pc_map == NULL || comp == NULL) {
                free(pc_map);
                free(comp);
                hef_err_set(err, HEF_ERR_NOMEM, "out of memory compacting HLA NOPs");
                return HEF_ERR_NOMEM;
            }
            uint32_t out_n = 0U;
            for (uint32_t i = 0U; i < fn->inst_count; ++i) {
                pc_map[i] = out_n;
                if (fn->insts[i].opcode != HLA_OP_NOP) {
                    comp[out_n++] = fn->insts[i];
                }
            }
            pc_map[fn->inst_count] = out_n;

            bool need_tail_nop = (out_n == 0U);
            for (uint32_t i = 0U; i < out_n; ++i) {
                uint8_t op = comp[i].opcode;
                if (op == HLA_OP_JMP || op == HLA_OP_JZ || op == HLA_OP_JNZ) {
                    uint32_t old_t = (uint32_t)comp[i].imm;
                    uint32_t new_t = (old_t < fn->inst_count) ? pc_map[old_t] : out_n;
                    if (new_t == out_n) {
                        need_tail_nop = true;
                    }
                    comp[i].imm = (int64_t)new_t;
                }
            }
            if (need_tail_nop) {
                hef_hla_inst_t tail_nop;
                memset(&tail_nop, 0, sizeof(tail_nop));
                tail_nop.opcode = HLA_OP_NOP;
                comp[out_n++] = tail_nop;
            }
            if (out_n < fn->inst_count) {
                folded += (fn->inst_count - out_n);
                memcpy(fn->insts, comp, (size_t)out_n * sizeof(hef_hla_inst_t));
                fn->inst_count = out_n;
            }
            free(pc_map);
            free(comp);
        }
    }

    if (folded_ops_out != NULL) {
        *folded_ops_out = folded;
    }
    return HEF_OK;
}
