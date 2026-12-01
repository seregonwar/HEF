/* HEF - Strict Canonical HLA IR verifier (bounds, registers, CFG, SDK imports).
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/hla.h"

#include <string.h>

static bool hef_valid_sreg(uint8_t r) {
    return r < HEF_HLA_NUM_SREGS;
}

static bool hef_valid_vreg(uint8_t r) {
    return r < HEF_HLA_NUM_VREGS;
}

hef_status_t hef_hla_verify(const hef_hla_prog_t *prog, bool require_canonical, hef_err_t *err) {
    if (prog == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null HLA program");
        return HEF_ERR_INVALID_ARG;
    }
    if (prog->func_count == 0U || prog->func_count > HEF_MAX_FUNCTIONS) {
        hef_err_set(err, HEF_ERR_VERIFY, "invalid function count %u", prog->func_count);
        return HEF_ERR_VERIFY;
    }
    if (prog->entry_func >= prog->func_count) {
        hef_err_set(err, HEF_ERR_VERIFY, "entry_func %u out of range (func_count=%u)",
                    prog->entry_func, prog->func_count);
        return HEF_ERR_VERIFY;
    }
    if (prog->rodata_len > HEF_MAX_RODATA_BYTES) {
        hef_err_set(err, HEF_ERR_VERIFY, "rodata length %u exceeds limit", prog->rodata_len);
        return HEF_ERR_VERIFY;
    }
    if (require_canonical && !prog->is_canonical) {
        hef_err_set(err, HEF_ERR_VERIFY, "program has not been lowered to Canonical HLA");
        return HEF_ERR_VERIFY;
    }

    uint32_t total_insts = 0U;

    for (uint32_t fi = 0U; fi < prog->func_count; ++fi) {
        const hef_hla_func_t *fn = &prog->funcs[fi];
        if (fn->name[0] == '\0') {
            hef_err_set(err, HEF_ERR_VERIFY, "function %u has empty name", fi);
            return HEF_ERR_VERIFY;
        }
        if (fn->param_count > HEF_MAX_CALL_ARGS) {
            hef_err_set(err, HEF_ERR_VERIFY, "function '%s' param_count %u exceeds max %u",
                        fn->name, fn->param_count, HEF_MAX_CALL_ARGS);
            return HEF_ERR_VERIFY;
        }
        if (fn->frame_size > HEF_MAX_FRAME_BYTES || (fn->frame_size & 15U) != 0U) {
            hef_err_set(err, HEF_ERR_VERIFY,
                        "function '%s' frame_size %u must be 16-byte aligned and <= %u",
                        fn->name, fn->frame_size, HEF_MAX_FRAME_BYTES);
            return HEF_ERR_VERIFY;
        }
        if (fn->inst_count == 0U || fn->inst_count > HEF_MAX_FUNC_INSTS || fn->insts == NULL) {
            hef_err_set(err, HEF_ERR_VERIFY, "function '%s' has invalid instruction count %u",
                        fn->name, fn->inst_count);
            return HEF_ERR_VERIFY;
        }
        if (total_insts > HEF_MAX_TOTAL_INSTS - fn->inst_count) {
            hef_err_set(err, HEF_ERR_VERIFY, "total instruction count exceeds limit");
            return HEF_ERR_VERIFY;
        }
        total_insts += fn->inst_count;

        for (uint32_t pc = 0U; pc < fn->inst_count; ++pc) {
            const hef_hla_inst_t *in = &fn->insts[pc];

            switch ((hef_hla_op_t)in->opcode) {
            case HLA_OP_NOP:
            case HLA_OP_FENCE:
                break;

            case HLA_OP_MOVI:
                if (!hef_valid_sreg(in->dst)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid dst reg r%u",
                                fn->name, pc, in->dst);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_MOV:
            case HLA_OP_NEG:
            case HLA_OP_NOT:
            case HLA_OP_ADDI:
            case HLA_OP_MULI:
                if (!hef_valid_sreg(in->dst) || !hef_valid_sreg(in->src1)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid scalar reg", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_ADD:
            case HLA_OP_SUB:
            case HLA_OP_MUL:
            case HLA_OP_SDIV:
            case HLA_OP_UDIV:
            case HLA_OP_SREM:
            case HLA_OP_UREM:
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
                if (!hef_valid_sreg(in->dst) || !hef_valid_sreg(in->src1) ||
                    !hef_valid_sreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid 3-reg ALU operands",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_LOAD64:
            case HLA_OP_LOAD32: {
                uint64_t width = (in->opcode == HLA_OP_LOAD64) ? 8ULL : 4ULL;
                if (!hef_valid_sreg(in->dst) || in->imm < 0 ||
                    ((uint64_t)in->imm % width) != 0ULL ||
                    (uint64_t)in->imm + width > (uint64_t)fn->frame_size) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: frame load offset %lld out of frame_size %u",
                                fn->name, pc, (long long)in->imm, fn->frame_size);
                    return HEF_ERR_VERIFY;
                }
                break;
            }
            case HLA_OP_STORE64:
            case HLA_OP_STORE32: {
                uint64_t width = (in->opcode == HLA_OP_STORE64) ? 8ULL : 4ULL;
                if (!hef_valid_sreg(in->src1) || in->imm < 0 ||
                    ((uint64_t)in->imm % width) != 0ULL ||
                    (uint64_t)in->imm + width > (uint64_t)fn->frame_size) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: frame store offset %lld out of frame_size %u",
                                fn->name, pc, (long long)in->imm, fn->frame_size);
                    return HEF_ERR_VERIFY;
                }
                break;
            }
            case HLA_OP_GLOAD64:
            case HLA_OP_GLOAD32:
                if (!hef_valid_sreg(in->dst) || !hef_valid_sreg(in->src1)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid gload registers",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_GSTORE64:
            case HLA_OP_GSTORE32:
                if (!hef_valid_sreg(in->src1) || !hef_valid_sreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid gstore registers",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_LEA_RO:
                if (!hef_valid_sreg(in->dst) || in->imm < 0 ||
                    (uint64_t)in->imm > (uint64_t)prog->rodata_len ||
                    (uint64_t)in->imm + (uint64_t)in->extra > (uint64_t)prog->rodata_len) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: lea_ro range [%lld, +%u) exceeds rodata_len %u",
                                fn->name, pc, (long long)in->imm, in->extra, prog->rodata_len);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_JMP:
                if (in->imm < 0 || (uint64_t)in->imm >= (uint64_t)fn->inst_count) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: jmp target %lld out of bounds",
                                fn->name, pc, (long long)in->imm);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_JZ:
            case HLA_OP_JNZ:
                if (!hef_valid_sreg(in->src1) || in->imm < 0 ||
                    (uint64_t)in->imm >= (uint64_t)fn->inst_count) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: cond branch invalid", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_CALL:
                if (in->imm < 0 || (uint64_t)in->imm >= (uint64_t)prog->func_count) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: call target %lld out of bounds",
                                fn->name, pc, (long long)in->imm);
                    return HEF_ERR_VERIFY;
                }
                if (in->aux != prog->funcs[(uint32_t)in->imm].param_count) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: call arity %u != callee '%s' param_count %u",
                                fn->name, pc, in->aux,
                                prog->funcs[(uint32_t)in->imm].name,
                                prog->funcs[(uint32_t)in->imm].param_count);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_RET:
                if (!hef_valid_sreg(in->src1)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid ret reg", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_HOSTCALL:
                if (in->imm < (int64_t)HEF_SDK_WRITE || in->imm > (int64_t)HEF_SDK_MEM_SIZE) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: unknown hostcall %lld",
                                fn->name, pc, (long long)in->imm);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_VEC_SPLAT_F32:
                if (!hef_valid_vreg(in->dst)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid vec dst", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_VEC_LOAD_F32:
                if (!hef_valid_vreg(in->dst) || !hef_valid_sreg(in->src1)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid vec_load", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_VEC_STORE_F32:
                if (!hef_valid_sreg(in->src1) || !hef_valid_vreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid vec_store", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_VEC_ADD_F32:
            case HLA_OP_VEC_SUB_F32:
            case HLA_OP_VEC_MUL_F32:
                if (!hef_valid_vreg(in->dst) || !hef_valid_vreg(in->src1) ||
                    !hef_valid_vreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid vec ALU regs", fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_VEC_EXTRACT_BITS:
                if (!hef_valid_sreg(in->dst) || !hef_valid_vreg(in->src1) || in->aux > 3U) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid vec_extract_bits",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_VEC_INSERT_BITS:
                if (!hef_valid_vreg(in->dst) || !hef_valid_vreg(in->src1) ||
                    !hef_valid_sreg(in->src2) || in->aux > 3U) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid vec_insert_bits",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_SUPER_MADD:
            case HLA_OP_SUPER_MIN_I64:
            case HLA_OP_SUPER_MAX_I64:
                if (require_canonical) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: unlowered Superset opcode 0x%02x",
                                fn->name, pc, in->opcode);
                    return HEF_ERR_VERIFY;
                }
                if (!hef_valid_sreg(in->dst) || !hef_valid_sreg(in->src1) ||
                    !hef_valid_sreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid super scalar regs",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_SUPER_VEC_FMA:
                if (require_canonical) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: unlowered Superset opcode 0x%02x",
                                fn->name, pc, in->opcode);
                    return HEF_ERR_VERIFY;
                }
                if (!hef_valid_vreg(in->dst) || !hef_valid_vreg(in->src1) ||
                    !hef_valid_vreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid super_vec_fma regs",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_SUPER_VEC_DOT:
                if (require_canonical) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: unlowered Superset opcode 0x%02x",
                                fn->name, pc, in->opcode);
                    return HEF_ERR_VERIFY;
                }
                if (!hef_valid_sreg(in->dst) || !hef_valid_vreg(in->src1) ||
                    !hef_valid_vreg(in->src2)) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid super_vec_dot regs",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            case HLA_OP_SUPER_MEM_ZERO:
                if (require_canonical) {
                    hef_err_set(err, HEF_ERR_VERIFY,
                                "%s[%u]: unlowered Superset opcode 0x%02x",
                                fn->name, pc, in->opcode);
                    return HEF_ERR_VERIFY;
                }
                if (!hef_valid_sreg(in->src1) || in->imm < 0 || (in->imm % 8) != 0 ||
                    in->imm > (int64_t)HEF_SCRATCH_MEM_BYTES) {
                    hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: invalid super_mem_zero",
                                fn->name, pc);
                    return HEF_ERR_VERIFY;
                }
                break;

            default:
                hef_err_set(err, HEF_ERR_VERIFY, "%s[%u]: unknown opcode 0x%02x",
                            fn->name, pc, in->opcode);
                return HEF_ERR_VERIFY;
            }
        }

        /* Require explicit terminator at end of function to prevent fall-off */
        uint8_t last_op = fn->insts[fn->inst_count - 1U].opcode;
        if (last_op != HLA_OP_RET && last_op != HLA_OP_JMP) {
            hef_err_set(err, HEF_ERR_VERIFY,
                        "function '%s' must terminate with ret or jmp", fn->name);
            return HEF_ERR_VERIFY;
        }
    }

    return HEF_OK;
}
