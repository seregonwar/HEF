/* HEF - Text HLA Assembler supporting both HLA Classic and HLA Superset syntax.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/hla.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    char     name[64];
    uint32_t pc;
} hef_asm_label_t;

typedef struct {
    uint32_t inst_idx;
    char     label[64];
    uint32_t line_no;
} hef_asm_fixup_t;

typedef struct {
    uint32_t func_idx;
    uint32_t inst_idx;
    char     callee[HEF_MAX_FUNC_NAME];
    uint32_t line_no;
} hef_asm_call_fixup_t;

typedef struct {
    char     name[64];
    uint32_t offset;
    uint32_t len;
} hef_asm_ro_sym_t;

static char *hef_trim(char *s) {
    while (*s != '\0' && isspace((unsigned char)*s)) {
        s++;
    }
    size_t len = strlen(s);
    while (len > 0U && isspace((unsigned char)s[len - 1U])) {
        s[--len] = '\0';
    }
    return s;
}

static bool hef_parse_sreg(const char *tok, uint8_t *out) {
    if (tok == NULL || (tok[0] != 'r' && tok[0] != 'R') || !isdigit((unsigned char)tok[1])) {
        return false;
    }
    char         *end = NULL;
    unsigned long v   = strtoul(tok + 1, &end, 10);
    if (end == NULL || *end != '\0' || v >= HEF_HLA_NUM_SREGS) {
        return false;
    }
    *out = (uint8_t)v;
    return true;
}

static bool hef_parse_vreg(const char *tok, uint8_t *out) {
    if (tok == NULL || (tok[0] != 'v' && tok[0] != 'V') || !isdigit((unsigned char)tok[1])) {
        return false;
    }
    char         *end = NULL;
    unsigned long v   = strtoul(tok + 1, &end, 10);
    if (end == NULL || *end != '\0' || v >= HEF_HLA_NUM_VREGS) {
        return false;
    }
    *out = (uint8_t)v;
    return true;
}

static bool hef_parse_i64(const char *tok, int64_t *out) {
    if (tok == NULL || tok[0] == '\0') {
        return false;
    }
    errno          = 0;
    char     *end  = NULL;
    long long sval = 0;
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
        unsigned long long uval = strtoull(tok, &end, 16);
        if (errno != 0 || end == tok || *end != '\0') {
            return false;
        }
        *out = (int64_t)uval;
        return true;
    }
    sval = strtoll(tok, &end, 0);
    if (errno != 0 || end == tok || *end != '\0') {
        return false;
    }
    *out = (int64_t)sval;
    return true;
}

static bool hef_parse_f32_bits(const char *tok, uint32_t *out_bits) {
    if (tok == NULL || tok[0] == '\0') {
        return false;
    }
    if (tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X')) {
        int64_t v = 0;
        if (!hef_parse_i64(tok, &v)) {
            return false;
        }
        *out_bits = (uint32_t)v;
        return true;
    }
    errno       = 0;
    char *end   = NULL;
    float fval  = strtof(tok, &end);
    if (errno != 0 || end == tok || *end != '\0') {
        return false;
    }
    memcpy(out_bits, &fval, sizeof(*out_bits));
    return true;
}

static int hef_tokenize_line(char *line, char *toks[8]) {
    int   count = 0;
    char *p     = line;
    while (*p != '\0' && count < 8) {
        while (*p != '\0' && (isspace((unsigned char)*p) || *p == ',')) {
            p++;
        }
        if (*p == '\0' || *p == ';' || *p == '#') {
            break;
        }
        toks[count++] = p;
        while (*p != '\0' && !isspace((unsigned char)*p) && *p != ',' && *p != ';' && *p != '#') {
            p++;
        }
        if (*p == ';' || *p == '#') {
            *p = '\0';
            break;
        }
        if (*p != '\0') {
            *p++ = '\0';
        }
    }
    return count;
}

static bool hef_streq_ci(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
            return false;
        }
        a++;
        b++;
    }
    return *a == '\0' && *b == '\0';
}

static int32_t hef_parse_sdk_name(const char *tok) {
    if (hef_streq_ci(tok, "write")) {
        return (int32_t)HEF_SDK_WRITE;
    }
    if (hef_streq_ci(tok, "print_i64")) {
        return (int32_t)HEF_SDK_PRINT_I64;
    }
    if (hef_streq_ci(tok, "print_u64")) {
        return (int32_t)HEF_SDK_PRINT_U64;
    }
    if (hef_streq_ci(tok, "print_str")) {
        return (int32_t)HEF_SDK_PRINT_STR;
    }
    if (hef_streq_ci(tok, "clock_ns")) {
        return (int32_t)HEF_SDK_CLOCK_NS;
    }
    if (hef_streq_ci(tok, "exit")) {
        return (int32_t)HEF_SDK_EXIT;
    }
    if (hef_streq_ci(tok, "mem_size")) {
        return (int32_t)HEF_SDK_MEM_SIZE;
    }
    if (hef_streq_ci(tok, "host_info")) {
        return (int32_t)HEF_SDK_HOST_INFO;
    }
    if (hef_streq_ci(tok, "ui_open")) {
        return (int32_t)HEF_SDK_UI_OPEN;
    }
    if (hef_streq_ci(tok, "ui_poll")) {
        return (int32_t)HEF_SDK_UI_POLL;
    }
    if (hef_streq_ci(tok, "ui_mouse")) {
        return (int32_t)HEF_SDK_UI_MOUSE;
    }
    if (hef_streq_ci(tok, "ui_clear")) {
        return (int32_t)HEF_SDK_UI_CLEAR;
    }
    if (hef_streq_ci(tok, "ui_rect")) {
        return (int32_t)HEF_SDK_UI_RECT;
    }
    if (hef_streq_ci(tok, "ui_line")) {
        return (int32_t)HEF_SDK_UI_LINE;
    }
    if (hef_streq_ci(tok, "ui_circle")) {
        return (int32_t)HEF_SDK_UI_CIRCLE;
    }
    if (hef_streq_ci(tok, "ui_text")) {
        return (int32_t)HEF_SDK_UI_TEXT;
    }
    if (hef_streq_ci(tok, "ui_text_i64")) {
        return (int32_t)HEF_SDK_UI_TEXT_I64;
    }
    if (hef_streq_ci(tok, "ui_text_host")) {
        return (int32_t)HEF_SDK_UI_TEXT_HOST;
    }
    if (hef_streq_ci(tok, "ui_present")) {
        return (int32_t)HEF_SDK_UI_PRESENT;
    }
    if (hef_streq_ci(tok, "ui_close")) {
        return (int32_t)HEF_SDK_UI_CLOSE;
    }
    int64_t id = 0;
    if (hef_parse_i64(tok, &id) && hef_sdk_call_is_valid(id)) {
        return (int32_t)id;
    }
    return -1;
}

static hef_status_t hef_resolve_func_labels(hef_hla_func_t *fn,
                                            const hef_asm_label_t *labels, uint32_t label_count,
                                            const hef_asm_fixup_t *fixups, uint32_t fixup_count,
                                            hef_err_t *err) {
    for (uint32_t i = 0U; i < fixup_count; ++i) {
        bool found = false;
        for (uint32_t j = 0U; j < label_count; ++j) {
            if (strcmp(fixups[i].label, labels[j].name) == 0) {
                fn->insts[fixups[i].inst_idx].imm = (int64_t)labels[j].pc;
                found                             = true;
                break;
            }
        }
        if (!found) {
            hef_err_set(err, HEF_ERR_PARSE, "line %u: undefined label '%s' in '%s'",
                        fixups[i].line_no, fixups[i].label, fn->name);
            return HEF_ERR_PARSE;
        }
    }
    return HEF_OK;
}

hef_status_t hef_hla_assemble(const char *src, size_t src_len,
                              const char *app_id,
                              hef_hla_prog_t *out_prog,
                              hef_err_t *err) {
    if (src == NULL || out_prog == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null HLA source or output program");
        return HEF_ERR_INVALID_ARG;
    }

    hef_hla_prog_init(out_prog, app_id, HEF_HLA_MODE_CLASSIC);

    hef_asm_label_t      *labels      = NULL;
    uint32_t              label_count = 0U;
    uint32_t              label_cap   = 0U;
    hef_asm_fixup_t      *fixups      = NULL;
    uint32_t              fixup_count = 0U;
    uint32_t              fixup_cap   = 0U;
    hef_asm_call_fixup_t *calls       = NULL;
    uint32_t              call_count  = 0U;
    uint32_t              call_cap    = 0U;
    hef_asm_ro_sym_t     *rosyms      = NULL;
    uint32_t              rosym_count = 0U;
    uint32_t              rosym_cap   = 0U;

    hef_hla_func_t *cur_fn       = NULL;
    uint32_t        cur_fn_idx   = 0U;
    bool            saw_superset = false;
    hef_status_t    st           = HEF_OK;
    char            entry_name[HEF_MAX_FUNC_NAME];
    entry_name[0] = '\0';

    size_t   pos     = 0U;
    uint32_t line_no = 0U;
    char     line_buf[1024];

    while (pos < src_len) {
        line_no++;
        size_t start = pos;
        while (pos < src_len && src[pos] != '\n') {
            pos++;
        }
        size_t llen = pos - start;
        if (pos < src_len && src[pos] == '\n') {
            pos++;
        }
        if (llen > 0U && src[start + llen - 1U] == '\r') {
            llen--;
        }
        if (llen >= sizeof(line_buf)) {
            hef_err_set(err, HEF_ERR_PARSE, "line %u exceeds maximum length", line_no);
            st = HEF_ERR_PARSE;
            goto cleanup;
        }
        memcpy(line_buf, src + start, llen);
        line_buf[llen] = '\0';

        char *trimmed = hef_trim(line_buf);
        if (trimmed[0] == '\0' || trimmed[0] == ';' || trimmed[0] == '#') {
            continue;
        }

        /* Special handling for .rodata <sym> "..." before stripping comments inside string */
        if (strncmp(trimmed, ".rodata", 7U) == 0 && isspace((unsigned char)trimmed[7])) {
            char *p = hef_trim(trimmed + 7);
            char *sym = p;
            while (*p != '\0' && !isspace((unsigned char)*p)) {
                p++;
            }
            if (*p == '\0') {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: malformed .rodata directive", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            *p++ = '\0';
            p    = hef_trim(p);
            if (*p != '"') {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: .rodata expects quoted string", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            p++;
            uint8_t decoded[512];
            uint32_t dlen = 0U;
            while (*p != '\0' && *p != '"') {
                if (dlen >= sizeof(decoded)) {
                    hef_err_set(err, HEF_ERR_LIMIT, "line %u: .rodata string too long", line_no);
                    st = HEF_ERR_LIMIT;
                    goto cleanup;
                }
                if (*p == '\\' && p[1] != '\0') {
                    p++;
                    switch (*p) {
                    case 'n':  decoded[dlen++] = '\n'; break;
                    case 'r':  decoded[dlen++] = '\r'; break;
                    case 't':  decoded[dlen++] = '\t'; break;
                    case '\\': decoded[dlen++] = '\\'; break;
                    case '"':  decoded[dlen++] = '"';  break;
                    case '0':  decoded[dlen++] = '\0'; break;
                    default:   decoded[dlen++] = (uint8_t)*p; break;
                    }
                    p++;
                } else {
                    decoded[dlen++] = (uint8_t)*p++;
                }
            }
            if (*p != '"') {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: unterminated .rodata string", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            uint32_t ro_off = 0U;
            st              = hef_hla_add_rodata(out_prog, decoded, dlen, &ro_off, err);
            if (st != HEF_OK) {
                goto cleanup;
            }
            if (rosym_count == rosym_cap) {
                uint32_t          nc = (rosym_cap == 0U) ? 16U : (rosym_cap * 2U);
                hef_asm_ro_sym_t *nr = (hef_asm_ro_sym_t *)realloc(rosyms,
                                                                   (size_t)nc * sizeof(*nr));
                if (nr == NULL) {
                    st = HEF_ERR_OOM;
                    goto cleanup;
                }
                rosyms    = nr;
                rosym_cap = nc;
            }
            size_t slen = strlen(sym);
            if (slen >= sizeof(rosyms[rosym_count].name)) {
                slen = sizeof(rosyms[rosym_count].name) - 1U;
            }
            memcpy(rosyms[rosym_count].name, sym, slen);
            rosyms[rosym_count].name[slen] = '\0';
            rosyms[rosym_count].offset     = ro_off;
            rosyms[rosym_count].len        = dlen;
            rosym_count++;
            continue;
        }

        char *toks[8];
        int   ntoks = hef_tokenize_line(trimmed, toks);
        if (ntoks == 0) {
            continue;
        }

        /* Directives */
        if (hef_streq_ci(toks[0], ".mode") && ntoks >= 2) {
            if (hef_streq_ci(toks[1], "superset")) {
                out_prog->source_mode  = HEF_HLA_MODE_SUPERSET;
                out_prog->is_canonical = false;
            } else if (hef_streq_ci(toks[1], "classic")) {
                out_prog->source_mode = HEF_HLA_MODE_CLASSIC;
            } else {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: unknown .mode '%s'", line_no, toks[1]);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            continue;
        }

        if (hef_streq_ci(toks[0], ".entry") && ntoks >= 2) {
            size_t n = strlen(toks[1]);
            if (n >= sizeof(entry_name)) {
                n = sizeof(entry_name) - 1U;
            }
            memcpy(entry_name, toks[1], n);
            entry_name[n] = '\0';
            continue;
        }

        if (hef_streq_ci(toks[0], ".func")) {
            if (cur_fn != NULL) {
                st = hef_resolve_func_labels(cur_fn, labels, label_count,
                                             fixups, fixup_count, err);
                if (st != HEF_OK) {
                    goto cleanup;
                }
            }
            label_count = 0U;
            fixup_count = 0U;

            if (ntoks < 2) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: .func requires a name", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            int64_t params = 0;
            int64_t frame  = 0;
            if (ntoks >= 3 && !hef_parse_i64(toks[2], &params)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid param count", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (ntoks >= 4 && !hef_parse_i64(toks[3], &frame)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid frame size", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (params < 0 || params > (int64_t)HEF_MAX_CALL_ARGS ||
                frame < 0 || frame > (int64_t)HEF_MAX_FRAME_BYTES) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: .func params/frame out of range",
                            line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            st = hef_hla_add_func(out_prog, toks[1], (uint8_t)params, (uint32_t)frame,
                                  &cur_fn_idx, err);
            if (st != HEF_OK) {
                goto cleanup;
            }
            cur_fn = &out_prog->funcs[cur_fn_idx];
            continue;
        }

        if (hef_streq_ci(toks[0], ".endfunc")) {
            if (cur_fn != NULL) {
                st = hef_resolve_func_labels(cur_fn, labels, label_count,
                                             fixups, fixup_count, err);
                if (st != HEF_OK) {
                    goto cleanup;
                }
                cur_fn      = NULL;
                label_count = 0U;
                fixup_count = 0U;
            }
            continue;
        }

        if (cur_fn == NULL) {
            hef_err_set(err, HEF_ERR_PARSE, "line %u: instruction outside .func", line_no);
            st = HEF_ERR_PARSE;
            goto cleanup;
        }

        /* Label definition "name:" */
        size_t t0len = strlen(toks[0]);
        if (t0len > 1U && toks[0][t0len - 1U] == ':') {
            toks[0][t0len - 1U] = '\0';
            if (label_count == label_cap) {
                uint32_t         nc = (label_cap == 0U) ? 16U : (label_cap * 2U);
                hef_asm_label_t *nl = (hef_asm_label_t *)realloc(labels,
                                                                 (size_t)nc * sizeof(*nl));
                if (nl == NULL) {
                    st = HEF_ERR_OOM;
                    goto cleanup;
                }
                labels    = nl;
                label_cap = nc;
            }
            size_t ln = strlen(toks[0]);
            if (ln >= sizeof(labels[label_count].name)) {
                ln = sizeof(labels[label_count].name) - 1U;
            }
            memcpy(labels[label_count].name, toks[0], ln);
            labels[label_count].name[ln] = '\0';
            labels[label_count].pc       = cur_fn->inst_count;
            label_count++;
            if (ntoks == 1) {
                continue;
            }
            /* Support "label: op ..." on same line */
            for (int k = 1; k < ntoks; ++k) {
                toks[k - 1] = toks[k];
            }
            ntoks--;
        }

        hef_hla_inst_t inst;
        memset(&inst, 0, sizeof(inst));
        const char *op = toks[0];

        /* 0-operand instructions */
        if (hef_streq_ci(op, "nop")) {
            inst.opcode = HLA_OP_NOP;
        } else if (hef_streq_ci(op, "fence")) {
            inst.opcode = HLA_OP_FENCE;
        } else if (hef_streq_ci(op, "ret")) {
            inst.opcode = HLA_OP_RET;
            if (ntoks >= 2) {
                if (!hef_parse_sreg(toks[1], &inst.src1)) {
                    hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid ret register", line_no);
                    st = HEF_ERR_PARSE;
                    goto cleanup;
                }
            }
        } else if (hef_streq_ci(op, "mov") && ntoks == 3) {
            inst.opcode = HLA_OP_MOV;
            if (!hef_parse_sreg(toks[1], &inst.dst) || !hef_parse_sreg(toks[2], &inst.src1)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid mov operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if (hef_streq_ci(op, "movi") && ntoks == 3) {
            inst.opcode = HLA_OP_MOVI;
            if (!hef_parse_sreg(toks[1], &inst.dst) || !hef_parse_i64(toks[2], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid movi operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "neg") || hef_streq_ci(op, "not")) && ntoks == 3) {
            inst.opcode = hef_streq_ci(op, "neg") ? HLA_OP_NEG : HLA_OP_NOT;
            if (!hef_parse_sreg(toks[1], &inst.dst) || !hef_parse_sreg(toks[2], &inst.src1)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid unary operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "addi") || hef_streq_ci(op, "muli")) && ntoks == 4) {
            inst.opcode = hef_streq_ci(op, "addi") ? HLA_OP_ADDI : HLA_OP_MULI;
            if (!hef_parse_sreg(toks[1], &inst.dst) ||
                !hef_parse_sreg(toks[2], &inst.src1) ||
                !hef_parse_i64(toks[3], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s operands", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "add") || hef_streq_ci(op, "sub") ||
                    hef_streq_ci(op, "mul") || hef_streq_ci(op, "sdiv") ||
                    hef_streq_ci(op, "udiv") || hef_streq_ci(op, "srem") ||
                    hef_streq_ci(op, "urem") || hef_streq_ci(op, "and") ||
                    hef_streq_ci(op, "or") || hef_streq_ci(op, "xor") ||
                    hef_streq_ci(op, "shl") || hef_streq_ci(op, "shr") ||
                    hef_streq_ci(op, "sar") || hef_streq_ci(op, "cmp_eq") ||
                    hef_streq_ci(op, "cmp_ne") || hef_streq_ci(op, "cmp_lt") ||
                    hef_streq_ci(op, "cmp_le") || hef_streq_ci(op, "cmp_gt") ||
                    hef_streq_ci(op, "cmp_ge") || hef_streq_ci(op, "cmp_ult") ||
                    hef_streq_ci(op, "cmp_ule") || hef_streq_ci(op, "super_madd") ||
                    hef_streq_ci(op, "super_min") || hef_streq_ci(op, "super_max")) &&
                   ntoks == 4) {
            if (hef_streq_ci(op, "add"))            inst.opcode = HLA_OP_ADD;
            else if (hef_streq_ci(op, "sub"))       inst.opcode = HLA_OP_SUB;
            else if (hef_streq_ci(op, "mul"))       inst.opcode = HLA_OP_MUL;
            else if (hef_streq_ci(op, "sdiv"))      inst.opcode = HLA_OP_SDIV;
            else if (hef_streq_ci(op, "udiv"))      inst.opcode = HLA_OP_UDIV;
            else if (hef_streq_ci(op, "srem"))      inst.opcode = HLA_OP_SREM;
            else if (hef_streq_ci(op, "urem"))      inst.opcode = HLA_OP_UREM;
            else if (hef_streq_ci(op, "and"))       inst.opcode = HLA_OP_AND;
            else if (hef_streq_ci(op, "or"))        inst.opcode = HLA_OP_OR;
            else if (hef_streq_ci(op, "xor"))       inst.opcode = HLA_OP_XOR;
            else if (hef_streq_ci(op, "shl"))       inst.opcode = HLA_OP_SHL;
            else if (hef_streq_ci(op, "shr"))       inst.opcode = HLA_OP_SHR;
            else if (hef_streq_ci(op, "sar"))       inst.opcode = HLA_OP_SAR;
            else if (hef_streq_ci(op, "cmp_eq"))    inst.opcode = HLA_OP_CMP_EQ;
            else if (hef_streq_ci(op, "cmp_ne"))    inst.opcode = HLA_OP_CMP_NE;
            else if (hef_streq_ci(op, "cmp_lt"))    inst.opcode = HLA_OP_CMP_LT;
            else if (hef_streq_ci(op, "cmp_le"))    inst.opcode = HLA_OP_CMP_LE;
            else if (hef_streq_ci(op, "cmp_gt"))    inst.opcode = HLA_OP_CMP_GT;
            else if (hef_streq_ci(op, "cmp_ge"))    inst.opcode = HLA_OP_CMP_GE;
            else if (hef_streq_ci(op, "cmp_ult"))   inst.opcode = HLA_OP_CMP_ULT;
            else if (hef_streq_ci(op, "cmp_ule"))   inst.opcode = HLA_OP_CMP_ULE;
            else if (hef_streq_ci(op, "super_madd")) {
                inst.opcode = HLA_OP_SUPER_MADD;
                inst.flags  = HEF_OPF_SUPERSET;
                saw_superset = true;
            } else if (hef_streq_ci(op, "super_min")) {
                inst.opcode = HLA_OP_SUPER_MIN_I64;
                inst.flags  = HEF_OPF_SUPERSET;
                saw_superset = true;
            } else {
                inst.opcode = HLA_OP_SUPER_MAX_I64;
                inst.flags  = HEF_OPF_SUPERSET;
                saw_superset = true;
            }
            if (!hef_parse_sreg(toks[1], &inst.dst) ||
                !hef_parse_sreg(toks[2], &inst.src1) ||
                !hef_parse_sreg(toks[3], &inst.src2)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s registers", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "load64") || hef_streq_ci(op, "load32")) && ntoks == 3) {
            inst.opcode = hef_streq_ci(op, "load64") ? HLA_OP_LOAD64 : HLA_OP_LOAD32;
            if (!hef_parse_sreg(toks[1], &inst.dst) || !hef_parse_i64(toks[2], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s operands", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "store64") || hef_streq_ci(op, "store32")) && ntoks == 3) {
            inst.opcode = hef_streq_ci(op, "store64") ? HLA_OP_STORE64 : HLA_OP_STORE32;
            if (!hef_parse_i64(toks[1], &inst.imm) || !hef_parse_sreg(toks[2], &inst.src1)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s operands", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "gload64") || hef_streq_ci(op, "gload32")) &&
                   (ntoks == 3 || ntoks == 4)) {
            inst.opcode = hef_streq_ci(op, "gload64") ? HLA_OP_GLOAD64 : HLA_OP_GLOAD32;
            if (!hef_parse_sreg(toks[1], &inst.dst) || !hef_parse_sreg(toks[2], &inst.src1)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s operands", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (ntoks == 4 && !hef_parse_i64(toks[3], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s offset", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "gstore64") || hef_streq_ci(op, "gstore32")) &&
                   (ntoks == 3 || ntoks == 4)) {
            inst.opcode = hef_streq_ci(op, "gstore64") ? HLA_OP_GSTORE64 : HLA_OP_GSTORE32;
            if (!hef_parse_sreg(toks[1], &inst.src1) || !hef_parse_sreg(toks[2], &inst.src2)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s operands", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (ntoks == 4 && !hef_parse_i64(toks[3], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s offset", line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if (hef_streq_ci(op, "lea_ro") && ntoks == 3) {
            inst.opcode = HLA_OP_LEA_RO;
            if (!hef_parse_sreg(toks[1], &inst.dst)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid lea_ro dst", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            bool found_ro = false;
            for (uint32_t ri = 0U; ri < rosym_count; ++ri) {
                if (strcmp(rosyms[ri].name, toks[2]) == 0) {
                    inst.imm   = (int64_t)rosyms[ri].offset;
                    inst.extra = (uint16_t)rosyms[ri].len;
                    found_ro   = true;
                    break;
                }
            }
            if (!found_ro) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: unknown rodata symbol '%s'",
                            line_no, toks[2]);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if (hef_streq_ci(op, "jmp") && ntoks == 2) {
            inst.opcode = HLA_OP_JMP;
            if (fixup_count == fixup_cap) {
                uint32_t         nc = (fixup_cap == 0U) ? 16U : (fixup_cap * 2U);
                hef_asm_fixup_t *nf = (hef_asm_fixup_t *)realloc(fixups,
                                                                 (size_t)nc * sizeof(*nf));
                if (nf == NULL) {
                    st = HEF_ERR_OOM;
                    goto cleanup;
                }
                fixups    = nf;
                fixup_cap = nc;
            }
            fixups[fixup_count].inst_idx = cur_fn->inst_count;
            fixups[fixup_count].line_no  = line_no;
            size_t ln = strlen(toks[1]);
            if (ln >= sizeof(fixups[fixup_count].label)) {
                ln = sizeof(fixups[fixup_count].label) - 1U;
            }
            memcpy(fixups[fixup_count].label, toks[1], ln);
            fixups[fixup_count].label[ln] = '\0';
            fixup_count++;
        } else if ((hef_streq_ci(op, "jz") || hef_streq_ci(op, "jnz")) && ntoks == 3) {
            inst.opcode = hef_streq_ci(op, "jz") ? HLA_OP_JZ : HLA_OP_JNZ;
            if (!hef_parse_sreg(toks[1], &inst.src1)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid branch register", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (fixup_count == fixup_cap) {
                uint32_t         nc = (fixup_cap == 0U) ? 16U : (fixup_cap * 2U);
                hef_asm_fixup_t *nf = (hef_asm_fixup_t *)realloc(fixups,
                                                                 (size_t)nc * sizeof(*nf));
                if (nf == NULL) {
                    st = HEF_ERR_OOM;
                    goto cleanup;
                }
                fixups    = nf;
                fixup_cap = nc;
            }
            fixups[fixup_count].inst_idx = cur_fn->inst_count;
            fixups[fixup_count].line_no  = line_no;
            size_t ln = strlen(toks[2]);
            if (ln >= sizeof(fixups[fixup_count].label)) {
                ln = sizeof(fixups[fixup_count].label) - 1U;
            }
            memcpy(fixups[fixup_count].label, toks[2], ln);
            fixups[fixup_count].label[ln] = '\0';
            fixup_count++;
        } else if (hef_streq_ci(op, "call") && (ntoks == 2 || ntoks == 3)) {
            inst.opcode = HLA_OP_CALL;
            if (ntoks == 3) {
                int64_t argc = 0;
                if (!hef_parse_i64(toks[2], &argc) || argc < 0 || argc > (int64_t)HEF_MAX_CALL_ARGS) {
                    hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid call arg count", line_no);
                    st = HEF_ERR_PARSE;
                    goto cleanup;
                }
                inst.aux = (uint8_t)argc;
            }
            if (call_count == call_cap) {
                uint32_t              nc = (call_cap == 0U) ? 16U : (call_cap * 2U);
                hef_asm_call_fixup_t *nf = (hef_asm_call_fixup_t *)realloc(calls,
                                                                           (size_t)nc * sizeof(*nf));
                if (nf == NULL) {
                    st = HEF_ERR_OOM;
                    goto cleanup;
                }
                calls    = nf;
                call_cap = nc;
            }
            calls[call_count].func_idx = cur_fn_idx;
            calls[call_count].inst_idx = cur_fn->inst_count;
            calls[call_count].line_no  = line_no;
            size_t cn = strlen(toks[1]);
            if (cn >= sizeof(calls[call_count].callee)) {
                cn = sizeof(calls[call_count].callee) - 1U;
            }
            memcpy(calls[call_count].callee, toks[1], cn);
            calls[call_count].callee[cn] = '\0';
            call_count++;
        } else if (hef_streq_ci(op, "hostcall") && ntoks == 2) {
            inst.opcode = HLA_OP_HOSTCALL;
            int32_t hid = hef_parse_sdk_name(toks[1]);
            if (hid < 0) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: unknown hostcall '%s'", line_no, toks[1]);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            inst.imm = (int64_t)hid;
            if ((uint32_t)hid < 64U) {
                out_prog->imports_mask |= (1ULL << (uint32_t)hid);
            }
        } else if (hef_streq_ci(op, "vec_splat_f32") && ntoks == 3) {
            inst.opcode = HLA_OP_VEC_SPLAT_F32;
            uint32_t bits = 0U;
            if (!hef_parse_vreg(toks[1], &inst.dst) || !hef_parse_f32_bits(toks[2], &bits)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_splat_f32 operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            inst.imm = (int64_t)(uint64_t)bits;
        } else if (hef_streq_ci(op, "vec_load_f32") && (ntoks == 3 || ntoks == 4)) {
            inst.opcode = HLA_OP_VEC_LOAD_F32;
            if (!hef_parse_vreg(toks[1], &inst.dst) || !hef_parse_sreg(toks[2], &inst.src1)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_load_f32 operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (ntoks == 4 && !hef_parse_i64(toks[3], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_load_f32 offset", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if (hef_streq_ci(op, "vec_store_f32") && (ntoks == 3 || ntoks == 4)) {
            inst.opcode = HLA_OP_VEC_STORE_F32;
            if (!hef_parse_sreg(toks[1], &inst.src1) || !hef_parse_vreg(toks[2], &inst.src2)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_store_f32 operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            if (ntoks == 4 && !hef_parse_i64(toks[3], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_store_f32 offset", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if ((hef_streq_ci(op, "vec_add_f32") || hef_streq_ci(op, "vec_sub_f32") ||
                    hef_streq_ci(op, "vec_mul_f32") || hef_streq_ci(op, "super_vec_fma")) &&
                   ntoks == 4) {
            if (hef_streq_ci(op, "vec_add_f32"))      inst.opcode = HLA_OP_VEC_ADD_F32;
            else if (hef_streq_ci(op, "vec_sub_f32")) inst.opcode = HLA_OP_VEC_SUB_F32;
            else if (hef_streq_ci(op, "vec_mul_f32")) inst.opcode = HLA_OP_VEC_MUL_F32;
            else {
                inst.opcode  = HLA_OP_SUPER_VEC_FMA;
                inst.flags   = HEF_OPF_SUPERSET;
                saw_superset = true;
            }
            if (!hef_parse_vreg(toks[1], &inst.dst) ||
                !hef_parse_vreg(toks[2], &inst.src1) ||
                !hef_parse_vreg(toks[3], &inst.src2)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid %s vector registers",
                            line_no, op);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if (hef_streq_ci(op, "vec_extract_bits") && ntoks == 4) {
            inst.opcode = HLA_OP_VEC_EXTRACT_BITS;
            int64_t lane = 0;
            if (!hef_parse_sreg(toks[1], &inst.dst) ||
                !hef_parse_vreg(toks[2], &inst.src1) ||
                !hef_parse_i64(toks[3], &lane) || lane < 0 || lane > 3) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_extract_bits operands",
                            line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            inst.aux = (uint8_t)lane;
        } else if (hef_streq_ci(op, "vec_insert_bits") && ntoks == 5) {
            inst.opcode = HLA_OP_VEC_INSERT_BITS;
            int64_t lane = 0;
            if (!hef_parse_vreg(toks[1], &inst.dst) ||
                !hef_parse_vreg(toks[2], &inst.src1) ||
                !hef_parse_sreg(toks[3], &inst.src2) ||
                !hef_parse_i64(toks[4], &lane) || lane < 0 || lane > 3) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid vec_insert_bits operands",
                            line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
            inst.aux = (uint8_t)lane;
        } else if (hef_streq_ci(op, "super_vec_dot") && ntoks == 4) {
            inst.opcode  = HLA_OP_SUPER_VEC_DOT;
            inst.flags   = HEF_OPF_SUPERSET;
            saw_superset = true;
            if (!hef_parse_sreg(toks[1], &inst.dst) ||
                !hef_parse_vreg(toks[2], &inst.src1) ||
                !hef_parse_vreg(toks[3], &inst.src2)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid super_vec_dot operands", line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else if (hef_streq_ci(op, "super_mem_zero") && ntoks == 3) {
            inst.opcode  = HLA_OP_SUPER_MEM_ZERO;
            inst.flags   = HEF_OPF_SUPERSET;
            saw_superset = true;
            if (!hef_parse_sreg(toks[1], &inst.src1) || !hef_parse_i64(toks[2], &inst.imm)) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: invalid super_mem_zero operands",
                            line_no);
                st = HEF_ERR_PARSE;
                goto cleanup;
            }
        } else {
            hef_err_set(err, HEF_ERR_PARSE, "line %u: unknown or malformed opcode '%s'",
                        line_no, op);
            st = HEF_ERR_PARSE;
            goto cleanup;
        }

        st = hef_hla_emit(cur_fn, &inst, err);
        if (st != HEF_OK) {
            goto cleanup;
        }
    }

    if (cur_fn != NULL) {
        st = hef_resolve_func_labels(cur_fn, labels, label_count, fixups, fixup_count, err);
        if (st != HEF_OK) {
            goto cleanup;
        }
    }

    if (out_prog->func_count == 0U) {
        hef_err_set(err, HEF_ERR_PARSE, "HLA program contains no functions");
        st = HEF_ERR_PARSE;
        goto cleanup;
    }

    /* Resolve call targets */
    for (uint32_t i = 0U; i < call_count; ++i) {
        int32_t target = hef_hla_find_func(out_prog, calls[i].callee);
        if (target < 0) {
            hef_err_set(err, HEF_ERR_PARSE, "line %u: undefined call target '%s'",
                        calls[i].line_no, calls[i].callee);
            st = HEF_ERR_PARSE;
            goto cleanup;
        }
        hef_hla_inst_t *ci = &out_prog->funcs[calls[i].func_idx].insts[calls[i].inst_idx];
        ci->imm            = (int64_t)target;
        if (ci->aux == 0U) {
            ci->aux = out_prog->funcs[target].param_count;
        }
    }

    if (entry_name[0] != '\0') {
        int32_t eidx = hef_hla_find_func(out_prog, entry_name);
        if (eidx < 0) {
            hef_err_set(err, HEF_ERR_PARSE, "entry function '%s' not found", entry_name);
            st = HEF_ERR_PARSE;
            goto cleanup;
        }
        out_prog->entry_func = (uint32_t)eidx;
    } else {
        int32_t midx = hef_hla_find_func(out_prog, "main");
        out_prog->entry_func = (midx >= 0) ? (uint32_t)midx : 0U;
    }

    if (saw_superset) {
        out_prog->source_mode  = HEF_HLA_MODE_SUPERSET;
        out_prog->is_canonical = false;
    }

cleanup:
    free(labels);
    free(fixups);
    free(calls);
    free(rosyms);
    if (st != HEF_OK) {
        hef_hla_prog_free(out_prog);
    }
    return st;
}
