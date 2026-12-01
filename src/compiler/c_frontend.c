/* HEF - Portable C subset compiler frontend targeting Canonical HLA.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/compiler.h"
#include "hef/format.h"

#include "fastci/os.h"

#include <ctype.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>

typedef enum {
    TOK_EOF = 0,
    TOK_IDENT,
    TOK_NUM,
    TOK_STR,
    TOK_KW_VOID,
    TOK_KW_INT,
    TOK_KW_LONG,
    TOK_KW_UNSIGNED,
    TOK_KW_SIGNED,
    TOK_KW_STATIC,
    TOK_KW_INLINE,
    TOK_KW_CONST,
    TOK_KW_CHAR,
    TOK_KW_I64,
    TOK_KW_U64,
    TOK_KW_I32,
    TOK_KW_U32,
    TOK_KW_IF,
    TOK_KW_ELSE,
    TOK_KW_WHILE,
    TOK_KW_DO,
    TOK_KW_FOR,
    TOK_KW_SWITCH,
    TOK_KW_CASE,
    TOK_KW_DEFAULT,
    TOK_KW_BREAK,
    TOK_KW_CONTINUE,
    TOK_KW_RETURN,
    TOK_LPAREN,
    TOK_RPAREN,
    TOK_LBRACE,
    TOK_RBRACE,
    TOK_SEMI,
    TOK_COMMA,
    TOK_QMARK,
    TOK_COLON,
    TOK_PLUS,
    TOK_MINUS,
    TOK_STAR,
    TOK_SLASH,
    TOK_PERCENT,
    TOK_AMP,
    TOK_PIPE,
    TOK_CARET,
    TOK_TILDE,
    TOK_BANG,
    TOK_ASSIGN,
    TOK_PLUS_EQ,
    TOK_MINUS_EQ,
    TOK_STAR_EQ,
    TOK_SLASH_EQ,
    TOK_PERCENT_EQ,
    TOK_AMP_EQ,
    TOK_PIPE_EQ,
    TOK_CARET_EQ,
    TOK_SHL_EQ,
    TOK_SHR_EQ,
    TOK_INC,
    TOK_DEC,
    TOK_EQ,
    TOK_NE,
    TOK_LT,
    TOK_LE,
    TOK_GT,
    TOK_GE,
    TOK_AND,
    TOK_OR,
    TOK_SHL,
    TOK_SHR
} hef_tok_kind_t;

typedef struct {
    hef_tok_kind_t kind;
    uint32_t       line;
    int64_t        ival;
    bool           is_unsigned;
    char           text[256];
    uint32_t       text_len;
} hef_tok_t;

typedef struct {
    char     name[64];
    int64_t  val;
    bool     is_unsigned;
} hef_macro_t;

typedef struct {
    char     name[64];
    uint32_t frame_off;
    uint32_t scope_depth;
    bool     is_unsigned;
} hef_local_t;

typedef struct {
    uint32_t func_idx;
    uint32_t inst_idx;
    char     callee[HEF_MAX_FUNC_NAME];
    uint32_t argc;
    uint32_t line;
} hef_call_patch_t;

typedef struct {
    uint32_t break_pcs[64];
    uint32_t break_count;
    uint32_t cont_pcs[64];
    uint32_t cont_count;
    bool     is_switch;
} hef_loop_ctx_t;

typedef struct {
    const char      *src;
    size_t           len;
    size_t           pos;
    uint32_t         line;
    hef_tok_t        cur;
    hef_tok_t        next_tok;
    bool             has_peek;

    hef_macro_t      macros[128];
    uint32_t         macro_count;

    hef_hla_prog_t  *prog;
    hef_hla_func_t  *cur_fn;
    uint32_t         cur_fn_idx;
    bool             cur_fn_unsigned;
    bool             cur_fn_void;

    hef_local_t      locals[256];
    uint32_t         local_count;
    uint32_t         scope_depth;
    uint32_t         next_slot;
    uint32_t         max_slot;

    hef_loop_ctx_t   loops[16];
    uint32_t         loop_depth;

    hef_call_patch_t *patches;
    uint32_t          patch_count;
    uint32_t          patch_cap;

    bool              fn_unsigned_ret[HEF_MAX_FUNCTIONS];
    hef_err_t        *err;
    hef_status_t      status;
    uint32_t          expr_depth;
    uint32_t          stmt_depth;
} hef_cc_t;

static void hef_cc_fail(hef_cc_t *cc, hef_status_t st, const char *msg) {
    if (cc->status == HEF_OK) {
        cc->status = st;
        hef_err_set(cc->err, st, "line %u: %s", cc->cur.line, msg);
    }
}

static hef_hla_inst_t hef_cc_mk(uint8_t op, uint8_t dst, uint8_t s1, uint8_t s2,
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

static uint32_t hef_cc_emit(hef_cc_t *cc, uint8_t op, uint8_t dst, uint8_t s1,
                            uint8_t s2, uint8_t aux, int64_t imm) {
    if (cc->status != HEF_OK || cc->cur_fn == NULL) {
        return 0U;
    }
    uint32_t       pc   = cc->cur_fn->inst_count;
    hef_hla_inst_t inst = hef_cc_mk(op, dst, s1, s2, aux, imm);
    if (op >= 0xA0U) {
        inst.flags              = HEF_OPF_SUPERSET;
        cc->prog->source_mode   = HEF_HLA_MODE_SUPERSET;
        cc->prog->is_canonical  = false;
    }
    hef_status_t st = hef_hla_emit(cc->cur_fn, &inst, cc->err);
    if (st != HEF_OK) {
        cc->status = st;
    }
    return pc;
}

static uint32_t hef_cc_alloc_slot(hef_cc_t *cc) {
    uint32_t off = cc->next_slot * 8U;
    if (off + 8U > HEF_MAX_FRAME_BYTES) {
        hef_cc_fail(cc, HEF_ERR_LIMIT, "function stack frame exceeds limit");
        return 0U;
    }
    cc->next_slot++;
    if (cc->next_slot > cc->max_slot) {
        cc->max_slot = cc->next_slot;
    }
    return off;
}

static void hef_cc_free_temp(hef_cc_t *cc) {
    if (cc->next_slot > 0U) {
        cc->next_slot--;
    }
}

static void hef_cc_skip_ws_and_pp(hef_cc_t *cc) {
    for (;;) {
        while (cc->pos < cc->len) {
            char c = cc->src[cc->pos];
            if (c == '\n') {
                cc->line++;
                cc->pos++;
            } else if (c == ' ' || c == '\t' || c == '\r' || c == '\f' || c == '\v') {
                cc->pos++;
            } else {
                break;
            }
        }
        if (cc->pos >= cc->len) {
            return;
        }
        /* Line comment */
        if (cc->src[cc->pos] == '/' && cc->pos + 1U < cc->len && cc->src[cc->pos + 1U] == '/') {
            cc->pos += 2U;
            while (cc->pos < cc->len && cc->src[cc->pos] != '\n') {
                cc->pos++;
            }
            continue;
        }
        /* Block comment */
        if (cc->src[cc->pos] == '/' && cc->pos + 1U < cc->len && cc->src[cc->pos + 1U] == '*') {
            cc->pos += 2U;
            while (cc->pos + 1U < cc->len &&
                   !(cc->src[cc->pos] == '*' && cc->src[cc->pos + 1U] == '/')) {
                if (cc->src[cc->pos] == '\n') {
                    cc->line++;
                }
                cc->pos++;
            }
            if (cc->pos + 1U < cc->len) {
                cc->pos += 2U;
            } else {
                cc->pos = cc->len;
            }
            continue;
        }
        /* Preprocessor directive */
        if (cc->src[cc->pos] == '#') {
            cc->pos++;
            while (cc->pos < cc->len && (cc->src[cc->pos] == ' ' || cc->src[cc->pos] == '\t')) {
                cc->pos++;
            }
            if (cc->len - cc->pos >= 6U && strncmp(cc->src + cc->pos, "define", 6U) == 0 &&
                (cc->pos + 6U < cc->len && isspace((unsigned char)cc->src[cc->pos + 6U]))) {
                cc->pos += 6U;
                while (cc->pos < cc->len && (cc->src[cc->pos] == ' ' || cc->src[cc->pos] == '\t')) {
                    cc->pos++;
                }
                size_t mstart = cc->pos;
                while (cc->pos < cc->len &&
                       (isalnum((unsigned char)cc->src[cc->pos]) || cc->src[cc->pos] == '_')) {
                    cc->pos++;
                }
                size_t mlen = cc->pos - mstart;
                while (cc->pos < cc->len && (cc->src[cc->pos] == ' ' || cc->src[cc->pos] == '\t')) {
                    cc->pos++;
                }
                size_t vstart = cc->pos;
                while (cc->pos < cc->len && cc->src[cc->pos] != '\n' && cc->src[cc->pos] != '\r') {
                    if (cc->src[cc->pos] == '/' && cc->pos + 1U < cc->len &&
                        cc->src[cc->pos + 1U] == '/') {
                        break;
                    }
                    cc->pos++;
                }
                size_t vlen = cc->pos - vstart;
                while (vlen > 0U && isspace((unsigned char)cc->src[vstart + vlen - 1U])) {
                    vlen--;
                }
                if (mlen > 0U && mlen < 64U && vlen > 0U && vlen < 64U && cc->macro_count < 128U) {
                    char vbuf[64];
                    memcpy(vbuf, cc->src + vstart, vlen);
                    vbuf[vlen] = '\0';
                    bool uns   = false;
                    while (vlen > 0U && (vbuf[vlen - 1U] == 'U' || vbuf[vlen - 1U] == 'u' ||
                                         vbuf[vlen - 1U] == 'L' || vbuf[vlen - 1U] == 'l')) {
                        if (vbuf[vlen - 1U] == 'U' || vbuf[vlen - 1U] == 'u') {
                            uns = true;
                        }
                        vbuf[--vlen] = '\0';
                    }
                    char              *end = NULL;
                    errno                  = 0;
                    unsigned long long uv  = strtoull(vbuf, &end, 0);
                    if (errno == 0 && end != vbuf && *end == '\0') {
                        hef_macro_t *m = &cc->macros[cc->macro_count++];
                        memcpy(m->name, cc->src + mstart, mlen);
                        m->name[mlen]  = '\0';
                        m->val         = (int64_t)uv;
                        m->is_unsigned = uns;
                    }
                }
            }
            while (cc->pos < cc->len && cc->src[cc->pos] != '\n') {
                cc->pos++;
            }
            continue;
        }
        break;
    }
}

static hef_tok_t hef_cc_lex_raw(hef_cc_t *cc) {
    hef_tok_t t;
    memset(&t, 0, sizeof(t));
    hef_cc_skip_ws_and_pp(cc);
    t.line = cc->line;

    if (cc->pos >= cc->len) {
        t.kind = TOK_EOF;
        return t;
    }

    char c = cc->src[cc->pos];

    /* Identifier or keyword */
    if (isalpha((unsigned char)c) || c == '_') {
        size_t start = cc->pos;
        while (cc->pos < cc->len &&
               (isalnum((unsigned char)cc->src[cc->pos]) || cc->src[cc->pos] == '_')) {
            cc->pos++;
        }
        size_t n = cc->pos - start;
        if (n >= sizeof(t.text)) {
            n = sizeof(t.text) - 1U;
        }
        memcpy(t.text, cc->src + start, n);
        t.text[n]  = '\0';
        t.text_len = (uint32_t)n;

        if (strcmp(t.text, "void") == 0)          t.kind = TOK_KW_VOID;
        else if (strcmp(t.text, "int") == 0)      t.kind = TOK_KW_INT;
        else if (strcmp(t.text, "long") == 0)     t.kind = TOK_KW_LONG;
        else if (strcmp(t.text, "unsigned") == 0) t.kind = TOK_KW_UNSIGNED;
        else if (strcmp(t.text, "signed") == 0)   t.kind = TOK_KW_SIGNED;
        else if (strcmp(t.text, "static") == 0)   t.kind = TOK_KW_STATIC;
        else if (strcmp(t.text, "inline") == 0)   t.kind = TOK_KW_INLINE;
        else if (strcmp(t.text, "const") == 0)    t.kind = TOK_KW_CONST;
        else if (strcmp(t.text, "char") == 0)     t.kind = TOK_KW_CHAR;
        else if (strcmp(t.text, "int64_t") == 0)  t.kind = TOK_KW_I64;
        else if (strcmp(t.text, "uint64_t") == 0) t.kind = TOK_KW_U64;
        else if (strcmp(t.text, "int32_t") == 0)  t.kind = TOK_KW_I32;
        else if (strcmp(t.text, "uint32_t") == 0) t.kind = TOK_KW_U32;
        else if (strcmp(t.text, "if") == 0)       t.kind = TOK_KW_IF;
        else if (strcmp(t.text, "else") == 0)     t.kind = TOK_KW_ELSE;
        else if (strcmp(t.text, "while") == 0)    t.kind = TOK_KW_WHILE;
        else if (strcmp(t.text, "do") == 0)       t.kind = TOK_KW_DO;
        else if (strcmp(t.text, "for") == 0)      t.kind = TOK_KW_FOR;
        else if (strcmp(t.text, "switch") == 0)   t.kind = TOK_KW_SWITCH;
        else if (strcmp(t.text, "case") == 0)     t.kind = TOK_KW_CASE;
        else if (strcmp(t.text, "default") == 0)  t.kind = TOK_KW_DEFAULT;
        else if (strcmp(t.text, "break") == 0)    t.kind = TOK_KW_BREAK;
        else if (strcmp(t.text, "continue") == 0) t.kind = TOK_KW_CONTINUE;
        else if (strcmp(t.text, "return") == 0)   t.kind = TOK_KW_RETURN;
        else {
            t.kind = TOK_IDENT;
            for (uint32_t mi = 0U; mi < cc->macro_count; ++mi) {
                if (strcmp(cc->macros[mi].name, t.text) == 0) {
                    t.kind        = TOK_NUM;
                    t.ival        = cc->macros[mi].val;
                    t.is_unsigned = cc->macros[mi].is_unsigned;
                    break;
                }
            }
        }
        return t;
    }

    /* Integer literal */
    if (isdigit((unsigned char)c)) {
        size_t start = cc->pos;
        if (c == '0' && cc->pos + 1U < cc->len &&
            (cc->src[cc->pos + 1U] == 'x' || cc->src[cc->pos + 1U] == 'X')) {
            cc->pos += 2U;
            while (cc->pos < cc->len && isxdigit((unsigned char)cc->src[cc->pos])) {
                cc->pos++;
            }
        } else {
            while (cc->pos < cc->len && isdigit((unsigned char)cc->src[cc->pos])) {
                cc->pos++;
            }
        }
        size_t n = cc->pos - start;
        char   nbuf[64];
        if (n >= sizeof(nbuf)) {
            n = sizeof(nbuf) - 1U;
        }
        memcpy(nbuf, cc->src + start, n);
        nbuf[n] = '\0';

        while (cc->pos < cc->len &&
               (cc->src[cc->pos] == 'u' || cc->src[cc->pos] == 'U' ||
                cc->src[cc->pos] == 'l' || cc->src[cc->pos] == 'L')) {
            if (cc->src[cc->pos] == 'u' || cc->src[cc->pos] == 'U') {
                t.is_unsigned = true;
            }
            cc->pos++;
        }
        errno                  = 0;
        char              *end = NULL;
        unsigned long long uv  = strtoull(nbuf, &end, 0);
        t.kind                 = TOK_NUM;
        t.ival                 = (int64_t)uv;
        return t;
    }

    /* Character literal */
    if (c == '\'') {
        cc->pos++;
        int64_t cv = 0;
        if (cc->pos < cc->len && cc->src[cc->pos] == '\\' && cc->pos + 1U < cc->len) {
            cc->pos++;
            switch (cc->src[cc->pos++]) {
            case 'n':  cv = '\n'; break;
            case 'r':  cv = '\r'; break;
            case 't':  cv = '\t'; break;
            case '0':  cv = '\0'; break;
            case '\\': cv = '\\'; break;
            case '\'': cv = '\''; break;
            default:   cv = (unsigned char)cc->src[cc->pos - 1U]; break;
            }
        } else if (cc->pos < cc->len) {
            cv = (unsigned char)cc->src[cc->pos++];
        }
        if (cc->pos < cc->len && cc->src[cc->pos] == '\'') {
            cc->pos++;
        }
        t.kind = TOK_NUM;
        t.ival = cv;
        return t;
    }

    /* String literal */
    if (c == '"') {
        cc->pos++;
        uint32_t out = 0U;
        while (cc->pos < cc->len && cc->src[cc->pos] != '"') {
            char ch = cc->src[cc->pos++];
            if (ch == '\\' && cc->pos < cc->len) {
                char e = cc->src[cc->pos++];
                switch (e) {
                case 'n':  ch = '\n'; break;
                case 'r':  ch = '\r'; break;
                case 't':  ch = '\t'; break;
                case '\\': ch = '\\'; break;
                case '"':  ch = '"';  break;
                case '0':  ch = '\0'; break;
                default:   ch = e;    break;
                }
            }
            if (out + 1U < sizeof(t.text)) {
                t.text[out++] = ch;
            }
        }
        if (cc->pos < cc->len && cc->src[cc->pos] == '"') {
            cc->pos++;
        }
        t.text[out] = '\0';
        t.text_len  = out;
        t.kind      = TOK_STR;
        return t;
    }

    /* Multi-char and single-char operators */
    char c2 = (cc->pos + 1U < cc->len) ? cc->src[cc->pos + 1U] : '\0';
    char c3 = (cc->pos + 2U < cc->len) ? cc->src[cc->pos + 2U] : '\0';

    if (c == '<' && c2 == '<' && c3 == '=') { cc->pos += 3U; t.kind = TOK_SHL_EQ; return t; }
    if (c == '>' && c2 == '>' && c3 == '=') { cc->pos += 3U; t.kind = TOK_SHR_EQ; return t; }
    if (c == '+' && c2 == '+') { cc->pos += 2U; t.kind = TOK_INC; return t; }
    if (c == '-' && c2 == '-') { cc->pos += 2U; t.kind = TOK_DEC; return t; }
    if (c == '+' && c2 == '=') { cc->pos += 2U; t.kind = TOK_PLUS_EQ; return t; }
    if (c == '-' && c2 == '=') { cc->pos += 2U; t.kind = TOK_MINUS_EQ; return t; }
    if (c == '*' && c2 == '=') { cc->pos += 2U; t.kind = TOK_STAR_EQ; return t; }
    if (c == '/' && c2 == '=') { cc->pos += 2U; t.kind = TOK_SLASH_EQ; return t; }
    if (c == '%' && c2 == '=') { cc->pos += 2U; t.kind = TOK_PERCENT_EQ; return t; }
    if (c == '&' && c2 == '=') { cc->pos += 2U; t.kind = TOK_AMP_EQ; return t; }
    if (c == '|' && c2 == '=') { cc->pos += 2U; t.kind = TOK_PIPE_EQ; return t; }
    if (c == '^' && c2 == '=') { cc->pos += 2U; t.kind = TOK_CARET_EQ; return t; }
    if (c == '=' && c2 == '=') { cc->pos += 2U; t.kind = TOK_EQ; return t; }
    if (c == '!' && c2 == '=') { cc->pos += 2U; t.kind = TOK_NE; return t; }
    if (c == '<' && c2 == '=') { cc->pos += 2U; t.kind = TOK_LE; return t; }
    if (c == '>' && c2 == '=') { cc->pos += 2U; t.kind = TOK_GE; return t; }
    if (c == '&' && c2 == '&') { cc->pos += 2U; t.kind = TOK_AND; return t; }
    if (c == '|' && c2 == '|') { cc->pos += 2U; t.kind = TOK_OR; return t; }
    if (c == '<' && c2 == '<') { cc->pos += 2U; t.kind = TOK_SHL; return t; }
    if (c == '>' && c2 == '>') { cc->pos += 2U; t.kind = TOK_SHR; return t; }

    cc->pos++;
    switch (c) {
    case '(': t.kind = TOK_LPAREN; break;
    case ')': t.kind = TOK_RPAREN; break;
    case '{': t.kind = TOK_LBRACE; break;
    case '}': t.kind = TOK_RBRACE; break;
    case ';': t.kind = TOK_SEMI; break;
    case ',': t.kind = TOK_COMMA; break;
    case '?': t.kind = TOK_QMARK; break;
    case ':': t.kind = TOK_COLON; break;
    case '+': t.kind = TOK_PLUS; break;
    case '-': t.kind = TOK_MINUS; break;
    case '*': t.kind = TOK_STAR; break;
    case '/': t.kind = TOK_SLASH; break;
    case '%': t.kind = TOK_PERCENT; break;
    case '&': t.kind = TOK_AMP; break;
    case '|': t.kind = TOK_PIPE; break;
    case '^': t.kind = TOK_CARET; break;
    case '~': t.kind = TOK_TILDE; break;
    case '!': t.kind = TOK_BANG; break;
    case '=': t.kind = TOK_ASSIGN; break;
    case '<': t.kind = TOK_LT; break;
    case '>': t.kind = TOK_GT; break;
    default:
        hef_cc_fail(cc, HEF_ERR_PARSE, "unexpected character in C source");
        t.kind = TOK_EOF;
        break;
    }
    return t;
}

static void hef_cc_advance(hef_cc_t *cc) {
    if (cc->has_peek) {
        cc->cur      = cc->next_tok;
        cc->has_peek = false;
    } else {
        cc->cur = hef_cc_lex_raw(cc);
    }
}

static hef_tok_t hef_cc_peek(hef_cc_t *cc) {
    if (!cc->has_peek) {
        cc->next_tok = hef_cc_lex_raw(cc);
        cc->has_peek = true;
    }
    return cc->next_tok;
}

static bool hef_cc_expect(hef_cc_t *cc, hef_tok_kind_t k, const char *msg) {
    if (cc->cur.kind != k) {
        hef_cc_fail(cc, HEF_ERR_PARSE, msg);
        return false;
    }
    hef_cc_advance(cc);
    return true;
}

static bool hef_cc_is_type_tok(hef_tok_kind_t k) {
    return k == TOK_KW_VOID || k == TOK_KW_INT || k == TOK_KW_LONG ||
           k == TOK_KW_UNSIGNED || k == TOK_KW_SIGNED || k == TOK_KW_STATIC ||
           k == TOK_KW_INLINE || k == TOK_KW_CONST || k == TOK_KW_CHAR ||
           k == TOK_KW_I64 || k == TOK_KW_U64 || k == TOK_KW_I32 || k == TOK_KW_U32;
}

static bool hef_cc_parse_type(hef_cc_t *cc, bool *out_unsigned, bool *out_void) {
    bool is_u   = false;
    bool is_v   = false;
    bool saw    = false;
    while (hef_cc_is_type_tok(cc->cur.kind)) {
        saw = true;
        if (cc->cur.kind == TOK_KW_UNSIGNED || cc->cur.kind == TOK_KW_U64 ||
            cc->cur.kind == TOK_KW_U32) {
            is_u = true;
        }
        if (cc->cur.kind == TOK_KW_VOID) {
            is_v = true;
        }
        hef_cc_advance(cc);
    }
    while (cc->cur.kind == TOK_STAR) {
        is_u = true;
        is_v = false;
        hef_cc_advance(cc);
    }
    if (!saw) {
        return false;
    }
    if (out_unsigned != NULL) {
        *out_unsigned = is_u;
    }
    if (out_void != NULL) {
        *out_void = is_v;
    }
    return true;
}

static hef_local_t *hef_cc_find_local(hef_cc_t *cc, const char *name) {
    for (int i = (int)cc->local_count - 1; i >= 0; --i) {
        if (strcmp(cc->locals[i].name, name) == 0) {
            return &cc->locals[i];
        }
    }
    return NULL;
}

static hef_local_t *hef_cc_add_local(hef_cc_t *cc, const char *name, bool is_unsigned) {
    if (cc->local_count >= 256U) {
        hef_cc_fail(cc, HEF_ERR_LIMIT, "too many local variables in function");
        return NULL;
    }
    uint32_t     off = hef_cc_alloc_slot(cc);
    hef_local_t *loc = &cc->locals[cc->local_count++];
    size_t       n   = strlen(name);
    if (n >= sizeof(loc->name)) {
        n = sizeof(loc->name) - 1U;
    }
    memcpy(loc->name, name, n);
    loc->name[n]     = '\0';
    loc->frame_off   = off;
    loc->scope_depth = cc->scope_depth;
    loc->is_unsigned = is_unsigned;
    return loc;
}

/* Forward declaration for recursive expression parser.
 * Evaluates expression into scalar register r0; returns true if result is unsigned. */
static bool hef_cc_parse_expr(hef_cc_t *cc);

static void hef_cc_emit_hostcall(hef_cc_t *cc, hef_sdk_call_t hid) {
    if ((uint32_t)hid < 64U) {
        cc->prog->imports_mask |= (1ULL << (uint32_t)hid);
    }
    (void)hef_cc_emit(cc, HLA_OP_HOSTCALL, 0U, 0U, 0U, 0U, (int64_t)hid);
}

static bool hef_cc_parse_n_args(hef_cc_t *cc, int argc) {
    if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
    uint32_t slots[6];
    memset(slots, 0, sizeof(slots));
    for (int i = 0; i < argc; ++i) {
        if (i > 0 && !hef_cc_expect(cc, TOK_COMMA, "expected ','")) {
            for (int k = i - 1; k >= 0; --k) hef_cc_free_temp(cc);
            return false;
        }
        (void)hef_cc_parse_expr(cc);
        slots[i] = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)slots[i]);
    }
    if (!hef_cc_expect(cc, TOK_RPAREN, "expected ')'")) {
        for (int k = argc - 1; k >= 0; --k) hef_cc_free_temp(cc);
        return false;
    }
    for (int i = 0; i < argc; ++i) {
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, (uint8_t)i, 0U, 0U, 0U, (int64_t)slots[i]);
    }
    for (int k = argc - 1; k >= 0; --k) {
        hef_cc_free_temp(cc);
    }
    return true;
}

static bool hef_cc_emit_builtin_call(hef_cc_t *cc, const char *name, bool *handled) {
    *handled = false;

    if (strcmp(name, "hef_host_info") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 1)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_HOST_INFO);
        return false;
    }
    if (strcmp(name, "hef_ui_open") == 0) {
        *handled = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        if (cc->cur.kind != TOK_STR) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "hef_ui_open requires a string literal title");
            return false;
        }
        uint32_t ro_off = 0U;
        uint32_t ro_len = cc->cur.text_len;
        hef_status_t st = hef_hla_add_rodata(cc->prog, cc->cur.text, ro_len, &ro_off, cc->err);
        if (st != HEF_OK) { cc->status = st; return false; }
        hef_cc_advance(cc);
        if (!hef_cc_expect(cc, TOK_COMMA, "expected ','")) return false;
        (void)hef_cc_parse_expr(cc);
        uint32_t sw = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)sw);
        if (!hef_cc_expect(cc, TOK_COMMA, "expected ','")) { hef_cc_free_temp(cc); return false; }
        (void)hef_cc_parse_expr(cc);
        uint32_t sh = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)sh);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, (int64_t)ro_off);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, (int64_t)ro_len);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 2U, 0U, 0U, 0U, (int64_t)sw);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 3U, 0U, 0U, 0U, (int64_t)sh);
        hef_cc_free_temp(cc);
        hef_cc_free_temp(cc);
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_OPEN);
        return false;
    }
    if (strcmp(name, "hef_ui_poll") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 0)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_POLL);
        return false;
    }
    if (strcmp(name, "hef_ui_mouse_packed") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 0)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_MOUSE);
        return false;
    }
    if (strcmp(name, "hef_ui_clear") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 1)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_CLEAR);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_rect") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 6)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_RECT);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_line") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 6)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_LINE);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_circle") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 5)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_CIRCLE);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_text") == 0) {
        *handled = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        uint32_t sx = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)sx);
        if (!hef_cc_expect(cc, TOK_COMMA, "expected ','")) { hef_cc_free_temp(cc); return false; }
        (void)hef_cc_parse_expr(cc);
        uint32_t sy = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)sy);
        if (!hef_cc_expect(cc, TOK_COMMA, "expected ','")) {
            hef_cc_free_temp(cc); hef_cc_free_temp(cc); return false;
        }
        if (cc->cur.kind != TOK_STR) {
            hef_cc_free_temp(cc); hef_cc_free_temp(cc);
            hef_cc_fail(cc, HEF_ERR_PARSE, "hef_ui_text requires a string literal");
            return false;
        }
        uint32_t ro_off = 0U;
        uint32_t ro_len = cc->cur.text_len;
        hef_status_t st = hef_hla_add_rodata(cc->prog, cc->cur.text, ro_len, &ro_off, cc->err);
        if (st != HEF_OK) {
            hef_cc_free_temp(cc); hef_cc_free_temp(cc);
            cc->status = st;
            return false;
        }
        hef_cc_advance(cc);
        if (!hef_cc_expect(cc, TOK_COMMA, "expected ','")) {
            hef_cc_free_temp(cc); hef_cc_free_temp(cc); return false;
        }
        (void)hef_cc_parse_expr(cc);
        uint32_t sc = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)sc);
        if (!hef_cc_expect(cc, TOK_COMMA, "expected ','")) {
            hef_cc_free_temp(cc); hef_cc_free_temp(cc); hef_cc_free_temp(cc); return false;
        }
        (void)hef_cc_parse_expr(cc);
        uint32_t ss = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)ss);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 0U, 0U, 0U, 0U, (int64_t)sx);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)sy);
        (void)hef_cc_emit(cc, HLA_OP_MOVI,   2U, 0U, 0U, 0U, (int64_t)ro_off);
        (void)hef_cc_emit(cc, HLA_OP_MOVI,   3U, 0U, 0U, 0U, (int64_t)ro_len);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 4U, 0U, 0U, 0U, (int64_t)sc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 5U, 0U, 0U, 0U, (int64_t)ss);
        hef_cc_free_temp(cc);
        hef_cc_free_temp(cc);
        hef_cc_free_temp(cc);
        hef_cc_free_temp(cc);
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_TEXT);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_text_i64") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 6)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_TEXT_I64);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_text_host") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 5)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_TEXT_HOST);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }
    if (strcmp(name, "hef_ui_present") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 1)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_PRESENT);
        return false;
    }
    if (strcmp(name, "hef_ui_close") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 0)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_UI_CLOSE);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }

    /* SDK ABI v1.2: Wall time, Embedded Resources, Sandboxed KV, Signature Info */
    if (strcmp(name, "hef_time_ms") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 0)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_TIME_MS);
        return false;
    }
    if (strcmp(name, "hef_res_count") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 0)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_RES_COUNT);
        return false;
    }
    if (strcmp(name, "hef_res_size") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 1)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_RES_SIZE);
        return false;
    }
    if (strcmp(name, "hef_res_read") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 4)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_RES_READ);
        return false;
    }
    if (strcmp(name, "hef_kv_get") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 2)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_KV_GET);
        return false;
    }
    if (strcmp(name, "hef_kv_set") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 2)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_KV_SET);
        return false;
    }
    if (strcmp(name, "hef_sig_info") == 0) {
        *handled = true;
        if (!hef_cc_parse_n_args(cc, 1)) return false;
        hef_cc_emit_hostcall(cc, HEF_SDK_SIG_INFO);
        return false;
    }

    if (strcmp(name, "hef_print_str") == 0) {
        *handled = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        if (cc->cur.kind != TOK_STR) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "hef_print_str requires a string literal");
            return false;
        }
        uint32_t ro_off = 0U;
        uint32_t ro_len = cc->cur.text_len;
        hef_status_t st = hef_hla_add_rodata(cc->prog, cc->cur.text, ro_len, &ro_off, cc->err);
        if (st != HEF_OK) {
            cc->status = st;
            return false;
        }
        hef_cc_advance(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, (int64_t)ro_off);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, (int64_t)ro_len);
        hef_cc_emit_hostcall(cc, HEF_SDK_PRINT_STR);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }

    if (strcmp(name, "hef_print_i64") == 0 || strcmp(name, "hef_print_u64") == 0) {
        bool is_u = (strcmp(name, "hef_print_u64") == 0);
        *handled  = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        hef_cc_emit_hostcall(cc, is_u ? HEF_SDK_PRINT_U64 : HEF_SDK_PRINT_I64);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }

    if (strcmp(name, "hef_clock_ns") == 0) {
        *handled = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        hef_cc_emit_hostcall(cc, HEF_SDK_CLOCK_NS);
        return false;
    }

    if (strcmp(name, "hef_fence") == 0) {
        *handled = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_FENCE, 0U, 0U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }

    if (strcmp(name, "hef_mem_load64") == 0 || strcmp(name, "hef_mem_load_f32_bits") == 0) {
        bool is32 = (strcmp(name, "hef_mem_load_f32_bits") == 0);
        *handled  = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, is32 ? 16383 : 8191);
        (void)hef_cc_emit(cc, HLA_OP_AND, 0U, 0U, 1U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, is32 ? 2 : 3);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 0U, 0U, 1U, 0U, 0);
        (void)hef_cc_emit(cc, is32 ? HLA_OP_GLOAD32 : HLA_OP_GLOAD64, 0U, 0U, 0U, 0U, 0);
        return is32;
    }

    if (strcmp(name, "hef_mem_store64") == 0 || strcmp(name, "hef_mem_store_f32_bits") == 0) {
        bool is32 = (strcmp(name, "hef_mem_store_f32_bits") == 0);
        *handled  = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        uint32_t s0 = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s0);
        (void)hef_cc_expect(cc, TOK_COMMA, "expected ','");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_MOV, 2U, 0U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 0U, 0U, 0U, 0U, (int64_t)s0);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, is32 ? 16383 : 8191);
        (void)hef_cc_emit(cc, HLA_OP_AND, 0U, 0U, 1U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, is32 ? 2 : 3);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 0U, 0U, 1U, 0U, 0);
        (void)hef_cc_emit(cc, is32 ? HLA_OP_GSTORE32 : HLA_OP_GSTORE64, 0U, 0U, 2U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }

    if (strcmp(name, "hef_min_i64") == 0 || strcmp(name, "hef_max_i64") == 0) {
        bool is_min = (strcmp(name, "hef_min_i64") == 0);
        *handled    = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        uint32_t s0 = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s0);
        (void)hef_cc_expect(cc, TOK_COMMA, "expected ','");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_MOV, 2U, 0U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s0);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, is_min ? HLA_OP_SUPER_MIN_I64 : HLA_OP_SUPER_MAX_I64,
                          0U, 1U, 2U, 0U, 0);
        return false;
    }

    if (strcmp(name, "hef_vec4_add_mem") == 0 || strcmp(name, "hef_vec4_mul_mem") == 0 ||
        strcmp(name, "hef_vec4_fma_mem") == 0) {
        bool is_add = (strcmp(name, "hef_vec4_add_mem") == 0);
        bool is_mul = (strcmp(name, "hef_vec4_mul_mem") == 0);
        *handled    = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        uint32_t s0 = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s0);
        (void)hef_cc_expect(cc, TOK_COMMA, "expected ','");
        (void)hef_cc_parse_expr(cc);
        uint32_t s1 = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s1);
        (void)hef_cc_expect(cc, TOK_COMMA, "expected ','");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        /* r2 = b_off, r1 = a_off, r3 = dst_off */
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 4U, 0U, 0U, 0U, 4095);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 5U, 0U, 0U, 0U, 4);
        (void)hef_cc_emit(cc, HLA_OP_AND, 2U, 0U, 4U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 2U, 2U, 5U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s1);
        (void)hef_cc_emit(cc, HLA_OP_AND, 1U, 1U, 4U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 1U, 1U, 5U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 3U, 0U, 0U, 0U, (int64_t)s0);
        (void)hef_cc_emit(cc, HLA_OP_AND, 3U, 3U, 4U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 3U, 3U, 5U, 0U, 0);
        hef_cc_free_temp(cc);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, HLA_OP_VEC_LOAD_F32, 1U, 1U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_VEC_LOAD_F32, 2U, 2U, 0U, 0U, 0);
        if (is_add) {
            (void)hef_cc_emit(cc, HLA_OP_VEC_ADD_F32, 0U, 1U, 2U, 0U, 0);
        } else if (is_mul) {
            (void)hef_cc_emit(cc, HLA_OP_VEC_MUL_F32, 0U, 1U, 2U, 0U, 0);
        } else {
            (void)hef_cc_emit(cc, HLA_OP_VEC_LOAD_F32, 0U, 3U, 0U, 0U, 0);
            (void)hef_cc_emit(cc, HLA_OP_SUPER_VEC_FMA, 0U, 1U, 2U, 0U, 0);
        }
        (void)hef_cc_emit(cc, HLA_OP_VEC_STORE_F32, 0U, 3U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        return false;
    }

    if (strcmp(name, "hef_vec4_dot_mem") == 0) {
        *handled = true;
        if (!hef_cc_expect(cc, TOK_LPAREN, "expected '('")) return false;
        (void)hef_cc_parse_expr(cc);
        uint32_t s0 = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s0);
        (void)hef_cc_expect(cc, TOK_COMMA, "expected ','");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 4U, 0U, 0U, 0U, 4095);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 5U, 0U, 0U, 0U, 4);
        (void)hef_cc_emit(cc, HLA_OP_AND, 2U, 0U, 4U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 2U, 2U, 5U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s0);
        (void)hef_cc_emit(cc, HLA_OP_AND, 1U, 1U, 4U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_SHL, 1U, 1U, 5U, 0U, 0);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, HLA_OP_VEC_LOAD_F32, 0U, 1U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_VEC_LOAD_F32, 1U, 2U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_SUPER_VEC_DOT, 0U, 0U, 1U, 0U, 0);
        return true;
    }

    return false;
}

static bool hef_cc_parse_primary(hef_cc_t *cc) {
    if (cc->status != HEF_OK) {
        return false;
    }
    if (cc->cur.kind == TOK_NUM) {
        bool    is_u = cc->cur.is_unsigned;
        int64_t v    = cc->cur.ival;
        hef_cc_advance(cc);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, v);
        return is_u;
    }
    if (cc->cur.kind == TOK_LPAREN) {
        hef_cc_advance(cc);
        bool is_u = hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')'");
        return is_u;
    }
    if (cc->cur.kind == TOK_IDENT) {
        char     name[256];
        uint32_t line = cc->cur.line;
        memcpy(name, cc->cur.text, sizeof(name));
        hef_cc_advance(cc);

        if (cc->cur.kind == TOK_LPAREN) {
            bool handled = false;
            bool ret_u   = hef_cc_emit_builtin_call(cc, name, &handled);
            if (handled) {
                return ret_u;
            }
            /* User function call */
            hef_cc_advance(cc);
            uint32_t arg_slots[HEF_MAX_CALL_ARGS];
            uint32_t argc = 0U;
            if (cc->cur.kind != TOK_RPAREN) {
                for (;;) {
                    if (argc >= HEF_MAX_CALL_ARGS) {
                        hef_cc_fail(cc, HEF_ERR_LIMIT, "too many function call arguments");
                        return false;
                    }
                    (void)hef_cc_parse_expr(cc);
                    arg_slots[argc] = hef_cc_alloc_slot(cc);
                    (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U,
                                      (int64_t)arg_slots[argc]);
                    argc++;
                    if (cc->cur.kind == TOK_COMMA) {
                        hef_cc_advance(cc);
                        continue;
                    }
                    break;
                }
            }
            (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after arguments");
            for (uint32_t k = 0U; k < argc; ++k) {
                (void)hef_cc_emit(cc, HLA_OP_LOAD64, (uint8_t)k, 0U, 0U, 0U,
                                  (int64_t)arg_slots[k]);
            }
            for (uint32_t k = 0U; k < argc; ++k) {
                hef_cc_free_temp(cc);
            }
            uint32_t call_pc = hef_cc_emit(cc, HLA_OP_CALL, 0U, 0U, 0U, (uint8_t)argc, 0);
            if (cc->patch_count == cc->patch_cap) {
                uint32_t          nc = (cc->patch_cap == 0U) ? 16U : (cc->patch_cap * 2U);
                hef_call_patch_t *np = (hef_call_patch_t *)realloc(cc->patches,
                                                                   (size_t)nc * sizeof(*np));
                if (np == NULL) {
                    hef_cc_fail(cc, HEF_ERR_OOM, "out of memory allocating call patches");
                    return false;
                }
                cc->patches   = np;
                cc->patch_cap = nc;
            }
            hef_call_patch_t *pt = &cc->patches[cc->patch_count++];
            pt->func_idx         = cc->cur_fn_idx;
            pt->inst_idx         = call_pc;
            pt->argc             = argc;
            pt->line             = line;
            size_t cn            = strlen(name);
            if (cn >= sizeof(pt->callee)) {
                cn = sizeof(pt->callee) - 1U;
            }
            memcpy(pt->callee, name, cn);
            pt->callee[cn] = '\0';

            int32_t known = hef_hla_find_func(cc->prog, name);
            return (known >= 0) ? cc->fn_unsigned_ret[known] : false;
        }

        hef_local_t *loc = hef_cc_find_local(cc, name);
        if (loc == NULL) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "undeclared identifier");
            return false;
        }
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 0U, 0U, 0U, 0U, (int64_t)loc->frame_off);
        if (cc->cur.kind == TOK_INC || cc->cur.kind == TOK_DEC) {
            int64_t delta = (cc->cur.kind == TOK_INC) ? 1 : -1;
            hef_cc_advance(cc);
            (void)hef_cc_emit(cc, HLA_OP_ADDI, 1U, 0U, 0U, 0U, delta);
            (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 1U, 0U, 0U, (int64_t)loc->frame_off);
        }
        return loc->is_unsigned;
    }

    hef_cc_fail(cc, HEF_ERR_PARSE, "expected primary expression");
    return false;
}

static bool hef_cc_parse_unary(hef_cc_t *cc) {
    if (cc->status != HEF_OK) return false;
    if (++cc->expr_depth > 128U) {
        cc->expr_depth--;
        hef_cc_fail(cc, HEF_ERR_LIMIT, "expression nesting depth exceeded");
        return false;
    }

    bool res_u = false;
    if (cc->cur.kind == TOK_LPAREN && hef_cc_is_type_tok(hef_cc_peek(cc).kind)) {
        hef_cc_advance(cc);
        bool cast_u = false;
        (void)hef_cc_parse_type(cc, &cast_u, NULL);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after type cast");
        (void)hef_cc_parse_unary(cc);
        res_u = cast_u;
    } else if (cc->cur.kind == TOK_MINUS) {
        hef_cc_advance(cc);
        res_u = hef_cc_parse_unary(cc);
        (void)hef_cc_emit(cc, HLA_OP_NEG, 0U, 0U, 0U, 0U, 0);
    } else if (cc->cur.kind == TOK_PLUS) {
        hef_cc_advance(cc);
        res_u = hef_cc_parse_unary(cc);
    } else if (cc->cur.kind == TOK_TILDE) {
        hef_cc_advance(cc);
        res_u = hef_cc_parse_unary(cc);
        (void)hef_cc_emit(cc, HLA_OP_NOT, 0U, 0U, 0U, 0U, 0);
    } else if (cc->cur.kind == TOK_BANG) {
        hef_cc_advance(cc);
        (void)hef_cc_parse_unary(cc);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_CMP_EQ, 0U, 0U, 1U, 0U, 0);
        res_u = false;
    } else if (cc->cur.kind == TOK_INC || cc->cur.kind == TOK_DEC) {
        int64_t delta = (cc->cur.kind == TOK_INC) ? 1 : -1;
        hef_cc_advance(cc);
        if (cc->cur.kind != TOK_IDENT) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "prefix ++/-- requires identifier");
            cc->expr_depth--;
            return false;
        }
        hef_local_t *loc = hef_cc_find_local(cc, cc->cur.text);
        if (loc == NULL) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "undeclared identifier in ++/--");
            cc->expr_depth--;
            return false;
        }
        hef_cc_advance(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 0U, 0U, 0U, 0U, (int64_t)loc->frame_off);
        (void)hef_cc_emit(cc, HLA_OP_ADDI, 0U, 0U, 0U, 0U, delta);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)loc->frame_off);
        res_u = loc->is_unsigned;
    } else {
        res_u = hef_cc_parse_primary(cc);
    }

    cc->expr_depth--;
    return res_u;
}

static bool hef_cc_parse_mul(hef_cc_t *cc) {
    bool lu = hef_cc_parse_unary(cc);
    while (cc->status == HEF_OK &&
           (cc->cur.kind == TOK_STAR || cc->cur.kind == TOK_SLASH || cc->cur.kind == TOK_PERCENT)) {
        hef_tok_kind_t op = cc->cur.kind;
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        bool ru = hef_cc_parse_unary(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        bool u = lu || ru;
        uint8_t hla_op = HLA_OP_MUL;
        if (op == TOK_SLASH)   hla_op = u ? HLA_OP_UDIV : HLA_OP_SDIV;
        if (op == TOK_PERCENT) hla_op = u ? HLA_OP_UREM : HLA_OP_SREM;
        (void)hef_cc_emit(cc, hla_op, 0U, 1U, 0U, 0U, 0);
        lu = u;
    }
    return lu;
}

static bool hef_cc_parse_add(hef_cc_t *cc) {
    bool lu = hef_cc_parse_mul(cc);
    while (cc->status == HEF_OK && (cc->cur.kind == TOK_PLUS || cc->cur.kind == TOK_MINUS)) {
        hef_tok_kind_t op = cc->cur.kind;
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        bool ru = hef_cc_parse_mul(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, (op == TOK_PLUS) ? HLA_OP_ADD : HLA_OP_SUB, 0U, 1U, 0U, 0U, 0);
        lu = lu || ru;
    }
    return lu;
}

static bool hef_cc_parse_shift(hef_cc_t *cc) {
    bool lu = hef_cc_parse_add(cc);
    while (cc->status == HEF_OK && (cc->cur.kind == TOK_SHL || cc->cur.kind == TOK_SHR)) {
        hef_tok_kind_t op = cc->cur.kind;
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        (void)hef_cc_parse_add(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        uint8_t hla_op = (op == TOK_SHL) ? HLA_OP_SHL : (lu ? HLA_OP_SHR : HLA_OP_SAR);
        (void)hef_cc_emit(cc, hla_op, 0U, 1U, 0U, 0U, 0);
    }
    return lu;
}

static bool hef_cc_parse_rel(hef_cc_t *cc) {
    bool lu = hef_cc_parse_shift(cc);
    while (cc->status == HEF_OK &&
           (cc->cur.kind == TOK_LT || cc->cur.kind == TOK_LE ||
            cc->cur.kind == TOK_GT || cc->cur.kind == TOK_GE)) {
        hef_tok_kind_t op = cc->cur.kind;
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        bool ru = hef_cc_parse_shift(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        bool u = lu || ru;
        if (op == TOK_LT) {
            (void)hef_cc_emit(cc, u ? HLA_OP_CMP_ULT : HLA_OP_CMP_LT, 0U, 1U, 0U, 0U, 0);
        } else if (op == TOK_LE) {
            (void)hef_cc_emit(cc, u ? HLA_OP_CMP_ULE : HLA_OP_CMP_LE, 0U, 1U, 0U, 0U, 0);
        } else if (op == TOK_GT) {
            if (u) {
                (void)hef_cc_emit(cc, HLA_OP_CMP_ULT, 0U, 0U, 1U, 0U, 0);
            } else {
                (void)hef_cc_emit(cc, HLA_OP_CMP_GT, 0U, 1U, 0U, 0U, 0);
            }
        } else {
            if (u) {
                (void)hef_cc_emit(cc, HLA_OP_CMP_ULE, 0U, 0U, 1U, 0U, 0);
            } else {
                (void)hef_cc_emit(cc, HLA_OP_CMP_GE, 0U, 1U, 0U, 0U, 0);
            }
        }
        lu = false;
    }
    return lu;
}

static bool hef_cc_parse_eq(hef_cc_t *cc) {
    bool lu = hef_cc_parse_rel(cc);
    while (cc->status == HEF_OK && (cc->cur.kind == TOK_EQ || cc->cur.kind == TOK_NE)) {
        hef_tok_kind_t op = cc->cur.kind;
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        (void)hef_cc_parse_rel(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, (op == TOK_EQ) ? HLA_OP_CMP_EQ : HLA_OP_CMP_NE, 0U, 1U, 0U, 0U, 0);
        lu = false;
    }
    return lu;
}

static bool hef_cc_parse_bitand(hef_cc_t *cc) {
    bool lu = hef_cc_parse_eq(cc);
    while (cc->status == HEF_OK && cc->cur.kind == TOK_AMP) {
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        bool ru = hef_cc_parse_eq(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, HLA_OP_AND, 0U, 1U, 0U, 0U, 0);
        lu = lu || ru;
    }
    return lu;
}

static bool hef_cc_parse_bitxor(hef_cc_t *cc) {
    bool lu = hef_cc_parse_bitand(cc);
    while (cc->status == HEF_OK && cc->cur.kind == TOK_CARET) {
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        bool ru = hef_cc_parse_bitand(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, HLA_OP_XOR, 0U, 1U, 0U, 0U, 0);
        lu = lu || ru;
    }
    return lu;
}

static bool hef_cc_parse_bitor(hef_cc_t *cc) {
    bool lu = hef_cc_parse_bitxor(cc);
    while (cc->status == HEF_OK && cc->cur.kind == TOK_PIPE) {
        hef_cc_advance(cc);
        uint32_t s = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)s);
        bool ru = hef_cc_parse_bitxor(cc);
        (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)s);
        hef_cc_free_temp(cc);
        (void)hef_cc_emit(cc, HLA_OP_OR, 0U, 1U, 0U, 0U, 0);
        lu = lu || ru;
    }
    return lu;
}

static bool hef_cc_parse_logand(hef_cc_t *cc) {
    bool lu = hef_cc_parse_bitor(cc);
    while (cc->status == HEF_OK && cc->cur.kind == TOK_AND) {
        hef_cc_advance(cc);
        uint32_t jz_pc = hef_cc_emit(cc, HLA_OP_JZ, 0U, 0U, 0U, 0U, 0);
        (void)hef_cc_parse_bitor(cc);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_CMP_NE, 0U, 0U, 1U, 0U, 0);
        uint32_t jmp_pc   = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        uint32_t false_pc = hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
        uint32_t end_pc   = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        if (cc->status == HEF_OK) {
            cc->cur_fn->insts[jz_pc].imm  = (int64_t)false_pc;
            cc->cur_fn->insts[jmp_pc].imm = (int64_t)end_pc;
        }
        lu = false;
    }
    return lu;
}

static bool hef_cc_parse_logor(hef_cc_t *cc) {
    bool lu = hef_cc_parse_logand(cc);
    while (cc->status == HEF_OK && cc->cur.kind == TOK_OR) {
        hef_cc_advance(cc);
        uint32_t jnz_pc = hef_cc_emit(cc, HLA_OP_JNZ, 0U, 0U, 0U, 0U, 0);
        (void)hef_cc_parse_logand(cc);
        (void)hef_cc_emit(cc, HLA_OP_MOVI, 1U, 0U, 0U, 0U, 0);
        (void)hef_cc_emit(cc, HLA_OP_CMP_NE, 0U, 0U, 1U, 0U, 0);
        uint32_t jmp_pc  = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        uint32_t true_pc = hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 1);
        uint32_t end_pc  = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        if (cc->status == HEF_OK) {
            cc->cur_fn->insts[jnz_pc].imm = (int64_t)true_pc;
            cc->cur_fn->insts[jmp_pc].imm = (int64_t)end_pc;
        }
        lu = false;
    }
    return lu;
}

static bool hef_cc_parse_ternary(hef_cc_t *cc) {
    if (cc->status != HEF_OK) return false;
    if (++cc->expr_depth > 128U) {
        cc->expr_depth--;
        hef_cc_fail(cc, HEF_ERR_LIMIT, "expression nesting depth exceeded");
        return false;
    }
    bool lu = hef_cc_parse_logor(cc);
    if (cc->status == HEF_OK && cc->cur.kind == TOK_QMARK) {
        hef_cc_advance(cc);
        uint32_t jz_pc = hef_cc_emit(cc, HLA_OP_JZ, 0U, 0U, 0U, 0U, 0);
        bool     tu    = hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_COLON, "expected ':' in ternary expression");
        uint32_t jmp_pc  = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        uint32_t else_pc = cc->cur_fn->inst_count;
        bool     fu      = hef_cc_parse_ternary(cc);
        uint32_t end_pc  = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        if (cc->status == HEF_OK) {
            cc->cur_fn->insts[jz_pc].imm  = (int64_t)else_pc;
            cc->cur_fn->insts[jmp_pc].imm = (int64_t)end_pc;
        }
        cc->expr_depth--;
        return tu || fu;
    }
    cc->expr_depth--;
    return lu;
}

static bool hef_cc_is_assign_op(hef_tok_kind_t k) {
    return k == TOK_ASSIGN || k == TOK_PLUS_EQ || k == TOK_MINUS_EQ ||
           k == TOK_STAR_EQ || k == TOK_SLASH_EQ || k == TOK_PERCENT_EQ ||
           k == TOK_AMP_EQ || k == TOK_PIPE_EQ || k == TOK_CARET_EQ ||
           k == TOK_SHL_EQ || k == TOK_SHR_EQ;
}

static bool hef_cc_parse_expr(hef_cc_t *cc) {
    if (cc->status != HEF_OK) return false;
    if (++cc->expr_depth > 128U) {
        cc->expr_depth--;
        hef_cc_fail(cc, HEF_ERR_LIMIT, "expression nesting depth exceeded");
        return false;
    }
    if (cc->cur.kind == TOK_IDENT && hef_cc_is_assign_op(hef_cc_peek(cc).kind)) {
        hef_local_t *loc = hef_cc_find_local(cc, cc->cur.text);
        if (loc == NULL) {
            cc->expr_depth--;
            hef_cc_fail(cc, HEF_ERR_PARSE, "assignment to undeclared variable");
            return false;
        }
        hef_cc_advance(cc);
        hef_tok_kind_t aop = cc->cur.kind;
        hef_cc_advance(cc);
        (void)hef_cc_parse_expr(cc);
        if (aop != TOK_ASSIGN) {
            (void)hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)loc->frame_off);
            uint8_t hop = HLA_OP_ADD;
            switch (aop) {
            case TOK_PLUS_EQ:    hop = HLA_OP_ADD; break;
            case TOK_MINUS_EQ:   hop = HLA_OP_SUB; break;
            case TOK_STAR_EQ:    hop = HLA_OP_MUL; break;
            case TOK_SLASH_EQ:   hop = loc->is_unsigned ? HLA_OP_UDIV : HLA_OP_SDIV; break;
            case TOK_PERCENT_EQ: hop = loc->is_unsigned ? HLA_OP_UREM : HLA_OP_SREM; break;
            case TOK_AMP_EQ:     hop = HLA_OP_AND; break;
            case TOK_PIPE_EQ:    hop = HLA_OP_OR; break;
            case TOK_CARET_EQ:   hop = HLA_OP_XOR; break;
            case TOK_SHL_EQ:     hop = HLA_OP_SHL; break;
            case TOK_SHR_EQ:     hop = loc->is_unsigned ? HLA_OP_SHR : HLA_OP_SAR; break;
            default: break;
            }
            (void)hef_cc_emit(cc, hop, 0U, 1U, 0U, 0U, 0);
        }
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)loc->frame_off);
        cc->expr_depth--;
        return loc->is_unsigned;
    }
    bool res = hef_cc_parse_ternary(cc);
    cc->expr_depth--;
    return res;
}

static void hef_cc_parse_stmt(hef_cc_t *cc);

static void hef_cc_parse_var_decl(hef_cc_t *cc, bool expect_semi) {
    bool is_u = false;
    (void)hef_cc_parse_type(cc, &is_u, NULL);
    for (;;) {
        if (cc->cur.kind != TOK_IDENT) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "expected variable name in declaration");
            return;
        }
        char vname[64];
        size_t n = strlen(cc->cur.text);
        if (n >= sizeof(vname)) {
            n = sizeof(vname) - 1U;
        }
        memcpy(vname, cc->cur.text, n);
        vname[n] = '\0';
        hef_cc_advance(cc);
        hef_local_t *loc = hef_cc_add_local(cc, vname, is_u);
        if (loc == NULL) {
            return;
        }
        if (cc->cur.kind == TOK_ASSIGN) {
            hef_cc_advance(cc);
            (void)hef_cc_parse_expr(cc);
            (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)loc->frame_off);
        } else {
            (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
            (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)loc->frame_off);
        }
        if (cc->cur.kind == TOK_COMMA) {
            hef_cc_advance(cc);
            continue;
        }
        break;
    }
    if (expect_semi) {
        (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after variable declaration");
    }
}

static void hef_cc_parse_block(hef_cc_t *cc) {
    if (cc->status != HEF_OK) return;
    if (++cc->stmt_depth > 64U) {
        cc->stmt_depth--;
        hef_cc_fail(cc, HEF_ERR_LIMIT, "statement nesting depth exceeded");
        return;
    }
    if (!hef_cc_expect(cc, TOK_LBRACE, "expected '{'")) {
        cc->stmt_depth--;
        return;
    }
    uint32_t saved_locals = cc->local_count;
    uint32_t saved_slot   = cc->next_slot;
    cc->scope_depth++;
    while (cc->status == HEF_OK && cc->cur.kind != TOK_RBRACE && cc->cur.kind != TOK_EOF) {
        hef_cc_parse_stmt(cc);
    }
    cc->scope_depth--;
    cc->local_count = saved_locals;
    cc->next_slot   = saved_slot;
    (void)hef_cc_expect(cc, TOK_RBRACE, "expected '}'");
    cc->stmt_depth--;
}

static void hef_cc_parse_stmt_body(hef_cc_t *cc) {
    if (cc->cur.kind == TOK_LBRACE) {
        hef_cc_parse_block(cc);
        return;
    }
    if (cc->cur.kind == TOK_SEMI) {
        hef_cc_advance(cc);
        return;
    }
    if (hef_cc_is_type_tok(cc->cur.kind)) {
        hef_cc_parse_var_decl(cc, true);
        return;
    }
    if (cc->cur.kind == TOK_KW_RETURN) {
        hef_cc_advance(cc);
        if (cc->cur.kind == TOK_SEMI) {
            hef_cc_advance(cc);
            (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
            (void)hef_cc_emit(cc, HLA_OP_RET, 0U, 0U, 0U, 0U, 0);
        } else {
            (void)hef_cc_parse_expr(cc);
            (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after return");
            (void)hef_cc_emit(cc, HLA_OP_RET, 0U, 0U, 0U, 0U, 0);
        }
        return;
    }
    if (cc->cur.kind == TOK_KW_IF) {
        hef_cc_advance(cc);
        (void)hef_cc_expect(cc, TOK_LPAREN, "expected '(' after if");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after if condition");
        uint32_t jz_pc = hef_cc_emit(cc, HLA_OP_JZ, 0U, 0U, 0U, 0U, 0);
        hef_cc_parse_stmt(cc);
        if (cc->cur.kind == TOK_KW_ELSE) {
            hef_cc_advance(cc);
            uint32_t jmp_pc  = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
            uint32_t else_pc = cc->cur_fn->inst_count;
            hef_cc_parse_stmt(cc);
            uint32_t end_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
            if (cc->status == HEF_OK) {
                cc->cur_fn->insts[jz_pc].imm  = (int64_t)else_pc;
                cc->cur_fn->insts[jmp_pc].imm = (int64_t)end_pc;
            }
        } else {
            uint32_t end_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
            if (cc->status == HEF_OK) {
                cc->cur_fn->insts[jz_pc].imm = (int64_t)end_pc;
            }
        }
        return;
    }
    if (cc->cur.kind == TOK_KW_WHILE) {
        if (cc->loop_depth >= 16U) {
            hef_cc_fail(cc, HEF_ERR_LIMIT, "loop nesting depth exceeded");
            return;
        }
        hef_cc_advance(cc);
        hef_loop_ctx_t *lp = &cc->loops[cc->loop_depth++];
        memset(lp, 0, sizeof(*lp));
        uint32_t cond_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        (void)hef_cc_expect(cc, TOK_LPAREN, "expected '(' after while");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after while condition");
        uint32_t jz_pc = hef_cc_emit(cc, HLA_OP_JZ, 0U, 0U, 0U, 0U, 0);
        hef_cc_parse_stmt(cc);
        (void)hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, (int64_t)cond_pc);
        uint32_t end_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        if (cc->status == HEF_OK) {
            cc->cur_fn->insts[jz_pc].imm = (int64_t)end_pc;
            for (uint32_t i = 0U; i < lp->break_count; ++i) {
                cc->cur_fn->insts[lp->break_pcs[i]].imm = (int64_t)end_pc;
            }
            for (uint32_t i = 0U; i < lp->cont_count; ++i) {
                cc->cur_fn->insts[lp->cont_pcs[i]].imm = (int64_t)cond_pc;
            }
        }
        cc->loop_depth--;
        return;
    }
    if (cc->cur.kind == TOK_KW_DO) {
        if (cc->loop_depth >= 16U) {
            hef_cc_fail(cc, HEF_ERR_LIMIT, "loop nesting depth exceeded");
            return;
        }
        hef_cc_advance(cc);
        hef_loop_ctx_t *lp = &cc->loops[cc->loop_depth++];
        memset(lp, 0, sizeof(*lp));
        uint32_t body_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        hef_cc_parse_stmt(cc);
        (void)hef_cc_expect(cc, TOK_KW_WHILE, "expected 'while' after do body");
        (void)hef_cc_expect(cc, TOK_LPAREN, "expected '(' after while");
        uint32_t cond_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after do-while condition");
        (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after do-while");
        (void)hef_cc_emit(cc, HLA_OP_JNZ, 0U, 0U, 0U, 0U, (int64_t)body_pc);
        uint32_t end_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        if (cc->status == HEF_OK) {
            for (uint32_t i = 0U; i < lp->break_count; ++i) {
                cc->cur_fn->insts[lp->break_pcs[i]].imm = (int64_t)end_pc;
            }
            for (uint32_t i = 0U; i < lp->cont_count; ++i) {
                cc->cur_fn->insts[lp->cont_pcs[i]].imm = (int64_t)cond_pc;
            }
        }
        cc->loop_depth--;
        return;
    }
    if (cc->cur.kind == TOK_KW_SWITCH) {
        if (cc->loop_depth >= 16U) {
            hef_cc_fail(cc, HEF_ERR_LIMIT, "switch/loop nesting depth exceeded");
            return;
        }
        hef_cc_advance(cc);
        (void)hef_cc_expect(cc, TOK_LPAREN, "expected '(' after switch");
        (void)hef_cc_parse_expr(cc);
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after switch expression");
        uint32_t sw_slot = hef_cc_alloc_slot(cc);
        (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, 0U, 0U, 0U, (int64_t)sw_slot);
        (void)hef_cc_expect(cc, TOK_LBRACE, "expected '{' after switch(...)");

        uint32_t jmp_disp_pc = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);

        hef_loop_ctx_t *lp = &cc->loops[cc->loop_depth++];
        memset(lp, 0, sizeof(*lp));
        lp->is_switch = true;

        int64_t  case_vals[128];
        uint32_t case_pcs[128];
        uint32_t case_count  = 0U;
        bool     has_default = false;
        uint32_t default_pc  = 0U;

        uint32_t saved_locals = cc->local_count;
        uint32_t saved_slot   = cc->next_slot;
        cc->scope_depth++;

        while (cc->cur.kind != TOK_RBRACE && cc->cur.kind != TOK_EOF && cc->status == HEF_OK) {
            if (cc->cur.kind == TOK_KW_CASE) {
                hef_cc_advance(cc);
                int64_t sign = 1;
                bool    bitnot = false;
                if (cc->cur.kind == TOK_MINUS) {
                    sign = -1;
                    hef_cc_advance(cc);
                } else if (cc->cur.kind == TOK_PLUS) {
                    hef_cc_advance(cc);
                } else if (cc->cur.kind == TOK_TILDE) {
                    bitnot = true;
                    hef_cc_advance(cc);
                }
                if (cc->cur.kind != TOK_NUM) {
                    hef_cc_fail(cc, HEF_ERR_PARSE, "case label must be an integer constant");
                    break;
                }
                int64_t cval = bitnot ? (int64_t)(~(uint64_t)cc->cur.ival)
                                      : (sign < 0 ? (int64_t)(0ULL - (uint64_t)cc->cur.ival)
                                                  : cc->cur.ival);
                hef_cc_advance(cc);
                (void)hef_cc_expect(cc, TOK_COLON, "expected ':' after case label");
                for (uint32_t ci = 0U; ci < case_count; ++ci) {
                    if (case_vals[ci] == cval) {
                        hef_cc_fail(cc, HEF_ERR_PARSE, "duplicate case value in switch");
                        break;
                    }
                }
                if (case_count >= 128U) {
                    hef_cc_fail(cc, HEF_ERR_LIMIT, "too many case labels in switch");
                    break;
                }
                case_vals[case_count] = cval;
                case_pcs[case_count]  = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
                case_count++;
            } else if (cc->cur.kind == TOK_KW_DEFAULT) {
                hef_cc_advance(cc);
                (void)hef_cc_expect(cc, TOK_COLON, "expected ':' after default");
                if (has_default) {
                    hef_cc_fail(cc, HEF_ERR_PARSE, "duplicate default label in switch");
                    break;
                }
                has_default = true;
                default_pc  = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
            } else {
                hef_cc_parse_stmt(cc);
            }
        }
        (void)hef_cc_expect(cc, TOK_RBRACE, "expected '}' closing switch");

        uint32_t falloff_pc = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        uint32_t disp_pc    = hef_cc_emit(cc, HLA_OP_LOAD64, 1U, 0U, 0U, 0U, (int64_t)sw_slot);
        for (uint32_t ci = 0U; ci < case_count; ++ci) {
            (void)hef_cc_emit(cc, HLA_OP_MOVI, 2U, 0U, 0U, 0U, case_vals[ci]);
            (void)hef_cc_emit(cc, HLA_OP_CMP_EQ, 0U, 1U, 2U, 0U, 0);
            (void)hef_cc_emit(cc, HLA_OP_JNZ, 0U, 0U, 0U, 0U, (int64_t)case_pcs[ci]);
        }
        if (has_default) {
            (void)hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, (int64_t)default_pc);
        }
        uint32_t end_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);

        if (cc->status == HEF_OK) {
            cc->cur_fn->insts[jmp_disp_pc].imm = (int64_t)disp_pc;
            cc->cur_fn->insts[falloff_pc].imm  = (int64_t)end_pc;
            for (uint32_t i = 0U; i < lp->break_count; ++i) {
                cc->cur_fn->insts[lp->break_pcs[i]].imm = (int64_t)end_pc;
            }
        }

        cc->scope_depth--;
        cc->local_count = saved_locals;
        cc->next_slot   = saved_slot;
        cc->loop_depth--;
        hef_cc_free_temp(cc);
        return;
    }
    if (cc->cur.kind == TOK_KW_FOR) {
        if (cc->loop_depth >= 16U) {
            hef_cc_fail(cc, HEF_ERR_LIMIT, "loop nesting depth exceeded");
            return;
        }
        hef_cc_advance(cc);
        uint32_t saved_locals = cc->local_count;
        uint32_t saved_slot   = cc->next_slot;
        cc->scope_depth++;
        (void)hef_cc_expect(cc, TOK_LPAREN, "expected '(' after for");
        if (cc->cur.kind != TOK_SEMI) {
            if (hef_cc_is_type_tok(cc->cur.kind)) {
                hef_cc_parse_var_decl(cc, true);
            } else {
                (void)hef_cc_parse_expr(cc);
                (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after for-init");
            }
        } else {
            hef_cc_advance(cc);
        }

        hef_loop_ctx_t *lp = &cc->loops[cc->loop_depth++];
        memset(lp, 0, sizeof(*lp));

        uint32_t cond_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        uint32_t jz_pc   = UINT32_MAX;
        if (cc->cur.kind != TOK_SEMI) {
            (void)hef_cc_parse_expr(cc);
            jz_pc = hef_cc_emit(cc, HLA_OP_JZ, 0U, 0U, 0U, 0U, 0);
        }
        (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after for-cond");

        /* Jump over step to body, then body jumps to step, step jumps to cond */
        uint32_t jmp_body_pc = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        uint32_t step_pc     = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        if (cc->cur.kind != TOK_RPAREN) {
            (void)hef_cc_parse_expr(cc);
        }
        (void)hef_cc_expect(cc, TOK_RPAREN, "expected ')' after for-step");
        (void)hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, (int64_t)cond_pc);

        uint32_t body_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);
        hef_cc_parse_stmt(cc);
        (void)hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, (int64_t)step_pc);
        uint32_t end_pc = hef_cc_emit(cc, HLA_OP_NOP, 0U, 0U, 0U, 0U, 0);

        if (cc->status == HEF_OK) {
            cc->cur_fn->insts[jmp_body_pc].imm = (int64_t)body_pc;
            if (jz_pc != UINT32_MAX) {
                cc->cur_fn->insts[jz_pc].imm = (int64_t)end_pc;
            }
            for (uint32_t i = 0U; i < lp->break_count; ++i) {
                cc->cur_fn->insts[lp->break_pcs[i]].imm = (int64_t)end_pc;
            }
            for (uint32_t i = 0U; i < lp->cont_count; ++i) {
                cc->cur_fn->insts[lp->cont_pcs[i]].imm = (int64_t)step_pc;
            }
        }

        cc->loop_depth--;
        cc->scope_depth--;
        cc->local_count = saved_locals;
        cc->next_slot   = saved_slot;
        return;
    }
    if (cc->cur.kind == TOK_KW_BREAK) {
        hef_cc_advance(cc);
        (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after break");
        if (cc->loop_depth == 0U) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "break outside loop");
            return;
        }
        hef_loop_ctx_t *lp = &cc->loops[cc->loop_depth - 1U];
        if (lp->break_count >= 64U) {
            hef_cc_fail(cc, HEF_ERR_LIMIT, "too many breaks in loop");
            return;
        }
        lp->break_pcs[lp->break_count++] = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        return;
    }
    if (cc->cur.kind == TOK_KW_CONTINUE) {
        hef_cc_advance(cc);
        (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after continue");
        hef_loop_ctx_t *lp = NULL;
        for (uint32_t d = cc->loop_depth; d > 0U; --d) {
            if (!cc->loops[d - 1U].is_switch) {
                lp = &cc->loops[d - 1U];
                break;
            }
        }
        if (lp == NULL) {
            hef_cc_fail(cc, HEF_ERR_PARSE, "continue outside loop");
            return;
        }
        if (lp->cont_count >= 64U) {
            hef_cc_fail(cc, HEF_ERR_LIMIT, "too many continues in loop");
            return;
        }
        lp->cont_pcs[lp->cont_count++] = hef_cc_emit(cc, HLA_OP_JMP, 0U, 0U, 0U, 0U, 0);
        return;
    }

    (void)hef_cc_parse_expr(cc);
    (void)hef_cc_expect(cc, TOK_SEMI, "expected ';' after expression");
}

static void hef_cc_parse_stmt(hef_cc_t *cc) {
    if (cc->status != HEF_OK) return;
    if (++cc->stmt_depth > 64U) {
        cc->stmt_depth--;
        hef_cc_fail(cc, HEF_ERR_LIMIT, "statement nesting depth exceeded");
        return;
    }
    hef_cc_parse_stmt_body(cc);
    cc->stmt_depth--;
}

static void hef_cc_parse_function(hef_cc_t *cc) {
    bool ret_u = false;
    bool ret_v = false;
    if (!hef_cc_parse_type(cc, &ret_u, &ret_v)) {
        hef_cc_fail(cc, HEF_ERR_PARSE, "expected return type at top level");
        return;
    }
    if (cc->cur.kind != TOK_IDENT) {
        hef_cc_fail(cc, HEF_ERR_PARSE, "expected function name");
        return;
    }
    char fn_name[HEF_MAX_FUNC_NAME];
    size_t n = strlen(cc->cur.text);
    if (n >= sizeof(fn_name)) {
        n = sizeof(fn_name) - 1U;
    }
    memcpy(fn_name, cc->cur.text, n);
    fn_name[n] = '\0';
    hef_cc_advance(cc);

    if (!hef_cc_expect(cc, TOK_LPAREN, "expected '(' after function name")) {
        return;
    }

    char     pnames[HEF_MAX_CALL_ARGS][64];
    bool     puns[HEF_MAX_CALL_ARGS];
    uint8_t  pcount = 0U;

    if (cc->cur.kind == TOK_KW_VOID && hef_cc_peek(cc).kind == TOK_RPAREN) {
        hef_cc_advance(cc);
    } else if (cc->cur.kind != TOK_RPAREN) {
        for (;;) {
            if (pcount >= HEF_MAX_CALL_ARGS) {
                hef_cc_fail(cc, HEF_ERR_LIMIT, "function exceeds max 6 parameters");
                return;
            }
            bool pu = false;
            if (!hef_cc_parse_type(cc, &pu, NULL)) {
                hef_cc_fail(cc, HEF_ERR_PARSE, "expected parameter type");
                return;
            }
            if (cc->cur.kind != TOK_IDENT) {
                hef_cc_fail(cc, HEF_ERR_PARSE, "expected parameter name");
                return;
            }
            size_t pn = strlen(cc->cur.text);
            if (pn >= sizeof(pnames[pcount])) {
                pn = sizeof(pnames[pcount]) - 1U;
            }
            memcpy(pnames[pcount], cc->cur.text, pn);
            pnames[pcount][pn] = '\0';
            puns[pcount]       = pu;
            pcount++;
            hef_cc_advance(cc);
            if (cc->cur.kind == TOK_COMMA) {
                hef_cc_advance(cc);
                continue;
            }
            break;
        }
    }
    if (!hef_cc_expect(cc, TOK_RPAREN, "expected ')' after parameter list")) {
        return;
    }

    /* Forward prototype ending with ';' */
    if (cc->cur.kind == TOK_SEMI) {
        hef_cc_advance(cc);
        return;
    }

    uint32_t     fidx = 0U;
    hef_status_t st   = hef_hla_add_func(cc->prog, fn_name, pcount, 0U, &fidx, cc->err);
    if (st != HEF_OK) {
        cc->status = st;
        return;
    }

    cc->cur_fn                = &cc->prog->funcs[fidx];
    cc->cur_fn_idx            = fidx;
    cc->cur_fn_unsigned       = ret_u;
    cc->cur_fn_void           = ret_v;
    cc->fn_unsigned_ret[fidx] = ret_u;
    cc->local_count           = 0U;
    cc->scope_depth           = 0U;
    cc->next_slot             = 0U;
    cc->max_slot              = 0U;
    cc->loop_depth            = 0U;

    /* Spill incoming argument registers r0..r(pcount-1) into parameter frame slots */
    for (uint8_t k = 0U; k < pcount; ++k) {
        hef_local_t *loc = hef_cc_add_local(cc, pnames[k], puns[k]);
        if (loc != NULL) {
            (void)hef_cc_emit(cc, HLA_OP_STORE64, 0U, k, 0U, 0U, (int64_t)loc->frame_off);
        }
    }

    hef_cc_parse_block(cc);

    /* Guarantee explicit terminator */
    if (cc->status == HEF_OK) {
        if (cc->cur_fn->inst_count == 0U ||
            cc->cur_fn->insts[cc->cur_fn->inst_count - 1U].opcode != HLA_OP_RET) {
            (void)hef_cc_emit(cc, HLA_OP_MOVI, 0U, 0U, 0U, 0U, 0);
            (void)hef_cc_emit(cc, HLA_OP_RET, 0U, 0U, 0U, 0U, 0);
        }
        uint32_t fbytes        = cc->max_slot * 8U;
        cc->cur_fn->frame_size = (fbytes + 15U) & ~15U;
    }
    cc->cur_fn = NULL;
}

hef_status_t hef_compile_c_source(const char *src, size_t src_len,
                                  const hef_compile_opts_t *opts,
                                  hef_hla_prog_t *out_prog,
                                  uint32_t *folded_ops_out,
                                  hef_err_t *err) {
    if (src == NULL || out_prog == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null C source or output program");
        return HEF_ERR_INVALID_ARG;
    }

    const char    *app_id = (opts != NULL && opts->app_id != NULL) ? opts->app_id : "hef.c.app";
    hef_hla_mode_t mode   = (opts != NULL) ? opts->preferred_mode : HEF_HLA_MODE_CLASSIC;
    hef_hla_prog_init(out_prog, app_id, mode);

    hef_cc_t *cc = (hef_cc_t *)calloc(1U, sizeof(*cc));
    if (cc == NULL) {
        hef_err_set(err, HEF_ERR_OOM, "out of memory allocating C frontend context");
        hef_hla_prog_free(out_prog);
        return HEF_ERR_OOM;
    }
    cc->src    = src;
    cc->len    = src_len;
    cc->line   = 1U;
    cc->prog   = out_prog;
    cc->err    = err;
    cc->status = HEF_OK;

    hef_cc_advance(cc);
    while (cc->status == HEF_OK && cc->cur.kind != TOK_EOF) {
        hef_cc_parse_function(cc);
    }

    if (cc->status == HEF_OK && out_prog->func_count == 0U) {
        hef_err_set(err, HEF_ERR_PARSE, "C source contains no functions");
        cc->status = HEF_ERR_PARSE;
    }

    /* Resolve user function call patches */
    if (cc->status == HEF_OK) {
        for (uint32_t i = 0U; i < cc->patch_count; ++i) {
            int32_t target = hef_hla_find_func(out_prog, cc->patches[i].callee);
            if (target < 0) {
                hef_err_set(err, HEF_ERR_PARSE, "line %u: call to undefined function '%s'",
                            cc->patches[i].line, cc->patches[i].callee);
                cc->status = HEF_ERR_PARSE;
                break;
            }
            if (cc->patches[i].argc != out_prog->funcs[target].param_count) {
                hef_err_set(err, HEF_ERR_PARSE,
                            "line %u: function '%s' expects %u args, got %u",
                            cc->patches[i].line, cc->patches[i].callee,
                            out_prog->funcs[target].param_count, cc->patches[i].argc);
                cc->status = HEF_ERR_PARSE;
                break;
            }
            out_prog->funcs[cc->patches[i].func_idx].insts[cc->patches[i].inst_idx].imm =
                (int64_t)target;
        }
    }

    if (cc->status == HEF_OK) {
        int32_t main_idx = hef_hla_find_func(out_prog, "main");
        if (main_idx < 0) {
            hef_err_set(err, HEF_ERR_PARSE, "C program must define 'main'");
            cc->status = HEF_ERR_PARSE;
        } else {
            out_prog->entry_func = (uint32_t)main_idx;
        }
    }

    hef_status_t st = cc->status;
    free(cc->patches);
    free(cc);

    if (st != HEF_OK) {
        hef_hla_prog_free(out_prog);
        return st;
    }

    /* Lower Superset -> Canonical HLA, optimize, and strictly verify */
    st = hef_hla_lower_to_canonical(out_prog, err);
    if (st != HEF_OK) {
        hef_hla_prog_free(out_prog);
        return st;
    }

    bool do_opt = (opts == NULL) ? true : opts->enable_opt;
    if (do_opt) {
        st = hef_hla_optimize(out_prog, folded_ops_out, err);
        if (st != HEF_OK) {
            hef_hla_prog_free(out_prog);
            return st;
        }
    } else if (folded_ops_out != NULL) {
        *folded_ops_out = 0U;
    }

    st = hef_hla_verify(out_prog, true, err);
    if (st != HEF_OK) {
        hef_hla_prog_free(out_prog);
        return st;
    }

    return HEF_OK;
}

static bool hef_ends_with(const char *s, const char *suffix) {
    size_t sl = strlen(s);
    size_t su = strlen(suffix);
    return sl >= su && strcmp(s + (sl - su), suffix) == 0;
}

hef_status_t hef_compile_file_to_hef(const char *input_path,
                                     const char *output_hef_path,
                                     const hef_compile_opts_t *opts,
                                     const char *resource_path,
                                     const char *security_policy,
                                     fci_digest_t *out_digest,
                                     hef_err_t *err) {
    if (input_path == NULL || output_hef_path == NULL) {
        hef_err_set(err, HEF_ERR_INVALID_ARG, "null input or output path");
        return HEF_ERR_INVALID_ARG;
    }

    uint8_t  *src_bytes = NULL;
    size_t    src_len   = 0U;
    fci_err_t ferr;
    memset(&ferr, 0, sizeof(ferr));
    if (fci_read_file(input_path, HEF_MAX_CONTAINER_BYTES, &src_bytes, &src_len, &ferr) != FCI_OK) {
        hef_err_set(err, HEF_ERR_IO, "failed to read '%s': %s", input_path, ferr.msg);
        return HEF_ERR_IO;
    }

    hef_hla_prog_t prog;
    hef_status_t   st;
    const char    *app_id = (opts != NULL && opts->app_id != NULL) ? opts->app_id : input_path;

    if (hef_ends_with(input_path, ".hla")) {
        st = hef_hla_assemble((const char *)src_bytes, src_len, app_id, &prog, err);
        if (st == HEF_OK) {
            st = hef_hla_lower_to_canonical(&prog, err);
        }
        if (st == HEF_OK && (opts == NULL || opts->enable_opt)) {
            st = hef_hla_optimize(&prog, NULL, err);
        }
        if (st == HEF_OK) {
            st = hef_hla_verify(&prog, true, err);
        }
    } else {
        st = hef_compile_c_source((const char *)src_bytes, src_len, opts, &prog, NULL, err);
    }
    free(src_bytes);

    if (st != HEF_OK) {
        hef_hla_prog_free(&prog);
        return st;
    }

    st = hef_container_write_file(output_hef_path, &prog, resource_path,
                                  security_policy, out_digest, err);
    hef_hla_prog_free(&prog);
    return st;
}
