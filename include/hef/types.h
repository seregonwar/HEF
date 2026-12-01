/* HEF - Core types, version metadata, error handling, and resource bounds.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_TYPES_H
#define HEF_TYPES_H

#include "fastci/hash.h"
#include "fastci/os.h"
#include "fastci/types.h"

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define HEF_VERSION_MAJOR      0U
#define HEF_VERSION_MINOR      2U
#define HEF_VERSION_PATCH      0U
#define HEF_VERSION_STRING     "0.2.0"
#define HEF_IS_FILC            FCI_IS_FILC

#define HEF_FORMAT_MAJOR       1U
#define HEF_FORMAT_MINOR       0U
#define HEF_HLA_VERSION_MAJOR  1U
#define HEF_HLA_VERSION_MINOR  0U
#define HEF_FPM_VERSION        1U
#define HEF_RUNTIME_ABI_STRING "hef-sdk-abi-v1"
#if defined(__APPLE__)
#define HEF_OS_ABI_STRING      "darwin-macho64-v1"
#else
#define HEF_OS_ABI_STRING      "linux-elf64-v1"
#endif

/* Deterministic runtime trap exit code for integer division/modulo by zero */
#define HEF_TRAP_DIV_ZERO      136

/* Hardened resource limits (enforced across parser, verifier, container & runtime) */
#define HEF_MAX_FUNCS           1024U
#define HEF_MAX_FUNCTIONS       HEF_MAX_FUNCS
#define HEF_MAX_INSTS_PER_FUNC  65536U
#define HEF_MAX_FUNC_INSTS      HEF_MAX_INSTS_PER_FUNC
#define HEF_MAX_TOTAL_INSTS     262144U
#define HEF_MAX_RODATA_BYTES    (4U * 1024U * 1024U)
#define HEF_MAX_SECTIONS        32U
#define HEF_MAX_CONTAINER_BYTES (64U * 1024U * 1024U)
#define HEF_MAX_MANIFEST_BYTES  (1024U * 1024U)
#define HEF_MAX_FRAME_BYTES     (64U * 1024U)
#define HEF_MAX_FUNC_NAME       128U
#define HEF_MAX_APP_ID          128U
#define HEF_SCRATCH_MEM_BYTES   (64U * 1024U)

/* Virtual register counts & canonical instruction size */
#define HEF_NUM_SCALAR_REGS     16U
#define HEF_HLA_NUM_SREGS       HEF_NUM_SCALAR_REGS
#define HEF_HLA_NUM_REGS        HEF_NUM_SCALAR_REGS
#define HEF_NUM_VEC_REGS        8U
#define HEF_HLA_NUM_VREGS       HEF_NUM_VEC_REGS
#define HEF_HLA_INST_BYTES      16U
#define HEF_MAX_CALL_ARGS       6U

typedef enum {
    HEF_OK               =   0,
    HEF_ERR_NOMEM        =  -1,
    HEF_ERR_OOM          =  -1,
    HEF_ERR_IO           =  -2,
    HEF_ERR_INVAL        =  -3,
    HEF_ERR_INVALID_ARG  =  -3,
    HEF_ERR_PARSE        =  -4,
    HEF_ERR_VERIFY       =  -5,
    HEF_ERR_FORMAT       =  -6,
    HEF_ERR_CORRUPT      =  -7,
    HEF_ERR_CACHE_TAMPER =  -8,
    HEF_ERR_LIMIT        =  -9,
    HEF_ERR_UNSUP        = -10,
    HEF_ERR_CODEGEN      = -11,
    HEF_ERR_RUNTIME      = -12,
    HEF_ERR_OVERFLOW     = -13,
    HEF_ERR_NOTFOUND     = -14,
    HEF_ERR_SIG          = -15
} hef_status_t;

typedef struct {
    hef_status_t code;
    char         msg[512];
} hef_err_t;

typedef enum {
    HEF_ISA_UNKNOWN = 0,
    HEF_ISA_X86_64  = 1,
    HEF_ISA_AARCH64 = 2
} hef_isa_t;

typedef enum {
    HEF_PROFILE_SIMD   = 0, /* Use SSE2 / NEON hardware SIMD when available */
    HEF_PROFILE_SCALAR = 1  /* Deterministic scalar fallback for vector ops */
} hef_opt_profile_t;

typedef enum {
    HEF_HLA_MODE_CLASSIC  = 0,
    HEF_HLA_MODE_SUPERSET = 1
} hef_hla_mode_t;

/* Hardware & program capability bitmasks (Fast Path Map & Cache Key) */
#define HEF_CAP_NONE         0U
#define HEF_CAP_SIMD_F32     (1ULL << 0)
#define HEF_CAP_FLOAT        (1ULL << 1)
#define HEF_CAP_CALLS        (1ULL << 2)
#define HEF_CAP_MEMORY       (1ULL << 3)
#define HEF_CAP_FENCE        (1ULL << 4)
#define HEF_CAP_HOSTCALL     (1ULL << 5)
#define HEF_CAP_UI           (1ULL << 6)
#define HEF_CAP_RESOURCES    (1ULL << 7)
#define HEF_CAP_KV_STORE     (1ULL << 8)

/* Optional hardware ISA acceleration bits */
#define HEF_HW_FEAT_NONE     0ULL
#define HEF_HW_FEAT_SSE2     (1ULL << 0)
#define HEF_HW_FEAT_SSE42    (1ULL << 1)
#define HEF_HW_FEAT_AVX2     (1ULL << 2)
#define HEF_HW_FEAT_NEON     (1ULL << 3)
#define HEF_HW_FEAT_ARM_CRC  (1ULL << 4)

static inline void hef_err_clear(hef_err_t *err) {
    if (err != NULL) {
        err->code   = HEF_OK;
        err->msg[0] = '\0';
    }
}

static inline const char *hef_status_str(hef_status_t st) {
    switch (st) {
        case HEF_OK:               return "ok";
        case HEF_ERR_NOMEM:        return "out of memory";
        case HEF_ERR_IO:           return "I/O error";
        case HEF_ERR_INVAL:        return "invalid argument";
        case HEF_ERR_PARSE:        return "parse error";
        case HEF_ERR_VERIFY:       return "verification error";
        case HEF_ERR_FORMAT:       return "invalid container format";
        case HEF_ERR_CORRUPT:      return "integrity check failed";
        case HEF_ERR_CACHE_TAMPER: return "cache artifact tamper detected";
        case HEF_ERR_LIMIT:        return "resource limit exceeded";
        case HEF_ERR_UNSUP:        return "unsupported target or feature";
        case HEF_ERR_CODEGEN:      return "native code generation failed";
        case HEF_ERR_RUNTIME:      return "runtime execution error";
        case HEF_ERR_OVERFLOW:     return "integer overflow";
        case HEF_ERR_NOTFOUND:     return "not found";
        case HEF_ERR_SIG:          return "signature verification failed";
        default:                   return "unknown error";
    }
}

FCI_PRINTF(3, 4)
static inline hef_status_t hef_err_set(hef_err_t *err, hef_status_t code,
                                       const char *fmt, ...) {
    if (err != NULL) {
        err->code = code;
        if (fmt != NULL) {
            va_list ap;
            va_start(ap, fmt);
            (void)vsnprintf(err->msg, sizeof(err->msg), fmt, ap);
            va_end(ap);
        } else {
            (void)snprintf(err->msg, sizeof(err->msg), "%s", hef_status_str(code));
        }
    }
    return code;
}

static inline const char *hef_isa_name(hef_isa_t isa) {
    switch (isa) {
        case HEF_ISA_X86_64:  return "x86_64";
        case HEF_ISA_AARCH64: return "aarch64";
        default:              return "unknown";
    }
}

static inline hef_isa_t hef_host_isa(void) {
#if defined(FCI_ARCH_X86_64)
    return HEF_ISA_X86_64;
#elif defined(FCI_ARCH_ARM64)
    return HEF_ISA_AARCH64;
#else
    return HEF_ISA_UNKNOWN;
#endif
}

static inline const char *hef_profile_name(hef_opt_profile_t p) {
    return (p == HEF_PROFILE_SCALAR) ? "scalar" : "simd";
}

static inline const char *hef_temp_dir(void) {
    const char *t = fci_getenv("TMPDIR");
    if (t != NULL && t[0] != '\0') return t;
    t = fci_getenv("TEMP");
    if (t != NULL && t[0] != '\0') return t;
    t = fci_getenv("TMP");
    if (t != NULL && t[0] != '\0') return t;
#if defined(_WIN32)
    return ".";
#else
    return "/tmp";
#endif
}

/* Alignment-safe little-endian helpers complementing fastci/types.h */
static inline uint16_t hef_load_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static inline void hef_store_le16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)(v & 0xFFU);
    p[1] = (uint8_t)((v >> 8U) & 0xFFU);
}

static inline uint16_t hef_read_u16_le(const uint8_t *p) { return hef_load_le16(p); }
static inline void     hef_write_u16_le(uint8_t *p, uint16_t v) { hef_store_le16(p, v); }
static inline uint32_t hef_read_u32_le(const uint8_t *p) { return fci_load_le32(p); }
static inline void     hef_write_u32_le(uint8_t *p, uint32_t v) { fci_store_le32(p, v); }
static inline uint64_t hef_read_u64_le(const uint8_t *p) { return fci_load_le64(p); }
static inline void     hef_write_u64_le(uint8_t *p, uint64_t v) { fci_store_le64(p, v); }

#endif /* HEF_TYPES_H */
