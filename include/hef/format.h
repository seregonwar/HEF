/* HEF - Container format (.hef), Fast Path Map v1, and outer .self wrapper.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_FORMAT_H
#define HEF_FORMAT_H

#include "hef/crypto.h"
#include "hef/hla.h"
#include "hef/types.h"

#define HEF_CONTAINER_MAGIC     0x00464548U /* "HEF\0" little-endian */
#define HEF_FPM_MAGIC           0x314D5046U /* "FPM1" little-endian */
#define HEF_SIG_MAGIC           0x31474953U /* "SIG1" little-endian */
#define HEF_RES_MAGIC           0x53455248U /* "HRES" little-endian */
#define HEF_HEADER_SIZE         64U
#define HEF_SECTION_DESC_SIZE   64U
#define HEF_SIG_ALG_ED25519     1U
#define HEF_SIG_SECTION_BYTES   172U
#define HEF_MAX_RESOURCES       64U
#define HEF_MAX_RES_NAME        64U

typedef enum {
    HEF_SEC_MANIFEST      = 1, /* UTF-8 sJson manifest */
    HEF_SEC_FAST_PATH_MAP = 2, /* Binary Fast Path Map v1 */
    HEF_SEC_HLA_CODE      = 3, /* Canonical HLA function table & 16-byte instructions */
    HEF_SEC_RODATA        = 4, /* Read-only data & string literals */
    HEF_SEC_IMPORTS       = 5, /* Declared HEF SDK ABI v1 imports */
    HEF_SEC_RESOURCES     = 6, /* Optional slibz (.slz) or HRES indexed resource bundle */
    HEF_SEC_SIGNATURE     = 7  /* Optional Ed25519 (RFC 8032) cryptographic code signature */
} hef_section_type_t;

typedef struct {
    char     name[HEF_MAX_RES_NAME];
    uint64_t offset;
    uint64_t size;
    uint32_t crc32c;
} hef_resource_entry_t;

typedef struct {
    const char    *name;
    const uint8_t *data;
    size_t         size;
} hef_resource_input_t;

/* Fast Path Map per-function metadata entry */
typedef struct {
    uint32_t func_id;
    uint32_t inst_count;
    uint32_t bb_count;        /* Basic block count */
    uint32_t callee_offset;   /* Start index in fpm->call_edges[] */
    uint32_t callee_count;    /* Outgoing static call edges */
    uint32_t frame_size;
    uint8_t  param_count;
    uint8_t  max_scalar_reg;
    uint8_t  max_vec_reg;
    uint8_t  startup_priority; /* 1 = reachable from entry, 0 = cold/unreached */
    uint32_t op_counts[4];    /* [alu, mem, ctrl, simd] from hef_scan_opcodes */
    uint64_t cap_mask;        /* HEF_CAP_* flags */
    uint64_t code_checksum;   /* hef_hla_checksum of function instructions */
} hef_fpm_func_t;

typedef struct {
    uint32_t        version;
    uint32_t        entry_func;
    uint32_t        func_count;
    uint32_t        total_insts;
    uint32_t        call_edge_count;
    uint32_t        bb_boundary_count;
    uint64_t        mandatory_caps;   /* Always-required portable caps */
    uint64_t        optional_hw_caps; /* Optional HW accelerations (SSE2/NEON) */
    uint32_t        struct_checksum;  /* hef_xor_fold32 over serialized table */
    hef_fpm_func_t *funcs;
    uint32_t       *call_edges;       /* Packed callee func IDs */
    uint32_t       *bb_boundaries;    /* Packed (func_id << 16 | inst_idx) pairs */
} hef_fpm_t;

typedef struct {
    uint32_t     type;
    uint32_t     flags;
    uint32_t     version;
    uint32_t     reserved;
    uint64_t     offset;
    uint64_t     size;
    uint64_t     uncompressed_size;
    fci_digest_t blake3;
} hef_section_desc_t;

typedef struct {
    uint16_t            format_major;
    uint16_t            format_minor;
    uint32_t            flags;
    uint32_t            entry_func;
    uint32_t            header_crc32c;
    fci_digest_t        container_blake3;
    char                app_id[HEF_MAX_APP_ID];
    char                min_runtime_version[32];
    char                required_abi[64];
    char                security_policy[64];
    hef_hla_mode_t      source_mode;
    char               *manifest_json;    /* Owned NUL-terminated sJson string */
    size_t              manifest_len;
    hef_section_desc_t  sections[HEF_MAX_SECTIONS];
    uint32_t            section_count;
    hef_fpm_t           fpm;
    hef_hla_prog_t      prog;
    uint8_t            *resources_slz;    /* Optional embedded .slz or HRES blob */
    size_t              resources_len;
    hef_resource_entry_t *res_entries;    /* Parsed HRES entries (if HRES bundle) */
    uint32_t            res_count;
    bool                has_signature;
    bool                signature_valid;
    uint8_t             sig_pubkey[HEF_ED25519_PUB_BYTES];
    uint8_t             sig_bytes[HEF_ED25519_SIG_BYTES];
    char                sig_signer[64];
    char                sig_fingerprint[17]; /* First 16 hex chars of SHA-256(pubkey) */
} hef_container_t;

/* Fast Path Map build, serialize, deserialize & verify */
void         hef_fpm_free(hef_fpm_t *fpm);
hef_status_t hef_fpm_build(const hef_hla_prog_t *prog, hef_fpm_t *out, hef_err_t *err);
hef_status_t hef_fpm_serialize(const hef_fpm_t *fpm, uint8_t **out_buf, size_t *out_len, hef_err_t *err);
hef_status_t hef_fpm_deserialize(const uint8_t *buf, size_t len, hef_fpm_t *out, hef_err_t *err);
hef_status_t hef_fpm_verify(const hef_fpm_t *fpm, const hef_hla_prog_t *prog, hef_err_t *err);

/* HEF Container lifecycle, serialization & strict verification */
void         hef_container_free(hef_container_t *c);
hef_status_t hef_container_encode(const hef_hla_prog_t *prog,
                                  const uint8_t *resources_slz, size_t resources_len,
                                  const char *security_policy,
                                  uint8_t **out_buf, size_t *out_len,
                                  hef_err_t *err);
hef_status_t hef_container_decode(const uint8_t *buf, size_t len,
                                  hef_container_t *out,
                                  hef_err_t *err);
hef_status_t hef_container_write_file(const char *path,
                                      const hef_hla_prog_t *prog,
                                      const char *resource_dir_or_file,
                                      const char *security_policy,
                                      fci_digest_t *out_digest,
                                      hef_err_t *err);
hef_status_t hef_container_write_file_ex(const char *path,
                                         const hef_hla_prog_t *prog,
                                         const uint8_t *resources_blob, size_t resources_len,
                                         const char *security_policy,
                                         fci_digest_t *out_digest,
                                         hef_err_t *err);
hef_status_t hef_container_read_file(const char *path,
                                     hef_container_t *out,
                                     fci_digest_t *out_digest,
                                     hef_err_t *err);

/* Indexed HRES embedded resource bundles */
hef_status_t hef_res_pack_bundle(const hef_resource_input_t *items, uint32_t count,
                                 uint8_t **out_buf, size_t *out_len,
                                 hef_err_t *err);
bool         hef_res_get_entry(const hef_container_t *c, uint32_t index,
                               const uint8_t **out_data, size_t *out_size,
                               const char **out_name);

/* Ed25519 container code signing & key file I/O */
hef_status_t hef_container_sign_bytes(const uint8_t *in_hef, size_t in_len,
                                      const uint8_t sec_key[HEF_ED25519_SEC_BYTES],
                                      const char *signer,
                                      uint8_t **out_hef, size_t *out_len,
                                      hef_err_t *err);
hef_status_t hef_container_sign_file(const char *in_path, const char *out_path,
                                     const uint8_t sec_key[HEF_ED25519_SEC_BYTES],
                                     const char *signer,
                                     hef_err_t *err);
bool         hef_container_matches_pubkey(const hef_container_t *c,
                                          const uint8_t expected_pub[HEF_ED25519_PUB_BYTES]);
hef_status_t hef_key_save_hex(const char *path, const uint8_t *key, size_t key_len,
                              const char *header_comment, hef_err_t *err);
hef_status_t hef_key_load_hex(const char *path, uint8_t *out_key, size_t key_len,
                              hef_err_t *err);

/* Outer .self distribution wrapper backed by slibz (.slz) + sJson launch policy */
hef_status_t hef_self_wrap(const char *in_hef_path,
                           const char *out_self_path,
                           const char *policy_name,
                           fci_digest_t *inner_digest_out,
                           hef_err_t *err);
hef_status_t hef_self_unwrap_to_mem(const char *in_self_path,
                                    uint8_t **out_hef_bytes, size_t *out_hef_len,
                                    char *out_policy, size_t out_policy_cap,
                                    fci_digest_t *inner_digest_out,
                                    hef_err_t *err);
hef_status_t hef_self_unwrap_to_file(const char *in_self_path,
                                     const char *out_hef_path,
                                     hef_err_t *err);
bool         hef_is_self_buffer(const uint8_t *buf, size_t len);

#endif /* HEF_FORMAT_H */
