/* HEF - Pure-C11 Cryptographic Primitives: SHA-256, SHA-512, Ed25519 (RFC 8032).
 * Zero external dependencies; Fil-C, GCC, Clang, and MSVC /W4 /WX clean.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_CRYPTO_H
#define HEF_CRYPTO_H

#include "hef/types.h"

#define HEF_SHA256_BYTES        32U
#define HEF_SHA512_BYTES        64U
#define HEF_ED25519_SEED_BYTES  32U
#define HEF_ED25519_PUB_BYTES   32U
#define HEF_ED25519_SEC_BYTES   64U /* seed[32] || pubkey[32] */
#define HEF_ED25519_SIG_BYTES   64U

typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_len;
} hef_sha256_ctx_t;

typedef struct {
    uint64_t state[8];
    uint64_t total_lo;
    uint64_t total_hi;
    uint8_t  buf[128];
    size_t   buf_len;
} hef_sha512_ctx_t;

/* Streaming & one-shot SHA-256 (FIPS 180-4) */
void hef_sha256_init(hef_sha256_ctx_t *ctx);
void hef_sha256_update(hef_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void hef_sha256_final(hef_sha256_ctx_t *ctx, uint8_t out[HEF_SHA256_BYTES]);
void hef_sha256(const uint8_t *data, size_t len, uint8_t out[HEF_SHA256_BYTES]);

/* Streaming & one-shot SHA-512 (FIPS 180-4) */
void hef_sha512_init(hef_sha512_ctx_t *ctx);
void hef_sha512_update(hef_sha512_ctx_t *ctx, const uint8_t *data, size_t len);
void hef_sha512_final(hef_sha512_ctx_t *ctx, uint8_t out[HEF_SHA512_BYTES]);
void hef_sha512(const uint8_t *data, size_t len, uint8_t out[HEF_SHA512_BYTES]);

/* Constant-time byte comparison & secure zeroing */
bool hef_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len);
void hef_secure_zero(void *ptr, size_t len);

/* OS CSPRNG (getrandom / /dev/urandom / arc4random_buf / BCryptGenRandom) */
hef_status_t hef_random_bytes(uint8_t *out, size_t len, hef_err_t *err);

/* Ed25519 (RFC 8032 PureEd25519) */
void hef_ed25519_keypair_from_seed(const uint8_t seed[HEF_ED25519_SEED_BYTES],
                                   uint8_t pub[HEF_ED25519_PUB_BYTES],
                                   uint8_t sec[HEF_ED25519_SEC_BYTES]);

hef_status_t hef_ed25519_keygen(uint8_t pub[HEF_ED25519_PUB_BYTES],
                                uint8_t sec[HEF_ED25519_SEC_BYTES],
                                hef_err_t *err);

void hef_ed25519_sign(const uint8_t *msg, size_t msg_len,
                      const uint8_t sec[HEF_ED25519_SEC_BYTES],
                      uint8_t sig[HEF_ED25519_SIG_BYTES]);

bool hef_ed25519_verify(const uint8_t *msg, size_t msg_len,
                        const uint8_t pub[HEF_ED25519_PUB_BYTES],
                        const uint8_t sig[HEF_ED25519_SIG_BYTES]);

/* Hex helpers for key files and fingerprints */
void hef_hex_encode(const uint8_t *src, size_t len, char *out_hex);
bool hef_hex_decode(const char *hex, uint8_t *out, size_t out_len);

#endif /* HEF_CRYPTO_H */
