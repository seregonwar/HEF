/* HEF - Pure-C11 SHA-256, SHA-512, and Ed25519 (RFC 8032) implementation.
 * Zero external dependencies; constant-time signing, strict RFC 8032 verification.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/crypto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#  include <bcrypt.h>
#  if defined(_MSC_VER)
#    pragma comment(lib, "bcrypt.lib")
#  endif
#elif defined(__APPLE__)
#  include <stdlib.h>
#elif defined(__linux__)
#  include <errno.h>
#  include <fcntl.h>
#  include <unistd.h>
#  if !defined(__FILC__) && defined(__GLIBC__)
#    include <sys/random.h>
#  endif
#endif

/* ============================================================================
 * Constant-time helpers & Hex encoding
 * ============================================================================ */

bool hef_ct_memeq(const uint8_t *a, const uint8_t *b, size_t len) {
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0U;
}

void hef_secure_zero(void *ptr, size_t len) {
    if (ptr == NULL || len == 0U) {
        return;
    }
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    for (size_t i = 0; i < len; ++i) {
        p[i] = 0U;
    }
}

void hef_hex_encode(const uint8_t *src, size_t len, char *out_hex) {
    static const char k_hex[] = "0123456789abcdef";
    for (size_t i = 0; i < len; ++i) {
        out_hex[i * 2U + 0U] = k_hex[(src[i] >> 4U) & 0x0FU];
        out_hex[i * 2U + 1U] = k_hex[src[i] & 0x0FU];
    }
    out_hex[len * 2U] = '\0';
}

static int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

bool hef_hex_decode(const char *hex, uint8_t *out, size_t out_len) {
    if (hex == NULL || out == NULL) {
        return false;
    }
    /* Skip optional leading whitespace / 0x prefix */
    while (*hex == ' ' || *hex == '\t' || *hex == '\r' || *hex == '\n') {
        ++hex;
    }
    if (hex[0] == '0' && (hex[1] == 'x' || hex[1] == 'X')) {
        hex += 2;
    }
    for (size_t i = 0; i < out_len; ++i) {
        int hi = hex_nibble(hex[i * 2U + 0U]);
        int lo = hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out[i] = (uint8_t)(((unsigned)hi << 4U) | (unsigned)lo);
    }
    const char *tail = hex + out_len * 2U;
    while (*tail == ' ' || *tail == '\t' || *tail == '\r' || *tail == '\n') {
        ++tail;
    }
    return *tail == '\0';
}

hef_status_t hef_random_bytes(uint8_t *out, size_t len, hef_err_t *err) {
    if (out == NULL && len > 0U) {
        return hef_err_set(err, HEF_ERR_INVAL, "NULL buffer to hef_random_bytes");
    }
    if (len == 0U) {
        return HEF_OK;
    }
#if defined(_WIN32)
    NTSTATUS st = BCryptGenRandom(NULL, out, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (st != 0) {
        return hef_err_set(err, HEF_ERR_IO, "BCryptGenRandom failed (status=0x%08lx)",
                           (unsigned long)st);
    }
    return HEF_OK;
#elif defined(__APPLE__)
    arc4random_buf(out, len);
    return HEF_OK;
#else
    size_t got = 0U;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) {
        return hef_err_set(err, HEF_ERR_IO, "failed to open /dev/urandom");
    }
    while (got < len) {
        ssize_t n = read(fd, out + got, len - got);
        if (n < 0) {
            if (errno == EINTR) continue;
            (void)close(fd);
            return hef_err_set(err, HEF_ERR_IO, "read(/dev/urandom) failed");
        }
        if (n == 0) {
            (void)close(fd);
            return hef_err_set(err, HEF_ERR_IO, "unexpected EOF on /dev/urandom");
        }
        got += (size_t)n;
    }
    (void)close(fd);
    return HEF_OK;
#endif
}

/* ============================================================================
 * SHA-256 (FIPS 180-4)
 * ============================================================================ */

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static uint32_t load_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24U) | ((uint32_t)p[1] << 16U) |
           ((uint32_t)p[2] << 8U)  |  (uint32_t)p[3];
}

static void store_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24U) & 0xFFU);
    p[1] = (uint8_t)((v >> 16U) & 0xFFU);
    p[2] = (uint8_t)((v >> 8U)  & 0xFFU);
    p[3] = (uint8_t)(v & 0xFFU);
}

static const uint32_t k_sha256_k[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static void sha256_compress(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(block + (size_t)i * 4U);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7U) ^ rotr32(w[i - 15], 18U) ^ (w[i - 15] >> 3U);
        uint32_t s1 = rotr32(w[i - 2], 17U) ^ rotr32(w[i - 2], 19U) ^ (w[i - 2] >> 10U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1  = rotr32(e, 6U) ^ rotr32(e, 11U) ^ rotr32(e, 25U);
        uint32_t ch  = (e & f) ^ ((~e) & g);
        uint32_t t1  = h + S1 + ch + k_sha256_k[i] + w[i];
        uint32_t S0  = rotr32(a, 2U) ^ rotr32(a, 13U) ^ rotr32(a, 22U);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2  = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void hef_sha256_init(hef_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->total_len = 0ULL;
    ctx->buf_len   = 0U;
}

void hef_sha256_update(hef_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0U) {
        return;
    }
    ctx->total_len += (uint64_t)len;
    size_t pos = 0U;
    if (ctx->buf_len > 0U) {
        size_t take = 64U - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        pos += take;
        if (ctx->buf_len == 64U) {
            sha256_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0U;
        }
    }
    while (pos + 64U <= len) {
        sha256_compress(ctx->state, data + pos);
        pos += 64U;
    }
    if (pos < len) {
        ctx->buf_len = len - pos;
        memcpy(ctx->buf, data + pos, ctx->buf_len);
    }
}

void hef_sha256_final(hef_sha256_ctx_t *ctx, uint8_t out[HEF_SHA256_BYTES]) {
    uint64_t bit_len = ctx->total_len * 8ULL;
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 56U) {
        memset(ctx->buf + ctx->buf_len, 0, 64U - ctx->buf_len);
        sha256_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 56U - ctx->buf_len);
    store_be32(ctx->buf + 56U, (uint32_t)(bit_len >> 32U));
    store_be32(ctx->buf + 60U, (uint32_t)(bit_len & 0xFFFFFFFFULL));
    sha256_compress(ctx->state, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        store_be32(out + (size_t)i * 4U, ctx->state[i]);
    }
    hef_secure_zero(ctx, sizeof(*ctx));
}

void hef_sha256(const uint8_t *data, size_t len, uint8_t out[HEF_SHA256_BYTES]) {
    hef_sha256_ctx_t ctx;
    hef_sha256_init(&ctx);
    hef_sha256_update(&ctx, data, len);
    hef_sha256_final(&ctx, out);
}

/* ============================================================================
 * SHA-512 (FIPS 180-4)
 * ============================================================================ */

static uint64_t rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

static uint64_t load_be64(const uint8_t *p) {
    return ((uint64_t)load_be32(p) << 32U) | (uint64_t)load_be32(p + 4U);
}

static void store_be64(uint8_t *p, uint64_t v) {
    store_be32(p, (uint32_t)(v >> 32U));
    store_be32(p + 4U, (uint32_t)(v & 0xFFFFFFFFULL));
}

static const uint64_t k_sha512_k[80] = {
    0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
    0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
    0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
    0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
    0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
    0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
    0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
    0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
    0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
    0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
    0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
    0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
    0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
    0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
    0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
    0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
    0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
    0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
    0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
    0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
};

static void sha512_compress(uint64_t state[8], const uint8_t block[128]) {
    uint64_t w[80];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be64(block + (size_t)i * 8U);
    }
    for (int i = 16; i < 80; ++i) {
        uint64_t s0 = rotr64(w[i - 15], 1U) ^ rotr64(w[i - 15], 8U) ^ (w[i - 15] >> 7U);
        uint64_t s1 = rotr64(w[i - 2], 19U) ^ rotr64(w[i - 2], 61U) ^ (w[i - 2] >> 6U);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint64_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint64_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 80; ++i) {
        uint64_t S1  = rotr64(e, 14U) ^ rotr64(e, 18U) ^ rotr64(e, 41U);
        uint64_t ch  = (e & f) ^ ((~e) & g);
        uint64_t t1  = h + S1 + ch + k_sha512_k[i] + w[i];
        uint64_t S0  = rotr64(a, 28U) ^ rotr64(a, 34U) ^ rotr64(a, 39U);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2  = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void hef_sha512_init(hef_sha512_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667f3bcc908ULL; ctx->state[1] = 0xbb67ae8584caa73bULL;
    ctx->state[2] = 0x3c6ef372fe94f82bULL; ctx->state[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->state[4] = 0x510e527fade682d1ULL; ctx->state[5] = 0x9b05688c2b3e6c1fULL;
    ctx->state[6] = 0x1f83d9abfb41bd6bULL; ctx->state[7] = 0x5be0cd19137e2179ULL;
    ctx->total_lo = 0ULL;
    ctx->total_hi = 0ULL;
    ctx->buf_len  = 0U;
}

void hef_sha512_update(hef_sha512_ctx_t *ctx, const uint8_t *data, size_t len) {
    if (len == 0U) {
        return;
    }
    uint64_t prev = ctx->total_lo;
    ctx->total_lo += (uint64_t)len;
    if (ctx->total_lo < prev) {
        ctx->total_hi += 1ULL;
    }
    size_t pos = 0U;
    if (ctx->buf_len > 0U) {
        size_t take = 128U - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        pos += take;
        if (ctx->buf_len == 128U) {
            sha512_compress(ctx->state, ctx->buf);
            ctx->buf_len = 0U;
        }
    }
    while (pos + 128U <= len) {
        sha512_compress(ctx->state, data + pos);
        pos += 128U;
    }
    if (pos < len) {
        ctx->buf_len = len - pos;
        memcpy(ctx->buf, data + pos, ctx->buf_len);
    }
}

void hef_sha512_final(hef_sha512_ctx_t *ctx, uint8_t out[HEF_SHA512_BYTES]) {
    uint64_t bits_lo = ctx->total_lo << 3U;
    uint64_t bits_hi = (ctx->total_hi << 3U) | (ctx->total_lo >> 61U);
    ctx->buf[ctx->buf_len++] = 0x80U;
    if (ctx->buf_len > 112U) {
        memset(ctx->buf + ctx->buf_len, 0, 128U - ctx->buf_len);
        sha512_compress(ctx->state, ctx->buf);
        ctx->buf_len = 0U;
    }
    memset(ctx->buf + ctx->buf_len, 0, 112U - ctx->buf_len);
    store_be64(ctx->buf + 112U, bits_hi);
    store_be64(ctx->buf + 120U, bits_lo);
    sha512_compress(ctx->state, ctx->buf);
    for (int i = 0; i < 8; ++i) {
        store_be64(out + (size_t)i * 8U, ctx->state[i]);
    }
    hef_secure_zero(ctx, sizeof(*ctx));
}

void hef_sha512(const uint8_t *data, size_t len, uint8_t out[HEF_SHA512_BYTES]) {
    hef_sha512_ctx_t ctx;
    hef_sha512_init(&ctx);
    hef_sha512_update(&ctx, data, len);
    hef_sha512_final(&ctx, out);
}

/* ============================================================================
 * Ed25519 (RFC 8032 PureEd25519) over GF(2^255 - 19)
 * 16-limb signed 64-bit radix-2^16 field representation (no __int128 needed).
 * ============================================================================ */

typedef int64_t fe25519[16];

static const fe25519 k_fe_0 = {0};
static const fe25519 k_fe_1 = {1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};

/* d = -121665 / 121666 mod p */
static const fe25519 k_ed_d = {
    0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
    0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
};

/* 2*d mod p */
static const fe25519 k_ed_d2 = {
    0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
    0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
};

/* Basepoint B = (Bx, By) */
static const fe25519 k_ed_bx = {
    0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
    0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
};
static const fe25519 k_ed_by = {
    0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
    0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
};

/* sqrt(-1) mod p = 2^((p-1)/4) mod p */
static const fe25519 k_ed_i = {
    0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
    0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
};

/* Group order L = 2^252 + 27742317777372353535851937790883648493 (LE bytes) */
static const uint8_t k_ed_l[32] = {
    0xedU, 0xd3U, 0xf5U, 0x5cU, 0x1aU, 0x63U, 0x12U, 0x58U,
    0xd6U, 0x9cU, 0xf7U, 0xa2U, 0xdeU, 0xf9U, 0xdeU, 0x14U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U,
    0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x00U, 0x10U
};

static int64_t shr_floor(int64_t x, unsigned shift) {
    if (x >= 0) {
        return (int64_t)((uint64_t)x >> shift);
    }
    return -(int64_t)(((uint64_t)(-(x + 1LL)) >> shift) + 1ULL);
}

static int64_t shr16_floor(int64_t x) {
    return shr_floor(x, 16U);
}

static void fe_copy(fe25519 o, const fe25519 a) {
    for (int i = 0; i < 16; ++i) o[i] = a[i];
}

static void fe_add(fe25519 o, const fe25519 a, const fe25519 b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] + b[i];
}

static void fe_sub(fe25519 o, const fe25519 a, const fe25519 b) {
    for (int i = 0; i < 16; ++i) o[i] = a[i] - b[i];
}

static void fe_carry(fe25519 o) {
    for (int i = 0; i < 16; ++i) {
        int64_t c = shr16_floor(o[i]);
        o[i] -= c * 65536LL;
        if (i < 15) {
            o[i + 1] += c;
        } else {
            o[0] += c * 38LL;
        }
    }
}

static void fe_mul(fe25519 o, const fe25519 a, const fe25519 b) {
    int64_t t[31];
    for (int i = 0; i < 31; ++i) t[i] = 0;
    for (int i = 0; i < 16; ++i) {
        for (int j = 0; j < 16; ++j) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (int i = 0; i < 15; ++i) {
        t[i] += 38LL * t[i + 16];
    }
    for (int i = 0; i < 16; ++i) {
        o[i] = t[i];
    }
    fe_carry(o);
    fe_carry(o);
}

static void fe_sq(fe25519 o, const fe25519 a) {
    fe_mul(o, a, a);
}

static void fe_cswap(fe25519 p, fe25519 q, uint64_t b) {
    uint64_t mask = (uint64_t)0ULL - (b & 1ULL);
    for (int i = 0; i < 16; ++i) {
        uint64_t up = (uint64_t)p[i];
        uint64_t uq = (uint64_t)q[i];
        uint64_t t  = mask & (up ^ uq);
        p[i] = (int64_t)(up ^ t);
        q[i] = (int64_t)(uq ^ t);
    }
}

static void fe_cmov(fe25519 dst, const fe25519 src, uint64_t b) {
    uint64_t mask = (uint64_t)0ULL - (b & 1ULL);
    for (int i = 0; i < 16; ++i) {
        uint64_t ud = (uint64_t)dst[i];
        uint64_t us = (uint64_t)src[i];
        dst[i] = (int64_t)(ud ^ (mask & (ud ^ us)));
    }
}

/* Canonical encoding mod p = 2^255 - 19 */
static void fe_pack(uint8_t o[32], const fe25519 n) {
    fe25519 t, m;
    fe_copy(t, n);
    fe_carry(t);
    fe_carry(t);
    fe_carry(t);
    for (int j = 0; j < 2; ++j) {
        int64_t borrow = 0;
        m[0] = t[0] - 0xFFEDLL;
        if (m[0] < 0) { m[0] += 65536LL; borrow = 1; }
        for (int i = 1; i < 15; ++i) {
            m[i] = t[i] - 0xFFFFLL - borrow;
            if (m[i] < 0) { m[i] += 65536LL; borrow = 1; } else { borrow = 0; }
        }
        m[15] = t[15] - 0x7FFFLL - borrow;
        uint64_t ge_p = (m[15] >= 0) ? 1ULL : 0ULL;
        fe_cmov(t, m, ge_p);
    }
    for (int i = 0; i < 16; ++i) {
        o[2 * i + 0] = (uint8_t)((uint64_t)t[i] & 0xFFU);
        o[2 * i + 1] = (uint8_t)(((uint64_t)t[i] >> 8U) & 0xFFU);
    }
}

/* Unpack 255-bit y coordinate (ignoring top sign bit); verify y < p */
static bool fe_unpack_canonical(fe25519 o, const uint8_t n[32]) {
    for (int i = 0; i < 16; ++i) {
        o[i] = (int64_t)((uint64_t)n[2 * i] | ((uint64_t)n[2 * i + 1] << 8U));
    }
    o[15] &= 0x7FFFLL;

    /* Strict RFC 8032 check: y must be < 2^255 - 19 */
    if (o[15] == 0x7FFFLL) {
        bool all_ff = true;
        for (int i = 1; i < 15; ++i) {
            if (o[i] != 0xFFFFLL) { all_ff = false; break; }
        }
        if (all_ff && o[0] >= 0xFFEDLL) {
            return false;
        }
    }
    return true;
}

static bool fe_is_zero(const fe25519 a) {
    uint8_t b[32], z[32];
    memset(z, 0, sizeof(z));
    fe_pack(b, a);
    return hef_ct_memeq(b, z, 32U);
}

static uint8_t fe_parity(const fe25519 a) {
    uint8_t d[32];
    fe_pack(d, a);
    return (uint8_t)(d[0] & 1U);
}

/* Multiplicative inverse a^(p-2) mod p */
static void fe_inv(fe25519 o, const fe25519 a) {
    fe25519 c;
    fe_copy(c, a);
    for (int i = 253; i >= 0; --i) {
        fe_sq(c, c);
        if (i != 2 && i != 4) {
            fe_mul(c, c, a);
        }
    }
    fe_copy(o, c);
}

/* Compute a^((p-5)/8) = a^(2^252 - 3) mod p */
static void fe_pow2523(fe25519 o, const fe25519 a) {
    fe25519 c;
    fe_copy(c, a);
    for (int i = 250; i >= 0; --i) {
        fe_sq(c, c);
        if (i != 1) {
            fe_mul(c, c, a);
        }
    }
    fe_copy(o, c);
}

/* Extended twisted Edwards coordinates: (X, Y, Z, T) with x=X/Z, y=Y/Z, xy=T/Z */
typedef struct {
    fe25519 X;
    fe25519 Y;
    fe25519 Z;
    fe25519 T;
} ge_ext_t;

static void ge_identity(ge_ext_t *p) {
    fe_copy(p->X, k_fe_0);
    fe_copy(p->Y, k_fe_1);
    fe_copy(p->Z, k_fe_1);
    fe_copy(p->T, k_fe_0);
}

static void ge_cswap(ge_ext_t *p, ge_ext_t *q, uint64_t b) {
    fe_cswap(p->X, q->X, b);
    fe_cswap(p->Y, q->Y, b);
    fe_cswap(p->Z, q->Z, b);
    fe_cswap(p->T, q->T, b);
}

/* Unified complete addition p = p + q on -x^2 + y^2 = 1 + d*x^2*y^2 */
static void ge_add(ge_ext_t *p, const ge_ext_t *q) {
    fe25519 a, b, c, d, t, e, f, g, h;
    fe_sub(a, p->Y, p->X);
    fe_sub(t, q->Y, q->X);
    fe_mul(a, a, t);
    fe_add(b, p->X, p->Y);
    fe_add(t, q->X, q->Y);
    fe_mul(b, b, t);
    fe_mul(c, p->T, q->T);
    fe_mul(c, c, k_ed_d2);
    fe_mul(d, p->Z, q->Z);
    fe_add(d, d, d);
    fe_sub(e, b, a);
    fe_sub(f, d, c);
    fe_add(g, d, c);
    fe_add(h, b, a);
    fe_mul(p->X, e, f);
    fe_mul(p->Y, h, g);
    fe_mul(p->Z, g, f);
    fe_mul(p->T, e, h);
}

static void ge_scalarmult(ge_ext_t *out, const ge_ext_t *base, const uint8_t s[32]) {
    ge_ext_t q = *base;
    ge_identity(out);
    for (int i = 255; i >= 0; --i) {
        uint64_t b = (uint64_t)((s[i / 8] >> (unsigned)(i & 7)) & 1U);
        ge_cswap(out, &q, b);
        ge_add(&q, out);
        ge_add(out, out);
        ge_cswap(out, &q, b);
    }
}

static void ge_scalarmult_base(ge_ext_t *out, const uint8_t s[32]) {
    ge_ext_t base;
    fe_copy(base.X, k_ed_bx);
    fe_copy(base.Y, k_ed_by);
    fe_copy(base.Z, k_fe_1);
    fe_mul(base.T, k_ed_bx, k_ed_by);
    ge_scalarmult(out, &base, s);
}

static void ge_pack(uint8_t r[32], const ge_ext_t *p) {
    fe25519 zi, tx, ty;
    fe_inv(zi, p->Z);
    fe_mul(tx, p->X, zi);
    fe_mul(ty, p->Y, zi);
    fe_pack(r, ty);
    r[31] ^= (uint8_t)(fe_parity(tx) << 7U);
}

static bool ge_unpack_neg(ge_ext_t *p, const uint8_t s[32]) {
    fe25519 y, y2, u, v, v3, v7, x, chk, nx;
    if (!fe_unpack_canonical(y, s)) {
        return false;
    }
    fe_sq(y2, y);
    fe_sub(u, y2, k_fe_1);             /* u = y^2 - 1 */
    fe_mul(v, y2, k_ed_d);
    fe_add(v, v, k_fe_1);              /* v = d*y^2 + 1 */
    fe_sq(v3, v);
    fe_mul(v3, v3, v);                 /* v^3 */
    fe_sq(v7, v3);
    fe_mul(v7, v7, v);                 /* v^7 */
    fe_mul(x, u, v7);
    fe_pow2523(x, x);                  /* (u * v^7)^((p-5)/8) */
    fe_mul(x, x, u);
    fe_mul(x, x, v3);                  /* candidate x = u * v^3 * (u * v^7)^((p-5)/8) */

    fe_sq(chk, x);
    fe_mul(chk, chk, v);               /* v * x^2 */
    fe25519 diff;
    fe_sub(diff, chk, u);
    if (!fe_is_zero(diff)) {
        fe_add(diff, chk, u);
        if (!fe_is_zero(diff)) {
            return false;
        }
        fe_mul(x, x, k_ed_i);
    }

    uint8_t sign_bit = (uint8_t)((s[31] >> 7U) & 1U);
    if (fe_is_zero(x)) {
        if (sign_bit != 0U) {
            return false; /* RFC 8032: x == 0 with sign bit 1 is non-canonical */
        }
    } else if (fe_parity(x) != sign_bit) {
        fe_sub(nx, k_fe_0, x);
        fe_copy(x, nx);
    }

    /* Negate X so caller can compute [S]B + [k](-A) */
    fe_sub(p->X, k_fe_0, x);
    fe_copy(p->Y, y);
    fe_copy(p->Z, k_fe_1);
    fe_mul(p->T, p->X, p->Y);
    return true;
}

/* Reduce 64-byte little-endian integer mod L (RFC 8032 scalar reduction) */
static void sc_reduce64(uint8_t out[32], int64_t x[64]) {
    for (int i = 63; i >= 32; --i) {
        int64_t carry = 0;
        for (int j = i - 32; j < i - 12; ++j) {
            x[j] += carry - 16LL * x[i] * (int64_t)k_ed_l[j - (i - 32)];
            carry = shr_floor(x[j] + 128LL, 8U);
            x[j] -= carry * 256LL;
        }
        x[i - 12] += carry;
        x[i] = 0;
    }

    int64_t q = shr_floor(x[31], 4U);
    int64_t carry = 0;
    for (int j = 0; j < 32; ++j) {
        x[j] += carry - q * (int64_t)k_ed_l[j];
        carry = shr_floor(x[j], 8U);
        x[j] -= carry * 256LL;
    }
    for (int j = 0; j < 32; ++j) {
        x[j] -= carry * (int64_t)k_ed_l[j];
    }
    for (int i = 0; i < 32; ++i) {
        int64_t c = shr_floor(x[i], 8U);
        if (i < 31) {
            x[i + 1] += c;
        }
        out[i] = (uint8_t)((uint64_t)(x[i] - c * 256LL) & 0xFFU);
    }

    /* Final conditional subtraction of L (up to twice) so out is strictly in [0, L-1] */
    for (int pass = 0; pass < 2; ++pass) {
        uint8_t sub[32];
        int     borrow = 0;
        for (int i = 0; i < 32; ++i) {
            int v = (int)out[i] - (int)k_ed_l[i] - borrow;
            if (v < 0) { v += 256; borrow = 1; } else { borrow = 0; }
            sub[i] = (uint8_t)v;
        }
        uint8_t mask = (borrow == 0) ? 0xFFU : 0x00U;
        for (int i = 0; i < 32; ++i) {
            out[i] = (uint8_t)((out[i] & (uint8_t)~mask) | (sub[i] & mask));
        }
    }
}

static bool sc_is_canonical(const uint8_t s[32]) {
    for (int i = 31; i >= 0; --i) {
        if (s[i] < k_ed_l[i]) return true;
        if (s[i] > k_ed_l[i]) return false;
    }
    return false; /* s == L is NOT canonical */
}

void hef_ed25519_keypair_from_seed(const uint8_t seed[HEF_ED25519_SEED_BYTES],
                                   uint8_t pub[HEF_ED25519_PUB_BYTES],
                                   uint8_t sec[HEF_ED25519_SEC_BYTES]) {
    uint8_t az[64];
    hef_sha512(seed, 32U, az);
    az[0]  &= 248U;
    az[31] &= 63U;
    az[31] |= 64U;

    ge_ext_t A;
    ge_scalarmult_base(&A, az);
    ge_pack(pub, &A);

    memcpy(sec, seed, 32U);
    memcpy(sec + 32U, pub, 32U);
    hef_secure_zero(az, sizeof(az));
}

hef_status_t hef_ed25519_keygen(uint8_t pub[HEF_ED25519_PUB_BYTES],
                                uint8_t sec[HEF_ED25519_SEC_BYTES],
                                hef_err_t *err) {
    uint8_t seed[32];
    hef_status_t st = hef_random_bytes(seed, sizeof(seed), err);
    if (st != HEF_OK) {
        return st;
    }
    hef_ed25519_keypair_from_seed(seed, pub, sec);
    hef_secure_zero(seed, sizeof(seed));
    return HEF_OK;
}

void hef_ed25519_sign(const uint8_t *msg, size_t msg_len,
                      const uint8_t sec[HEF_ED25519_SEC_BYTES],
                      uint8_t sig[HEF_ED25519_SIG_BYTES]) {
    uint8_t az[64];
    hef_sha512(sec, 32U, az);
    az[0]  &= 248U;
    az[31] &= 63U;
    az[31] |= 64U;

    /* r = SHA-512(prefix || msg) mod L */
    hef_sha512_ctx_t hctx;
    uint8_t r_hash[64];
    hef_sha512_init(&hctx);
    hef_sha512_update(&hctx, az + 32U, 32U);
    if (msg_len > 0U) {
        hef_sha512_update(&hctx, msg, msg_len);
    }
    hef_sha512_final(&hctx, r_hash);

    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (int64_t)r_hash[i];
    uint8_t r[32];
    sc_reduce64(r, x);

    /* R = [r]B */
    ge_ext_t R;
    ge_scalarmult_base(&R, r);
    ge_pack(sig, &R);

    /* k = SHA-512(R || A || msg) mod L */
    uint8_t k_hash[64];
    hef_sha512_init(&hctx);
    hef_sha512_update(&hctx, sig, 32U);
    hef_sha512_update(&hctx, sec + 32U, 32U);
    if (msg_len > 0U) {
        hef_sha512_update(&hctx, msg, msg_len);
    }
    hef_sha512_final(&hctx, k_hash);

    for (int i = 0; i < 64; ++i) x[i] = (int64_t)k_hash[i];
    uint8_t k[32];
    sc_reduce64(k, x);

    /* S = (r + k * a) mod L */
    for (int i = 0; i < 64; ++i) x[i] = 0;
    for (int i = 0; i < 32; ++i) x[i] = (int64_t)r[i];
    for (int i = 0; i < 32; ++i) {
        for (int j = 0; j < 32; ++j) {
            x[i + j] += (int64_t)k[i] * (int64_t)az[j];
        }
    }
    sc_reduce64(sig + 32U, x);

    hef_secure_zero(az, sizeof(az));
    hef_secure_zero(r_hash, sizeof(r_hash));
    hef_secure_zero(r, sizeof(r));
    hef_secure_zero(x, sizeof(x));
}

bool hef_ed25519_verify(const uint8_t *msg, size_t msg_len,
                        const uint8_t pub[HEF_ED25519_PUB_BYTES],
                        const uint8_t sig[HEF_ED25519_SIG_BYTES]) {
    if (pub == NULL || sig == NULL || (msg == NULL && msg_len > 0U)) {
        return false;
    }
    if (!sc_is_canonical(sig + 32U)) {
        return false;
    }

    ge_ext_t negA;
    if (!ge_unpack_neg(&negA, pub)) {
        return false;
    }

    /* Validate R is also a valid canonical curve point */
    ge_ext_t Rchk;
    if (!ge_unpack_neg(&Rchk, sig)) {
        return false;
    }

    /* k = SHA-512(R || pub || msg) mod L */
    hef_sha512_ctx_t hctx;
    uint8_t k_hash[64];
    hef_sha512_init(&hctx);
    hef_sha512_update(&hctx, sig, 32U);
    hef_sha512_update(&hctx, pub, 32U);
    if (msg_len > 0U) {
        hef_sha512_update(&hctx, msg, msg_len);
    }
    hef_sha512_final(&hctx, k_hash);

    int64_t x[64];
    for (int i = 0; i < 64; ++i) x[i] = (int64_t)k_hash[i];
    uint8_t k[32];
    sc_reduce64(k, x);

    /* R' = [S]B + [k](-A) */
    ge_ext_t p1, p2;
    ge_scalarmult(&p1, &negA, k);
    ge_scalarmult_base(&p2, sig + 32U);
    ge_add(&p1, &p2);

    uint8_t r_calc[32];
    ge_pack(r_calc, &p1);
    return hef_ct_memeq(r_calc, sig, 32U);
}
