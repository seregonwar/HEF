/* HEF - Comprehensive Unit, Differential, Security, and End-to-End Test Suite.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/asm_kernels.h"
#include "hef/backend.h"
#include "hef/compiler.h"
#include "hef/format.h"
#include "hef/hla.h"
#include "hef/runtime.h"
#include "hef/types.h"

#include "fastci/hash.h"
#include "fastci/os.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint32_t g_tests_run    = 0U;
static uint32_t g_tests_failed = 0U;

#define HEF_CHECK(cond, msg)                                                                  \
    do {                                                                                      \
        if (!(cond)) {                                                                        \
            (void)fprintf(stderr, "  FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg));         \
            g_tests_failed++;                                                                 \
            return;                                                                           \
        }                                                                                     \
    } while (0)

#define HEF_RUN_TEST(fn)                                                                      \
    do {                                                                                      \
        uint32_t _before = g_tests_failed;                                                    \
        g_tests_run++;                                                                        \
        (void)printf("[TEST] %-40s ... ", #fn);                                               \
        (void)fflush(stdout);                                                                 \
        fn();                                                                                 \
        if (g_tests_failed == _before) {                                                      \
            (void)printf("PASS\n");                                                           \
        } else {                                                                              \
            (void)printf("FAIL\n");                                                           \
        }                                                                                     \
    } while (0)

static void make_temp_dir(char out[FCI_MAX_PATH], const char *tag) {
    static uint64_t seq = 1U;
    const char *tmp = hef_temp_dir();
    (void)snprintf(out, FCI_MAX_PATH, "%s/hef-test-%s-%llu-%llu",
                   tmp, tag, (unsigned long long)fci_now_ns(), (unsigned long long)(seq++));
    (void)fci_mkdir_p(out, NULL);
}

/* --------------------------------------------------------------------------
 * 1. SaRCAsm vs Pure-C11 Reference Differential Tests
 * -------------------------------------------------------------------------- */
static void test_asm_vs_ref_differential(void) {
    /* Deterministic synthetic canonical instructions */
    hef_hla_inst_t insts[257];
    memset(insts, 0, sizeof(insts));
    for (uint32_t i = 0; i < 257U; ++i) {
        uint8_t ops[8] = {
            (uint8_t)HLA_OP_ADD,
            (uint8_t)HLA_OP_MOVI,
            (uint8_t)HLA_OP_LOAD64,
            (uint8_t)HLA_OP_GLOAD32,
            (uint8_t)HLA_OP_JMP,
            (uint8_t)HLA_OP_CALL,
            (uint8_t)HLA_OP_VEC_ADD_F32,
            (uint8_t)HLA_OP_VEC_MUL_F32
        };
        insts[i].opcode = ops[i & 7U];
        insts[i].dst    = (uint8_t)(i & 15U);
        insts[i].src1   = (uint8_t)((i + 3U) & 15U);
        insts[i].src2   = (uint8_t)((i + 7U) & 15U);
        insts[i].aux    = (uint8_t)(i & 3U);
        insts[i].imm    = (int64_t)((uint64_t)i * 0x102030405ULL);
    }

    static const size_t k_lens[] = { 0U, 1U, 2U, 7U, 16U, 63U, 128U, 257U };
    for (size_t li = 0; li < sizeof(k_lens) / sizeof(k_lens[0]); ++li) {
        size_t n = k_lens[li];
        const uint8_t *raw = (const uint8_t *)insts;
        uint64_t ref_h = hef_ref_hla_checksum(raw, n, 0xA5A5A5A55A5A5A5AULL);
        uint64_t act_h = hef_hla_checksum(raw, n, 0xA5A5A5A55A5A5A5AULL);
        HEF_CHECK(ref_h == act_h, "hla_checksum mismatch between SaRCAsm and C11 ref");

        uint32_t ref_cnt[4] = { 0U, 0U, 0U, 0U };
        uint32_t act_cnt[4] = { 0U, 0U, 0U, 0U };
        hef_ref_scan_opcodes(raw, n, ref_cnt);
        hef_scan_opcodes(raw, n, act_cnt);
        HEF_CHECK(memcmp(ref_cnt, act_cnt, sizeof(ref_cnt)) == 0,
                  "scan_opcodes mismatch between SaRCAsm and C11 ref");
    }

    /* 4-lane IEEE-754 float32 add & mul bit-exact differential */
    float a[4] = { 1.5f, -2.25f, 0.0f, 1024.125f };
    float b[4] = { 2.5f,  4.5f, -0.5f, -0.125f };
    float r_add[4], a_add[4], r_mul[4], a_mul[4];
    hef_ref_vec4_f32_add(r_add, a, b);
    hef_vec4_f32_add(a_add, a, b);
    HEF_CHECK(memcmp(r_add, a_add, sizeof(r_add)) == 0,
              "vec4_f32_add bit-exact mismatch");

    hef_ref_vec4_f32_mul(r_mul, a, b);
    hef_vec4_f32_mul(a_mul, a, b);
    HEF_CHECK(memcmp(r_mul, a_mul, sizeof(r_mul)) == 0,
              "vec4_f32_mul bit-exact mismatch");

    /* xor_fold32 across edge byte lengths */
    uint8_t payload[131];
    for (size_t i = 0; i < sizeof(payload); ++i) {
        payload[i] = (uint8_t)((i * 37U + 11U) & 0xFFU);
    }
    static const size_t k_blens[] = { 0U, 1U, 3U, 4U, 5U, 15U, 16U, 31U, 64U, 131U };
    for (size_t li = 0; li < sizeof(k_blens) / sizeof(k_blens[0]); ++li) {
        uint32_t rf = hef_ref_xor_fold32(payload, k_blens[li]);
        uint32_t af = hef_xor_fold32(payload, k_blens[li]);
        HEF_CHECK(rf == af, "xor_fold32 mismatch between SaRCAsm and C11 ref");
    }
}

/* --------------------------------------------------------------------------
 * 2. HLA Assembler, Superset Lowering, Optimization & Verifier Negative Cases
 * -------------------------------------------------------------------------- */
static void test_hla_superset_and_verifier(void) {
    static const char k_src[] =
        ".mode superset\n"
        ".entry main\n"
        ".rodata msg \"OK\\n\"\n"
        ".func main 0 0\n"
        "  movi r1, 6\n"
        "  movi r2, 7\n"
        "  movi r3, 0\n"
        "  super_madd r3, r1, r2\n"
        "  super_min r4, r1, r2\n"
        "  super_max r5, r1, r2\n"
        "  vec_splat_f32 v0, 1.0\n"
        "  vec_splat_f32 v1, 2.0\n"
        "  vec_splat_f32 v2, 3.0\n"
        "  super_vec_fma v0, v1, v2\n"
        "  super_vec_dot r6, v0, v1\n"
        "  movi r7, 0\n"
        "  super_mem_zero r7, 32\n"
        "  lea_ro r0, msg\n"
        "  movi r1, 3\n"
        "  hostcall write\n"
        "  movi r0, 0\n"
        "  ret r0\n";

    hef_hla_prog_t prog;
    hef_err_t      err;
    hef_err_clear(&err);

    HEF_CHECK(hef_hla_assemble(k_src, sizeof(k_src) - 1U, "test.hla", &prog, &err) == HEF_OK,
              "assemble superset HLA");
    HEF_CHECK(prog.source_mode == HEF_HLA_MODE_SUPERSET, "source mode should be superset");
    HEF_CHECK(!prog.is_canonical, "superset program must not be canonical before lowering");

    /* Verifier MUST reject non-canonical superset program */
    HEF_CHECK(hef_hla_verify(&prog, true, &err) != HEF_OK,
              "verifier must reject unlowered superset opcodes");

    /* Lower to Canonical HLA and optimize */
    HEF_CHECK(hef_hla_lower_to_canonical(&prog, &err) == HEF_OK, "canonicalize superset HLA");
    HEF_CHECK(prog.is_canonical, "program must be canonical after lowering");
    HEF_CHECK(hef_hla_optimize(&prog, NULL, &err) == HEF_OK, "optimize canonical HLA");
    HEF_CHECK(hef_hla_verify(&prog, true, &err) == HEF_OK, "verify canonical HLA");

    /* Negative verifier tests on corrupted canonical IR */
    hef_hla_func_t *fn = &prog.funcs[0];
    uint8_t orig_dst = fn->insts[0].dst;
    fn->insts[0].dst = 99U; /* Out-of-bounds scalar register */
    HEF_CHECK(hef_hla_verify(&prog, true, &err) != HEF_OK, "verifier must reject OOB register");
    fn->insts[0].dst = orig_dst;

    /* Inject OOB jump target */
    hef_hla_inst_t saved_inst = fn->insts[0];
    memset(&fn->insts[0], 0, sizeof(fn->insts[0]));
    fn->insts[0].opcode = (uint8_t)HLA_OP_JMP;
    fn->insts[0].imm    = 99999;
    HEF_CHECK(hef_hla_verify(&prog, true, &err) != HEF_OK, "verifier must reject OOB jump target");
    fn->insts[0] = saved_inst;

    /* Corrupt last instruction (missing RET terminator) */
    uint32_t last_idx = fn->inst_count - 1U;
    hef_hla_inst_t saved_last = fn->insts[last_idx];
    fn->insts[last_idx].opcode = (uint8_t)HLA_OP_NOP;
    HEF_CHECK(hef_hla_verify(&prog, true, &err) != HEF_OK, "verifier must reject missing terminator");
    fn->insts[last_idx] = saved_last;

    HEF_CHECK(hef_hla_verify(&prog, true, &err) == HEF_OK, "restored program must pass verifier");
    hef_hla_prog_free(&prog);
}

/* --------------------------------------------------------------------------
 * 3. Fast Path Map, .hef Container Tamper Detection & .self Roundtrip
 * -------------------------------------------------------------------------- */
static void test_container_fpm_and_self_roundtrip(void) {
    static const char k_c_src[] =
        "#include \"hef/sdk.h\"\n"
        "static int64_t add2(int64_t a, int64_t b) { return a + b; }\n"
        "int main(void) {\n"
        "  int64_t v = add2(20, 22);\n"
        "  hef_print_i64(v);\n"
        "  return 0;\n"
        "}\n";

    hef_compile_opts_t copts;
    memset(&copts, 0, sizeof(copts));
    copts.enable_opt = true;

    hef_hla_prog_t prog;
    hef_err_t      err;
    hef_err_clear(&err);
    HEF_CHECK(hef_compile_c_source(k_c_src, sizeof(k_c_src) - 1U, &copts, &prog, NULL, &err) == HEF_OK,
              "compile C source to Canonical HLA");
    HEF_CHECK(hef_hla_verify(&prog, true, &err) == HEF_OK, "verify compiled HLA");

    /* Fast Path Map build -> serialize -> deserialize -> verify */
    hef_fpm_t fpm;
    HEF_CHECK(hef_fpm_build(&prog, &fpm, &err) == HEF_OK, "build FPM");
    HEF_CHECK(fpm.func_count == prog.func_count, "FPM func_count matches");
    uint8_t *fpm_buf = NULL;
    size_t   fpm_len = 0U;
    HEF_CHECK(hef_fpm_serialize(&fpm, &fpm_buf, &fpm_len, &err) == HEF_OK, "serialize FPM");
    hef_fpm_t fpm2;
    HEF_CHECK(hef_fpm_deserialize(fpm_buf, fpm_len, &fpm2, &err) == HEF_OK, "deserialize FPM");
    HEF_CHECK(hef_fpm_verify(&fpm2, &prog, &err) == HEF_OK, "verify deserialized FPM");

    /* Flip 1 bit in FPM -> must fail checksum */
    fpm_buf[fpm_len - 1U] ^= 0x01U;
    hef_fpm_t fpm_bad;
    HEF_CHECK(hef_fpm_deserialize(fpm_buf, fpm_len, &fpm_bad, &err) != HEF_OK,
              "tampered FPM must be rejected");
    free(fpm_buf);
    hef_fpm_free(&fpm2);
    hef_fpm_free(&fpm);

    /* .hef container encode -> decode */
    uint8_t *hef_buf = NULL;
    size_t   hef_len = 0U;
    HEF_CHECK(hef_container_encode(&prog, NULL, 0U, "sandbox-default",
                                   &hef_buf, &hef_len, &err) == HEF_OK,
              "encode .hef container");
    hef_container_t cont;
    HEF_CHECK(hef_container_decode(hef_buf, hef_len, &cont, &err) == HEF_OK,
              "decode .hef container");
    HEF_CHECK(cont.prog.func_count == prog.func_count, "decoded func_count matches");
    HEF_CHECK(cont.manifest_json != NULL && cont.manifest_len > 10U, "manifest present");
    hef_container_free(&cont);

    /* Tamper test A: flip 1 bit in 64-byte header -> CRC32C rejection */
    hef_buf[8] ^= 0x80U;
    HEF_CHECK(hef_container_decode(hef_buf, hef_len, &cont, &err) != HEF_OK,
              "header bit-flip must fail CRC32C check");
    hef_buf[8] ^= 0x80U;

    /* Tamper test B: flip 1 bit in payload -> BLAKE3 rejection */
    hef_buf[hef_len - 5U] ^= 0x04U;
    HEF_CHECK(hef_container_decode(hef_buf, hef_len, &cont, &err) != HEF_OK,
              "payload bit-flip must fail BLAKE3 check");
    hef_buf[hef_len - 5U] ^= 0x04U;

    /* Partial/trailing HLA wire deserialization must reject cleanly without leaking */
    uint8_t *code_buf = NULL;
    size_t   code_len = 0U;
    HEF_CHECK(hef_hla_serialize_code(&prog, &code_buf, &code_len, &err) == HEF_OK,
              "serialize HLA code section");
    uint8_t *code_trail = (uint8_t *)malloc(code_len + 4U);
    HEF_CHECK(code_trail != NULL, "alloc trailing HLA buffer");
    memcpy(code_trail, code_buf, code_len);
    memset(code_trail + code_len, 0xAA, 4U);
    hef_hla_prog_t bad_prog;
    HEF_CHECK(hef_hla_deserialize_code(code_trail, code_len + 4U, &bad_prog, &err) != HEF_OK,
              "HLA code with trailing bytes must be rejected without leaking");
    free(code_trail);
    free(code_buf);

    /* .self wrapper roundtrip on disk */
    char tmpdir[FCI_MAX_PATH];
    char hef_path[FCI_MAX_PATH];
    char self_path[FCI_MAX_PATH];
    make_temp_dir(tmpdir, "self");
    (void)fci_path_join(hef_path, sizeof(hef_path), tmpdir, "sample.hef");
    (void)fci_path_join(self_path, sizeof(self_path), tmpdir, "sample.self");

    fci_err_t ferr;
    HEF_CHECK(fci_write_file_atomic(hef_path, hef_buf, hef_len, 0644U, &ferr) == FCI_OK,
              "write sample.hef");

    fci_digest_t inner_dig1, inner_dig2;
    HEF_CHECK(hef_self_wrap(hef_path, self_path, "strict-policy", &inner_dig1, &err) == HEF_OK,
              "wrap .self archive");

    uint8_t *unwrapped = NULL;
    size_t   unwrapped_len = 0U;
    char     policy[64];
    HEF_CHECK(hef_self_unwrap_to_mem(self_path, &unwrapped, &unwrapped_len,
                                     policy, sizeof(policy), &inner_dig2, &err) == HEF_OK,
              "unwrap .self archive");
    HEF_CHECK(unwrapped_len == hef_len && memcmp(unwrapped, hef_buf, hef_len) == 0,
              ".self roundtrip must be byte-identical");
    HEF_CHECK(fci_digest_eq(&inner_dig1, &inner_dig2), "inner BLAKE3 digests must match");
    HEF_CHECK(strcmp(policy, "strict-policy") == 0, "policy must roundtrip");

    free(unwrapped);
    free(hef_buf);
    hef_hla_prog_free(&prog);
    (void)fci_remove_tree(tmpdir, NULL);
}

/* --------------------------------------------------------------------------
 * 4. W^X ELF64 Structural Verification (BOTH x86-64 AND ARM64 Backends!)
 * -------------------------------------------------------------------------- */
static uint16_t rd_u16le(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8U));
}

static uint32_t rd_u32le(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8U) |
           ((uint32_t)p[2] << 16U) | ((uint32_t)p[3] << 24U);
}

static uint64_t rd_u64le(const uint8_t *p) {
    return (uint64_t)rd_u32le(p) | ((uint64_t)rd_u32le(p + 4) << 32U);
}

static void test_wx_elf64_both_architectures(void) {
    static const char k_src[] =
        "#include \"hef/sdk.h\"\n"
        "int main(void) {\n"
        "  hef_mem_store_f32_bits(0, 0x3F800000U);\n"
        "  hef_vec4_add_mem(1, 0, 0);\n"
        "  hef_print_i64(42);\n"
        "  return 0;\n"
        "}\n";

    hef_compile_opts_t copts;
    memset(&copts, 0, sizeof(copts));
    copts.enable_opt = true;

    hef_hla_prog_t prog;
    hef_fpm_t      fpm;
    hef_err_t      err;
    HEF_CHECK(hef_compile_c_source(k_src, sizeof(k_src) - 1U, &copts, &prog, NULL, &err) == HEF_OK,
              "compile C source");
    HEF_CHECK(hef_fpm_build(&prog, &fpm, &err) == HEF_OK, "build FPM");

    static const hef_isa_t         k_isas[2]  = { HEF_ISA_X86_64, HEF_ISA_AARCH64 };
    static const uint16_t          k_emach[2] = { 62U /* EM_X86_64 */, 183U /* EM_AARCH64 */ };
    static const hef_opt_profile_t k_profs[2] = { HEF_PROFILE_SIMD, HEF_PROFILE_SCALAR };

    for (size_t ii = 0; ii < 2U; ++ii) {
        for (size_t pi = 0; pi < 2U; ++pi) {
            hef_native_artifact_t art;
            HEF_CHECK(hef_backend_compile(k_isas[ii], &prog, &fpm, k_profs[pi], &art, &err) == HEF_OK,
                      "backend compile");
            HEF_CHECK(art.elf_bytes != NULL && art.elf_len >= HEF_ELF_HDR_TOTAL_SIZE,
                      "valid ELF size");
            /* ELF64 magic & e_machine */
            HEF_CHECK(art.elf_bytes[0] == 0x7FU && art.elf_bytes[1] == 'E' &&
                      art.elf_bytes[2] == 'L'   && art.elf_bytes[3] == 'F' &&
                      art.elf_bytes[4] == 2U,
                      "ELF64 magic");
            HEF_CHECK(rd_u16le(art.elf_bytes + 18) == k_emach[ii], "ELF e_machine");

            /* Walk all program headers and verify strict W^X + NX stack */
            uint64_t e_phoff = rd_u64le(art.elf_bytes + 32);
            uint16_t e_phent = rd_u16le(art.elf_bytes + 54);
            uint16_t e_phnum = rd_u16le(art.elf_bytes + 56);
            HEF_CHECK(e_phnum == 3U && e_phent == 56U, "3 ELF64 program headers");

            bool saw_rx = false, saw_rw = false, saw_nx_stack = false;
            for (uint16_t k = 0; k < e_phnum; ++k) {
                const uint8_t *ph = art.elf_bytes + e_phoff + (size_t)k * e_phent;
                uint32_t p_type   = rd_u32le(ph + 0);
                uint32_t p_flags  = rd_u32le(ph + 4);
                /* Strict W^X invariant: NEVER PF_W(2) | PF_X(1) simultaneously */
                HEF_CHECK((p_flags & 3U) != 3U, "W^X violation: segment is both W and X");
                if (p_type == 1U /* PT_LOAD */) {
                    if ((p_flags & 5U) == 5U) saw_rx = true;
                    if ((p_flags & 6U) == 6U) saw_rw = true;
                } else if (p_type == 0x6474E551U /* PT_GNU_STACK */) {
                    HEF_CHECK((p_flags & 1U) == 0U, "PT_GNU_STACK must be non-executable");
                    saw_nx_stack = true;
                }
            }
            HEF_CHECK(saw_rx && saw_rw && saw_nx_stack, "must have RX, RW, and NX PT_GNU_STACK");
            hef_native_artifact_free(&art);
        }
    }

    hef_fpm_free(&fpm);
    hef_hla_prog_free(&prog);
}

/* --------------------------------------------------------------------------
 * 5. End-to-End Host Runtime Execution, Cold/Warm Cache, Tamper & Parity
 * -------------------------------------------------------------------------- */
static void test_runtime_e2e_cache_parity_and_traps(void) {
    hef_isa_t host_isa = hef_host_isa();
    if (host_isa != HEF_ISA_X86_64 && host_isa != HEF_ISA_AARCH64) {
        (void)printf("(skipped: unsupported host ISA) ");
        return;
    }

    char tmpdir[FCI_MAX_PATH];
    char cachedir[FCI_MAX_PATH];
    char hef_path[FCI_MAX_PATH];
    char self_path[FCI_MAX_PATH];
    make_temp_dir(tmpdir, "e2e");
    (void)fci_path_join(cachedir, sizeof(cachedir), tmpdir, "cache");
    (void)fci_path_join(hef_path, sizeof(hef_path), tmpdir, "fib.hef");
    (void)fci_path_join(self_path, sizeof(self_path), tmpdir, "fib.self");

    /* 5A. Compile & run a portable C program -> Cold translate -> Warm cache hit */
    static const char k_fib_src[] =
        "#include \"hef/sdk.h\"\n"
        "static int64_t fib(int64_t n) {\n"
        "  if (n <= 1) return n;\n"
        "  return fib(n - 1) + fib(n - 2);\n"
        "}\n"
        "int main(void) {\n"
        "  hef_print_str(\"FIB:\");\n"
        "  hef_print_i64(fib(15));\n"
        "  int64_t m = (-9223372036854775807LL - 1);\n"
        "  hef_print_i64(m / (-1));\n"
        "  hef_print_i64(m % (-1));\n"
        "  return 0;\n"
        "}\n";

    hef_compile_opts_t copts;
    memset(&copts, 0, sizeof(copts));
    copts.enable_opt = true;

    hef_hla_prog_t prog;
    hef_err_t      err;
    HEF_CHECK(hef_compile_c_source(k_fib_src, sizeof(k_fib_src) - 1U, &copts, &prog, NULL, &err) == HEF_OK,
              "compile fib C source");
    HEF_CHECK(hef_container_write_file(hef_path, &prog, NULL, "sandbox-default", NULL, &err) == HEF_OK,
              "write fib.hef");
    hef_hla_prog_free(&prog);

    hef_run_opts_t ropts;
    memset(&ropts, 0, sizeof(ropts));
    ropts.cache_dir      = cachedir;
    ropts.profile        = HEF_PROFILE_SIMD;
    ropts.capture_output = true;

    /* Cold run */
    hef_run_result_t cold;
    HEF_CHECK(hef_runtime_run_file(hef_path, &ropts, &cold, &err) == HEF_OK, "cold run fib.hef");
    HEF_CHECK(!cold.cache_hit, "first run must be a cold cache miss");
    HEF_CHECK(cold.translated_insts > 0U, "cold run must translate HLA instructions");
    HEF_CHECK(cold.exit_code == 0, "fib.hef exit_code == 0");
    static const char k_expected_out[] = "FIB:610\n-9223372036854775808\n0\n";
    HEF_CHECK(cold.stdout_buf != NULL && cold.stdout_len == sizeof(k_expected_out) - 1U &&
              memcmp(cold.stdout_buf, k_expected_out, cold.stdout_len) == 0,
              "fib.hef stdout mismatch (including INT64_MIN/-1 parity)");

    /* Warm run: MUST hit cache with ZERO translated instructions & 0 translate_ns */
    hef_run_result_t warm;
    HEF_CHECK(hef_runtime_run_file(hef_path, &ropts, &warm, &err) == HEF_OK, "warm run fib.hef");
    HEF_CHECK(warm.cache_hit, "second run must be a warm cache hit");
    HEF_CHECK(warm.translated_insts == 0U, "warm hit must translate 0 instructions");
    HEF_CHECK(warm.translate_ns == 0ULL, "warm hit must have 0 translate_ns");
    HEF_CHECK(warm.exit_code == 0, "warm hit exit_code == 0");
    HEF_CHECK(warm.stdout_buf != NULL && warm.stdout_len == cold.stdout_len &&
              memcmp(warm.stdout_buf, cold.stdout_buf, cold.stdout_len) == 0,
              "warm hit stdout must be byte-identical to cold run");
    HEF_CHECK(fci_digest_eq(&cold.cache_key, &warm.cache_key), "cache key must match");

    /* 5B. Cache tamper detection: corrupt cached binary (ELF64) or VM metadata */
    char key_hex[FCI_BLAKE3_HEX_LEN + 1];
    fci_digest_to_hex(&cold.cache_key, key_hex);
    char bin_rel[128];
    char bin_path[FCI_MAX_PATH];
    if (cold.used_vm) {
        (void)snprintf(bin_rel, sizeof(bin_rel), "hef-meta/%s.json", key_hex);
    } else {
        (void)snprintf(bin_rel, sizeof(bin_rel), "bin/%s.elf", key_hex);
    }
    (void)fci_path_join(bin_path, sizeof(bin_path), cachedir, bin_rel);

    uint8_t *elf_raw = NULL;
    size_t   elf_len = 0U;
    fci_err_t ferr;
    HEF_CHECK(fci_read_file(bin_path, HEF_MAX_CONTAINER_BYTES, &elf_raw, &elf_len, &ferr) == FCI_OK,
              "read cached artifact");
    elf_raw[elf_len - 1U] ^= 0xFFU;
    HEF_CHECK(fci_write_file_atomic(bin_path, elf_raw, elf_len, cold.used_vm ? 0644U : 0700U,
                                    &ferr) == FCI_OK,
              "write tampered cached artifact");
    free(elf_raw);

    /* Strict mode MUST refuse tampered cache entry */
    hef_run_opts_t strict_opts = ropts;
    strict_opts.strict_cache   = true;
    hef_run_result_t tamper_res;
    HEF_CHECK(hef_runtime_run_file(hef_path, &strict_opts, &tamper_res, &err) == HEF_ERR_CACHE_TAMPER,
              "strict_cache must fail with HEF_ERR_CACHE_TAMPER on modified cached ELF");
    hef_run_result_free(&tamper_res);

    /* Default mode MUST auto-heal and produce exact output */
    hef_run_result_t healed_res;
    HEF_CHECK(hef_runtime_run_file(hef_path, &ropts, &healed_res, &err) == HEF_OK,
              "non-strict run must auto-heal tampered cache entry");
    HEF_CHECK(healed_res.cache_healed && healed_res.exit_code == 0, "cache_healed flag set");
    HEF_CHECK(healed_res.stdout_buf != NULL && healed_res.stdout_len == cold.stdout_len &&
              memcmp(healed_res.stdout_buf, cold.stdout_buf, cold.stdout_len) == 0,
              "healed output must match original");
    hef_run_result_free(&healed_res);

    /* 5C. Transparent .self execution */
    HEF_CHECK(hef_self_wrap(hef_path, self_path, "test-policy", NULL, &err) == HEF_OK,
              "wrap fib.self");
    hef_run_result_t self_res;
    HEF_CHECK(hef_runtime_run_file(self_path, &ropts, &self_res, &err) == HEF_OK,
              "run fib.self transparently");
    HEF_CHECK(self_res.cache_hit && self_res.exit_code == 0,
              ".self run shares cache key with inner .hef");
    HEF_CHECK(self_res.stdout_buf != NULL && self_res.stdout_len == cold.stdout_len &&
              memcmp(self_res.stdout_buf, cold.stdout_buf, cold.stdout_len) == 0,
              ".self stdout matches .hef");
    hef_run_result_free(&self_res);
    hef_run_result_free(&cold);
    hef_run_result_free(&warm);

    /* 5D. SIMD vs Scalar Bit-Exact Parity on 4-wide IEEE-754 vector math */
    static const char k_vec_src[] =
        "#include \"hef/sdk.h\"\n"
        "int main(void) {\n"
        "  hef_mem_store_f32_bits(0, 0x3F800000U);\n"
        "  hef_mem_store_f32_bits(1, 0x3FC00000U);\n"
        "  hef_mem_store_f32_bits(2, 0x40000000U);\n"
        "  hef_mem_store_f32_bits(3, 0x40200000U);\n"
        "  hef_mem_store_f32_bits(4, 0x40000000U);\n"
        "  hef_mem_store_f32_bits(5, 0x3F000000U);\n"
        "  hef_mem_store_f32_bits(6, 0x3E800000U);\n"
        "  hef_mem_store_f32_bits(7, 0x40800000U);\n"
        "  hef_vec4_add_mem(2, 0, 1);\n"
        "  hef_vec4_fma_mem(2, 0, 1);\n"
        "  uint32_t d = hef_vec4_dot_mem(2, 1);\n"
        "  hef_print_u64((uint64_t)d);\n"
        "  return 0;\n"
        "}\n";

    char vec_hef[FCI_MAX_PATH];
    (void)fci_path_join(vec_hef, sizeof(vec_hef), tmpdir, "vec.hef");
    HEF_CHECK(hef_compile_c_source(k_vec_src, sizeof(k_vec_src) - 1U, &copts, &prog, NULL, &err) == HEF_OK,
              "compile vector test");
    HEF_CHECK(hef_container_write_file(vec_hef, &prog, NULL, "sandbox-default", NULL, &err) == HEF_OK,
              "write vec.hef");
    hef_hla_prog_free(&prog);

    hef_run_opts_t simd_o = ropts;
    simd_o.profile        = HEF_PROFILE_SIMD;
    hef_run_opts_t scal_o = ropts;
    scal_o.profile        = HEF_PROFILE_SCALAR;

    hef_run_result_t r_simd, r_scal;
    HEF_CHECK(hef_runtime_run_file(vec_hef, &simd_o, &r_simd, &err) == HEF_OK, "run vec SIMD");
    HEF_CHECK(hef_runtime_run_file(vec_hef, &scal_o, &r_scal, &err) == HEF_OK, "run vec Scalar");
    HEF_CHECK(r_simd.exit_code == 0 && r_scal.exit_code == 0, "vec runs exit 0");
    HEF_CHECK(!fci_digest_eq(&r_simd.cache_key, &r_scal.cache_key),
              "SIMD and Scalar profiles must have distinct cache keys");
    HEF_CHECK(r_simd.stdout_buf != NULL && r_scal.stdout_buf != NULL &&
              r_simd.stdout_len == r_scal.stdout_len &&
              memcmp(r_simd.stdout_buf, r_scal.stdout_buf, r_simd.stdout_len) == 0,
              "SIMD and Scalar vector execution must be bit-identical");
    hef_run_result_free(&r_simd);
    hef_run_result_free(&r_scal);

    /* 5E. Deterministic Division-by-Zero Trap Parity (exit code 136 on BOTH x86-64 and ARM64) */
    static const char k_div0_src[] =
        "#include \"hef/sdk.h\"\n"
        "int main(void) {\n"
        "  int64_t a = 100;\n"
        "  int64_t z = 0;\n"
        "  int64_t q = a / z;\n"
        "  hef_print_i64(q);\n"
        "  return 0;\n"
        "}\n";

    char div0_hef[FCI_MAX_PATH];
    (void)fci_path_join(div0_hef, sizeof(div0_hef), tmpdir, "div0.hef");
    HEF_CHECK(hef_compile_c_source(k_div0_src, sizeof(k_div0_src) - 1U, &copts, &prog, NULL, &err) == HEF_OK,
              "compile div0 test");
    HEF_CHECK(hef_container_write_file(div0_hef, &prog, NULL, "sandbox-default", NULL, &err) == HEF_OK,
              "write div0.hef");
    hef_hla_prog_free(&prog);

    hef_run_result_t r_div0;
    HEF_CHECK(hef_runtime_run_file(div0_hef, &ropts, &r_div0, &err) == HEF_OK,
              "execute div0.hef");
    HEF_CHECK(r_div0.exit_code == 136, "division by zero must deterministically exit 136");
    hef_run_result_free(&r_div0);

    /* 5F. Superset HLA program end-to-end execution */
    static const char k_hla_e2e[] =
        ".mode superset\n"
        ".entry main\n"
        ".rodata banner \"SUP:\"\n"
        ".func main 0 0\n"
        "  lea_ro r0, banner\n"
        "  movi r1, 4\n"
        "  hostcall write\n"
        "  movi r1, 7\n"
        "  movi r2, 9\n"
        "  movi r3, 100\n"
        "  super_madd r3, r1, r2\n"
        "  mov r0, r3\n"
        "  hostcall print_i64\n"
        "  vec_splat_f32 v0, 1.5\n"
        "  vec_splat_f32 v1, 2.0\n"
        "  vec_splat_f32 v2, 0.5\n"
        "  super_vec_fma v0, v1, v2\n"
        "  super_vec_dot r0, v0, v1\n"
        "  hostcall print_u64\n"
        "  movi r0, 0\n"
        "  ret r0\n";

    char hla_hef[FCI_MAX_PATH];
    (void)fci_path_join(hla_hef, sizeof(hla_hef), tmpdir, "hla.hef");
    HEF_CHECK(hef_hla_assemble(k_hla_e2e, sizeof(k_hla_e2e) - 1U, "hla_e2e", &prog, &err) == HEF_OK,
              "assemble superset e2e");
    HEF_CHECK(hef_hla_lower_to_canonical(&prog, &err) == HEF_OK, "canonicalize superset e2e");
    HEF_CHECK(hef_hla_optimize(&prog, NULL, &err) == HEF_OK, "optimize superset e2e");
    HEF_CHECK(hef_hla_verify(&prog, true, &err) == HEF_OK, "verify superset e2e");
    HEF_CHECK(hef_container_write_file(hla_hef, &prog, NULL, "sandbox-default", NULL, &err) == HEF_OK,
              "write hla.hef");
    hef_hla_prog_free(&prog);

    hef_run_result_t r_hla;
    HEF_CHECK(hef_runtime_run_file(hla_hef, &ropts, &r_hla, &err) == HEF_OK, "run hla.hef");
    HEF_CHECK(r_hla.exit_code == 0, "hla.hef exit 0");
    static const char k_hla_exp[] = "SUP:163\n1101004800\n";
    if (r_hla.stdout_buf == NULL || r_hla.stdout_len != sizeof(k_hla_exp) - 1U ||
        memcmp(r_hla.stdout_buf, k_hla_exp, r_hla.stdout_len) != 0) {
        (void)fprintf(stderr, "superset HLA E2E stdout got (%zu bytes): '%s'\n",
                      r_hla.stdout_len, r_hla.stdout_buf ? r_hla.stdout_buf : "(null)");
        hef_run_result_free(&r_hla);
        HEF_CHECK(false, "superset HLA E2E stdout mismatch");
    }
    hef_run_result_free(&r_hla);

    /* 5G. Cache stats, GC, and clear */
    hef_cache_t cache;
    fci_cas_stats_t cst;
    HEF_CHECK(hef_cache_open(&cache, cachedir, &err) == HEF_OK, "open cache");
    HEF_CHECK(hef_cache_stats(&cache, &cst, &err) == HEF_OK, "cache stats");
    HEF_CHECK(cst.entry_count >= 3U, "cache contains multiple entries");
    HEF_CHECK(hef_cache_gc(&cache, 1024U, &cst, &err) == HEF_OK, "cache gc");
    HEF_CHECK(hef_cache_clear(&cache, &err) == HEF_OK, "cache clear");

    (void)fci_remove_tree(tmpdir, NULL);
}

/* --------------------------------------------------------------------------
 * 6. Canonical HLA VM Parity & Portable Desktop GUI ABI v1.1 Headless Tests
 * -------------------------------------------------------------------------- */
static void test_vm_parity_and_gui_headless(void) {
    char tmpdir[FCI_MAX_PATH];
    char cachedir[FCI_MAX_PATH];
    char gui_hef[FCI_MAX_PATH];
    char parity_hef[FCI_MAX_PATH];
    char div0_hef[FCI_MAX_PATH];
    make_temp_dir(tmpdir, "vm_gui");
    (void)fci_path_join(cachedir, sizeof(cachedir), tmpdir, "cache");
    (void)fci_path_join(gui_hef, sizeof(gui_hef), tmpdir, "gui_app.hef");
    (void)fci_path_join(parity_hef, sizeof(parity_hef), tmpdir, "parity.hef");
    (void)fci_path_join(div0_hef, sizeof(div0_hef), tmpdir, "vm_div0.hef");

    hef_err_t err;
    memset(&err, 0, sizeof(err));
    hef_compile_opts_t copts;
    memset(&copts, 0, sizeof(copts));
    copts.enable_opt = true;
    copts.app_id     = "io.seregonwar.hef.test.gui";

    /* 6A. VM vs Default Backend Bit-Exact Parity (scalar + 4-wide IEEE-754 SIMD) */
    static const char k_parity_src[] =
        "#include \"hef/sdk.h\"\n"
        "static int64_t fib(int64_t n) {\n"
        "  int64_t a = 0; int64_t b = 1; int64_t i = 0;\n"
        "  for (i = 0; i < n; i++) { int64_t c = a + b; a = b; b = c; }\n"
        "  return a;\n"
        "}\n"
        "int main(void) {\n"
        "  hef_mem_store_f32_bits(0, 0x3F800000U);\n"
        "  hef_mem_store_f32_bits(1, 0x3FC00000U);\n"
        "  hef_mem_store_f32_bits(2, 0x40000000U);\n"
        "  hef_mem_store_f32_bits(3, 0x40200000U);\n"
        "  hef_mem_store_f32_bits(4, 0x40000000U);\n"
        "  hef_mem_store_f32_bits(5, 0x3F000000U);\n"
        "  hef_mem_store_f32_bits(6, 0x3E800000U);\n"
        "  hef_mem_store_f32_bits(7, 0x40800000U);\n"
        "  hef_vec4_add_mem(2, 0, 1);\n"
        "  hef_vec4_fma_mem(2, 0, 1);\n"
        "  uint32_t d = hef_vec4_dot_mem(2, 1);\n"
        "  hef_print_i64(fib(30));\n"
        "  hef_print_u64((uint64_t)d);\n"
        "  return 0;\n"
        "}\n";

    hef_hla_prog_t prog;
    HEF_CHECK(hef_compile_c_source(k_parity_src, sizeof(k_parity_src) - 1U, &copts, &prog, NULL,
                                   &err) == HEF_OK,
              "compile VM parity test");
    HEF_CHECK(hef_container_write_file(parity_hef, &prog, NULL, "sandbox-default", NULL, &err) ==
                  HEF_OK,
              "write parity.hef");
    hef_hla_prog_free(&prog);

    hef_run_opts_t ro_def;
    memset(&ro_def, 0, sizeof(ro_def));
    ro_def.cache_dir      = cachedir;
    ro_def.capture_output = true;

    hef_run_opts_t ro_vm = ro_def;
    ro_vm.force_vm       = true;

    hef_run_result_t r_def, r_vm;
    HEF_CHECK(hef_runtime_run_file(parity_hef, &ro_def, &r_def, &err) == HEF_OK,
              "run parity.hef default");
    HEF_CHECK(hef_runtime_run_file(parity_hef, &ro_vm, &r_vm, &err) == HEF_OK,
              "run parity.hef via VM");
    HEF_CHECK(r_vm.used_vm && r_vm.exit_code == 0 && r_def.exit_code == 0,
              "VM parity exit 0");
    HEF_CHECK(r_def.stdout_buf != NULL && r_vm.stdout_buf != NULL &&
              r_def.stdout_len == r_vm.stdout_len &&
              memcmp(r_def.stdout_buf, r_vm.stdout_buf, r_def.stdout_len) == 0,
              "Canonical HLA VM stdout must match native ELF64 bit-for-bit");
    hef_run_result_free(&r_def);
    hef_run_result_free(&r_vm);

    /* 6B. VM Division-by-Zero deterministic trap == 136 */
    static const char k_vm_div0[] =
        "#include \"hef/sdk.h\"\n"
        "int main(void) {\n"
        "  int64_t x = 42;\n"
        "  int64_t y = 0;\n"
        "  return (int)(x / y);\n"
        "}\n";
    HEF_CHECK(hef_compile_c_source(k_vm_div0, sizeof(k_vm_div0) - 1U, &copts, &prog, NULL, &err) ==
                  HEF_OK,
              "compile VM div0");
    HEF_CHECK(hef_container_write_file(div0_hef, &prog, NULL, "sandbox-default", NULL, &err) ==
                  HEF_OK,
              "write vm_div0.hef");
    hef_hla_prog_free(&prog);

    hef_run_result_t r_div0;
    HEF_CHECK(hef_runtime_run_file(div0_hef, &ro_vm, &r_div0, &err) == HEF_OK, "run vm_div0.hef");
    HEF_CHECK(r_div0.used_vm && r_div0.exit_code == HEF_TRAP_DIV_ZERO,
              "VM div0 must trap with HEF_TRAP_DIV_ZERO (136)");
    hef_run_result_free(&r_div0);

    /* 6C. Portable GUI App (SDK ABI v1.1) -> HEF_CAP_UI + Headless Framebuffer Determinism */
    static const char k_gui_src[] =
        "#include \"hef/sdk.h\"\n"
        "int main(void) {\n"
        "  int64_t cores = hef_host_info(3);\n"
        "  if (hef_ui_open(\"HEF Headless GUI Test\", 480, 320) == 0) return 1;\n"
        "  int64_t frame = 0;\n"
        "  for (;;) {\n"
        "    int64_t ev = hef_ui_poll();\n"
        "    if ((ev & 1) == 0) break;\n"
        "    uint64_t mp = (uint64_t)hef_ui_mouse_packed();\n"
        "    int64_t mx = (int64_t)(mp & 0xFFFFULL);\n"
        "    hef_ui_clear(0x0D1117);\n"
        "    hef_ui_rect(20, 20, 440, 280, 0x1E293B, 520);\n"
        "    hef_ui_circle(120 + frame * 12, 160, 42, 0x38BDF8, 1);\n"
        "    hef_ui_line(40, 260, 440, 260, 0x34D399, 3);\n"
        "    hef_ui_text(40, 40, \"HEF GUI HEADLESS OK\", 0xF8FAFC, 2);\n"
        "    hef_ui_text_i64(40, 80, cores + mx, 0xFBBF24, 2, 10);\n"
        "    hef_ui_text_host(40, 110, 0, 0x38BDF8, 1);\n"
        "    hef_ui_present(60);\n"
        "    frame++;\n"
        "  }\n"
        "  hef_ui_close();\n"
        "  hef_print_str(\"GUI_OK\\n\");\n"
        "  return 0;\n"
        "}\n";

    HEF_CHECK(hef_compile_c_source(k_gui_src, sizeof(k_gui_src) - 1U, &copts, &prog, NULL, &err) ==
                  HEF_OK,
              "compile portable GUI app");
    HEF_CHECK(hef_container_write_file(gui_hef, &prog, NULL, "sandbox-default", NULL, &err) ==
                  HEF_OK,
              "write gui_app.hef");
    hef_hla_prog_free(&prog);

    /* Inspect container and verify HEF_CAP_UI mandatory capability bit is set */
    hef_container_t gcont;
    HEF_CHECK(hef_container_read_file(gui_hef, &gcont, NULL, &err) == HEF_OK, "read gui_app.hef");
    HEF_CHECK((gcont.fpm.mandatory_caps & HEF_CAP_UI) != 0ULL,
              "GUI container must automatically advertise HEF_CAP_UI in FPM");
    hef_container_free(&gcont);

    hef_run_opts_t ro_gui;
    memset(&ro_gui, 0, sizeof(ro_gui));
    ro_gui.cache_dir       = cachedir;
    ro_gui.capture_output  = true;
    ro_gui.headless_frames = 4U;

    hef_run_result_t g1, g2;
    HEF_CHECK(hef_runtime_run_file(gui_hef, &ro_gui, &g1, &err) == HEF_OK,
              "run gui_app.hef cold headless");
    HEF_CHECK(g1.exit_code == 0 && g1.used_vm && g1.ui_used, "gui_app ran on VM with UI");
    HEF_CHECK(!g1.cache_hit, "first GUI run is cold");
    HEF_CHECK(g1.ui_frames_rendered == 4U, "rendered exact 4 headless frames");
    HEF_CHECK(g1.ui_non_black_pixels > 20000ULL, "framebuffer contains non-black rendered GUI");
    HEF_CHECK(g1.stdout_buf != NULL && strcmp(g1.stdout_buf, "GUI_OK\n") == 0,
              "gui_app stdout matches");

    HEF_CHECK(hef_runtime_run_file(gui_hef, &ro_gui, &g2, &err) == HEF_OK,
              "run gui_app.hef warm headless");
    HEF_CHECK(g2.exit_code == 0 && g2.used_vm && g2.ui_used && g2.cache_hit,
              "second GUI run hits FastCi CAS warm cache");
    HEF_CHECK(g2.ui_frames_rendered == 4U, "warm run renders 4 frames");
    HEF_CHECK(fci_digest_eq(&g1.ui_frame_digest, &g2.ui_frame_digest),
              "headless framebuffer BLAKE3 digest is deterministic across runs");

    hef_run_result_free(&g1);
    hef_run_result_free(&g2);
    (void)fci_remove_tree(tmpdir, NULL);
}

int main(void) {
    (void)printf("HEF Test Suite %s (ISA: %s, Fil-C: %s, SaRCAsm: %s)\n",
                 HEF_VERSION_STRING,
                 hef_isa_name(hef_host_isa()),
                 HEF_IS_FILC ? "yes" : "no",
                 hef_asm_is_active() ? "yes" : "no");

    HEF_RUN_TEST(test_asm_vs_ref_differential);
    HEF_RUN_TEST(test_hla_superset_and_verifier);
    HEF_RUN_TEST(test_container_fpm_and_self_roundtrip);
    HEF_RUN_TEST(test_wx_elf64_both_architectures);
    HEF_RUN_TEST(test_runtime_e2e_cache_parity_and_traps);
    HEF_RUN_TEST(test_vm_parity_and_gui_headless);

    (void)printf("\nSummary: %u tests run, %u failed\n", g_tests_run, g_tests_failed);
    return (g_tests_failed == 0U) ? 0 : 1;
}
