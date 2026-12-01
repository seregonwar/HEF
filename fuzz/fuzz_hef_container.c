/* HEF - libFuzzer harness for untrusted .hef containers & Fast Path Maps.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"
#include "hef/format.h"
#include "hef/hla.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    hef_err_t err;

    /* 1. Direct container decoder fuzzing (header CRC32C, BLAKE3, sections, sJson, FPM, HLA) */
    hef_container_t cont;
    if (hef_container_decode(data, size, &cont, &err) == HEF_OK) {
        if (hef_hla_verify(&cont.prog, true, &err) == HEF_OK) {
            hef_native_artifact_t art;
            if (hef_backend_compile(HEF_ISA_X86_64, &cont.prog, &cont.fpm,
                                    HEF_PROFILE_SIMD, &art, &err) == HEF_OK) {
                hef_native_artifact_free(&art);
            }
            if (hef_backend_compile(HEF_ISA_AARCH64, &cont.prog, &cont.fpm,
                                    HEF_PROFILE_SCALAR, &art, &err) == HEF_OK) {
                hef_native_artifact_free(&art);
            }
        }
        hef_container_free(&cont);
    }

    /* 2. Direct Fast Path Map binary decoder fuzzing */
    hef_fpm_t fpm;
    if (hef_fpm_deserialize(data, size, &fpm, &err) == HEF_OK) {
        hef_fpm_free(&fpm);
    }

    /* 3. Direct HLA binary wire-format decoder fuzzing */
    hef_hla_prog_t prog;
    if (hef_hla_deserialize_code(data, size, &prog, &err) == HEF_OK) {
        (void)hef_hla_verify(&prog, true, &err);
        hef_hla_prog_free(&prog);
    }

    return 0;
}
