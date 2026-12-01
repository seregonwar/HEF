/* HEF - libFuzzer harness for Classic & Superset HLA text assembler, canonicalizer & verifier.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/backend.h"
#include "hef/format.h"
#include "hef/hla.h"

#include <stddef.h>
#include <stdint.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 65536U) {
        return 0;
    }

    hef_hla_prog_t prog;
    hef_err_t      err;
    if (hef_hla_assemble((const char *)data, size, "fuzz.hla", &prog, &err) == HEF_OK) {
        if (hef_hla_lower_to_canonical(&prog, &err) == HEF_OK &&
            hef_hla_optimize(&prog, NULL, &err) == HEF_OK &&
            hef_hla_verify(&prog, true, &err) == HEF_OK) {
            hef_fpm_t fpm;
            if (hef_fpm_build(&prog, &fpm, &err) == HEF_OK) {
                hef_native_artifact_t art;
                if (hef_backend_compile(HEF_ISA_X86_64, &prog, &fpm,
                                        HEF_PROFILE_SIMD, &art, &err) == HEF_OK) {
                    hef_native_artifact_free(&art);
                }
                hef_fpm_free(&fpm);
            }
        }
        hef_hla_prog_free(&prog);
    }
    return 0;
}
