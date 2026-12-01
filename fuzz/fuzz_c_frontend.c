/* HEF - libFuzzer harness for the portable C subset frontend compiler.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#include "hef/compiler.h"
#include "hef/format.h"
#include "hef/hla.h"

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 32768U) {
        return 0;
    }

    hef_compile_opts_t opts;
    memset(&opts, 0, sizeof(opts));
    opts.enable_opt = true;

    hef_hla_prog_t prog;
    hef_err_t      err;
    if (hef_compile_c_source((const char *)data, size, &opts, &prog, NULL, &err) == HEF_OK) {
        if (hef_hla_verify(&prog, true, &err) == HEF_OK) {
            uint8_t *hef_buf = NULL;
            size_t   hef_len = 0U;
            if (hef_container_encode(&prog, NULL, 0U, "sandbox-default",
                                     &hef_buf, &hef_len, &err) == HEF_OK) {
                free(hef_buf);
            }
        }
        hef_hla_prog_free(&prog);
    }
    return 0;
}
