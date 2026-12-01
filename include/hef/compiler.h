/* HEF - Portable C subset compiler frontend producing Canonical HLA.
 * Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
 */
#ifndef HEF_COMPILER_H
#define HEF_COMPILER_H

#include "hef/hla.h"
#include "hef/types.h"

typedef struct {
    const char    *app_id;
    bool           enable_opt;
    hef_hla_mode_t preferred_mode;
} hef_compile_opts_t;

/* Compile portable C subset source into a verified Canonical HLA program. */
hef_status_t hef_compile_c_source(const char *src, size_t src_len,
                                  const hef_compile_opts_t *opts,
                                  hef_hla_prog_t *out_prog,
                                  uint32_t *folded_ops_out,
                                  hef_err_t *err);

/* Compile either a .c or .hla file on disk directly into a .hef container file. */
hef_status_t hef_compile_file_to_hef(const char *input_path,
                                     const char *output_hef_path,
                                     const hef_compile_opts_t *opts,
                                     const char *resource_path,
                                     const char *security_policy,
                                     fci_digest_t *out_digest,
                                     hef_err_t *err);

#endif /* HEF_COMPILER_H */
