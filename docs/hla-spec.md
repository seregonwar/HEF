# HLA (High-Level Assembly) & Portable C SDK Specification

This document defines HEF's two-level intermediate instruction language (**HLA Classic** and **HLA Superset**), canonical lowering rules, formal verification invariants, and the dual-compilable C SDK (`include/hef/sdk.h`).

---

## 1. Execution Model & Virtual Registers

HLA defines an ISA-independent, deterministic abstract machine with fixed-width two's-complement integer arithmetic and IEEE-754 binary32 vector operations:

- **Scalar Virtual Registers**: `r0 .. r31` (`int64_t`, 64-bit signed/unsigned bit-pattern).
- **Vector Virtual Registers**: `v0 .. v15` (`128-bit`, 4 x IEEE-754 `float32` lanes `[0..3]`).
- **Scratch Memory**: Linear 64 KiB zero-initialized guest scratch heap (`HEF_SCRATCH_BYTES = 65536`), with bounds-checked byte-addressed loads/stores.
- **Read-Only Data (`RODATA`)**: Immutable byte pool addressed via `HLA_OP_LOAD_RODATA` (`offset`, `length`).
- **Internal Calling Convention**:
  - Arguments passed in `r0 .. r(argc-1)` (up to `8` parameters per function).
  - Return value delivered in `r0`.
  - Callee-preserved virtual register state across `HLA_OP_CALL` (spilled/restored cleanly on the native call stack).

---

## 2. Deterministic Semantics

To guarantee **bit-exact parity** across `x86_64` (SSE2 / Scalar), `aarch64` (NEON / Scalar), and native GCC/Clang reference builds:

| Operation | Defined Semantics |
| --- | --- |
| `ADD`, `SUB`, `MUL`, `MULI`, `NEG` | Exact 64-bit wrap-around two's complement (`mod 2^64`). |
| `SDIV`, `SMOD` | Signed 64-bit division truncated toward zero. **Division by zero traps with exit code `136` (`SIGFPE` parity)** on both `x86_64` and `aarch64`. **`INT64_MIN / -1` yields `INT64_MIN` and `INT64_MIN % -1` yields `0`** without hardware `#DE` fault. |
| `SHL`, `SHR_U`, `SHR_S` | Shift count masked to `6` bits (`count & 63`). |
| `CMP_EQ/NE/LT/LE/GT/GE` | Signed 64-bit comparison writing `1` (true) or `0` (false) to `dst`. |
| `VEC_ADD_F32`, `VEC_SUB_F32`, `VEC_MUL_F32` | Lane-wise IEEE-754 single-precision arithmetic (`round-to-nearest-even`). |
| `SUPER_VEC_FMA` | Lowered canonically to `VEC_MUL_F32` followed by `VEC_ADD_F32` (no fused rounding divergence between FMA3/NEON/SSE2/Scalar). |
| `SUPER_VEC_DOT` | Lowered canonically to pairwise IEEE-754 reduction `(p[0] + p[1]) + (p[2] + p[3])`. |

---

## 3. Canonical HLA Instruction Set (Classic Mode)

| Category | Opcodes |
| --- | --- |
| **Control & Misc** | `NOP`, `JMP`, `JZ`, `JNZ`, `CALL`, `RET`, `HOSTCALL` |
| **Data & Memory** | `MOV`, `MOVI`, `LOAD_RODATA`, `LOAD64`, `STORE64`, `LOAD32`, `STORE32`, `LOAD8`, `STORE8` |
| **Scalar ALU** | `ADD`, `ADDI`, `SUB`, `MUL`, `MULI`, `SDIV`, `SMOD`, `NEG`, `AND`, `OR`, `XOR`, `SHL`, `SHR_U`, `SHR_S` |
| **Comparisons** | `CMP_EQ`, `CMP_NE`, `CMP_LT`, `CMP_LE`, `CMP_GT`, `CMP_GE` |
| **4-Wide Float32 SIMD** | `VEC_SPLAT_F32`, `VEC_LOAD_F32`, `VEC_STORE_F32`, `VEC_ADD_F32`, `VEC_SUB_F32`, `VEC_MUL_F32`, `VEC_EXTRACT_BITS`, `VEC_INSERT_BITS` |

---

## 4. HLA Superset Mode & Canonical Lowering

Superset opcodes express higher-level intent and are deterministically lowered into Canonical HLA by `src/hla/hla_canon.c` before container emission, while recording optional hardware capability hints (`HEF_HW_FEAT_SSE2` / `HEF_HW_FEAT_NEON`) in the Fast Path Map:

| Superset Opcode | Canonical Lowering Strategy |
| --- | --- |
| `SUPER_MADD dst, a, b, c` | `MUL tmp, a, b` -> `ADD dst, tmp, c` |
| `SUPER_MIN dst, a, b` | `CMP_LT` + branchless/conditional select `a < b ? a : b` |
| `SUPER_MAX dst, a, b` | `CMP_GT` + conditional select `a > b ? a : b` |
| `SUPER_VEC_FMA vd, va, vb, vc` | `VEC_MUL_F32 vt, va, vb` -> `VEC_ADD_F32 vd, vt, vc` |
| `SUPER_VEC_DOT rd, va, vb` | `VEC_MUL_F32` + lane extract + exact `(p0 + p1) + (p2 + p3)` IEEE-754 float32 reduction -> 32-bit IEEE bits in `rd` |
| `SUPER_MEM_ZERO base, count` | Bounded loop writing 64-bit zeros across `scratch[base .. base + count]` |

---

## 5. Formal Verifier Invariants (`src/hla/hla_verify.c`)

Every program is verified both before packaging into `.hef` and on decode inside the Host Runtime:

1. Entry function (`main`) exists and has valid index bounds.
2. No unlowered Superset opcodes remain in canonical containers (`HEF_VERIFY_REQUIRE_CANONICAL`).
3. Every register operand is within `[0..31]` (scalar) or `[0..15]` (vector).
4. Every branch target (`JMP`, `JZ`, `JNZ`) points to a valid instruction index within the same function.
5. Every `CALL` targets a defined function with matching argument count (`aux == callee.param_count`).
6. Every `HOSTCALL` references a valid `hef_sdk_call_t` ID; every `LOAD_RODATA` slice lies within `[0 .. rodata_len]`.
7. Function, instruction, and recursion/stack resource limits are within container safety ceilings.

---

## 6. Dual-Compilable Portable C SDK (`include/hef/sdk.h`)

Programs written against `include/hef/sdk.h` compile cleanly with **both** `hef compile` (via HEF's built-in C frontend `src/compiler/c_frontend.c`) and native compilers (`gcc -O2 -Iinclude`, `clang -O2 -Iinclude`) to verify byte-exact cross-architecture parity:

- **I/O & Lifecycle**: `hef_print_str`, `hef_print_i64`, `hef_print_u64`, `hef_clock_ns`, `hef_time_ms`, `hef_exit`
- **Portable Math / Superset Primitives**: `hef_min_i64`, `hef_max_i64`, `hef_madd_i64`, `hef_f32_from_int`, `hef_f32_to_bits`, `hef_bits_to_f32`
- **Scratch Memory**: `hef_mem_store64`, `hef_mem_load64`, `hef_mem_store32`, `hef_mem_load32`, `hef_mem_store_f32_bits`
- **4-Wide SIMD (Memory-Backed)**: `hef_vec4_add_mem`, `hef_vec4_mul_mem`, `hef_vec4_fma_mem`, `hef_vec4_dot_mem`
- **Portable Desktop GUI (SDK ABI v1.1)**: `hef_ui_open`, `hef_ui_poll`, `hef_ui_mouse_packed`, `hef_ui_clear`, `hef_ui_rect`, `hef_ui_circle`, `hef_ui_line`, `hef_ui_text`, `hef_ui_text_i64`, `hef_ui_text_host`, `hef_ui_present`, `hef_ui_close`, `hef_host_info`
- **Resources, Sandboxed KV & Signature Introspection (SDK ABI v1.2)**: `hef_res_count`, `hef_res_size`, `hef_res_read`, `hef_kv_get`, `hef_kv_set`, `hef_sig_info`

The built-in portable C frontend (`src/compiler/c_frontend.c`) supports `static` helper functions (up to 6 parameters), `if`/`else`, `for`, `while`, `do`/`while`, `switch`/`case`/`default`, `break`/`continue`, ternary `?:`, bitwise/shift/arithmetic operators, and integer casts, lowered through the Canonical HLA optimizer (algebraic identity simplification, constant-branch folding, and NOP compaction).
