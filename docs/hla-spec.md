# HLA (High-Level Assembly) & Portable C SDK Specification

This document defines HEF's two-level intermediate instruction language (**HLA Classic** and **HLA Superset**), canonical lowering and optimization rules, formal verification invariants, and the dual-compilable C SDK (`include/hef/sdk.h`).

---

## 1. Execution Model & Virtual Registers

HLA defines an ISA-independent, deterministic abstract machine with fixed-width 16-byte canonical instructions (`hef_hla_inst_t`: `opcode, flags, dst, src1, src2, aux, extra, imm`), two's-complement 64-bit integer arithmetic, and 4-lane IEEE-754 binary32 vector operations:

- **Scalar Virtual Registers**: `r0 .. r15` (`HEF_NUM_SCALAR_REGS = 16`, 64-bit signed/unsigned bit-pattern).
- **Vector Virtual Registers**: `v0 .. v7` (`HEF_NUM_VEC_REGS = 8`, 128-bit, 4 x IEEE-754 `float32` lanes `[0..3]`).
- **Per-Function Stack Frame**: 16-byte-aligned local frame up to `64 KiB` (`HEF_MAX_FRAME_BYTES = 65536`), accessed with `LOAD64`/`STORE64`/`LOAD32`/`STORE32`.
- **Scratch Memory**: Linear `64 KiB` zero-initialized guest scratch heap (`HEF_SCRATCH_MEM_BYTES = 65536`), accessed via `GLOAD64`/`GSTORE64`/`GLOAD32`/`GSTORE32` and `VEC_LOAD_F32`/`VEC_STORE_F32` (byte offsets wrap safely within the 64 KiB region).
- **Read-Only Data (`RODATA`)**: Immutable byte pool (up to `4 MiB`, `HEF_MAX_RODATA_BYTES`) addressed via `HLA_OP_LEA_RO` (`imm = offset`, `extra = length`).
- **Internal Calling Convention**:
  - Arguments passed in `r0 .. r(argc-1)` (up to `6` parameters per function, `HEF_MAX_CALL_ARGS = 6`).
  - Scalar return value delivered in `r0`.
  - Virtual register state preserved cleanly across `HLA_OP_CALL` on the native call stack / VM frame.

---

## 2. Deterministic Semantics

To guarantee **bit-exact parity** across `x86_64` (SSE2 / Scalar), `aarch64` (NEON / Scalar), the Canonical HLA VM, and native GCC/Clang reference builds:

| Operation | Defined Semantics |
| --- | --- |
| `ADD`, `ADDI`, `SUB`, `MUL`, `MULI`, `NEG` | Exact 64-bit wrap-around two's complement (`mod 2^64`). |
| `SDIV`, `SREM`, `UDIV`, `UREM` | Signed (`SDIV`/`SREM`) or unsigned (`UDIV`/`UREM`) 64-bit division/remainder truncated toward zero. **Division by zero traps with exit code `136` (`HEF_TRAP_DIV_ZERO`, `SIGFPE` parity)** across native backends and the VM. **`INT64_MIN / -1` yields `INT64_MIN` and `INT64_MIN % -1` yields `0`** without hardware `#DE` fault. |
| `SHL`, `SHR`, `SAR` | Left shift (`SHL`), logical right shift (`SHR`), and arithmetic right shift (`SAR`) with shift count masked to `6` bits (`count & 63`). |
| `CMP_EQ/NE/LT/LE/GT/GE`, `CMP_ULT/ULE` | Signed (`LT`/`LE`/`GT`/`GE`), unsigned (`ULT`/`ULE`), or equality comparisons writing `1` (true) or `0` (false) to `dst`. |
| `VEC_ADD_F32`, `VEC_SUB_F32`, `VEC_MUL_F32` | Lane-wise IEEE-754 single-precision arithmetic (`round-to-nearest-even`). |
| `SUPER_VEC_FMA` | Lowered canonically to `VEC_MUL_F32` followed by `VEC_ADD_F32` (no fused rounding divergence between FMA3/NEON/SSE2/Scalar). |
| `SUPER_VEC_DOT` | Lowered canonically to pairwise IEEE-754 reduction `(p[0] + p[1]) + (p[2] + p[3])`. |

---

## 3. Canonical HLA Instruction Set (Classic Mode)

Opcodes are partitioned by numeric range so Fast Path Map scanning (`hef_scan_opcodes` / SaRCAsm `hef_asm_scan_opcodes`) classifies instructions in a single pass:

| Category (Opcode Range) | Opcodes (`include/hef/hla.h`) |
| --- | --- |
| **Scalar ALU, Moves & Comparisons** (`0x00..0x3F`) | `NOP`, `MOV`, `MOVI`, `ADD`, `ADDI`, `SUB`, `MUL`, `MULI`, `SDIV`, `UDIV`, `SREM`, `UREM`, `NEG`, `AND`, `OR`, `XOR`, `NOT`, `SHL`, `SHR`, `SAR`, `CMP_EQ`, `CMP_NE`, `CMP_LT`, `CMP_LE`, `CMP_GT`, `CMP_GE`, `CMP_ULT`, `CMP_ULE` |
| **Memory, Rodata & Sync** (`0x40..0x5F`) | `LOAD64`, `STORE64`, `LOAD32`, `STORE32`, `GLOAD64`, `GSTORE64`, `GLOAD32`, `GSTORE32`, `LEA_RO`, `FENCE` |
| **Control Flow & Hostcalls** (`0x60..0x7F`) | `JMP`, `JZ`, `JNZ`, `CALL`, `RET`, `HOSTCALL` |
| **4-Wide Float32 SIMD** (`0x80..0x9F`) | `VEC_SPLAT_F32`, `VEC_LOAD_F32`, `VEC_STORE_F32`, `VEC_ADD_F32`, `VEC_SUB_F32`, `VEC_MUL_F32`, `VEC_EXTRACT_BITS`, `VEC_INSERT_BITS` |

---

## 4. HLA Superset Mode, Canonical Lowering & Optimization

Superset opcodes (`0xA0..0xA5`) express higher-level intent and are deterministically lowered into Canonical HLA by `src/hla/hla_canon.c` before container emission, while recording optional SIMD capability (`HEF_CAP_SIMD_F32`) in the Fast Path Map:

| Superset Opcode (Text Mnemonic) | Semantics & Canonical Lowering Strategy |
| --- | --- |
| `HLA_OP_SUPER_MADD` (`super_madd dst, src1, src2`) | Accumulating multiply-add `dst = dst + src1 * src2` -> `MUL tmp, src1, src2` + `ADD dst, dst, tmp` |
| `HLA_OP_SUPER_MIN_I64` (`super_min dst, src1, src2`) | Signed minimum -> `CMP_LT` + conditional select `src1 < src2 ? src1 : src2` |
| `HLA_OP_SUPER_MAX_I64` (`super_max dst, src1, src2`) | Signed maximum -> `CMP_GT` + conditional select `src1 > src2 ? src1 : src2` |
| `HLA_OP_SUPER_VEC_FMA` (`super_vec_fma vd, va, vb`) | Accumulating vector multiply-add `vd = vd + va * vb` -> `VEC_MUL_F32 vt, va, vb` + `VEC_ADD_F32 vd, vd, vt` |
| `HLA_OP_SUPER_VEC_DOT` (`super_vec_dot rd, va, vb`) | `VEC_MUL_F32` + lane extract/insert + exact `(p0 + p1) + (p2 + p3)` IEEE-754 float32 reduction -> 32-bit IEEE bits in `rd` |
| `HLA_OP_SUPER_MEM_ZERO` (`super_mem_zero rbase, imm`) | Bounded loop writing 64-bit zeros across `scratch[rbase .. rbase + imm)` (`imm` must be a multiple of `8` and `<= 65536`) |

After canonical lowering, `hef_hla_optimize` (enabled by default; disable with `hef compile --no-opt`) runs intra-basic-block constant propagation and folding (scalar + 4-wide `float32`), algebraic identity simplification (`x - x -> 0`, `x ^ x -> 0`, `x * 0 -> 0`, `x + 0 -> x`, `x * 1 -> x`, immediate lowering to `ADDI`/`MULI`), constant-branch folding (`JZ`/`JNZ` on known constants -> `JMP`/`NOP`), and `NOP` compaction with branch-target remapping.

---

## 5. Formal Verifier Invariants (`src/hla/hla_verify.c`)

Every program is verified both before packaging into `.hef` and on decode inside the Host Runtime (`hef_hla_verify(prog, require_canonical, err)`):

1. Function count is in `[1 .. 1024]` (`HEF_MAX_FUNCS`) and `entry_func < func_count`.
2. When `require_canonical == true`, no unlowered Superset opcodes (`>= 0xA0`) remain.
3. Every scalar register operand is within `[0..15]` (`HEF_NUM_SCALAR_REGS`) and every vector register operand is within `[0..7]` (`HEF_NUM_VEC_REGS`); vector lane indices (`aux`) are within `[0..3]`.
4. Every stack frame access (`LOAD64`/`STORE64`/`LOAD32`/`STORE32`) is naturally aligned and lies within `frame_size <= 64 KiB` (`HEF_MAX_FRAME_BYTES`, 16-byte aligned).
5. Every branch target (`JMP`, `JZ`, `JNZ`) points to a valid instruction index within `[0 .. inst_count)` of the same function.
6. Every `CALL` targets a defined function with matching argument count (`aux == callee.param_count <= 6`).
7. Every `HOSTCALL` references a valid `hef_sdk_call_t` ID (`1..7`, `16..28`, or `32..38`); every `LEA_RO` slice lies within `[0 .. rodata_len]`.
8. Hard safety ceilings are enforced: `HEF_MAX_INSTS_PER_FUNC = 65536`, `HEF_MAX_TOTAL_INSTS = 262144`, `HEF_MAX_RODATA_BYTES = 4 MiB`.

---

## 6. Dual-Compilable Portable C SDK (`include/hef/sdk.h`) & Hostcall ABI

Programs written against `include/hef/sdk.h` compile cleanly with **both** `hef compile` (via HEF's built-in C frontend `src/compiler/c_frontend.c`) and native compilers (`gcc -O2 -Iinclude`, `clang -O2 -Iinclude`) to verify byte-exact cross-architecture parity:

- **Core I/O & Time**: `hef_print_str`, `hef_print_i64`, `hef_print_u64`, `hef_clock_ns`, `hef_time_ms` (HLA hostcall IDs `1..7` also include raw `write`, `exit`, and `mem_size` for `.hla` sources)
- **Portable Math & Synchronization**: `hef_min_i64`, `hef_max_i64`, `hef_fence`
- **Scratch Memory (64 KiB)**: `hef_mem_load64`, `hef_mem_store64`, `hef_mem_load_f32_bits`, `hef_mem_store_f32_bits`
- **4-Wide IEEE-754 SIMD (Memory-Backed)**: `hef_vec4_add_mem`, `hef_vec4_mul_mem`, `hef_vec4_fma_mem`, `hef_vec4_dot_mem`
- **Portable Host Info & Desktop GUI (SDK ABI v1.1, hostcalls `16..28`)**: `hef_host_info`, `hef_ui_open`, `hef_ui_poll`, `hef_ui_mouse_packed`, `hef_ui_clear`, `hef_ui_rect`, `hef_ui_line`, `hef_ui_circle`, `hef_ui_text`, `hef_ui_text_i64`, `hef_ui_text_host`, `hef_ui_present`, `hef_ui_close`
- **Resources, Sandboxed KV & Signature Introspection (SDK ABI v1.2, hostcalls `32..38`)**: `hef_res_count`, `hef_res_size`, `hef_res_read`, `hef_kv_get`, `hef_kv_set`, `hef_sig_info`

Programs using only core CLI hostcalls (`1..7`) execute via standalone AOT native W^X executables (Linux ELF64, macOS ARM64 Mach-O 64-bit, Windows x64 PE32+); programs using host-info, GUI, HRES resource, KV, or signature-introspection hostcalls (`>= 16`) execute via the deterministic Canonical HLA VM (`src/runtime/hef_vm.c`).

The built-in portable C frontend (`src/compiler/c_frontend.c`) supports `static` helper functions (up to 6 parameters), `if`/`else`, `for`, `while`, `do`/`while`, `switch`/`case`/`default`, `break`/`continue`, ternary `?:`, bitwise/shift/arithmetic operators, and integer casts, lowered through `hef_hla_optimize`.
