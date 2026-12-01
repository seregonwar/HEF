<h1 align="center">HEF — Heterogeneous Executable Format</h1>

<p align="center">
  <a href="https://github.com/seregonwar/HEF/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/seregonwar/HEF/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License: GPLv3" src="https://img.shields.io/badge/license-GPLv3-3b82f6"></a>
</p>

<p align="center">
  <strong>Compile once to a single portable native artifact — translate once per host, execute natively at zero translation cost thereafter.</strong><br>
  Strict C11 &amp; SaRCAsm Assembly · Fil-C memory-safe on Linux (<code>x86_64</code> &amp; <code>aarch64</code>) · Powered by FastCi CAS, slibz &amp; sJson
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#hla--dual-modes">HLA</a> &nbsp;·&nbsp;
  <a href="#persistent-caching--security">Caching &amp; Security</a> &nbsp;·&nbsp;
  <a href="#cli-reference">CLI</a> &nbsp;·&nbsp;
  <a href="#build-from-source">Build</a> &nbsp;·&nbsp;
  <a href="#documentation">Docs</a> &nbsp;·&nbsp;
  <a href="#support--donations">Support</a>
</p>

---

HEF (*Heterogeneous Executable Format*) is a standalone portable executable format, compiler toolchain, and AOT host runtime written in strict **C11 + Assembly (SaRCAsm)** and compiled with **Fil-C** (`InvisiCaps + FUGC`). It decouples native software distribution from the target CPU ISA: a single `.hef` (or `.self`) artifact compiled on `x86_64` translates cleanly into a verified, strict **W^X ELF64** native executable on `x86_64` or `aarch64`, persists in a **FastCi Content-Addressable Storage (CAS)** cache, and runs at native speed with zero interpretation and zero warm-start translation.

> [!NOTE]
> **HEF is not a bytecode virtual machine or interpreter.**  
> Every `.hef` container is AOT-translated via its **Fast Path Map** into an immutable, standalone native ELF64 binary (`PT_LOAD R|X`, `PT_LOAD R`, non-executable `PT_GNU_STACK`). Subsequent launches skip translation entirely (`translated_insts = 0`, `translate_ns = 0`).

---

## Quick Start

### 1. Compile Portable C or HLA Once (e.g. on `x86_64`)

```bash
# Compile portable C against the dual-compilable HEF SDK -> single .hef artifact
./build-filc/hef compile examples/fib_checksum.c -o fib_checksum.hef
./build-filc/hef compile examples/simd_dot.c -o simd_dot.hef
./build-filc/hef compile examples/classic_superset.hla -o classic_superset.hef

# Optional: wrap in a tamper-evident .self envelope
./build-filc/hef wrap fib_checksum.hef -o fib_checksum.self

# Inspect sections, Fast Path Map & BLAKE3-256 digest
./build-filc/hef inspect fib_checksum.hef
./build-filc/hef verify  fib_checksum.self
```

### 2. Execute Natively on `x86_64` or Copy the Exact `.hef` to `aarch64`

```bash
# Cold launch: verifies container + Fast Path Map, emits W^X native ELF64, stores in FastCi CAS
./build-filc/hef run fib_checksum.hef --cache-dir .hef-cache --report cold.json

# Warm launch: verifies BLAKE3-256 cache digest and executes native ELF64 directly (0 translated insts)
./build-filc/hef run fib_checksum.hef --cache-dir .hef-cache --report warm.json

# Compare SIMD (SSE2 / NEON) vs Scalar vs native GCC -O2 bit-for-bit
./build-filc/hef run simd_dot.hef --profile simd   --cache-dir .hef-cache
./build-filc/hef run simd_dot.hef --profile scalar --cache-dir .hef-cache
gcc -O2 -Iinclude examples/simd_dot.c -o simd_native && ./simd_native
```

### 3. Benchmark Cold Translation vs Warm Cache Reuse

```bash
./build-filc/hef bench fib_checksum.hef --iters 10
./build-filc/hef cache stats --cache-dir .hef-cache
```

---

## Architecture

```mermaid
flowchart TD
  Src["Portable C (include/hef/sdk.h)  /  HLA Classic & Superset"]
  Src --> FE["HEF Compiler Frontend + Superset Lowering + Verifier"]
  FE --> Pkg["HEF Container (.hef / .self) · sJson Manifest · Fast Path Map (FPM1) · slibz LZ4"]
  Pkg --> RT["HEF Host Runtime (Fil-C Memory-Safe + SaRCAsm Kernels)"]
  RT --> CAS{"FastCi CAS Lookup\n(BLAKE3-256 Key + Native Digest Verify)"}
  CAS -->|Warm Hit| Exec["Direct Native W^X ELF64 Execution (0 Translated Insts)"]
  CAS -->|Cold Miss| BE["Native Backend (x86_64 SSE2/Scalar · aarch64 NEON/Scalar)"]
  BE --> ELF["Strict W^X ELF64 Emitter (PF_R|PF_X · PF_R · NX PT_GNU_STACK)"]
  ELF --> CAS
```

### Ecosystem & Platform Targets

Built under `-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef -fno-common` with zero external runtime dependencies beyond **[FastCi](https://github.com/seregonwar/FastCi)** (CAS, BLAKE3-256, CRC32C, subprocess PAL, atomic I/O), **[slibz](https://github.com/seregonwar/slibz)** (`.slz` LZ4 section compression), and **[sJson](https://github.com/seregonwar/sJson)** (arena-backed manifest, cache metadata, and JSON reports):

| Target | Toolchain & Safety Runtime | Assembly Kernels | Native Code Generation |
| --- | --- | --- | --- |
| **Linux `x86_64` (Fil-C)** | **Fil-C v0.687** (`InvisiCaps + FUGC`, `FUGC_VERIFY=1`) | SaRCAsm ELF x86_64 (`src/asm/x86_64.s`) | Native x86-64 ELF64 (SSE2 SIMD + Scalar profiles) |
| **Linux `aarch64` (Fil-C)** | **Fil-C v0.687** (`InvisiCaps + FUGC`, `FUGC_VERIFY=1`) | SaRCAsm ELF ARM64 (`src/asm/aarch64.s`) | Native ARM64 ELF64 (NEON SIMD + Scalar profiles) |
| **Linux `x86_64` / `aarch64`** | GCC / Clang (`-O3`, ASan/UBSan + libFuzzer in CI) | Native ELF x86_64 & ARM64 | Native x86-64 & ARM64 ELF64 |

**SaRCAsm hardware kernels** (differentially verified against pure C11 references in `src/core/asm_ref.c`):
- `hef_asm_fpm_fold32` — structural Fast Path Map rolling fold checksum;
- `hef_asm_vec4_fma_f32` — 4-wide IEEE-754 float32 multiply-add parity kernel;
- `hef_asm_mem_zero64` — aligned 64-bit bulk zeroing kernel;
- `hef_asm_mix64` — SplitMix64 hash mixing kernel.

---

## HLA & Dual Modes

**HLA (*High-Level Assembly*)** defines an ISA-independent instruction set with 32 64-bit scalar virtual registers (`r0..r31`), 16 128-bit float32 vector registers (`v0..v15`), bounded scratch memory, and exact deterministic semantics:

- **HLA Classic**: Explicit low-level control over scalar ALU, shifts, comparisons, loads/stores, branches, calls, hostcalls, and 4-wide IEEE-754 float32 SIMD operations.
- **HLA Superset**: Higher-level primitives (`SUPER_MADD`, `SUPER_MIN`, `SUPER_MAX`, `SUPER_VEC_FMA`, `SUPER_VEC_DOT`, `SUPER_MEM_ZERO`) that lower canonically into the shared Canonical HLA representation before verification and backend emission.
- **Deterministic Semantics Across ISAs**: Two's-complement wrap-around arithmetic, identical `INT64_MIN / -1` and division-by-zero trap (`exit 136`) behavior across `x86_64` and `aarch64`, and bit-exact IEEE-754 pairwise vector reductions (`(p0 + p1) + (p2 + p3)`) matching native `gcc -O2`.

See [`docs/hla-spec.md`](docs/hla-spec.md) for the complete opcode and SDK reference.

---

## Persistent Caching & Security

- **Multi-Factor BLAKE3-256 Cache Keys**: Indexed over `(hef_container_blake3, hla_version, backend_version, target_isa, effective_hw_caps, os_abi, runtime_abi, optimization_profile)` inside a **FastCi CAS** store.
- **Tamper Detection & Auto-Heal**: Every warm launch re-hashes the cached native ELF64 against its recorded `native_blake3`. Under `--strict-cache`, tampering fails closed (`HEF_ERR_CACHE_TAMPER`); in default mode, HEF cleanly retranslates and atomically replaces the corrupted binary (`cache_healed = true`).
- **Strict W^X Native Emission**: Emitted ELF64 binaries strictly separate `PF_R|PF_X` code, `PF_R` read-only data, and `PF_R|PF_W` non-executable `PT_GNU_STACK`. No `RWX` mappings are ever created.
- **Cross-Architecture CI Verification**: Every push builds with Fil-C on both `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`), uploads the `.hef` and `.self` binaries compiled on `x86_64`, executes them on `aarch64`, and asserts **byte-exact `diff -u` parity** across x86-64 native GCC, ARM64 native GCC, ARM64 NEON, ARM64 Scalar, `.self`, and zero-translation warm cache hits.

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `hef compile <in.c\|in.hla> -o <out.hef>` | Compile portable C or HLA (Classic/Superset) into a verified `.hef` container |
| `hef run <file.hef\|file.self> [opts]` | Translate (cold) or reuse FastCi CAS (warm) and execute native W^X ELF64 (`--profile simd\|scalar`, `--cache-dir`, `--strict-cache`, `--emit-native`, `--report`, `--json`) |
| `hef inspect <file.hef\|file.self> [--json]` | Inspect manifest, BLAKE3-256 digest, sections, capabilities, and Fast Path Map |
| `hef verify <file.hef\|file.self>` | Cryptographically verify CRC32C, BLAKE3-256, Fast Path Map, and HLA verifier invariants |
| `hef wrap <in.hef> -o <out.self>` | Wrap a `.hef` container in a tamper-evident `.self` envelope |
| `hef unwrap <in.self> -o <out.hef>` | Verify and extract the inner `.hef` container from a `.self` file |
| `hef cache <stats\|gc\|clear>` | Inspect FastCi CAS cache metrics, enforce `--max-bytes`, or purge cached native binaries |
| `hef bench <file.hef> [--iters N] [--json]` | Benchmark cold AOT translation vs warm zero-translation native execution |
| `hef doctor [--json]` | Report host ISA, CPU SIMD capabilities, Fil-C runtime status, and SaRCAsm status |
| `hef version` | Print HEF version, ISA, Fil-C/native build mode, SaRCAsm, `slibz`, and `sJson` versions |

<details>
<summary><strong>FastCi Pipeline Manifest (<code>fastci.json</code>) &amp; CI Acceleration</strong></summary>

HEF's GitHub Actions workflow uses [`seregonwar/FastCi@v0.1.1`](https://github.com/seregonwar/FastCi) as its CMake compiler launcher (`CMAKE_C_COMPILER_LAUNCHER=fastci`) and executes the 12-job [`fastci.json`](fastci.json) DAG pipeline with content-addressed caching and `scan_c_deps` header dependency tracking:

```bash
HEF_BIN=./build-filc/hef fastci validate fastci.json
HEF_BIN=./build-filc/hef fastci plan fastci.json
HEF_BIN=./build-filc/hef fastci run fastci.json --verify-inputs sample
```

</details>

---

## Build from Source

```bash
git clone https://github.com/seregonwar/HEF.git
cd HEF
```

**With Fil-C (Linux `x86_64` / `aarch64`, memory-safe C + SaRCAsm):**

```bash
FILC_CC=/path/to/filc/build/bin/clang
cmake -S . -B build-filc -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER="$FILC_CC" \
  -DCMAKE_ASM_COMPILER="$FILC_CC" \
  -DHEF_ASM=ON -DHEF_TESTS=ON
cmake --build build-filc -j
FUGC_VERIFY=1 ctest --test-dir build-filc --output-on-failure
```

**With Native Linux Toolchain (GCC / Clang, ASan+UBSan, libFuzzer):**

```bash
# Release build
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DHEF_ASM=ON -DHEF_TESTS=ON
cmake --build build -j
ctest --test-dir build --output-on-failure

# ASan + UBSan build
cmake -S . -B build-asan -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER=clang -DCMAKE_ASM_COMPILER=clang \
  -DHEF_SANITIZE=ON -DHEF_TESTS=ON
cmake --build build-asan -j && ctest --test-dir build-asan --output-on-failure

# Clang libFuzzer targets (fuzz_hef_container, fuzz_hla_asm, fuzz_c_frontend)
cmake -S . -B build-fuzz -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER=clang -DCMAKE_ASM_COMPILER=clang \
  -DHEF_FUZZ=ON -DHEF_TESTS=OFF
cmake --build build-fuzz -j
```

---

## Documentation

| Document | Topics Covered |
| --- | --- |
| [`docs/architecture-paper.md`](docs/architecture-paper.md) | Original HEF technical paper and architectural proposal |
| [`docs/hef-format.md`](docs/hef-format.md) | `.hef` binary container layout, `FPM1` Fast Path Map, `.self` wrapper, CAS keys & W^X ELF64 |
| [`docs/hla-spec.md`](docs/hla-spec.md) | Canonical HLA Classic & Superset opcodes, deterministic semantics, verifier & C SDK |
| [`SECURITY.md`](SECURITY.md) | Fil-C memory safety, W^X enforcement, cache tamper resistance, fuzzing & reporting |

---

## Support & Donations

If you find HEF useful, consider supporting development:

<p>
  <a href="https://ko-fi.com/seregon"><img alt="Ko-fi" src="https://img.shields.io/badge/Ko--fi-Support%20Seregon-FF5E5B?logo=ko-fi&logoColor=white"></a>
  <a href="https://paypal.me/seregonwar"><img alt="PayPal" src="https://img.shields.io/badge/PayPal-Donate-00457C?logo=paypal&logoColor=white"></a>
  <a href="https://www.seregonwar.com/donations"><img alt="More Donation Options" src="https://img.shields.io/badge/Donations-seregonwar.com-1C1A18"></a>
</p>

## Licensing

HEF is licensed under the GNU General Public License v3.0 (`GPL-3.0-only`) — see [`LICENSE`](LICENSE).

Copyright (c) 2026 Seregon.