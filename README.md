<h1 align="center">HEF — Heterogeneous Executable Format</h1>

<p align="center">
  <a href="https://github.com/seregonwar/HEF/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/seregonwar/HEF/actions/workflows/ci.yml/badge.svg?branch=main"></a>
  <a href="LICENSE"><img alt="License: GPLv3" src="https://img.shields.io/badge/license-GPLv3-3b82f6"></a>
</p>

<p align="center">
  <strong>Compile once to a single portable artifact — double-click and run natively across Windows, macOS, and Linux.</strong><br>
  Strict C11 &amp; SaRCAsm Assembly · Fil-C memory-safe on Linux (<code>x86_64</code> &amp; <code>aarch64</code>) · Native Win32 / Cocoa / X11 Desktop Runtime · Powered by FastCi CAS, slibz &amp; sJson
</p>

<p align="center">
  <a href="#desktop-quick-start">Desktop Quick Start</a> &nbsp;·&nbsp;
  <a href="#cli-quick-start">CLI Quick Start</a> &nbsp;·&nbsp;
  <a href="#architecture">Architecture</a> &nbsp;·&nbsp;
  <a href="#hla--dual-modes">HLA</a> &nbsp;·&nbsp;
  <a href="#persistent-caching--security">Caching &amp; Security</a> &nbsp;·&nbsp;
  <a href="#cli-reference">CLI</a> &nbsp;·&nbsp;
  <a href="#build-from-source">Build</a> &nbsp;·&nbsp;
  <a href="#documentation">Docs</a> &nbsp;·&nbsp;
  <a href="#support--donations">Support</a>
</p>

---

HEF (*Heterogeneous Executable Format*) is a standalone portable executable format, compiler toolchain, AOT native runtime (Linux ELF64, macOS Mach-O 64-bit, and Windows PE32+), and native desktop launcher written in strict **C11 + Assembly (SaRCAsm)** and compiled with **Fil-C** (`InvisiCaps + FUGC`). A single Ed25519-signed `.hef` (or `.self`) artifact can be distributed once and launched seamlessly across operating systems and CPU architectures:

- **Desktop Double-Click Experience (`hef-launcher`)**: Native OS installers register `.hef` and `.self` icons, MIME/UTI associations, and right-click container inspection on **Windows**, **macOS**, and **Linux** — double-clicking `hef-showcase.hef` opens its native GUI window directly (Win32 / Cocoa / X11) with zero terminal flash.
- **Native AOT W^X Execution Across All 3 Desktop OSes (ELF64, Mach-O 64-bit & PE32+)**: CLI `.hef` containers AOT-translate via their **Fast Path Map** into immutable standalone W^X native executables — static `PT_LOAD R|X` + NX `PT_GNU_STACK` **ELF64** on Linux (`x86_64`/`aarch64`), `MH_PIE` ARM64 **Mach-O 64-bit** with embedded SHA-256 ad-hoc `LC_CODE_SIGNATURE` on Apple Silicon macOS, and RIP-relative `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT` **PE32+ (`.exe`)** with minimal `KERNEL32.dll` IAT on Windows x64 — cached in **FastCi CAS** (`translated_insts = 0`, `translate_ns = 0` on warm launches).
- **Zero-Dependency Security & Portability (v0.2.0 / SDK ABI v1.2)**: Pure-C11 **RFC 8032 Ed25519** code signing & verification (`--require-sig`, `--pubkey`), CRC32C-verified indexed **`HRES`** embedded resource bundles (`--resource`), and a sandboxed per-`app_id` persistent **sJson KV store**.

---

## Desktop Quick Start

Download the latest release from [GitHub Releases](https://github.com/seregonwar/HEF/releases):

| Operating System | Installer Package | What Gets Registered |
| --- | --- | --- |
| **Windows 10/11 (x64)** | `HEF-Desktop-0.2.0-windows-x64-setup.exe` | Per-user install (`%LOCALAPPDATA%\HEF`, no admin required), Explorer `.hef`/`.self` icons, double-click native launch, right-click *Inspect HEF Container*, Start Menu & Desktop `hef-showcase.hef` |
| **macOS (Apple Silicon)** | `HEF-Desktop-0.2.0-macos-arm64.pkg` or `.dmg` | Installs `HEF Runner.app` into `/Applications`, registers `io.seregonwar.hef` UTI with LaunchServices, links `/usr/local/bin/hef`, includes `hef-showcase.hef` & native Mach-O 64-bit AOT runtime |
| **Linux (Ubuntu / Debian)** | `hef-desktop_0.2.0_amd64.deb` / `arm64.deb` | Installs `hef-launcher` & `hef`, XDG MIME magic (`HEF\0`), `hicolor` icons, `.desktop` handler & right-click *Inspect HEF Container* |
| **Linux (Any Distro, Rootless)** | `hef-desktop-0.2.0-linux-amd64.sh` / `arm64.sh` | User-local install into `~/.local/bin` and `~/.local/share` with full XDG MIME + icon registration (`--uninstall` supported) |

Once installed, **double-click `hef-showcase.hef`** (the exact same single Ed25519-signed binary across Windows, macOS, and Linux) to launch the interactive portable GUI showcase featuring 4 real-time interactive visual modes (**Plasma Wave**, **Gravity Orbits**, **Live Julia Fractal**, and **3D Wireframe Cube**), sandboxed persistent KV state (remembers active mode & launch count), embedded HRES resource inspection, Ed25519 trust verification badge, live host OS/ISA/CAS telemetry, and a bit-exact Canonical HLA + 4-wide IEEE-754 SIMD benchmark.

---

## CLI Quick Start

### 1. Generate an Ed25519 Keypair, Compile & Sign Portable C or HLA Once (e.g. on `x86_64`)

```bash
# Generate an Ed25519 signing keypair (pure-C11 RFC 8032)
./build-filc/hef keygen -o release.key --pub release.pub

# Compile portable C with embedded HRES asset + Ed25519 signature -> single .hef artifact
./build-filc/hef compile examples/hef_showcase.c -o hef-showcase.hef \
  --app-id io.seregonwar.hef.showcase \
  --resource meta=assets/showcase_meta.txt \
  --sign-key release.key --signer "Seregon HEF Release"

./build-filc/hef compile examples/fib_checksum.c -o fib_checksum.hef
./build-filc/hef compile examples/simd_dot.c -o simd_dot.hef
./build-filc/hef compile examples/classic_superset.hla -o classic_superset.hef

# Optional: wrap in a tamper-evident .self envelope
./build-filc/hef wrap hef-showcase.hef -o hef-showcase.self

# Inspect sections, Fast Path Map, Ed25519 fingerprint, HRES assets & BLAKE3-256 digest
./build-filc/hef inspect hef-showcase.hef
./build-filc/hef verify --require-sig --pubkey release.pub hef-showcase.self
```

### 2. Execute Natively Across OSes & Architectures (Cold AOT -> Warm CAS Reuse)

```bash
# Cold launch: verifies container + Fast Path Map, emits W^X native executable
# (ELF64 on Linux, Mach-O 64-bit on macOS ARM64, PE32+ on Windows x64), stores in FastCi CAS
./build-filc/hef run fib_checksum.hef --cache-dir .hef-cache --report cold.json

# Warm launch: verifies BLAKE3-256 cache digest and executes cached native binary directly (0 translated insts)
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
  Src --> FE["HEF Compiler Frontend + Superset Lowering + Optimizer + Verifier"]
  FE --> Pkg["HEF Container (.hef / .self) · sJson Manifest · FPM1 · HRES · Ed25519 SIG1"]
  Pkg --> RT["HEF Host Runtime (Fil-C / Native C11 + SaRCAsm Kernels)"]
  RT --> Route{"CLI AOT Path vs GUI / SDK v1.2 Path"}
  Route -->|CLI Workloads| CAS{"FastCi CAS Lookup\n(BLAKE3-256 Key + Native Digest Verify)"}
  CAS -->|Warm Hit| Exec["Direct W^X Native Execution (ELF64 · Mach-O64 · PE32+ · 0 Translated Insts)"]
  CAS -->|Cold Miss| BE["Native Backend (x86_64 SSE2/Scalar · aarch64 NEON/Scalar)"]
  BE --> Emit["Strict W^X Emitter (ELF64 · Mach-O64 + LC_CODE_SIGNATURE · PE32+)"]
  Emit --> CAS
  Route -->|GUI / HRES / KV| VM["Canonical HLA VM + FastCi CAS + Native Win32 / Cocoa / X11 Window"]
```

### Ecosystem & Platform Targets

Built under `-Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef -fno-common` with zero external runtime dependencies beyond **[FastCi](https://github.com/seregonwar/FastCi)** (CAS, BLAKE3-256, CRC32C, subprocess PAL, atomic I/O), **[slibz](https://github.com/seregonwar/slibz)** (`.slz` LZ4 compression for `.self` wrappers, CAS blobs, and legacy resource archives), and **[sJson](https://github.com/seregonwar/sJson)** (arena-backed manifest, cache metadata, KV state, and JSON reports):

| Target | Toolchain & Safety Runtime | Assembly Kernels | Native Code Generation & Desktop UI |
| --- | --- | --- | --- |
| **Linux `x86_64` (Fil-C)** | **Fil-C v0.687** (`InvisiCaps + FUGC`, `FUGC_VERIFY=1`) | SaRCAsm ELF x86_64 (`src/asm/x86_64.s`) | Native x86-64 W^X ELF64 (SSE2 + Scalar) & Canonical HLA VM |
| **Linux `aarch64` (Fil-C)** | **Fil-C v0.687** (`InvisiCaps + FUGC`, `FUGC_VERIFY=1`) | SaRCAsm ELF ARM64 (`src/asm/aarch64.s`) | Native ARM64 W^X ELF64 (NEON + Scalar) & Canonical HLA VM |
| **Linux `x86_64` / `aarch64`** | GCC / Clang (`-O3`, ASan/UBSan + libFuzzer in CI) | Native ELF x86_64 & ARM64 | Native W^X ELF64 + Native **X11** Desktop Window (`hef-launcher`) |
| **macOS `arm64`** | Apple Clang (`-Wall -Wextra -Werror`, ARC ObjC) | Portable C11 + FastCi Darwin ARM64 | Native **W^X `MH_PIE` Mach-O 64-bit** (`LC_CODE_SIGNATURE`) + Canonical HLA VM + Native **Cocoa / CoreGraphics** Window (`HEF Runner.app`) |
| **Windows `x86_64`** | MSVC (`/W4 /WX`, Win32 GUI Subsystem) | Portable C11 + FastCi MASM64 | Native **W^X PE32+ (`.exe`)** (`DYNAMIC_BASE \| HIGH_ENTROPY_VA \| NX_COMPAT`) + Canonical HLA VM + Native **Win32** Window (`hef-launcher.exe`) |

**SaRCAsm hardware kernels** (`include/hef/asm_kernels.h`, differentially verified against pure C11 references in `src/core/asm_ref.c`):
- `hef_asm_hla_checksum` — structural 64-bit checksum over Canonical HLA instruction words;
- `hef_asm_scan_opcodes` — single-pass 4-class `[ALU, MEM, CTRL, SIMD]` opcode histogram scanner for Fast Path Map generation;
- `hef_asm_vec4_f32_add` — 4-wide IEEE-754 float32 vector addition kernel (SSE2 / NEON);
- `hef_asm_vec4_f32_mul` — 4-wide IEEE-754 float32 vector multiplication kernel (SSE2 / NEON);
- `hef_asm_xor_fold32` — 32-bit rolling XOR-fold checksum for Fast Path Map verification.

---

## HLA & Dual Modes

**HLA (*High-Level Assembly*)** defines an ISA-independent instruction set with 16 64-bit scalar virtual registers (`r0..r15`), 8 128-bit float32 vector registers (`v0..v7`), a 64 KiB local frame limit, 64 KiB linear scratch memory, and exact deterministic semantics:

- **HLA Classic**: Explicit low-level control over scalar ALU, shifts, signed/unsigned comparisons, frame & scratch loads/stores, branches, calls, hostcalls, and 4-wide IEEE-754 float32 SIMD operations.
- **HLA Superset**: Higher-level primitives (`SUPER_MADD`, `SUPER_MIN_I64`, `SUPER_MAX_I64`, `SUPER_VEC_FMA`, `SUPER_VEC_DOT`, `SUPER_MEM_ZERO`) that lower canonically into the shared Canonical HLA representation before optimization, verification, and backend emission.
- **Deterministic Semantics Across ISAs**: Two's-complement wrap-around arithmetic, identical `INT64_MIN / -1` and division-by-zero trap (`exit 136`) behavior across `x86_64`, `aarch64`, and the VM, and bit-exact IEEE-754 pairwise vector reductions (`(p0 + p1) + (p2 + p3)`) matching native `gcc -O2`.

See [`docs/hla-spec.md`](docs/hla-spec.md) for the complete opcode and SDK reference.

---

## Persistent Caching & Security

- **Multi-Factor BLAKE3-256 Cache Keys**: Indexed over `(hef_container_blake3, hla_major, hla_minor, compiler_version, backend_version, target_isa, cpu_features, os_abi, runtime_abi, optimization_profile)` inside a **FastCi CAS** store.
- **Ed25519 Code Signing & Verification**: Pure-C11 **RFC 8032 Ed25519** (`SIG1`) signs the canonical digest of all non-signature sections and header metadata; `hef_container_decode` auto-verifies present signatures (`HEF_ERR_SIG` on failure), and `--require-sig` / `--pubkey` enforce trusted signers.
- **Tamper Detection & Auto-Heal**: Every warm launch re-hashes the cached native executable (`.elf`, `.macho`, or `.exe`) against its recorded `native_blake3`. Under `--strict-cache`, tampering fails closed (`HEF_ERR_CACHE_TAMPER`); in default mode, HEF cleanly retranslates and atomically replaces the corrupted binary (`cache_healed = true`).
- **Strict W^X Native Emission**: No `RWX` mappings are ever created — emitted **ELF64** separates `PT_LOAD (PF_R|PF_X)` code+rodata, `PT_LOAD (PF_R|PF_W)` scratch, and `PT_GNU_STACK (PF_R|PF_W)`; **Mach-O 64-bit** separates `__PAGEZERO`, `__TEXT (R|X)`, `__DATA (R|W)`, `__LINKEDIT (R)` with embedded SHA-256 `LC_CODE_SIGNATURE`; **PE32+** separates `.text (R|X)`, `.rdata (R)`, `.data (R|W)` with `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT`.
- **Cross-Architecture CI Verification**: Every push builds with Fil-C on both `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`), plus native macOS `arm64` and Windows `x64`, uploads the `.hef` and `.self` binaries compiled on `x86_64`, executes them on `aarch64`, and asserts **byte-exact `diff -u` parity** across x86-64 native GCC, ARM64 native GCC, ARM64 NEON, ARM64 Scalar, `.self`, and zero-translation warm cache hits.

---

## CLI Reference

| Command | Purpose |
| --- | --- |
| `hef compile <in.c\|in.hla> -o <out.hef>` | Compile portable C or HLA (Classic/Superset) into a verified `.hef` container (`--app-id`, `--resource [NAME=]PATH`, `--resources PATH`, `--policy NAME`, `--sign-key`, `--signer`, `--no-opt`) |
| `hef keygen -o <prefix\|secret.key> [--pub <key.pub>]` | Generate a pure-C11 RFC 8032 Ed25519 keypair via OS CSPRNG (`-o <prefix>` writes `<prefix>.key` + `<prefix>.pub`) |
| `hef sign <in.hef> -k <secret.key> [-o <out.hef>] [--signer NAME]` | Sign a `.hef` container with Ed25519 (`HEF_SEC_SIGNATURE`) |
| `hef run <file.hef\|file.self> [opts]` | Translate (cold) or reuse FastCi CAS (warm) and execute (`--profile simd\|scalar`, `--vm`, `--require-sig`, `--pubkey`, `--headless-frames N`, `--cache-dir`, `--no-cache`, `--strict-cache`, `--emit-native`, `--report`, `--json`) |
| `hef-launcher [opts] <file.hef\|file.self>` | Native desktop double-click launcher (Win32 / Cocoa / X11) with built-in Container Inspector, Ed25519 badge, HRES listing, CLI Output Viewer, and persistent FastCi CAS cache (`--inspect`, `--cache DIR`, `--require-sig`, `--pubkey KEY`, `--headless-frames N`, `--version`) |
| `hef inspect <file.hef\|file.self> [--json]` | Inspect manifest, BLAKE3-256 digest, sections, Ed25519 signature, embedded HRES assets, capabilities, and Fast Path Map |
| `hef verify <file.hef\|file.self> [--require-sig] [--pubkey KEY]` | Cryptographically verify CRC32C, BLAKE3-256, optional/mandatory Ed25519 signature, Fast Path Map, and HLA verifier invariants |
| `hef wrap <in.hef> -o <out.self> [--policy NAME]` | Wrap a `.hef` container in a tamper-evident `.self` archive |
| `hef unwrap <in.self> -o <out.hef>` | Verify and extract the inner `.hef` container from a `.self` file |
| `hef cache <stats\|gc\|clear> [--cache-dir DIR] [--max-bytes N]` | Inspect FastCi CAS cache metrics, enforce `--max-bytes`, or purge cached native binaries |
| `hef bench <file.hef> [--iters N] [--cache-dir DIR] [--profile simd\|scalar] [--json]` | Benchmark cold AOT translation vs warm zero-translation native execution |
| `hef doctor [--json]` | Report host ISA, CPU SIMD capabilities, ELF64/Mach-O64/PE32+ native backend, Ed25519, Fil-C runtime, and SaRCAsm status |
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

**With Native macOS (`arm64`) or Windows (`x64` MSVC):**

```bash
# macOS Apple Silicon (builds hef, hef-launcher, and native Mach-O 64-bit backend)
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DHEF_TESTS=ON
cmake --build build -j && ctest --test-dir build --output-on-failure

# Windows x64 MSVC (builds hef.exe, hef-launcher.exe, and native PE32+ backend)
cmake -S . -B build -A x64 -DHEF_TESTS=ON
cmake --build build --config Release --parallel
ctest --test-dir build -C Release --output-on-failure
```

---

## Documentation

| Document | Topics Covered |
| --- | --- |
| [`docs/architecture-paper.md`](docs/architecture-paper.md) | Original HEF technical paper and architectural proposal |
| [`docs/hef-format.md`](docs/hef-format.md) | `.hef` container layout (`HEF\0`), `FPM1`, `HRES`, Ed25519 `SIG1`, `.self` wrapper, CAS keys & W^X ELF64 / Mach-O 64-bit / PE32+ |
| [`docs/hla-spec.md`](docs/hla-spec.md) | Canonical HLA Classic & Superset opcodes, deterministic semantics, verifier & C SDK (ABI v1.2) |
| [`SECURITY.md`](SECURITY.md) | Fil-C memory safety, W^X enforcement, Ed25519 signing, cache tamper resistance, fuzzing & reporting |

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