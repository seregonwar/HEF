# Security Policy

## Defense-in-Depth Architecture

HEF parses untrusted portable containers (`.hef` / `.self`), lowers intermediate bytecode, generates native machine code, and caches translated executables on disk. Security is enforced across five layers:

1. **Fil-C Memory Safety (`InvisiCaps + FUGC`)**
   - HEF's Linux `x86_64` and `aarch64` release builds are compiled with **Fil-C** (`libpizlo`), providing spatial and temporal memory safety across the C frontend, HLA parser/verifier, container decoder, native code emitters, `sJson`, `slibz`, and `FastCi` runtime code.
   - CI validates every commit under `FUGC_VERIFY=1` (Fil-C garbage collector verification) as well as Clang AddressSanitizer + UndefinedBehaviorSanitizer (`-DHEF_SANITIZE=ON`).

2. **Strict W^X & Non-Executable Stack (Linux ELF64, macOS Mach-O 64-bit & Windows PE32+)**
   - Native code generation never allocates `RWX` memory pages inside the Host Runtime.
   - **Linux ELF64**: strictly separates `PT_LOAD (PF_R | PF_X)` code + `.rodata`, `PT_LOAD (PF_R | PF_W)` zero-initialized scratch memory, and `PT_GNU_STACK (PF_R | PF_W)` non-executable stack.
   - **macOS Apple Silicon Mach-O 64-bit**: emits 16 KiB page-aligned `MH_PIE` binaries with `__PAGEZERO` (`prot=0`), `__TEXT` (`R|X`), `__DATA` (`R|W` zerofill scratch), `__LINKEDIT` (`R`), and an embedded SHA-256 ad-hoc `LC_CODE_SIGNATURE` (`CodeDirectory` v`0x20400`).
   - **Windows x64 PE32+**: emits 100% RIP-relative binaries with `HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT`, separating `.text` (`R|X`), `.rdata` (`R`, covering the minimal 5-function `KERNEL32.dll` IAT and `.rodata`), and `.data` (`R|W`, scratch memory).

3. **Cryptographic Integrity & Ed25519 Code Signing (Container, `.self`, `HRES`, and Native CAS Cache)**
   - Every `.hef` container validates its 64-byte header **CRC32C**, container-wide **BLAKE3-256** digest, per-section **BLAKE3-256** digests, 8-byte-aligned pairwise non-overlapping section bounds, per-entry **`HRES` CRC32C** checksums, and reconstructed **Fast Path Map** structural checksum before any translation or execution occurs.
   - Pure-C11 **RFC 8032 Ed25519** code signing (`HEF_SEC_SIGNATURE` / `"SIG1"`) signs the canonical digest of all non-signature sections and container header metadata. `hef_container_decode` automatically verifies present signatures and fails closed with `HEF_ERR_SIG` on any mismatch; `--require-sig` and `--pubkey` enforce trusted signers.
   - Every `.self` wrapper (`slibz` `.slz` archive) validates its `sJson` manifest and `inner_blake3` digest before unwrapping.
   - Every warm-start execution verifies the materialized native binary on disk (`.elf`, `.macho`, or `.exe`) against the **BLAKE3-256** digest recorded in FastCi CAS metadata. Tampered cache entries fail closed with `HEF_ERR_CACHE_TAMPER` under `--strict-cache`, or trigger clean retranslation and atomic replacement in default auto-heal mode.

4. **Strict Bounds & Verifier Enforcement**
   - Hard caps prevent decompression bombs and pathological inputs (`HEF_MAX_CONTAINER_BYTES = 64 MiB`, `HEF_MAX_SECTIONS = 32`, `HEF_MAX_FUNCS = 1024`, `HEF_MAX_INSTS_PER_FUNC = 65536`, `HEF_MAX_TOTAL_INSTS = 262144`, `HEF_MAX_RODATA_BYTES = 4 MiB`, `HEF_MAX_FRAME_BYTES = 64 KiB`, `HEF_SCRATCH_MEM_BYTES = 64 KiB`, `HEF_MAX_RESOURCES = 64`), enforced across container decoding and `src/hla/hla_verify.c`.
   - All integer arithmetic wraps or traps deterministically (`SDIV`/`UDIV`/`SREM`/`UREM` by zero traps with exit status `136`; `INT64_MIN / -1` yields `INT64_MIN` and `INT64_MIN % -1` yields `0` without hardware faults).

5. **Continuous Fuzzing**
   - Three Clang libFuzzer targets (`fuzz_hef_container`, `fuzz_hla_asm`, `fuzz_c_frontend`) exercise untrusted container decoding, HLA assembly parsing/verification, and C compilation on every CI run under ASan + UBSan.

---

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` (`0.2.x`) | Yes |

## Reporting a Vulnerability

Please do **not** open a public issue for security vulnerabilities. Report suspected issues privately via [GitHub Security Advisories](https://github.com/seregonwar/HEF/security/advisories/new) with reproduction steps or a minimal fuzz reproducer input.
