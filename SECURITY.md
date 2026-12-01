# Security Policy

## Defense-in-Depth Architecture

HEF parses untrusted portable containers (`.hef` / `.self`), lowers intermediate bytecode, generates native machine code, and caches translated executables on disk. Security is enforced across five layers:

1. **Fil-C Memory Safety (`InvisiCaps + FUGC`)**
   - HEF's Linux `x86_64` and `aarch64` release builds are compiled with **Fil-C** (`libpizlo`), providing spatial and temporal memory safety across the C frontend, HLA parser/verifier, container decoder, native code emitters, `sJson`, `slibz`, and `FastCi` runtime code.
   - CI validates every commit under `FUGC_VERIFY=1` (Fil-C garbage collector verification) as well as Clang AddressSanitizer + UndefinedBehaviorSanitizer (`-DHEF_SANITIZE=ON`).

2. **Strict W^X & Non-Executable Stack**
   - Native code generation never allocates `RWX` memory pages inside the Host Runtime.
   - Emitted ELF64 binaries strictly separate `PT_LOAD (PF_R | PF_X)` code, `PT_LOAD (PF_R)` read-only data, and `PT_GNU_STACK (PF_R | PF_W)` non-executable stack.

3. **Cryptographic Integrity (Container, `.self`, and Native CAS Cache)**
   - Every `.hef` container validates its header **CRC32C**, full-payload **BLAKE3-256** digest, per-section uncompressed **CRC32C**, monotonic non-overlapping section bounds, and reconstructed **Fast Path Map** structural checksum before any translation occurs.
   - Every `.self` wrapper validates its `inner_blake3` digest before unwrapping.
   - Every warm-start execution verifies the materialized native binary on disk against the **BLAKE3-256** digest recorded in FastCi CAS metadata. Tampered cache entries fail closed with `HEF_ERR_CACHE_TAMPER` under `--strict-cache`, or trigger clean retranslation and atomic replacement in default auto-heal mode.

4. **Strict Bounds & Verifier Enforcement**
   - Hard caps prevent decompression bombs and pathological inputs (`HEF_MAX_CONTAINER_BYTES = 64 MiB`, bounded section sizes, function/instruction/register/branch/call-arity verification in `src/hla/hla_verify.c`).
   - All integer arithmetic traps or wraps deterministically (`SDIV`/`SMOD` by zero traps with exit status `136`; `INT64_MIN / -1` is handled safely without hardware faults).

5. **Continuous Fuzzing**
   - Three Clang libFuzzer targets (`fuzz_hef_container`, `fuzz_hla_asm`, `fuzz_c_frontend`) exercise untrusted container decoding, HLA assembly parsing/verification, and C compilation on every CI run under ASan + UBSan.

---

## Supported Versions

| Version | Supported |
| --- | --- |
| `main` (`0.1.x`) | Yes |

## Reporting a Vulnerability

Please do **not** open a public issue for security vulnerabilities. Report suspected issues privately via [GitHub Security Advisories](https://github.com/seregonwar/HEF/security/advisories/new) with reproduction steps or a minimal fuzz reproducer input.
