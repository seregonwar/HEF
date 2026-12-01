# HEF Container, Fast Path Map & `.self` Format Specification

This document specifies the binary container format (`.hef`), the **Fast Path Map** (`FPM1`), the optional **`.self`** distribution wrapper implemented in `src/format/`, and the native code cache & W^X executable outputs implemented in `src/runtime/` and `src/backend/`.

---

## 1. `.hef` Binary Container (`HEF\0`)

All integer fields are little-endian. The maximum accepted container size is `64 MiB` (`HEF_MAX_CONTAINER_BYTES`), enforced before parsing or allocation.

### 1.1 Fixed Header (64 bytes)

| Offset | Size | Field | Description |
| --- | ---: | --- | --- |
| `0x00` | 4 | `magic` | `"HEF\0"` (`0x48 0x45 0x46 0x00`, `HEF_CONTAINER_MAGIC = 0x00464548U`) |
| `0x04` | 2 | `format_major` | Major container format version (`1`, `HEF_FORMAT_MAJOR`) |
| `0x06` | 2 | `format_minor` | Minor container format version (`0`, `HEF_FORMAT_MINOR`) |
| `0x08` | 4 | `flags` | Bit 0 (`0x1`): `HAS_RESOURCES`; Bit 1 (`0x2`): `WAS_SUPERSET`; Bit 2 (`0x4`): `SIGNED` |
| `0x0C` | 4 | `section_count` | Number of section table entries (`1 .. 32`, `HEF_MAX_SECTIONS = 32`) |
| `0x10` | 4 | `entry_func` | Zero-based entry function index into the HLA function table |
| `0x14` | 4 | `header_crc32c` | Hardware-accelerated CRC32C of bytes `[0x00..0x3F]` with `[0x14..0x17]` zeroed |
| `0x18` | 8 | `total_size` | Exact total byte length of the `.hef` container file |
| `0x20` | 32 | `container_blake3` | **BLAKE3-256** digest covering bytes `[0x40..total_size)` (section directory + all section payloads) |

### 1.2 Section Directory (`64 bytes` per entry)

Immediately following the 64-byte header is an array of `section_count` descriptors (`HEF_SECTION_DESC_SIZE = 64`). Section payloads are 8-byte aligned and validated to lie strictly after the section directory, within `total_size`, and pairwise non-overlapping:

| Offset | Size | Field | Description |
| --- | ---: | --- | --- |
| `0x00` | 4 | `type` | Section type enum (`hef_sec_type_t`) |
| `0x04` | 4 | `flags` | Section flags (`0` for standard sections; `1` for `RESOURCES`) |
| `0x08` | 4 | `version` | Section schema version (`1`) |
| `0x0C` | 4 | `reserved` | Must be `0` |
| `0x10` | 8 | `offset` | Byte offset from start of container (8-byte aligned, non-overlapping, in-bounds) |
| `0x18` | 8 | `size` | Exact byte length of the section payload |
| `0x20` | 32 | `blake3` | Per-section **BLAKE3-256** digest over bytes `[offset .. offset + size)` |

### 1.3 Standard Sections

| Type ID | Name | Encoding | Contents |
| ---: | --- | --- | --- |
| `1` | `MANIFEST` | UTF-8 `sJson` | `schema` (`"hef.manifest.v1"`), `app_id`, `format_major`, `format_minor`, `hla_version`, `source_mode`, `canonical`, `entry_func`, `func_count`, `total_insts`, `rodata_bytes`, `required_abi`, `min_runtime_version`, `security_policy`, `mandatory_caps`, `optional_hw_caps`, `imports_mask`, `has_resources`, `producer` |
| `2` | `FAST_PATH_MAP` | Binary (`FPM1`) | Pre-indexed function table, basic-block boundaries, call-graph edges, per-function 4-class opcode histogram, capability masks, startup priority, per-function code checksum, and structural XOR-fold checksum |
| `3` | `HLA_CODE` | Binary (`HLA1`) | 24-byte header (`magic="HLA1"`, `hla_major`/`hla_minor`, `func_count`, `entry_func`, low 32 bits of `imports_mask`, canonical/source-mode `flags`), followed by per-function headers (`name_len`, `param_count`, `returns_vec`, `frame_size`, `inst_count`, `name`) and fixed-width 16-byte little-endian `hef_hla_inst_t` instruction streams |
| `4` | `RODATA` | Raw Binary | Immutable string/constant pool (max `4 MiB`, `HEF_MAX_RODATA_BYTES`) referenced by `HLA_OP_LEA_RO` |
| `5` | `IMPORTS` | Binary (12 B) | `[0..3]` low 32 bits of `imports_mask`, `[4..7]` SDK ABI version (`1`), `[8..11]` high 32 bits of `imports_mask` (decoder also accepts legacy 8-byte v0.1.0 sections) |
| `6` | `RESOURCES` | Binary (`HRES` or `.slz`) | Optional (`flags=1`). Indexed **`HRES`** embedded resource bundle (`--resource [NAME=]PATH`) with per-entry name, offset, size, and CRC32C, or a legacy `slibz` `.slz` LZ4 archive (`--resources PATH`) |
| `7` | `SIGNATURE` | Binary (`SIG1`, 172 B) | Optional pure-C11 **RFC 8032 Ed25519** signature envelope (`HEF_SIG_SECTION_BYTES = 172`) |

### 1.4 Indexed Embedded Resources (`HRES`)

When one or more `--resource [NAME=]PATH` arguments are supplied to `hef compile`, HEF packs an uncompressed indexed **`HRES`** binary bundle into section `6` (`HEF_SEC_RESOURCES`):

- **Header (16 bytes)**: `magic = "HRES"` (`0x53455248U`), `version = 1` (`uint32_t`), `count` (`uint32_t`, max `HEF_MAX_RESOURCES = 64`), `reserved = 0` (`uint32_t`).
- **Entry Table (`count * 88 bytes`)**: each entry stores `name[64]` (NUL-terminated UTF-8), `offset` (`uint64_t`), `size` (`uint64_t`), `crc32c` (`uint32_t`), and `reserved = 0` (`uint32_t`).
- **Payloads**: 8-byte-aligned raw asset bytes following the entry table.

On decode, every entry's bounds and CRC32C checksum are verified before exposing the bundle to SDK ABI v1.2 (`hef_res_count`, `hef_res_size`, `hef_res_read`). Legacy `--resources PATH` inputs are packed as a `slibz` `.slz` LZ4 archive in section `6` and preserved transparently.

### 1.5 Ed25519 Code Signing (`SIG1`)

`hef sign` (or `hef compile --sign-key`) appends or replaces `HEF_SEC_SIGNATURE` (`7`), sets header flag bit 2 (`HEF_CONTAINER_FLAG_SIGNED`), and recomputes the container-wide `container_blake3` and `header_crc32c`.

**Section Layout (`172 bytes`):**

| Offset | Size | Field | Description |
| --- | ---: | --- | --- |
| `0x00` | 4 | `magic` | `"SIG1"` (`HEF_SIG_MAGIC = 0x31474953U`) |
| `0x04` | 4 | `alg` | Signature algorithm (`1 = HEF_SIG_ALG_ED25519`) |
| `0x08` | 4 | `reserved` | Must be `0` |
| `0x0C` | 32 | `pubkey` | 32-byte Ed25519 public key |
| `0x2C` | 64 | `sig` | 64-byte RFC 8032 PureEd25519 signature |
| `0x6C` | 64 | `signer` | NUL-padded UTF-8 signer label |

**Canonical 64-Byte Signing Message (`compute_signing_payload`):**

1. Collect all non-`SIGNATURE` section descriptors and sort them by ascending `type`.
2. Serialize each descriptor as 52 bytes (`type u32, flags u32, version u32, size u64, blake3[32]`) and compute `sec_root = BLAKE3-256(records)`.
3. Construct the 64-byte message:
   - `[0..15]`: `"HEF-SIG-V1\0\0\0\0\0\0"`
   - `[16..47]`: `sec_root` (`32 bytes`)
   - `[48..51]`: `entry_func` (`uint32_t`)
   - `[52..53]`: `format_major` (`uint16_t`)
   - `[54..55]`: `format_minor` (`uint16_t`)
   - `[56..59]`: `flags & ~HEF_CONTAINER_FLAG_SIGNED` (`uint32_t`)
   - `[60..63]`: `0` (`uint32_t`)
4. Sign/verify that 64-byte message directly with **RFC 8032 PureEd25519** (SHA-512 internal).

`hef_container_decode` automatically verifies the signature whenever `HEF_SEC_SIGNATURE` is present and fails closed with `HEF_ERR_SIG` if invalid. Passing `--require-sig` (and optionally `--pubkey <file.pub>`) to `hef verify`, `hef run`, or `hef-launcher` rejects unsigned containers or untrusted keys before execution.

---

## 2. Fast Path Map (`FPM1`)

The **Fast Path Map** enables single-pass linear code generation and capability specialization without rescanning or reconstructing CFG metadata on cold start.

### 2.1 Binary Layout

- **Fixed Header (`48 bytes`)**:
  - `[0..3]` `magic`: `"FPM1"` (`HEF_FPM_MAGIC = 0x314D5046U`)
  - `[4..7]` `version`: `uint32_t` (`1`, `HEF_FPM_VERSION`)
  - `[8..11]` `entry_func`: `uint32_t`
  - `[12..15]` `func_count`: `uint32_t`
  - `[16..19]` `total_insts`: `uint32_t`
  - `[20..23]` `call_edge_count`: `uint32_t`
  - `[24..27]` `bb_boundary_count`: `uint32_t`
  - `[28..31]` `struct_checksum`: `uint32_t` computed by `hef_xor_fold32` (**SaRCAsm** `hef_asm_xor_fold32`) over bytes `[32..end)` of the serialized FPM buffer
  - `[32..39]` `mandatory_caps`: `uint64_t` (`HEF_CAP_*` bitmask required by the program)
  - `[40..47]` `optional_hw_caps`: `uint64_t` (optional acceleration capabilities, e.g. `HEF_CAP_SIMD_F32`)
- **Per-Function Descriptors (`func_count * 64 bytes`, `hef_fpm_func_t`)**:
  - `func_id` (`u32`), `inst_count` (`u32`), `bb_count` (`u32`), `callee_offset` (`u32`), `callee_count` (`u32`), `frame_size` (`u32`)
  - `param_count` (`u8`), `max_scalar_reg` (`u8`), `max_vec_reg` (`u8`), `startup_priority` (`u8`)
  - `op_counts[4]` (`uint32_t[4]`): `[ALU, MEM, CTRL, SIMD]` histogram from `hef_scan_opcodes` (**SaRCAsm** `hef_asm_scan_opcodes`)
  - `reserved` (`u32`), `cap_mask` (`u64`), `code_checksum` (`u64` from `hef_hla_checksum` / **SaRCAsm** `hef_asm_hla_checksum`)
- **Trailing Tables**:
  - `call_edge_count * 4 bytes`: flat `uint32_t` array of callee function indices
  - `bb_boundary_count * 4 bytes`: flat `uint32_t` array of packed basic-block start markers `(func_id << 16) | inst_idx`

On decode, `hef_container_decode` recomputes the Fast Path Map from the decoded HLA section and rejects any container whose stored FPM diverges in function count, instruction count, call edges, basic blocks, or `struct_checksum` (`HEF_ERR_CORRUPT`).

---

## 3. `.self` Compatibility Wrapper

`.self` wraps a verified `.hef` container inside a tamper-evident **`slibz` `.slz` LZ4 archive** (identified by magic `"SLZ\x1a"`) so distribution policies or OS file associations can inspect outer metadata while passing the inner `.hef` transparently to `hef run`, `hef verify`, `hef inspect`, or `hef-launcher`.

### 3.1 Archive Members

| Archive Path | Encoding | Contents |
| --- | --- | --- |
| `hefself/manifest.self.json` | UTF-8 `sJson` | `schema` (`"hef.self.v1"`), `app_id`, `policy`, `inner_file` (`"payload.hef"`), `inner_blake3`, `inner_bytes`, `producer` |
| `hefself/payload.hef` | Binary `.hef` | Exact unmodified bytes of the inner `.hef` container |

`hef_self_unwrap_to_mem` unpacks the `.slz` archive into a temporary directory, validates the `sJson` manifest (`schema`, `inner_file`, `inner_bytes`, `inner_blake3`), and verifies that `BLAKE3-256(payload.hef) == inner_blake3` before exposing the inner `.hef` bytes.

---

## 4. Native Code Cache Key & Strict W^X Native Output

Every native translation (and VM-cached canonical bytecode payload) is stored in a **FastCi Content-Addressable Storage (CAS)** backed by `slibz` LZ4 blobs and `sJson` entry metadata (`hef-meta/<key>.json` + materialized executable `bin/<key>.elf` on Linux, `bin/<key>.macho` on macOS, or `bin/<key>.exe` on Windows). Sandboxed per-`app_id` KV state for SDK ABI v1.2 is stored separately under `<cache-dir>/state/<blake3(app_id)[0..31]>.json`.

### 4.1 Deterministic Cache Key

```text
cache_key = BLAKE3-256(
    "hef.cache.key.v1"   ||
    hef_container_blake3 ||
    hla_major            ||
    hla_minor            ||
    compiler_version     ||  # e.g. "hef/0.2.0"
    backend_version      ||  # e.g. "x86_64-elf64-v1", "aarch64-macho64-v1", "x86_64-pe64-v1", or "hef-vm-v1"
    target_isa           ||
    cpu_features         ||  # HEF_HW_FEAT_* bitmask (0 under --profile scalar)
    os_abi               ||  # fci_os_host_name()
    runtime_abi          ||  # "hef-sdk-abi-v1"
    optimization_profile     # simd | scalar
)
```

### 4.2 Strict W^X Native Emission (Linux ELF64, macOS Mach-O 64-bit & Windows PE32+)

Native backends (`src/backend/backend_x86_64.c`, `src/backend/backend_aarch64.c`) emit standalone static executables with strict W^X enforcement across all three desktop operating systems:

- **Linux ELF64 (`src/backend/elf64_emit.c`)**:
  - **Segment 0 (`PT_LOAD`, `PF_R | PF_X`)**: Page-aligned ELF headers + native machine code + `.rodata` (never writable).
  - **Segment 1 (`PT_LOAD`, `PF_R | PF_W`)**: Page-aligned zero-initialized scratch memory (`HEF_SCRATCH_MEM_BYTES`, never executable).
  - **Segment 2 (`PT_GNU_STACK`, `PF_R | PF_W`)**: Explicitly non-executable stack (`PF_X` cleared).
- **macOS Apple Silicon Mach-O 64-bit (`src/backend/macho64_emit.c`)**:
  - `MH_MAGIC_64` / `CPU_TYPE_ARM64` / `MH_EXECUTE` / `MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE` with 16 KiB page alignment.
  - **`__PAGEZERO`** (`prot=0`), **`__TEXT`** (`R|X`, never writable), **`__DATA`** (`R|W` zerofill scratch memory, never executable), **`__LINKEDIT`** (`R`), `LC_MAIN`, `LC_LOAD_DYLINKER` (`/usr/lib/dyld`), `LC_LOAD_DYLIB` (`/usr/lib/libSystem.B.dylib`).
  - **Embedded Ad-Hoc `LC_CODE_SIGNATURE`**: Deterministic SHA-256 `CodeDirectory` v`0x20400` (`CS_ADHOC | CS_LINKER_SIGNED`, 4 KiB pages) accepted natively by Apple's kernel and `codesign --verify --strict` without shelling out to external tools.
- **Windows x64 PE32+ (`src/backend/pe64_emit.c`)**:
  - 100% RIP-relative position-independent PE32+ console executable (`Subsystem = WINDOWS_CUI`, `DllCharacteristics = HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT`).
  - **`.text`** (`R|X`, never writable), **`.rdata`** (`R` only, containing the `KERNEL32.dll` IAT covered by `DataDirectory[12]`, Import Directory, ILT, Hint/Name table, and program `.rodata`), **`.data`** (`R|W`, uninitialized scratch memory, never executable).
  - Minimal 5-function `KERNEL32.dll` IAT (`ExitProcess`, `GetStdHandle`, `WriteFile`, `QueryPerformanceCounter`, `QueryPerformanceFrequency`) with zero external CRT or linker dependency.

At runtime, no `RWX` pages are ever mapped; generated native binaries (`bin/<key>.elf` on Linux, `bin/<key>.macho` on macOS, `bin/<key>.exe` on Windows) are written atomically and verified against their recorded `native_blake3` before execution. Programs requiring interactive Desktop GUI or SDK ABI v1.1/v1.2 hostcalls (`id >= 16`, such as `HEF_SDK_UI_*`, `HEF_SDK_RES_*`, `HEF_SDK_KV_*`, `HEF_SDK_SIG_INFO`, `HEF_SDK_TIME_MS`, `HEF_SDK_HOST_INFO`) execute via the deterministic Canonical HLA VM (`hef-vm-v1`) with the same FastCi CAS verification pipeline.
