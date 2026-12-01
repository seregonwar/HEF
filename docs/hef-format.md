# HEF Container, Fast Path Map & `.self` Format Specification

This document specifies the binary container format (`.hef`), the **Fast Path Map** (`FPM1`), and the optional **`.self`** compatibility wrapper implemented in `src/format/`.

---

## 1. `.hef` Binary Container (`HEF0`)

All integer fields are little-endian. The maximum accepted container size is `64 MiB` (`HEF_MAX_CONTAINER_BYTES`), enforced before decompression or allocation.

### 1.1 Fixed Header (64 bytes)

| Offset | Size | Field | Description |
| --- | ---: | --- | --- |
| `0x00` | 4 | `magic` | `"HEF0"` (`0x48 0x45 0x46 0x30`) |
| `0x04` | 2 | `format_major` | Major format version (`0`) |
| `0x06` | 2 | `format_minor` | Minor format version (`1`) |
| `0x08` | 4 | `flags` | Bit 0: source used Superset mode before canonicalization |
| `0x0C` | 4 | `section_count` | Number of section table entries (`<= 16`) |
| `0x10` | 4 | `header_crc32c` | Hardware-accelerated CRC32C of bytes `[0x00..0x3F]` with this field zeroed |
| `0x14` | 4 | `reserved` | Must be `0` |
| `0x18` | 8 | `payload_bytes` | Total byte length of all section payloads following the section table |
| `0x20` | 32 | `payload_blake3` | **BLAKE3-256** digest covering the entire section table + all section payloads |

### 1.2 Section Directory (`32 bytes` per entry)

Immediately following the 64-byte header is an array of `section_count` descriptors:

| Offset | Size | Field | Description |
| --- | ---: | --- | --- |
| `0x00` | 4 | `type` | Section type enum (`hef_sec_type_t`) |
| `0x04` | 4 | `codec` | `0 = raw`, `1 = slibz LZ4` (`SLZ_CODEC_LZ4` via `fci_archive_pack`) |
| `0x08` | 8 | `offset` | Byte offset from start of container (checked monotonic, non-overlapping, in-bounds) |
| `0x10` | 8 | `stored_size` | Byte length stored on disk |
| `0x18` | 4 | `raw_size` | Uncompressed byte length (bounded by `HEF_MAX_SECTION_BYTES`) |
| `0x1C` | 4 | `raw_crc32c` | CRC32C of uncompressed section bytes |

### 1.3 Standard Sections

| Type ID | Name | Encoding | Contents |
| ---: | --- | --- | --- |
| `1` | `MANIFEST` | `sJson` UTF-8 | `app_id`, `format_version`, `hla_version`, `source_mode`, `required_abi`, `security_policy`, `mandatory_caps`, `optional_hw_caps` |
| `2` | `FAST_PATH_MAP` | Binary (`FPM1`) | Pre-indexed function table, basic-block boundary count, call-graph edge count, per-function instruction class histogram, startup priority, structural fold-32 checksum |
| `3` | `HLA_CODE` | Binary (LZ4) | Canonical HLA bytecode (`hef_hla_func_t` metadata + `hef_hla_inst_t` instruction streams, verified strictly before emission and on load) |
| `4` | `RODATA` | Binary (LZ4) | Immutable string/constant pool referenced by `HLA_OP_LOAD_RODATA` |
| `5` | `RESOURCES` | Binary (LZ4) | Optional embedded application assets (`--resources <file>`) |
| `6` | `SIGNATURE` | Binary | Optional detached cryptographic metadata envelope |

---

## 2. Fast Path Map (`FPM1`)

The **Fast Path Map** enables single-pass linear code generation and capability specialization without rescanning or reconstructing CFG metadata on cold start.

### 2.1 Binary Layout

- **Magic**: `"FPM1"` (`4 bytes`)
- **Version**: `uint16_t` (`1`)
- **Counts**: `func_count`, `total_insts`, `bb_boundary_count`, `call_edge_count`
- **Capabilities**: `mandatory_caps` (`uint64_t`) and `optional_hw_caps` (`uint64_t`, e.g. `HEF_HW_FEAT_SSE2`, `HEF_HW_FEAT_NEON`)
- **Structural Checksum (`struct_checksum`)**: Computed by the **SaRCAsm** `hef_asm_fpm_fold32` kernel (and cross-checked on load against the decoded HLA program)
- **Per-Function Descriptors (`hef_fpm_func_t`)**:
  - `func_index`, `inst_offset`, `inst_count`, `bb_count`, `call_count`, `max_vreg`, `max_vvec`, `startup_priority`, `flags`
  - `op_counts[4]`: `[ALU, MEM, CTRL, SIMD]` instruction class histogram

On decode, `hef_container_decode` recomputes the Fast Path Map from the decoded HLA section and rejects any container whose stored FPM diverges in instruction count, function count, or structural checksum (`HEF_ERR_CORRUPT`).

---

## 3. `.self` Compatibility Wrapper

`.self` wraps an unmodified `.hef` container in a small, self-describing envelope so deployment policies or OS file associations can inspect outer metadata while passing the inner `.hef` transparently to `hef run`, `hef verify`, or `hef inspect`.

| Offset | Size | Field | Description |
| --- | ---: | --- | --- |
| `0x00` | 8 | `magic` | `"HEFSELF1"` |
| `0x08` | 4 | `flags` | Wrapper flags |
| `0x0C` | 4 | `meta_len` | Byte length of `sJson` wrapper metadata |
| `0x10` | 8 | `payload_len` | Byte length of wrapped `.hef` payload |
| `0x18` | 32 | `inner_blake3` | **BLAKE3-256** digest of the inner `.hef` container |
| `0x38` | `meta_len` | `meta_json` | UTF-8 `sJson` envelope (`format`, `policy`, `inner_blake3`) |
| `...` | `payload_len` | `hef_bytes` | Exact bytes of the inner `.hef` container |

`hef_self_unwrap_to_mem` validates the magic, bounds, JSON metadata, and `inner_blake3` digest before exposing the inner `.hef` payload.

---

## 4. Native Code Cache Key & W^X ELF64 Output

Every native translation is stored in a **FastCi Content-Addressable Storage (CAS)** backed by `slibz` LZ4 blobs and `sJson` entry metadata (`hef-meta/<key>.json` + materialized executable `bin/<key>.elf`).

### 4.1 Deterministic Cache Key

```text
cache_key = BLAKE3-256(
    "hef-native-v1"      ||
    hef_container_blake3 ||
    hla_version          ||
    backend_version      ||
    target_isa           ||
    effective_hw_caps    ||
    os_abi               ||
    runtime_abi          ||
    optimization_profile
)
```

### 4.2 Strict W^X ELF64 Emission

Native backends (`src/backend/backend_x86_64.c`, `src/backend/backend_aarch64.c`) emit standalone static Linux ELF64 executables via `src/backend/elf64_emit.c`:

- **Segment 0 (`PT_LOAD`, `PF_R | PF_X`)**: Page-aligned read+execute code segment (never writable).
- **Segment 1 (`PT_LOAD`, `PF_R`)**: Page-aligned read-only `.rodata` segment (never writable, never executable).
- **Segment 2 (`PT_GNU_STACK`, `PF_R | PF_W`)**: Explicitly non-executable stack (`PF_X` cleared).

At runtime, no RWX pages are ever mapped; generated native binaries are written atomically (`0700`) and verified against their recorded `native_blake3` before execution.
