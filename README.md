# HEF | Heterogeneous Executable Format
## A proposal for architecture- and platform-independent native software distribution

**Technical paper | preliminary architectural proposal**  
**Version:** 0.1 | December 2026  
**Status:** Concept / research proposal

---

## Abstract

This paper presents HEF (*Heterogeneous Executable Format*), a proposed executable format and runtime designed to separate software distribution from the specific CPU architecture and operating system on which a program will run. The goal is to let developers produce a single artifact from C, C++, or Rust source code, avoiding the need to distribute a separate build for every operating-system and architecture combination.

HEF is not intended to reproduce the model of a traditional virtual machine. Instead, the proposal is based on an intermediate representation with precisely defined semantics, an instruction layer called HLA (*High-Level Assembly*), an execution map called the *Fast Path Map*, and a host-specific component that translates the program into native machine code. Generated code is stored in a persistent cache so that translation primarily occurs during the first launch or installation. Subsequent launches can reuse the previously generated machine code, avoiding interpretation and repeated translation during execution.

The proposal defines two HLA modes: **Classic**, which prioritizes explicit control and resembles a virtual-register assembly language, and **Superset**, which provides higher-level primitives to simplify development and give the optimizer more freedom. Both modes converge on a shared canonical representation and the same native backends.

The paper also discusses the potential reuse of infrastructure from the FastCi project, particularly content-addressable storage, hashing, dependency graphs, and artifact management. It examines the container format, caching, ABI design, security, compatibility, technical limitations, and an incremental prototyping roadmap. HEF is an engineering and research proposal: native-level performance and low startup overhead are goals to be validated experimentally, not results already demonstrated.

**Keywords:** heterogeneous executables, HLA, AOT compilation, binary translation, runtime, persistent cache, C, C++, Rust, LLVM, Mach-O, ELF, PE.

---

## 1. Introduction

Native software distribution remains strongly tied to the target platform. An application written in C, C++, or Rust generally has to be compiled for a specific architecture, operating system, and often a particular ABI. A project that aims to support Windows, Linux, and macOS on both x86-64 and ARM64 must therefore manage multiple targets, toolchains, configurations, dependencies, and build pipelines.

This fragmentation is understandable: hardware architectures do not share the same instruction set, and operating systems expose different interfaces for processes, memory, filesystems, threads, networking, and system services. However, a substantial portion of application logic is not inherently dependent on these differences. Many applications perform conceptually identical operations, yet they must be compiled and distributed in different forms because executable formats and machine code are platform-specific.

HEF originates from the idea of separating these two layers. Developers should be able to describe application logic through a common SDK and produce a heterogeneous artifact. The component installed on the target system would adapt that artifact to the actual environment, translating its instructions and connecting it to the available services.

The ambition is not to eliminate differences between operating systems or processors. It is to move the management of those differences from each project's build process into a shared runtime and backend infrastructure.

## 2. Design goals and principles

HEF is based on the following goals:

1. **A single distributable artifact.** The application pipeline should produce one HEF file independent of the OS/CPU combination.
2. **Native-oriented application code.** The model must support the generation of directly executable machine code, without a permanent interpreter in the instruction execution path.
3. **Primarily one-time translation.** Adaptation costs should be concentrated in the first launch or installation, with persistent reuse of the result.
4. **Cross-platform SDK.** Applications should use common APIs for portable services, leaving platform-specific implementations to the runtime.
5. **Adjustable control.** Developers should be able to choose between an explicit HLA level and a more abstract one.
6. **Extensibility.** The format should support resources, dependencies, metadata, optional modules, and signatures.
7. **Verifiable compatibility.** IR semantics, ABI rules, and format versions must be specified rather than left to backend interpretation.

HEF does not claim that every application can become portable without changes. Code that directly depends on proprietary APIs, drivers, system calls, or non-standard behavior will need HEF abstractions, platform-specific adapters, or optional native modules.

## 3. Overall model

The logical architecture consists of five elements:

- **HEF SDK:** common APIs usable from C, C++, and Rust.
- **HEF Compiler:** frontend and compilation pipeline that transform a program into an HEF representation.
- **HEF Executable:** a portable container including code, manifest, dependencies, resources, and metadata.
- **HEF Host Runtime:** an operating-system-specific component that loads the artifact, detects machine capabilities, translates the code, and manages execution.
- **Native Code Cache:** persistent storage for translation results, indexed through content-addressed keys.

The conceptual build flow is:

`C / C++ / Rust → HEF Compiler → HLA / Portable Representation → application.hef`

The first-execution flow is:

`application.hef → Host Runtime → Fast Path Map → HLA lowering / code generation → native code cache → execution`

Subsequent launches should follow a shorter path:

`application.hef → cache validation → native code mapping → linking / relocations → execution`

The runtime should not interpret every instruction during normal execution. Once machine code has been generated and validated, control passes directly to native code, with the runtime involved only for services, transitions, and operations defined by the ABI.

## 4. HLA: a two-level intermediate instruction language

HLA (*High-Level Assembly*) is the common instruction layer between compilation and hardware backends. It is not x86 or ARM assembly with different names: it must define ISA-independent semantics, with virtual registers, operations, memory behavior, and control flow described unambiguously.

The proposal defines two modes.

### 4.1 HLA Classic

HLA Classic is the low-level mode, intended for developers who want explicit control over operations and optimization opportunities.

Its potential features include:

- typed virtual registers;
- arithmetic and logical operations;
- load and store;
- branches and control flow;
- comparison operations;
- SIMD primitives;
- atomic and synchronization primitives;
- explicit descriptions of calls and internal calling conventions.

Illustrative example:

```asm
.function calculate
    LOAD    r0, [input_a]
    LOAD    r1, [input_b]
    ADD     r2, r0, r1
    MUL     r3, r2, 4
    STORE   [output], r3
    RETURN
.end
```

Registers such as `r0` and `r1` are virtual: they do not identify physical registers on a particular CPU. The backend performs allocation and maps them to real registers.

Classic should not necessarily expose non-portable physical details, such as registers specific to a single ISA. Native extensions can be provided separately and must be declared in the manifest, with a fallback where required.

### 4.2 HLA Superset

HLA Superset provides higher-level primitives to reduce the number of instructions developers need to describe manually. It may include vector operations, memory primitives, atomic operations, structured parallelism, and constructs that express intent rather than a precise sequence of micro-operations.

An illustrative example:

```asm
.function vector_add
    VEC.ADD.F32  v0, v1, v2
    RETURN v0
.end
```

The backend can translate the same operation into AVX2, AVX-512, NEON, or an equivalent scalar sequence, depending on available capabilities and correctness rules.

### 4.3 Shared canonical representation

The two modes should not become separate ecosystems. The proposal is to lower Superset operations into a shared canonical representation, while retaining some higher-level primitives when doing so allows the backend to perform better optimizations.

The conceptual path is:
```
`HLA Classic ─┐`
`             ├→ Canonical HLA / Optimizer → Native Backend`
`HLA Superset ┘`
```
This provides one set of backends, one semantic validation system, and one machine-code generation model.

### 4.4 Semantics and determinism

Portability requires a rigorous specification. HEF should define at least:

- type widths and signedness;
- overflow behavior;
- conversions and promotions;
- memory alignment and access model;
- atomic-operation semantics;
- memory model and synchronization;
- exception and error behavior;
- floating-point rules and handling of special values;
- internal calling convention;
- behavior of vector operations when the target lacks a specific extension.

Without precise semantics, two backends could generate programs that are both formally valid but produce different results.

## 5. Fast Path Map

Every HEF executable should include a **Fast Path Map**: a metadata structure that helps the runtime quickly understand how to load, specialize, and generate the code.

The map must not be confused with the machine code itself. It is a structured index of the program and its translation opportunities.

Potential fields include:

- function and basic-block indexes;
- dependencies between functions;
- instruction-block boundaries;
- virtual-register and type requirements;
- data-layout information;
- imported calls and symbols;
- alignment constraints;
- required or optional hardware capabilities;
- optimization hints;
- information useful for incremental code generation and caching.

The Fast Path Map should allow the runtime to avoid repeatedly scanning and analyzing the entire program. It could also support selective compilation: for example, generating the code needed for startup first and completing translation of less urgent sections later, provided that behavior remains transparent and does not introduce an interpreter into the hot execution path.

The exact meaning of the fields, map version, and validation rules must be defined in the format specification.

## 6. Runtime and execution model

The host component is the only element that needs direct knowledge of the actual operating system and architecture. Each platform has a host runtime that implements common operations and manages native code generation.

### 6.1 First execution

A possible first-execution flow is:

1. open and validate the HEF container;
2. verify the format version and runtime requirements;
3. read the Fast Path Map;
4. detect the architecture and CPU features;
5. select the backend and optimization profile;
6. translate HLA into machine code;
7. resolve symbols and dependencies;
8. generate relocations and runtime metadata;
9. store artifacts in the cache;
10. map and launch native code.

The goal is to keep warm-up sufficiently short that users do not find it disruptive. This cannot be guaranteed without measurement: it depends on application size, optimization complexity, the number of functions needed at startup, and device performance.

### 6.2 Subsequent launches

When the cache is valid, the runtime should avoid translation. The path can be limited to:

1. validate executable identity and cache compatibility;
2. retrieve native code blocks;
3. apply required relocations;
4. configure memory protections;
5. resolve any dynamic dependencies;
6. transfer control to native code.

The cache does not necessarily eliminate every startup cost: loading, linking, initialization, mapping, and operating-system interactions remain. The goal is to eliminate repeated recompilation and make subsequent startup comparable to that of an equivalent native program.

### 6.3 Instruction selection

The runtime can select different paths according to CPU capabilities. A function may have multiple HLA implementations or lowering strategies. For example, a vector operation can be implemented with AVX2, AVX-512, NEON, or a scalar sequence.

The manifest and Fast Path Map should distinguish mandatory requirements from optional optimizations. An optional feature must not become a compatibility failure on a device that does not support it.

## 7. Persistent caching and FastCi reuse

A strategic aspect of the proposal is the potential reuse of infrastructure developed in the FastCi project. HEF should not depend on the entire CI/CD system, but it could share independent infrastructure modules.

Natural candidates include:

- content-addressable storage (CAS);
- hashing and artifact identification;
- dependency graphs and invalidation;
- compression and deduplication;
- artifact management;
- potentially, compilation-task scheduling.

The idea is to extract or expose these components as reusable shared libraries, while keeping FastCi and HEF as separate products.

### 7.1 Cache keys

A native-code cache cannot be indexed only by the source-file hash. The result depends on several factors. A conceptual key could be:

```text
HASH(
    executable_hash,
    hla_version,
    compiler_version,
    backend_version,
    target_isa,
    cpu_features,
    os_abi,
    runtime_abi,
    optimization_profile
)
```

This way, changes to the program, compiler, backend, HLA semantics, or relevant system characteristics invalidate only the affected artifacts.

### 7.2 Cache layers

It is useful to distinguish at least three categories:

| Layer | Contents |
|---|---|
| Compiler cache | Results of transformations and compilation stages |
| Native code cache | Machine code generated for the target |
| Runtime metadata cache | Relocations, symbols, layouts, and loading information |

The CAS can provide the shared foundation for storing these elements. HEF must still define their validity rules and semantic keys.

### 7.3 Cache sharing between CI and devices

An interesting extension is to allow the build pipeline to generate some native artifacts in advance for known targets, while the local runtime completes specialization according to the actual machine features.

This does not mean that the executable must contain every native variant. The container can include only a portable representation and, optionally, some precompiled implementations.

A cache shared between CI and runtime requires a secure protocol, artifact verification, and careful version management. Machine code downloaded from or received from another host must be treated as untrusted until verified.

## 8. SDK and operating-system abstraction

The instruction format alone does not solve API portability. A program can be ISA-independent and still depend on Win32, POSIX, or Darwin.

HEF should therefore provide an SDK exposing common interfaces for frequently used services:

- filesystem;
- input/output;
- threads and synchronization;
- networking;
- memory;
- time and timers;
- processes and services;
- logging;
- graphics primitives or optional interfaces.

The runtime implements these interfaces through operating-system-specific backends.

The design principle should be to avoid forcibly abstracting every feature. Common APIs cover portable use cases; specific extensions allow access to capabilities that are not universally available.

For example, a graphical application could use a common high-level interface, while an application requiring advanced GPU features could explicitly request Vulkan, DirectX, or Metal through an extension.

### 8.1 ABI

Cross-module compatibility is a central issue. C++ exposes complexities related to name mangling, object layout, exceptions, RTTI, and standard-library ABIs. Rust has its own conventions and runtime requirements.

An initial version should therefore define a stable ABI, preferably based on C interfaces, with explicit rules for:

- types and layouts;
- ownership and lifetime;
- allocation and deallocation;
- error handling;
- calls between modules;
- callbacks;
- synchronization.

C++, Rust, and other languages can provide ergonomic wrappers, but the common binary boundary should remain simple and documented.

## 9. Container format

HEF should distinguish the executable representation from the distribution container. A possible conceptual structure is:

```text
application.hef
├── HEADER
├── MANIFEST
├── FAST_PATH_MAP
├── PORTABLE_CODE
├── HLA_CODE
├── IMPORTS
├── RESOURCES
├── OPTIONAL_NATIVE_MODULES
└── SIGNATURE
```

The manifest can declare:

- application identifier;
- format version;
- minimum runtime version;
- required ABI;
- mandatory and optional features;
- modules and dependencies;
- requested capabilities;
- security policy;
- section hashes.

The container should support extensions without compromising compatibility with existing parsers. Sections must be identifiable, versioned, and verifiable.

### 9.1 External container

An outer wrapper can also be provided, for example:

```text
application.self
└── application.hef
```

The wrapper could add:

- encryption;
- signing and authentication;
- compression;
- distribution metadata;
- launch policies;
- integrity verification;
- content protection.

The internal format would remain independent of the distribution system. This model is conceptually similar to wrapping an executable in a container, as happens in some console ecosystems, but it does not imply that HEF can directly use proprietary formats or mechanisms from those platforms.

Encryption must not be confused with execution security: once loaded, code must still be validated, and keys must be managed under an explicit trust model.

## 10. Performance and measurable goals

HEF's primary performance proposition is that translation costs are incurred mainly once and do not recur at every launch.

The performance goal is therefore twofold:

- **Cold start:** the first launch must complete translation and preparation within an acceptable time.
- **Warm start:** subsequent launches should reuse machine code and have a cost close to that of an equivalent native executable.

It is not correct to assume in advance that HEF will always be as fast as an optimized native build. The result depends on compiler quality, HLA representation, optimizations, caching, and runtime behavior.

The initial benchmark should compare:

1. an optimized native build using Clang or GCC;
2. the first HEF execution without a cache;
3. the second HEF execution with a warm cache;
4. an optional HEF build with precompiled artifacts supplied by CI.

Measurements should include:

- total startup time;
- time spent translating;
- linking and relocation time;
- loading time;
- HEF file size;
- cache size;
- code throughput and latency;
- memory consumption;
- performance across multiple architectures.

For credible results, tests must use equivalent configurations, reproducible workloads, multiple iterations, and a separation between startup costs and program performance.

## 11. Security

HEF introduces a component capable of generating and loading machine code. This carries significant security responsibilities.

The main areas include:

- strict validation of headers, sections, and lengths;
- signature and integrity verification;
- protection against modified cache artifacts;
- process isolation and capabilities;
- secure dependency handling;
- memory-corruption protection;
- prevention of code injection;
- executable-page management;
- compliance with operating-system policies.

The runtime should enforce a W^X model, avoiding pages that are simultaneously writable and executable, and respect protections provided by the operating system. Dynamic code generation may be restricted by platform security policies or system characteristics. In such cases, the runtime will need compatible paths, such as ahead-of-time generation and loading signed artifacts, where permitted.

The local cache must be treated as potentially mutable input. A hash identifies content but does not establish its provenance. Signatures, trust policies, and compatibility checks are therefore required.

## 12. Limitations and open questions

HEF does not eliminate portability complexity: it centralizes it and makes it reusable.

Several issues still require design work and experimentation:

1. **IR semantics:** define a stable and sufficiently expressive model.
2. **Code quality:** ensure that backends produce competitive code compared with native compilers.
3. **Cold start:** keep the cost of first-time translation within acceptable limits.
4. **ABI and libraries:** establish a portable binary boundary for different languages.
5. **Systems with restricted JIT:** support environments that prohibit or restrict dynamic code generation.
6. **Drivers and proprietary APIs:** define how to interact with non-portable features.
7. **Debugging:** preserve symbols, stack traces, profiling, and analysis tools across translation.
8. **Updates:** correctly invalidate caches and artifacts after runtime or system updates.
9. **Distribution:** decide whether the runtime is preinstalled, included in a native launcher, or distributed separately.
10. **Long-term compatibility:** version the format and instruction set without making existing executables obsolete.

A further issue concerns inline assembly. HEF cannot automatically make a CPU-specific assembly block portable. Developers will need to use HLA or provide architecture-specific implementations accompanied by fallbacks and explicit requirements.

## 13. Prototyping roadmap

It is preferable to validate the execution model first, without immediately attempting to support all of C++, Rust, and every operating system.

### Phase 1 | Minimal specification

- define the HEF format;
- define the initial HLA Classic semantics;
- define a minimal subset of HLA Superset;
- define types and memory behavior;
- define the manifest and versioning.

### Phase 2 | Compiler/runtime prototype

- limited C frontend;
- HEF generation;
- Linux runtime;
- initial x86-64 backend;
- translation and native code generation;
- execution of a demonstration program.

### Phase 3 | Persistent cache

- integrate the CAS shared with FastCi;
- content-addressed keys;
- cache validation;
- loading previously generated code;
- cold-start and warm-start tests.

### Phase 4 | Second architecture

- ARM64 backend;
- run the exact same HEF artifact on x86-64 and ARM64;
- verify correctness;
- compare against equivalent native builds.

### Phase 5 | SDK and operating systems

- stable C ABI;
- filesystem, thread, and networking APIs;
- Windows and macOS host runtimes;
- C++ and Rust wrappers;
- packaging and signing.

### Phase 6 | Ecosystem

- HEF modules;
- shared dependencies;
- debugging and profiling tools;
- remote cache;
- external containers and distribution policies.

The first decisive milestone should be very specific: compile a C program once on Linux x86-64, transfer the exact same HEF file to Linux ARM64, generate machine code on first launch, and verify that no new translation occurs on the second launch. The result must be compared with an equivalent native build.

## 14. Relationship to existing technologies

HEF occupies an area already explored by several technologies, but combines distinct goals.

- **LLVM IR** provides an intermediate representation and multiple backends, but is not by itself a stable executable distribution format and runtime.
- **WebAssembly** provides a portable format and sandboxed execution model, but adopts a different execution model and does not coincide with HEF's goal of generating and persistently caching native machine code.
- **Java bytecode and .NET IL** provide portability through managed runtimes and compilation/JIT, with more structured runtime and memory models.
- **Universal Binary** groups multiple native binaries into one container, but does not eliminate the need to produce target-specific variants.
- **QEMU and binary-translation systems** demonstrate that adaptation between ISAs is possible, but may have goals and costs different from those of a format designed from the outset for translation and persistent caching.

HEF should be evaluated against its concrete specification, not merely by nominal similarity to these technologies. Its potential novelty lies in the combination: a single artifact, two-level HLA, Fast Path Map, host-specific runtime, native code generation, and persistent caching that can share infrastructure with the build system.

## 15. Conclusion

HEF proposes rethinking the boundary between compilation, distribution, and execution of native software. Instead of producing a different binary for every platform, developers would produce a heterogeneous artifact containing a portable representation of the program and the information required by the runtime to adapt it to the machine.

The combination of HLA Classic and HLA Superset aims to provide both control and productivity. The Fast Path Map gives the runtime a structured description of the program and its specialization opportunities. Translation into native machine code takes place on the target system, while a persistent cache allows the result to be reused on subsequent launches.

Reusing FastCi infrastructure can reduce the work required for storage, hashing, dependency tracking, and artifact management. Keeping HEF and FastCi separate while sharing components would preserve the independence of both projects.

The main challenge is not creating a new binary container. It is defining precise intermediate semantics, a stable ABI, efficient backends, and a secure runtime while keeping first-time translation costs acceptable. If these goals are demonstrated through prototypes and reproducible benchmarks, HEF could provide an interesting foundation for a new approach to native cross-platform software distribution.

The guiding principle can be summarized as follows:

> **One artifact to distribute, a machine-independent representation, native code generated for the host, and persistent reuse.**

---

## Appendix A | Terminology

| Term | Definition |
|---|---|
| HEF | Heterogeneous Executable Format / Framework |
| HLA | High-Level Assembly, an ISA-independent instruction representation |
| HLA Classic | Low-level HLA mode with explicit control |
| HLA Superset | HLA mode with higher-level primitives |
| Fast Path Map | Structured metadata for accelerating analysis, specialization, and loading |
| Host Runtime | Component specific to the operating system and architecture |
| Native Code Cache | Persistent cache of generated machine code |
| CAS | Content-addressable storage |
| ABI | Application Binary Interface |

## Appendix B | Proposed non-negotiable principles

1. The runtime must not interpret every instruction during the normal execution path.
2. Generated code must be native machine code for the host.
3. The cache must be deterministically invalidatable.
4. HLA must have formally defined semantics.
5. HLA Classic and Superset must share the backend.
6. Module interfaces must use a stable ABI.
7. CPU-specific optimizations must not compromise artifact portability.
8. Generated-code and cache security must be part of the design from the beginning.
9. Performance must be demonstrated through benchmarks against equivalent native builds.
10. The format must be versioned and designed to evolve.

## Note on proposal status

This document formalizes a preliminary architectural concept. It is not a complete implementable specification, nor does it claim that an HEF compiler, runtime, or benchmark already exists. The names, structures, and flows described are proposals to be validated through prototypes, compatibility testing, security analysis, and performance measurements.
