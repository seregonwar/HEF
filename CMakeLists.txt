# HEF - Heterogeneous Executable Format & Host Runtime (C11 + SaRCAsm, Fil-C + Native)
# Copyright (c) 2026 Seregon.
# SPDX-License-Identifier: GPL-3.0-only
cmake_minimum_required(VERSION 3.18)
project(HEF VERSION 0.2.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

option(HEF_ASM      "Enable architecture-specific Assembly kernels (SaRCAsm-compatible)" ON)
option(HEF_DESKTOP  "Build native OS desktop window backends and hef-launcher" ON)
option(HEF_SANITIZE "Enable AddressSanitizer + UndefinedBehaviorSanitizer (native builds)" OFF)
option(HEF_FUZZ     "Build Clang libFuzzer harnesses under fuzz/" OFF)
option(HEF_TESTS    "Build HEF unit, differential, container, and runtime test suite" ON)

set(HEF_FASTCI_DIR "" CACHE PATH "Optional path to an existing local FastCi checkout (with submodules)")
set(HEF_FASTCI_GIT_URL "https://github.com/seregonwar/FastCi.git" CACHE STRING "FastCi Git URL")
set(HEF_FASTCI_GIT_TAG "cbbeefe89d369377fdb5fdb0b8d12b8bf4491920" CACHE STRING "Pinned FastCi commit SHA")

# ---- Auto-detect Fil-C compiler (__FILC__) ----
include(CheckCSourceCompiles)
check_c_source_compiles("
#ifndef __FILC__
#error not fil-c
#endif
int main(void) { return 0; }
" HEF_IS_FILC)

if(HEF_IS_FILC)
  message(STATUS "HEF: Detected Fil-C memory-safe C compiler (InvisiCaps + FUGC + SaRCAsm)")
else()
  message(STATUS "HEF: Native C compiler detected (${CMAKE_C_COMPILER_ID})")
endif()

# ---- Infrastructure dependencies: FastCi (fastci_core), slibz (slz), sJson (fastci_sjson) ----
# FastCi vendors pinned upstream commits of slibz and sJson with Fil-C memory-safe units.
set(FASTCI_ASM      ${HEF_ASM}      CACHE BOOL "" FORCE)
if(HEF_SANITIZE OR HEF_FUZZ)
  set(FASTCI_SANITIZE ON            CACHE BOOL "" FORCE)
else()
  set(FASTCI_SANITIZE OFF           CACHE BOOL "" FORCE)
endif()
set(FASTCI_FUZZ     OFF             CACHE BOOL "" FORCE)
set(FASTCI_TESTS    OFF             CACHE BOOL "" FORCE)
set(FASTCI_SLZ_ZSTD OFF             CACHE BOOL "" FORCE)

if(HEF_FASTCI_DIR)
  message(STATUS "HEF: Using local FastCi checkout: ${HEF_FASTCI_DIR}")
  add_subdirectory("${HEF_FASTCI_DIR}" "${CMAKE_BINARY_DIR}/_deps/fastci-build" EXCLUDE_FROM_ALL)
else()
  include(FetchContent)
  if(CMAKE_VERSION VERSION_GREATER_EQUAL "3.28")
    FetchContent_Declare(
      fastci
      GIT_REPOSITORY "${HEF_FASTCI_GIT_URL}"
      GIT_TAG        "${HEF_FASTCI_GIT_TAG}"
      GIT_SUBMODULES_RECURSE TRUE
      EXCLUDE_FROM_ALL
    )
    FetchContent_MakeAvailable(fastci)
  else()
    FetchContent_Declare(
      fastci
      GIT_REPOSITORY "${HEF_FASTCI_GIT_URL}"
      GIT_TAG        "${HEF_FASTCI_GIT_TAG}"
      GIT_SUBMODULES_RECURSE TRUE
    )
    FetchContent_GetProperties(fastci)
    if(NOT fastci_POPULATED)
      FetchContent_Populate(fastci)
      add_subdirectory("${fastci_SOURCE_DIR}" "${fastci_BINARY_DIR}" EXCLUDE_FROM_ALL)
    endif()
  endif()
endif()

# ---- HEF Assembly kernels (SaRCAsm ELF x86_64 & ARM64) ----
set(HEF_ASM_SOURCES "")
if(HEF_ASM)
  if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|AMD64|amd64)$" AND NOT WIN32 AND NOT APPLE)
    set(HEF_ASM_SOURCES src/asm/x86_64.s)
  elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|arm64|ARM64)$" AND NOT WIN32 AND NOT APPLE)
    set(HEF_ASM_SOURCES src/asm/aarch64.s)
  endif()

  if(HEF_ASM_SOURCES)
    enable_language(ASM)
    message(STATUS "HEF: Enabling SaRCAsm Assembly kernels: ${HEF_ASM_SOURCES}")
  else()
    message(STATUS "HEF: Using portable C11 reference kernels on ${CMAKE_SYSTEM_NAME}/${CMAKE_SYSTEM_PROCESSOR}")
  endif()
endif()

# ---- HEF Core Static Library ----
set(HEF_LIB_SOURCES
  src/core/asm_ref.c
  src/core/hef_crypto.c
  src/hla/hla_ir.c
  src/hla/hla_asm.c
  src/hla/hla_canon.c
  src/hla/hla_verify.c
  src/compiler/c_frontend.c
  src/format/fast_path_map.c
  src/format/hef_container.c
  src/format/self_wrapper.c
  src/backend/elf64_emit.c
  src/backend/macho64_emit.c
  src/backend/pe64_emit.c
  src/backend/backend_x86_64.c
  src/backend/backend_aarch64.c
  src/runtime/hef_cache.c
  src/runtime/hef_vm.c
  src/runtime/hef_runtime.c
  src/desktop/hef_ui_fb.c
  src/desktop/hef_ui_headless.c
)

set(HEF_DESKTOP_SOURCES "")
set(HEF_DESKTOP_LIBS "")
set(HEF_DESKTOP_INCLUDES "")
set(HEF_DESKTOP_DEFS "")

if(HEF_DESKTOP AND NOT HEF_FUZZ AND NOT HEF_IS_FILC)
  if(WIN32)
    list(APPEND HEF_DESKTOP_SOURCES src/desktop/hef_ui_win32.c)
    list(APPEND HEF_DESKTOP_LIBS user32 gdi32 comdlg32 shell32)
    list(APPEND HEF_DESKTOP_DEFS HEF_HAS_NATIVE_UI=1)
    message(STATUS "HEF Desktop: Native Win32 GUI backend enabled")
  elseif(APPLE)
    enable_language(OBJC)
    list(APPEND HEF_DESKTOP_SOURCES src/desktop/hef_ui_cocoa.m)
    list(APPEND HEF_DESKTOP_LIBS "-framework Cocoa")
    list(APPEND HEF_DESKTOP_DEFS HEF_HAS_NATIVE_UI=1)
    message(STATUS "HEF Desktop: Native macOS Cocoa GUI backend enabled")
  else()
    find_package(X11 QUIET)
    if(X11_FOUND)
      list(APPEND HEF_DESKTOP_SOURCES src/desktop/hef_ui_x11.c)
      list(APPEND HEF_DESKTOP_INCLUDES ${X11_INCLUDE_DIR})
      list(APPEND HEF_DESKTOP_LIBS ${X11_LIBRARIES})
      list(APPEND HEF_DESKTOP_DEFS HEF_HAS_X11=1 HEF_HAS_NATIVE_UI=1)
      message(STATUS "HEF Desktop: Native Linux X11 GUI backend enabled")
    else()
      message(STATUS "HEF Desktop: X11 dev headers not found; using headless UI fallback")
    endif()
  endif()
endif()

add_library(hef_core STATIC ${HEF_LIB_SOURCES} ${HEF_DESKTOP_SOURCES} ${HEF_ASM_SOURCES})
target_include_directories(hef_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include ${HEF_DESKTOP_INCLUDES})
target_link_libraries(hef_core PUBLIC fastci_core slz fastci_sjson ${HEF_DESKTOP_LIBS})
if(WIN32)
  target_link_libraries(hef_core PUBLIC bcrypt)
endif()
if(HEF_DESKTOP_DEFS)
  target_compile_definitions(hef_core PUBLIC ${HEF_DESKTOP_DEFS})
endif()

if(HEF_ASM_SOURCES)
  target_compile_definitions(hef_core PUBLIC HEF_USE_ASM=1)
else()
  target_compile_definitions(hef_core PUBLIC HEF_USE_ASM=0)
endif()

# Strict compiler hardening flags on all HEF C11 / ObjC sources
if(MSVC)
  target_compile_options(hef_core PRIVATE
    $<$<COMPILE_LANGUAGE:C>:/W4 /WX /D_CRT_SECURE_NO_WARNINGS /wd4127 /wd4204>
  )
else()
  target_compile_options(hef_core PRIVATE
    $<$<COMPILE_LANGUAGE:C>:
      -Wall -Wextra -Werror -Wpedantic
      -Wshadow -Wconversion -Wsign-conversion
      -Wstrict-prototypes -Wmissing-prototypes
      -Wformat=2 -Wundef -fno-common
    >
  )
  if(APPLE AND HEF_DESKTOP AND NOT HEF_FUZZ)
    target_compile_options(hef_core PRIVATE
      $<$<COMPILE_LANGUAGE:OBJC>:-fobjc-arc -Wall -Wextra -Werror>
    )
  endif()
  if(NOT HEF_IS_FILC)
    target_compile_options(hef_core PRIVATE
      $<$<COMPILE_LANGUAGE:C>:-fstack-protector-strong>
    )
  endif()
  if(HEF_SANITIZE AND NOT HEF_IS_FILC)
    target_compile_options(hef_core PUBLIC
      $<$<COMPILE_LANGUAGE:C>:-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -g>
    )
    target_link_options(hef_core PUBLIC -fsanitize=address,undefined)
  endif()
  if(HEF_FUZZ AND NOT HEF_IS_FILC)
    target_compile_options(hef_core PRIVATE
      $<$<COMPILE_LANGUAGE:C>:-fsanitize=fuzzer-no-link,address,undefined -fno-omit-frame-pointer -g>
    )
  endif()
endif()

# ---- HEF CLI Executable ----
if(NOT HEF_FUZZ)
  add_executable(hef src/main.c)
  target_link_libraries(hef PRIVATE hef_core)
  if(MSVC)
    target_compile_options(hef PRIVATE /W4 /WX /D_CRT_SECURE_NO_WARNINGS /wd4127 /wd4204)
  else()
    target_compile_options(hef PRIVATE
      -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion
      -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef -fno-common
    )
  endif()
endif()

# ---- HEF Desktop Launcher (`hef-launcher`) ----
if(HEF_DESKTOP AND NOT HEF_FUZZ)
  if(WIN32)
    set(HEF_LAUNCHER_RC "")
    find_package(Python3 COMPONENTS Interpreter QUIET)
    if(Python3_FOUND)
      set(HEF_GEN_ICON_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated-icons")
      set(HEF_GEN_ICO "${HEF_GEN_ICON_DIR}/hef.ico")
      set(HEF_GEN_RC  "${HEF_GEN_ICON_DIR}/hef_win32.rc")
      add_custom_command(
        OUTPUT "${HEF_GEN_ICO}"
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_icons.py"
                --out-dir "${HEF_GEN_ICON_DIR}"
        DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/scripts/gen_icons.py"
        COMMENT "Generating HEF Windows icon resource (hef.ico)"
      )
      add_custom_target(hef_gen_icons DEPENDS "${HEF_GEN_ICO}")
      configure_file("${CMAKE_CURRENT_SOURCE_DIR}/assets/hef_win32.rc" "${HEF_GEN_RC}" COPYONLY)
      set_source_files_properties("${HEF_GEN_RC}" PROPERTIES OBJECT_DEPENDS "${HEF_GEN_ICO}")
      set(HEF_LAUNCHER_RC "${HEF_GEN_RC}")
    endif()
    add_executable(hef-launcher WIN32 src/desktop/hef_launcher.c ${HEF_LAUNCHER_RC})
    if(TARGET hef_gen_icons)
      add_dependencies(hef-launcher hef_gen_icons)
    endif()
  else()
    add_executable(hef-launcher src/desktop/hef_launcher.c)
  endif()
  target_link_libraries(hef-launcher PRIVATE hef_core)
  if(MSVC)
    target_compile_options(hef-launcher PRIVATE
      $<$<COMPILE_LANGUAGE:C>:/W4 /WX /D_CRT_SECURE_NO_WARNINGS /wd4127 /wd4204>
    )
  else()
    target_compile_options(hef-launcher PRIVATE
      -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion
      -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef -fno-common
    )
  endif()
endif()

# ---- Unit, Differential, Container & Runtime Tests ----
if(HEF_TESTS AND NOT HEF_FUZZ)
  enable_testing()
  add_executable(hef_tests tests/test_hef.c)
  target_link_libraries(hef_tests PRIVATE hef_core)
  if(MSVC)
    target_compile_options(hef_tests PRIVATE /W4 /WX /D_CRT_SECURE_NO_WARNINGS)
  else()
    target_compile_options(hef_tests PRIVATE
      -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion
      -Wstrict-prototypes -Wmissing-prototypes -Wformat=2 -Wundef -fno-common
    )
  endif()
  add_test(NAME hef_unit_and_e2e COMMAND hef_tests)
endif()

# ---- libFuzzer Harnesses (Clang + ASan/UBSan) ----
if(HEF_FUZZ AND NOT MSVC AND NOT HEF_IS_FILC)
  foreach(_fuzz_name hef_container hla_asm c_frontend)
    add_executable(fuzz_${_fuzz_name} fuzz/fuzz_${_fuzz_name}.c)
    target_link_libraries(fuzz_${_fuzz_name} PRIVATE hef_core)
    target_compile_options(fuzz_${_fuzz_name} PRIVATE
      -Wall -Wextra -Werror -Wpedantic -Wshadow -Wconversion -Wsign-conversion
      -fsanitize=fuzzer,address,undefined -fno-omit-frame-pointer -g
    )
    target_link_options(fuzz_${_fuzz_name} PRIVATE -fsanitize=fuzzer,address,undefined)
  endforeach()
endif()

# ---- Install rules ----
include(GNUInstallDirs)
if(NOT HEF_FUZZ)
  install(TARGETS hef RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  if(HEF_DESKTOP)
    install(TARGETS hef-launcher RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
  endif()
endif()
install(DIRECTORY include/hef DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
