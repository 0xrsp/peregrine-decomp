cmake_minimum_required(VERSION 3.29)
project(peregrine-decomp VERSION 0.5.0 LANGUAGES C CXX RC)

# Shared version header (used by C++ and .rc VERSIONINFO resources).
set(PG_VERSION_H "${CMAKE_BINARY_DIR}/generated/core/version.h")
configure_file(src/core/version.h.in "${PG_VERSION_H}" @ONLY)

if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "Clang" OR NOT CMAKE_CXX_COMPILER_FRONTEND_VARIANT STREQUAL "MSVC")
    message(FATAL_ERROR "Build with clang-cl (see CMakePresets.json)")
endif()

set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
string(REPLACE "/EHsc" "" CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS}")

# Common flags for all our targets. Baseline x86-64-v2 (SSE4.2 + POPCNT, the Windows 11 24H2 floor);
# AVX2 code is compiled per function (TARGET_AVX2 in core/types.h) and picked at run time.
add_library(pg_flags INTERFACE)
target_compile_options(pg_flags INTERFACE /EHs-c- /GR- /clang:-march=x86-64-v2 /clang:-mtune=generic /utf-8 /Zc:__cplusplus)
target_compile_definitions(pg_flags INTERFACE
    _HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS
    $<$<OR:$<CONFIG:Debug>,$<BOOL:${PG_CRASH_REPORT}>>:PG_CRASH_REPORT=1>
    $<$<OR:$<CONFIG:Debug>,$<BOOL:${PG_CRASH_REPORT}>>:ZC_CRASH_REPORT=1>)  # zc/crash.h macros

# In-process crash reporter (always on in Debug; can also be opted into for Release/Profile).
option(PG_CRASH_REPORT "Enable in-process crash reporting (always on in Debug)" OFF)

# Debug info for the sampling profiler (`profile` preset, DESIGN.md §6.20); code generation stays that of Release.
option(PG_PROFILE "Release build with a PDB for --profile" OFF)
if(PG_PROFILE)
    add_compile_options(/Z7)
    add_link_options(/DEBUG /OPT:REF /OPT:ICF)
endif()

add_library(pg_warnings INTERFACE)
target_compile_options(pg_warnings INTERFACE /W4 -Wno-missing-field-initializers -Wno-unused-parameter)

# Zydis 4.1.1 (vendored amalgamation: one header + one C file, Zycore included; warnings off)
add_library(zydis STATIC third_party/zydis/Zydis.c)
target_include_directories(zydis SYSTEM PUBLIC third_party/zydis)
target_compile_definitions(zydis PUBLIC ZYDIS_STATIC_BUILD ZYCORE_STATIC_BUILD)
target_compile_options(zydis PRIVATE /W0 /clang:-march=x86-64-v2 /clang:-mtune=generic)

# Dear ImGui, docking branch (vendored, warnings off)
set(IMGUI_DIR ${CMAKE_SOURCE_DIR}/third_party/imgui)
add_library(imgui STATIC
    ${IMGUI_DIR}/imgui.cpp
    ${IMGUI_DIR}/imgui_draw.cpp
    ${IMGUI_DIR}/imgui_tables.cpp
    ${IMGUI_DIR}/imgui_widgets.cpp
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp)
target_include_directories(imgui SYSTEM PUBLIC ${IMGUI_DIR} ${IMGUI_DIR}/backends)
target_compile_definitions(imgui PUBLIC IMGUI_DISABLE_OBSOLETE_FUNCTIONS IMGUI_DISABLE_DEMO_WINDOWS)
target_compile_options(imgui PRIVATE /W0)
target_link_libraries(imgui PRIVATE pg_flags)

# libzcomms (git submodule): the shared C-style core / os / net / ui code of our Win32 apps. Uses the imgui target
# above. No /guard:cf: peregrine doesn't link with CFG, and its sort / hash callbacks are hot.
set(ZCOMMS_CFG OFF CACHE BOOL "" FORCE)
set(ZCOMMS_TESTS OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/libzcomms EXCLUDE_FROM_ALL)

# libextupdate (git submodule): GUI self-updater from GitHub releases (reuses libzcomms above).
add_subdirectory(third_party/libextupdate EXCLUDE_FROM_ALL)

# Core: everything that isn't UI (shared by GUI, CLI and tests). Each area is one directory under src/, picked up by
# glob so parallel work on different areas never touches this file (DESIGN.md §12).
set(PG_CORE_DIRS core fmt arch analysis dbg demangle types sig db api mcp ir decomp graph diff export search)
set(PG_CORE_GLOBS "")
foreach(dir ${PG_CORE_DIRS})
    list(APPEND PG_CORE_GLOBS src/${dir}/*.cpp src/${dir}/*.c)
endforeach()
file(GLOB_RECURSE PG_CORE_SRC CONFIGURE_DEPENDS ${PG_CORE_GLOBS})
add_library(peregrine_core STATIC ${PG_CORE_SRC})
target_include_directories(peregrine_core PUBLIC src "${CMAKE_BINARY_DIR}/generated")
target_link_libraries(peregrine_core PUBLIC pg_flags zcomms PRIVATE pg_warnings zydis)

# Extra vendored libraries / per-area build pieces: one cmake/*.cmake each (e.g. a third_party decoder linked into
# peregrine_core), so areas don't edit this file.
file(GLOB PG_EXTRA_CMAKE CONFIGURE_DEPENDS cmake/*.cmake)
foreach(f ${PG_EXTRA_CMAKE})
    include(${f})
endforeach()

# .rc files aren't dependency-scanned: rebuild when the icon or version header changes (fonts are in PG_EMBEDDED_GUI_RC).
set_source_files_properties(src/app/gui.rc PROPERTIES OBJECT_DEPENDS "${CMAKE_SOURCE_DIR}/src/app/peregrine.ico;${PG_VERSION_H}")
set_source_files_properties(src/app/app.rc PROPERTIES OBJECT_DEPENDS "${CMAKE_SOURCE_DIR}/src/app/peregrine.ico;${PG_VERSION_H}")

# GUI: every src/app/*.cpp except the CLI entry point.
file(GLOB PG_GUI_SRC CONFIGURE_DEPENDS src/app/*.cpp)
list(REMOVE_ITEM PG_GUI_SRC ${CMAKE_SOURCE_DIR}/src/app/main_cli.cpp)
add_executable(peregrine WIN32 ${PG_GUI_SRC} src/app/gui.rc ${PG_EMBEDDED_RC} ${PG_EMBEDDED_GUI_RC})
add_dependencies(peregrine pg_embedded_data)
target_link_libraries(peregrine PRIVATE peregrine_core zc_ui extupdate imgui pg_flags pg_warnings d3d11 dxgi dwmapi comdlg32 shell32)
target_link_options(peregrine PRIVATE /MANIFEST:NO /DEPENDENTLOADFLAG:0x800)   # static imports: System32 only (zc/harden.h)

# CLI (+ MCP server, M3)
add_executable(peregrine-cli
    src/app/main_cli.cpp
    src/app/app.rc
    ${PG_EMBEDDED_RC})
add_dependencies(peregrine-cli pg_embedded_data)
target_link_libraries(peregrine-cli PRIVATE peregrine_core pg_flags pg_warnings)
target_link_options(peregrine-cli PRIVATE /MANIFEST:NO /DEPENDENTLOADFLAG:0x800)   # static imports: System32 only (zc/harden.h)

# ---- tests ------------------------------------------------------------------------------------------
# Fixtures: small programs compiled with clang-cl directly (own flags; x64 and x86; /O2 and /Od), each with an
# lld /MAP (decorated names) and a PDB whose procedure records are the ground truth for function starts.
# /OPT:REF like a release build (/DEBUG would otherwise keep unreferenced functions no analysis can reach). peregrine-tests loads them (tests/test_main.cpp).
set(FIXTURE_DIR ${CMAKE_BINARY_DIR}/fixtures)
get_filename_component(LLVM_BIN ${CMAKE_CXX_COMPILER} DIRECTORY)
find_program(LLVM_PDBUTIL llvm-pdbutil HINTS ${LLVM_BIN} REQUIRED)
file(MAKE_DIRECTORY ${FIXTURE_DIR})
set(FIXTURE_OUTPUTS "")
function(pg_fixture name src arch opt ext)
    cmake_parse_arguments(FX "" "" "CFLAGS;LFLAGS" ${ARGN})
    if(arch STREQUAL "x86")
        set(triple i686-pc-windows-msvc)
    else()
        set(triple x86_64-pc-windows-msvc)
    endif()
    set(out ${FIXTURE_DIR}/${name}.${ext})
    set(map ${FIXTURE_DIR}/${name}.map)
    set(pdb ${FIXTURE_DIR}/${name}.pdb)
    set(syms ${FIXTURE_DIR}/${name}.syms.txt)
    add_custom_command(OUTPUT ${out} ${map} ${pdb}
        COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=${triple} /${opt} /MT /Z7 ${FX_CFLAGS}
                -Fo${FIXTURE_DIR}/${name}.obj -Fe${out} ${CMAKE_SOURCE_DIR}/tests/fixtures/${src}
                -fuse-ld=lld /link /DEBUG /PDB:${pdb} /PDBALTPATH:%_PDB% /OPT:REF /OPT:ICF /INCREMENTAL:NO /MAP:${map} ${FX_LFLAGS}
        DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/${src} VERBATIM)
    # PDB procedure records (S_GPROC32 / S_LPROC32): exact function starts, sizes and noreturn flags.
    add_custom_command(OUTPUT ${syms}
        COMMAND ${LLVM_PDBUTIL} dump --symbols ${pdb} > ${syms}
        DEPENDS ${pdb} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${out} ${map} ${syms} PARENT_SCOPE)
endfunction()

pg_fixture(basic_x64_o2   basic.c   x64 O2 exe)
pg_fixture(basic_x64_od   basic.c   x64 Od exe)
pg_fixture(basic_x86_o2   basic.c   x86 O2 exe)
pg_fixture(basic_x86_od   basic.c   x86 Od exe)
pg_fixture(tls_seh_x64_o2 tls_seh.c x64 O2 exe LFLAGS /DELAYLOAD:user32.dll delayimp.lib user32.lib)
pg_fixture(tls_seh_x86_o2 tls_seh.c x86 O2 exe LFLAGS /DELAYLOAD:user32.dll delayimp.lib user32.lib)
pg_fixture(cpp_x64_o2     cpp.cpp   x64 O2 exe CFLAGS /EHsc /GR)
pg_fixture(cpp_x64_od     cpp.cpp   x64 Od exe CFLAGS /EHsc /GR)
pg_fixture(cpp_x86_o2     cpp.cpp   x86 O2 exe CFLAGS /EHsc /GR)
pg_fixture(dll_x64_o2     dll.c     x64 O2 dll CFLAGS /LD LFLAGS /EXPORT:fx_by_ordinal,@7,NONAME)
pg_fixture(dll_x86_o2     dll.c     x86 O2 dll CFLAGS /LD LFLAGS /EXPORT:fx_by_ordinal,@7,NONAME)
# More fixture sets (ELF, Mach-O, objects, raw ...): one tests/fixtures/*.cmake per area, appending to FIXTURE_OUTPUTS.
file(GLOB PG_FIXTURE_CMAKE CONFIGURE_DEPENDS tests/fixtures/*.cmake)
foreach(f ${PG_FIXTURE_CMAKE})
    include(${f})
endforeach()
add_custom_target(fixtures DEPENDS ${FIXTURE_OUTPUTS})

file(GLOB PG_TEST_SRC CONFIGURE_DEPENDS tests/*.cpp)
add_executable(peregrine-tests ${PG_TEST_SRC} ${PG_EMBEDDED_RC})
target_include_directories(peregrine-tests PRIVATE tests)
target_link_libraries(peregrine-tests PRIVATE peregrine_core pg_flags pg_warnings)
target_compile_definitions(peregrine-tests PRIVATE PG_FIXTURE_DIR="${FIXTURE_DIR}")
add_dependencies(peregrine-tests fixtures pg_embedded_data)
