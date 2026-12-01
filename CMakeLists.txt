cmake_minimum_required(VERSION 3.29)
project(peregrine-decomp LANGUAGES C CXX RC)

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
    _HAS_EXCEPTIONS=0 WIN32_LEAN_AND_MEAN NOMINMAX UNICODE _UNICODE _CRT_SECURE_NO_WARNINGS)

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
    ${IMGUI_DIR}/imgui_demo.cpp
    ${IMGUI_DIR}/backends/imgui_impl_win32.cpp
    ${IMGUI_DIR}/backends/imgui_impl_dx11.cpp)
target_include_directories(imgui SYSTEM PUBLIC ${IMGUI_DIR} ${IMGUI_DIR}/backends)
target_compile_definitions(imgui PUBLIC IMGUI_DISABLE_OBSOLETE_FUNCTIONS)
target_compile_options(imgui PRIVATE /W0)
target_link_libraries(imgui PRIVATE pg_flags)

# Core: loader, disassembly, analysis (shared by GUI and CLI)
add_library(peregrine_core STATIC
    src/core/arena.cpp
    src/core/file.cpp
    src/core/timer.cpp
    src/core/sort.cpp
    src/fmt/pe.cpp
    src/arch/x86.cpp
    src/analysis/program.cpp
    src/analysis/analysis.cpp
    src/analysis/discover.cpp
    src/analysis/cfg.cpp
    src/analysis/xrefs.cpp
    src/analysis/strings.cpp
    src/analysis/names.cpp)
target_include_directories(peregrine_core PUBLIC src)
target_link_libraries(peregrine_core PUBLIC pg_flags PRIVATE pg_warnings zydis)

# .rc files aren't dependency-scanned: rebuild when the embedded fonts change.
set_source_files_properties(src/app/gui.rc PROPERTIES OBJECT_DEPENDS
    "${CMAKE_SOURCE_DIR}/third_party/inter/Inter-Regular.ttf;${CMAKE_SOURCE_DIR}/third_party/inter/Inter-Medium.ttf")

# GUI
add_executable(peregrine WIN32
    src/app/main_gui.cpp
    src/app/session.cpp
    src/app/views.cpp
    src/app/hotkeys.cpp
    src/app/goto_ui.cpp
    src/app/gui.rc)
target_link_libraries(peregrine PRIVATE peregrine_core imgui pg_flags pg_warnings d3d11 dxgi dwmapi comdlg32 shell32)
target_link_options(peregrine PRIVATE /MANIFEST:NO)

# CLI (+ MCP server, M3)
add_executable(peregrine-cli
    src/app/main_cli.cpp
    src/app/app.rc)
target_link_libraries(peregrine-cli PRIVATE peregrine_core pg_flags pg_warnings)
target_link_options(peregrine-cli PRIVATE /MANIFEST:NO)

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
                -fuse-ld=lld /link /DEBUG /PDB:${pdb} /OPT:REF /OPT:ICF /INCREMENTAL:NO /MAP:${map} ${FX_LFLAGS}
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
add_custom_target(fixtures DEPENDS ${FIXTURE_OUTPUTS})

add_executable(peregrine-tests
    tests/test_main.cpp
    tests/test_fixtures.cpp
    tests/test_fuzz.cpp
    tests/mapfile.cpp
    tests/pdbsyms.cpp)
target_include_directories(peregrine-tests PRIVATE tests)
target_link_libraries(peregrine-tests PRIVATE peregrine_core pg_flags pg_warnings)
target_compile_definitions(peregrine-tests PRIVATE PG_FIXTURE_DIR="${FIXTURE_DIR}")
add_dependencies(peregrine-tests fixtures)
