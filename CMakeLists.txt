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
    src/fmt/pe.cpp
    src/arch/x86.cpp
    src/analysis/program.cpp)
target_include_directories(peregrine_core PUBLIC src)
target_link_libraries(peregrine_core PUBLIC pg_flags PRIVATE pg_warnings zydis)

# .rc files aren't dependency-scanned: rebuild when the embedded fonts change.
set_source_files_properties(src/app/gui.rc PROPERTIES OBJECT_DEPENDS
    "${CMAKE_SOURCE_DIR}/third_party/inter/Inter-Regular.ttf;${CMAKE_SOURCE_DIR}/third_party/inter/Inter-Medium.ttf")

# GUI
add_executable(peregrine WIN32
    src/app/main_gui.cpp
    src/app/gui.rc)
target_link_libraries(peregrine PRIVATE peregrine_core imgui pg_flags pg_warnings d3d11 dxgi dwmapi comdlg32 shell32)
target_link_options(peregrine PRIVATE /MANIFEST:NO)

# CLI (+ MCP server, M3)
add_executable(peregrine-cli
    src/app/main_cli.cpp
    src/app/app.rc)
target_link_libraries(peregrine-cli PRIVATE peregrine_core pg_flags pg_warnings)
target_link_options(peregrine-cli PRIVATE /MANIFEST:NO)
