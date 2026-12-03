# TinyCC (libtcc, LGPL-2.1, third_party/README.md): zero-dependency C compiler fallback for function recompilation.
# Built as 4 standalone target DLLs (x64/x86 x PE/ELF) placed next to the executables and loaded on demand by
# src/export/tcc_driver.cpp. Warnings off.
set(PG_TCC_DIR ${CMAKE_SOURCE_DIR}/third_party/tcc)

function(pg_add_tcc_dll target)
    add_library(${target} SHARED ${PG_TCC_DIR}/libtcc.c)
    target_include_directories(${target} PRIVATE ${PG_TCC_DIR})
    target_compile_definitions(${target} PRIVATE
        ONE_SOURCE=1
        LIBTCC_AS_DLL=1
        _CRT_SECURE_NO_WARNINGS
        ${ARGN})
    target_compile_options(${target} PRIVATE
        /W0
        /clang:-march=x86-64-v2
        /clang:-mtune=generic)
    set_target_properties(${target} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}")
endfunction()

pg_add_tcc_dll(pg_tcc_x64_pe  TCC_TARGET_X86_64 TCC_TARGET_PE)
pg_add_tcc_dll(pg_tcc_x86_pe  TCC_TARGET_I386   TCC_TARGET_PE)
pg_add_tcc_dll(pg_tcc_x64_elf TCC_TARGET_X86_64)
pg_add_tcc_dll(pg_tcc_x86_elf TCC_TARGET_I386)

add_custom_target(pg_tcc_dlls DEPENDS pg_tcc_x64_pe pg_tcc_x86_pe pg_tcc_x64_elf pg_tcc_x86_elf)
add_dependencies(peregrine_core pg_tcc_dlls)
