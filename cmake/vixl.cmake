# ARM VIXL (BSD-3-Clause, third_party/README.md): AArch64 (A64) and AArch32 (A32 + T32/Thumb-2) decoder,
# disassembler and encoder. Simulator / debugger sources are omitted. Warnings off.
set(VIXL_DIR ${CMAKE_SOURCE_DIR}/third_party/vixl/src)
add_library(vixl STATIC
    ${VIXL_DIR}/code-buffer-vixl.cc
    ${VIXL_DIR}/compiler-intrinsics-vixl.cc
    ${VIXL_DIR}/cpu-features.cc
    ${VIXL_DIR}/utils-vixl.cc
    ${VIXL_DIR}/aarch32/assembler-aarch32.cc
    ${VIXL_DIR}/aarch32/constants-aarch32.cc
    ${VIXL_DIR}/aarch32/disasm-aarch32.cc
    ${VIXL_DIR}/aarch32/instructions-aarch32.cc
    ${VIXL_DIR}/aarch32/location-aarch32.cc
    ${VIXL_DIR}/aarch32/macro-assembler-aarch32.cc
    ${VIXL_DIR}/aarch32/operands-aarch32.cc
    ${VIXL_DIR}/aarch64/assembler-aarch64.cc
    ${VIXL_DIR}/aarch64/assembler-sve-aarch64.cc
    ${VIXL_DIR}/aarch64/cpu-aarch64.cc
    ${VIXL_DIR}/aarch64/cpu-features-auditor-aarch64.cc
    ${VIXL_DIR}/aarch64/decoder-aarch64.cc
    ${VIXL_DIR}/aarch64/disasm-aarch64.cc
    ${VIXL_DIR}/aarch64/instructions-aarch64.cc
    ${VIXL_DIR}/aarch64/macro-assembler-aarch64.cc
    ${VIXL_DIR}/aarch64/macro-assembler-sve-aarch64.cc
    ${VIXL_DIR}/aarch64/operands-aarch64.cc
    ${VIXL_DIR}/aarch64/registers-aarch64.cc)
target_include_directories(vixl SYSTEM PUBLIC ${VIXL_DIR})
target_compile_definitions(vixl PUBLIC
    VIXL_CODE_BUFFER_MALLOC
    VIXL_INCLUDE_TARGET_AARCH64
    VIXL_INCLUDE_TARGET_A32
    VIXL_INCLUDE_TARGET_T32)
target_compile_options(vixl PRIVATE /W0 -Wno-c++11-narrowing /FImap /clang:-march=x86-64-v2 /clang:-mtune=generic)
target_link_libraries(vixl PRIVATE pg_flags)
target_link_libraries(peregrine_core PRIVATE vixl)
