# Type system ground truth: clang's record layouts of tests/fixtures/types_layout.h for each ABI the layout engine
# supports (-fdump-record-layouts-complete, syntax only: no SDK needed). tests/test_types.cpp compares against them.
find_program(PG_CLANG clang HINTS ${LLVM_BIN} REQUIRED)
configure_file(${CMAKE_SOURCE_DIR}/tests/fixtures/types_layout.h ${FIXTURE_DIR}/types_layout.h COPYONLY)
set(PG_TYPES_TARGETS
    win64 x86_64-pc-windows-msvc
    win32 i686-pc-windows-msvc
    sysv64 x86_64-linux-gnu
    sysv32 i686-linux-gnu
    darwin64 x86_64-apple-macos11
    darwin32 i386-apple-darwin)
list(LENGTH PG_TYPES_TARGETS pg_types_n)
math(EXPR pg_types_last "${pg_types_n} - 1")
foreach(i RANGE 0 ${pg_types_last} 2)
    math(EXPR j "${i} + 1")
    list(GET PG_TYPES_TARGETS ${i} abi)
    list(GET PG_TYPES_TARGETS ${j} triple)
    set(out ${FIXTURE_DIR}/types_layout.${abi}.txt)
    add_custom_command(OUTPUT ${out}
        COMMAND ${PG_CLANG} --target=${triple} -fsyntax-only -x c -Xclang -fdump-record-layouts-complete
                ${CMAKE_SOURCE_DIR}/tests/fixtures/types_layout.h > ${out}
        DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/types_layout.h VERBATIM)
    list(APPEND FIXTURE_OUTPUTS ${out})
endforeach()
