# Type system ground truth: clang's record layouts of tests/fixtures/types_layout.h for each ABI the layout engine
# supports (-fdump-record-layouts-complete, syntax only: no SDK needed). tests/test_types.cpp compares against them.
find_program(PG_CLANG clang HINTS ${LLVM_BIN} REQUIRED)
configure_file(${CMAKE_SOURCE_DIR}/tests/fixtures/types_layout.h ${FIXTURE_DIR}/types_layout.h COPYONLY)

# Include directories of the local Windows SDK + MSVC headers (newest of each), for the test that parses windows.h
# with the own preprocessor. Missing on a machine without them: the test is skipped.
file(GLOB pg_sdk_versions LIST_DIRECTORIES true "C:/Program Files (x86)/Windows Kits/10/Include/10.*")
file(GLOB pg_vc_includes LIST_DIRECTORIES true "C:/Program Files/Microsoft Visual Studio/*/*/VC/Tools/MSVC/*/include")
set(pg_sdk_dirs "")
if(pg_sdk_versions AND pg_vc_includes)
    list(SORT pg_sdk_versions)
    list(GET pg_sdk_versions -1 pg_sdk)
    list(SORT pg_vc_includes)
    list(GET pg_vc_includes -1 pg_vc)
    set(pg_sdk_dirs "${pg_sdk}/um\n${pg_sdk}/shared\n${pg_sdk}/ucrt\n${pg_vc}\n")
endif()
file(WRITE ${FIXTURE_DIR}/types_sdk_dirs.txt "${pg_sdk_dirs}")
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
