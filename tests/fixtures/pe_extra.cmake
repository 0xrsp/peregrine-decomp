# PE extras fixture (tests/test_pe_extra.cpp): a small x64 program with a compiled resource script (llvm-rc).
find_program(RES_LLVM_RC llvm-rc HINTS ${LLVM_BIN} REQUIRED)
set(RES_OUT ${FIXTURE_DIR}/res_x64.exe)
add_custom_command(
    OUTPUT ${RES_OUT}
    COMMAND ${RES_LLVM_RC} -no-preprocess /I ${CMAKE_SOURCE_DIR}/tests/fixtures /I ${CMAKE_SOURCE_DIR}/tests/data
            /FO ${FIXTURE_DIR}/res.res ${CMAKE_SOURCE_DIR}/tests/fixtures/res.rc
    COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=x86_64-pc-windows-msvc /O2 /MT -Fo${FIXTURE_DIR}/res_x64.obj
            -Fe${RES_OUT} ${CMAKE_SOURCE_DIR}/tests/fixtures/res.c -fuse-ld=lld /link /INCREMENTAL:NO
            ${FIXTURE_DIR}/res.res
    DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/res.c ${CMAKE_SOURCE_DIR}/tests/fixtures/res.rc
            ${CMAKE_SOURCE_DIR}/tests/fixtures/res.manifest ${CMAKE_SOURCE_DIR}/tests/data/res.ico
    VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${RES_OUT})
