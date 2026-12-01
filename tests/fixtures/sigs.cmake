# Library signature fixtures (tests/test_sigs.cpp): tests/fixtures/sig/siglib.c as an object + static library, and
# sigmain.c linked against it without debug info (x64 and x86). The lld map gives the true function addresses.
find_program(LLVM_LIB llvm-lib HINTS ${LLVM_BIN} REQUIRED)
set(SIG_SRC ${CMAKE_SOURCE_DIR}/tests/fixtures/sig)
foreach(arch x64 x86)
    if(arch STREQUAL "x86")
        set(triple i686-pc-windows-msvc)
    else()
        set(triple x86_64-pc-windows-msvc)
    endif()
    set(obj ${FIXTURE_DIR}/siglib_${arch}.obj)
    set(lib ${FIXTURE_DIR}/siglib_${arch}.lib)
    set(exe ${FIXTURE_DIR}/sigmain_${arch}.exe)
    set(map ${FIXTURE_DIR}/sigmain_${arch}.map)
    add_custom_command(OUTPUT ${obj}
        COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=${triple} /c /O2 /Gy /MT -Fo${obj} ${SIG_SRC}/siglib.c
        DEPENDS ${SIG_SRC}/siglib.c VERBATIM)
    add_custom_command(OUTPUT ${lib}
        COMMAND ${LLVM_LIB} /nologo /out:${lib} ${obj}
        DEPENDS ${obj} VERBATIM)
    add_custom_command(OUTPUT ${exe} ${map}
        COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=${triple} /O2 /MT -Fo${FIXTURE_DIR}/sigmain_${arch}.obj
                -Fe${exe} ${SIG_SRC}/sigmain.c -fuse-ld=lld /link ${lib} /MAP:${map} /OPT:REF /OPT:ICF /INCREMENTAL:NO
        DEPENDS ${SIG_SRC}/sigmain.c ${lib} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${obj} ${lib} ${exe} ${map})
endforeach()
