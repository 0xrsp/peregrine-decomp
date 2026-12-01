# Demangler ground truth (tests/test_demangle.cpp). Name corpora come from:
#   - tests/fixtures/demangle/corpus.cpp compiled for the MSVC ABI (x64, x86: llvm-nm) and the Itanium ABI
#     (x86-64 / i686 ELF, x86-64 Mach-O: llvm-nm),
#   - the public symbols of the cpp fixture PDBs (static CRT + STL: real-world MSVC names),
#   - hand-written lists (tests/fixtures/demangle/*.txt) for forms the compilers here don't emit.
# Each list is demangled by llvm-undname / llvm-cxxfilt (with and without --no-params) at build time.
find_program(LLVM_NM llvm-nm HINTS ${LLVM_BIN} REQUIRED)
find_program(LLVM_UNDNAME llvm-undname HINTS ${LLVM_BIN} REQUIRED)
find_program(LLVM_CXXFILT llvm-cxxfilt HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_CLANG clang HINTS ${LLVM_BIN} REQUIRED)

set(DEM_SRC_DIR ${CMAKE_SOURCE_DIR}/tests/fixtures/demangle)
set(DEM_DIR ${FIXTURE_DIR}/demangle)
file(MAKE_DIRECTORY ${DEM_DIR})

# Expected output files for one name list: <list>.undname (MSVC) or <list>.cxxfilt + <list>.cxxfilt_p (Itanium).
function(pg_dem_expect list scheme)
    if(scheme STREQUAL "msvc")
        add_custom_command(OUTPUT ${list}.undname
            COMMAND ${CMAKE_COMMAND} -DTOOL=${LLVM_UNDNAME} -DIN=${list} -DOUT=${list}.undname -P ${DEM_SRC_DIR}/run.cmake
            DEPENDS ${list} ${DEM_SRC_DIR}/run.cmake VERBATIM)
        set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${list}.undname PARENT_SCOPE)
    else()
        add_custom_command(OUTPUT ${list}.cxxfilt ${list}.cxxfilt_p
            COMMAND ${CMAKE_COMMAND} -DTOOL=${LLVM_CXXFILT} -DIN=${list} -DOUT=${list}.cxxfilt -P ${DEM_SRC_DIR}/run.cmake
            COMMAND ${CMAKE_COMMAND} -DTOOL=${LLVM_CXXFILT} -DARG=--no-params -DIN=${list} -DOUT=${list}.cxxfilt_p
                    -P ${DEM_SRC_DIR}/run.cmake
            DEPENDS ${list} ${DEM_SRC_DIR}/run.cmake VERBATIM)
        set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${list}.cxxfilt ${list}.cxxfilt_p PARENT_SCOPE)
    endif()
endfunction()

# corpus.cpp -> object -> symbol list
function(pg_dem_corpus name triple scheme)
    set(obj ${DEM_DIR}/${name}.o)
    set(list ${DEM_DIR}/${name}.names)
    if(scheme STREQUAL "msvc")
        add_custom_command(OUTPUT ${obj}
            COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=${triple} -c /GR /EHsc /std:c++20 -w
                    -Fo${obj} ${DEM_SRC_DIR}/corpus.cpp
            DEPENDS ${DEM_SRC_DIR}/corpus.cpp VERBATIM)
    else()
        add_custom_command(OUTPUT ${obj}
            COMMAND ${PG_CLANG} --target=${triple} -std=c++20 -c -w -o ${obj} ${DEM_SRC_DIR}/corpus.cpp
            DEPENDS ${DEM_SRC_DIR}/corpus.cpp VERBATIM)
    endif()
    add_custom_command(OUTPUT ${list}
        COMMAND ${LLVM_NM} --format=just-symbols ${obj} > ${list}
        DEPENDS ${obj} VERBATIM)
    pg_dem_expect(${list} ${scheme})
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${list} PARENT_SCOPE)
endfunction()

pg_dem_corpus(msvc_x64    x86_64-pc-windows-msvc msvc)
pg_dem_corpus(msvc_x86    i686-pc-windows-msvc   msvc)
pg_dem_corpus(itanium_x64 x86_64-linux-gnu       itanium)
pg_dem_corpus(itanium_x86 i686-linux-gnu         itanium)
pg_dem_corpus(itanium_mac x86_64-apple-macos11   itanium)

# Real library code: tests/fixtures/demangle/stl.cpp instantiates part of the MSVC STL. Built for the MSVC ABI and,
# with the same headers, for the Itanium ABI (x86_64-windows-itanium: no Linux sysroot needed). The header paths and
# MSVC version come from the clang-cl driver (-###); without them the STL corpora are skipped.
execute_process(COMMAND ${CMAKE_CXX_COMPILER} -nologo "-###" -c ${DEM_SRC_DIR}/stl.cpp
                OUTPUT_VARIABLE dem_cc1_out ERROR_VARIABLE dem_cc1 RESULT_VARIABLE dem_cc1_result)
string(REGEX MATCHALL "\"-internal-isystem\" \"[^\"]+\"" dem_incs "${dem_cc1}")
string(REGEX MATCH "-fms-compatibility-version=[0-9.]+" dem_msver "${dem_cc1}")
set(dem_inc_flags "")
foreach(inc ${dem_incs})
    string(REGEX REPLACE "^\"-internal-isystem\" \"(.*)\"$" "\\1" inc "${inc}")
    string(REPLACE "\\\\" "/" inc "${inc}")
    if(NOT inc MATCHES "/lib/clang/")
        list(APPEND dem_inc_flags -isystem ${inc})
    endif()
endforeach()
if(dem_inc_flags AND dem_msver)
    set(obj ${DEM_DIR}/stl_msvc.o)
    add_custom_command(OUTPUT ${obj}
        COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=x86_64-pc-windows-msvc -c /EHsc /std:c++20 -w
                -Fo${obj} ${DEM_SRC_DIR}/stl.cpp
        DEPENDS ${DEM_SRC_DIR}/stl.cpp VERBATIM)
    add_custom_command(OUTPUT ${DEM_DIR}/stl_msvc.names
        COMMAND ${LLVM_NM} --format=just-symbols ${obj} > ${DEM_DIR}/stl_msvc.names
        DEPENDS ${obj} VERBATIM)
    pg_dem_expect(${DEM_DIR}/stl_msvc.names msvc)

    set(obj ${DEM_DIR}/stl_itanium.o)
    add_custom_command(OUTPUT ${obj}
        COMMAND ${PG_CLANG} --target=x86_64-unknown-windows-itanium -std=c++20 -c -w -fms-extensions
                -fms-compatibility ${dem_msver} ${dem_inc_flags} -o ${obj} ${DEM_SRC_DIR}/stl.cpp
        DEPENDS ${DEM_SRC_DIR}/stl.cpp VERBATIM)
    add_custom_command(OUTPUT ${DEM_DIR}/stl_itanium.names
        COMMAND ${LLVM_NM} --format=just-symbols ${obj} > ${DEM_DIR}/stl_itanium.names
        DEPENDS ${obj} VERBATIM)
    pg_dem_expect(${DEM_DIR}/stl_itanium.names itanium)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${DEM_DIR}/stl_msvc.names ${DEM_DIR}/stl_itanium.names)
else()
    message(STATUS "demangle fixtures: MSVC STL headers not found, skipping the STL corpora")
endif()

# PDB publics of the C++ fixtures (built by the main CMakeLists.txt).
foreach(fx cpp_x64_o2 cpp_x86_o2)
    set(list ${DEM_DIR}/pdb_${fx}.names)
    add_custom_command(OUTPUT ${list}
        COMMAND ${LLVM_PDBUTIL} dump --publics ${FIXTURE_DIR}/${fx}.pdb > ${list}.raw
        COMMAND ${CMAKE_COMMAND} -DIN=${list}.raw -DOUT=${list} -P ${DEM_SRC_DIR}/publics.cmake
        DEPENDS ${FIXTURE_DIR}/${fx}.pdb ${DEM_SRC_DIR}/publics.cmake VERBATIM)
    pg_dem_expect(${list} msvc)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${list})
endforeach()

# Hand-written lists.
foreach(f msvc_extra.txt itanium_extra.txt rust_v0.txt)
    set(list ${DEM_DIR}/${f})
    add_custom_command(OUTPUT ${list}
        COMMAND ${CMAKE_COMMAND} -E copy ${DEM_SRC_DIR}/${f} ${list}
        DEPENDS ${DEM_SRC_DIR}/${f} VERBATIM)
    if(f STREQUAL "msvc_extra.txt")
        pg_dem_expect(${list} msvc)
    else()
        pg_dem_expect(${list} itanium)
    endif()
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${list})
endforeach()
