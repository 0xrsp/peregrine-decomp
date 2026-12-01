# Type library generator (tools/mktypelib.cpp, built with everything so it keeps compiling) and the `typelibs`
# target that regenerates the bundled data/typelibs/*.pgtypes (not part of ALL; see tools/README.md):
#   cmake --build --preset release --target typelibs
# Every library is checked against clang's own record layouts of the same input (--verify): a mismatch fails.
add_executable(pg-mktypelib tools/mktypelib.cpp)
target_link_libraries(pg-mktypelib PRIVATE peregrine_core pg_flags pg_warnings)

get_filename_component(PG_TL_LLVM_BIN ${CMAKE_CXX_COMPILER} DIRECTORY)
find_program(PG_TL_CLANG clang HINTS ${PG_TL_LLVM_BIN} REQUIRED)
set(PG_TL_OUT ${CMAKE_SOURCE_DIR}/data/typelibs)
set(PG_TL_TMP ${CMAKE_BINARY_DIR}/typelibs-gen)       # not "typelibs": that name next to the exe is the runtime lookup dir
file(MAKE_DIRECTORY ${PG_TL_TMP})
set(PG_TL_OUTPUTS "")

# mode: "pp" = `clang -E -dD` first (Windows SDK / UCRT), "src" = the own preprocessor on a hand-written header.
function(pg_typelib name abi triple header mode)
    set(src ${CMAKE_SOURCE_DIR}/tools/typelibs/${header})
    set(lib ${PG_TL_OUT}/${name}.pgtypes)
    set(layouts ${PG_TL_TMP}/${name}.layouts.txt)
    add_custom_command(OUTPUT ${layouts}
        COMMAND ${PG_TL_CLANG} --target=${triple} -fsyntax-only -x c -Xclang -fdump-record-layouts-complete ${src} > ${layouts}
        DEPENDS ${src} VERBATIM)
    if(mode STREQUAL "pp")
        set(pre ${PG_TL_TMP}/${name}.i)
        add_custom_command(OUTPUT ${pre}
            COMMAND ${PG_TL_CLANG} --target=${triple} -E -dD -x c ${src} -o ${pre}
            DEPENDS ${src} VERBATIM)
        set(input --preprocessed ${pre})
    else()
        set(pre ${src})
        set(input --source ${src})
    endif()
    add_custom_command(OUTPUT ${lib}
        COMMAND pg-mktypelib --abi ${abi} --name ${name} ${input} --out ${lib} --header ${PG_TL_TMP}/${name}.h --verify ${layouts}
        DEPENDS pg-mktypelib ${pre} ${layouts} VERBATIM)
    set(PG_TL_OUTPUTS ${PG_TL_OUTPUTS} ${lib} PARENT_SCOPE)
endfunction()

pg_typelib(win32-x64 win64 x86_64-pc-windows-msvc win32.h pp)
pg_typelib(win32-x86 win32 i686-pc-windows-msvc win32.h pp)
pg_typelib(ucrt-x64 win64 x86_64-pc-windows-msvc ucrt.h pp)
pg_typelib(ucrt-x86 win32 i686-pc-windows-msvc ucrt.h pp)
pg_typelib(posix-x64 sysv64 x86_64-linux-gnu posix.h src)
pg_typelib(posix-x86 sysv32 i686-linux-gnu posix.h src)
pg_typelib(uefi-x64 uefi x86_64-pc-windows-msvc uefi.h src)
pg_typelib(darwin-x64 darwin64 x86_64-apple-macos11 darwin.h src)
add_custom_target(typelibs DEPENDS ${PG_TL_OUTPUTS})
