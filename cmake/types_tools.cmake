# Type library generator (tools/mktypelib.cpp, built with everything so it keeps compiling) and the `typelibs`
# target that regenerates the bundled data/typelibs/*.pgtypes (not part of ALL; see tools/README.md):
#   cmake --build --preset release --target typelibs
add_executable(pg-mktypelib tools/mktypelib.cpp)
target_link_libraries(pg-mktypelib PRIVATE peregrine_core pg_flags pg_warnings)

get_filename_component(PG_TL_LLVM_BIN ${CMAKE_CXX_COMPILER} DIRECTORY)
find_program(PG_TL_CLANG clang HINTS ${PG_TL_LLVM_BIN} REQUIRED)
set(PG_TL_OUT ${CMAKE_SOURCE_DIR}/data/typelibs)
set(PG_TL_TMP ${CMAKE_BINARY_DIR}/typelibs)
file(MAKE_DIRECTORY ${PG_TL_TMP})
set(PG_TL_OUTPUTS "")

# Windows SDK / UCRT headers: `clang -E -dD` for the target, then the generator on the preprocessed text.
function(pg_typelib_pp name abi triple header)
    set(src ${CMAKE_SOURCE_DIR}/tools/typelibs/${header})
    set(pre ${PG_TL_TMP}/${name}.i)
    set(lib ${PG_TL_OUT}/${name}.pgtypes)
    add_custom_command(OUTPUT ${pre}
        COMMAND ${PG_TL_CLANG} --target=${triple} -E -dD -x c ${src} -o ${pre}
        DEPENDS ${src} VERBATIM)
    add_custom_command(OUTPUT ${lib}
        COMMAND pg-mktypelib --abi ${abi} --name ${name} --preprocessed ${pre} --out ${lib} --header ${PG_TL_TMP}/${name}.h
        DEPENDS pg-mktypelib ${pre} VERBATIM)
    set(PG_TL_OUTPUTS ${PG_TL_OUTPUTS} ${lib} PARENT_SCOPE)
endfunction()

# Hand-written headers (POSIX / glibc subset, UEFI core): parsed directly by the own preprocessor.
function(pg_typelib_src name abi header)
    set(src ${CMAKE_SOURCE_DIR}/tools/typelibs/${header})
    set(lib ${PG_TL_OUT}/${name}.pgtypes)
    add_custom_command(OUTPUT ${lib}
        COMMAND pg-mktypelib --abi ${abi} --name ${name} --source ${src} --out ${lib} --header ${PG_TL_TMP}/${name}.h
        DEPENDS pg-mktypelib ${src} VERBATIM)
    set(PG_TL_OUTPUTS ${PG_TL_OUTPUTS} ${lib} PARENT_SCOPE)
endfunction()

pg_typelib_pp(win32-x64 win64 x86_64-pc-windows-msvc win32.h)
pg_typelib_pp(win32-x86 win32 i686-pc-windows-msvc win32.h)
pg_typelib_pp(ucrt-x64 win64 x86_64-pc-windows-msvc ucrt.h)
pg_typelib_pp(ucrt-x86 win32 i686-pc-windows-msvc ucrt.h)
pg_typelib_src(posix-x64 sysv64 posix.h)
pg_typelib_src(posix-x86 sysv32 posix.h)
pg_typelib_src(uefi-x64 uefi uefi.h)
add_custom_target(typelibs DEPENDS ${PG_TL_OUTPUTS})
