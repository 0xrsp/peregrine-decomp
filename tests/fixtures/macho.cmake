# Mach-O fixtures (DESIGN.md §11): freestanding C / ObjC compiled by clang for x86_64-apple-macos (no SDK) and linked
# by ld64.lld with -undefined dynamic_lookup; i386 only as an object (ld64.lld has no i386). Ground truth for
# function starts: llvm-nm of the unstripped build (*.nm.txt); the tests analyse llvm-strip'ed copies.
find_program(PG_CLANG clang HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LD64 ld64.lld HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LIPO llvm-lipo HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_NM llvm-nm HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_STRIP llvm-strip HINTS ${LLVM_BIN} REQUIRED)

set(PG_MACHO_CFLAGS -ffreestanding -fasynchronous-unwind-tables -fno-stack-protector)

# Object: <name>.o from <src> (+ <name>.nm.txt).
function(pg_macho_obj name src triple opt)
    set(obj ${FIXTURE_DIR}/${name}.o)
    add_custom_command(OUTPUT ${obj}
        COMMAND ${PG_CLANG} --target=${triple} ${opt} ${PG_MACHO_CFLAGS} ${ARGN} -c ${CMAKE_SOURCE_DIR}/tests/fixtures/${src} -o ${obj}
        DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/${src} VERBATIM)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${name}.o.nm.txt
        COMMAND ${PG_NM} ${obj} > ${FIXTURE_DIR}/${name}.o.nm.txt
        DEPENDS ${obj} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${obj} ${FIXTURE_DIR}/${name}.o.nm.txt PARENT_SCOPE)
endfunction()

# Linked x86-64 image: <name>.macho (or .dylib with -dylib in LDFLAGS), <name>.stripped and <name>.nm.txt.
function(pg_macho_link name obj ext minos)
    set(out ${FIXTURE_DIR}/${name}.${ext})
    add_custom_command(OUTPUT ${out}
        COMMAND ${PG_LD64} -arch x86_64 -platform_version macos ${minos} ${minos} -undefined dynamic_lookup ${ARGN}
                ${FIXTURE_DIR}/${obj} -o ${out}
        DEPENDS ${FIXTURE_DIR}/${obj} VERBATIM)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${name}.stripped ${FIXTURE_DIR}/${name}.nm.txt
        COMMAND ${PG_NM} ${out} > ${FIXTURE_DIR}/${name}.nm.txt
        COMMAND ${PG_STRIP} ${out} -o ${FIXTURE_DIR}/${name}.stripped
        DEPENDS ${out} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${out} ${FIXTURE_DIR}/${name}.stripped ${FIXTURE_DIR}/${name}.nm.txt PARENT_SCOPE)
endfunction()

pg_macho_obj(macho_basic_x64_o2 macho_basic.c x86_64-apple-macos11 -O2)
pg_macho_obj(macho_basic_x64_o0 macho_basic.c x86_64-apple-macos11 -O0)
pg_macho_obj(macho_basic_x64_bare macho_basic.c x86_64-apple-macos11 -O2 -fno-asynchronous-unwind-tables -fno-unwind-tables)
pg_macho_obj(macho_basic_i386_o2 macho_basic.c i386-apple-macos10.13 -O2)
pg_macho_obj(macho_dylib_x64 macho_dylib.c x86_64-apple-macos11 -O2)
pg_macho_obj(macho_objc_x64 macho_objc.m x86_64-apple-macos11 -O2 -fobjc-runtime=macosx)
pg_macho_obj(macho_objc_i386 macho_objc.m i386-apple-macos10.13 -O2 -fobjc-runtime=macosx-fragile)

# dyld info (macOS 11 default) and chained fixups (-fixup_chains); one build without LC_FUNCTION_STARTS (compact
# unwind finds the functions) and a bare one without function starts, unwind info and exports but `start`
# (only the analysis finds them).
pg_macho_link(macho_basic_x64_o2 macho_basic_x64_o2.o macho 11.0 -e _start)
pg_macho_link(macho_basic_x64_o0 macho_basic_x64_o0.o macho 11.0 -e _start)
pg_macho_link(macho_basic_x64_cf macho_basic_x64_o2.o macho 13.0 -e _start -fixup_chains)
pg_macho_link(macho_basic_x64_nofs macho_basic_x64_o2.o macho 11.0 -e _start -no_function_starts)
pg_macho_link(macho_basic_x64_bare macho_basic_x64_bare.o macho 11.0 -e _start -no_function_starts -exported_symbol _start)
pg_macho_link(macho_dylib_x64 macho_dylib_x64.o dylib 11.0 -dylib -install_name /usr/local/lib/libfx.dylib)
pg_macho_link(macho_objc_x64 macho_objc_x64.o macho 11.0 -e _start)
pg_macho_link(macho_objc_x64_cf macho_objc_x64.o macho 13.0 -e _start -fixup_chains)

# Fat file: the x86-64 executable + the i386 object.
add_custom_command(OUTPUT ${FIXTURE_DIR}/macho_fat.macho
    COMMAND ${PG_LIPO} -create ${FIXTURE_DIR}/macho_basic_x64_o2.macho ${FIXTURE_DIR}/macho_basic_i386_o2.o
            -output ${FIXTURE_DIR}/macho_fat.macho
    DEPENDS ${FIXTURE_DIR}/macho_basic_x64_o2.macho ${FIXTURE_DIR}/macho_basic_i386_o2.o VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/macho_fat.macho)

# dSYM (dsymutil ships with LLVM): a -g build whose DWARF lives only in the dSYM bundle next to the stripped binary,
# and a second link of the same object (other LC_UUID) given that same, now stale, dSYM: it must not attach.
find_program(PG_DSYMUTIL dsymutil HINTS ${LLVM_BIN} REQUIRED)
pg_macho_obj(macho_dsym_x64 macho_basic.c x86_64-apple-macos11 -O1 -g)
pg_macho_link(macho_dsym_x64 macho_dsym_x64.o macho 11.0 -e _start)
pg_macho_link(macho_dsym_x64_other macho_dsym_x64.o macho 11.0 -e _start -no_function_starts)
set(PG_DSYM_GOOD ${FIXTURE_DIR}/macho_dsym_x64.stripped.dSYM/Contents/Resources/DWARF)
set(PG_DSYM_BAD ${FIXTURE_DIR}/macho_dsym_x64_other.stripped.dSYM/Contents/Resources/DWARF)
add_custom_command(OUTPUT ${PG_DSYM_GOOD}/macho_dsym_x64.stripped ${PG_DSYM_BAD}/macho_dsym_x64_other.stripped
    COMMAND ${PG_DSYMUTIL} ${FIXTURE_DIR}/macho_dsym_x64.macho -o ${FIXTURE_DIR}/macho_dsym_x64.macho.dSYM
    COMMAND ${CMAKE_COMMAND} -E make_directory ${PG_DSYM_GOOD} ${PG_DSYM_BAD}
    COMMAND ${CMAKE_COMMAND} -E copy ${FIXTURE_DIR}/macho_dsym_x64.macho.dSYM/Contents/Resources/DWARF/macho_dsym_x64.macho
            ${PG_DSYM_GOOD}/macho_dsym_x64.stripped
    COMMAND ${CMAKE_COMMAND} -E copy ${FIXTURE_DIR}/macho_dsym_x64.macho.dSYM/Contents/Resources/DWARF/macho_dsym_x64.macho
            ${PG_DSYM_BAD}/macho_dsym_x64_other.stripped
    DEPENDS ${FIXTURE_DIR}/macho_dsym_x64.macho ${FIXTURE_DIR}/macho_dsym_x64.o VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_DSYM_GOOD}/macho_dsym_x64.stripped ${PG_DSYM_BAD}/macho_dsym_x64_other.stripped)
