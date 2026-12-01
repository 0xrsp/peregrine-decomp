# DWARF / CFI / LSDA / Go fixtures (tests/test_dwarf.cpp, test_cfi.cpp, test_gopclntab.cpp). Freestanding C / C++
# built with clang for x86_64 / i686 Linux (ld.lld), MinGW PE and a Mach-O object; ground truth from llvm-dwarfdump
# (--debug-info / --debug-line / --eh-frame) and llvm-nm dumps next to each output.
find_program(PG_CLANG clang HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LD_LLD ld.lld HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_DWARFDUMP llvm-dwarfdump HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_OBJCOPY llvm-objcopy HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_NM llvm-nm HINTS ${LLVM_BIN} REQUIRED)

set(PG_DWARF_CFLAGS -ffreestanding -fno-stack-protector -fno-builtin -fno-pic)

# Dumps for one binary: <out>.info.txt, .line.txt, .frame.txt, .nm.txt
function(pg_dwarf_dumps out)
    add_custom_command(OUTPUT ${out}.info.txt ${out}.line.txt ${out}.frame.txt ${out}.nm.txt
        COMMAND ${PG_DWARFDUMP} --debug-info --debug-types ${out} > ${out}.info.txt
        COMMAND ${PG_DWARFDUMP} --debug-line ${out} > ${out}.line.txt
        COMMAND ${PG_DWARFDUMP} --eh-frame ${out} > ${out}.frame.txt
        COMMAND ${PG_NM} ${out} > ${out}.nm.txt
        DEPENDS ${out} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${out}.info.txt ${out}.line.txt ${out}.frame.txt ${out}.nm.txt PARENT_SCOPE)
endfunction()

# pg_dwarf_fixture(<name> <src> <triple> CFLAGS ... LFLAGS ...): ELF executable <name>.elf + dumps.
function(pg_dwarf_fixture name src triple)
    cmake_parse_arguments(DF "" "" "CFLAGS;LFLAGS" ${ARGN})
    set(obj ${FIXTURE_DIR}/${name}.o)
    set(out ${FIXTURE_DIR}/${name}.elf)
    add_custom_command(OUTPUT ${out}
        COMMAND ${PG_CLANG} --target=${triple} ${PG_DWARF_CFLAGS} ${DF_CFLAGS} -c ${CMAKE_SOURCE_DIR}/tests/fixtures/${src} -o ${obj}
        COMMAND ${PG_LD_LLD} -e _start ${DF_LFLAGS} ${obj} -o ${out}
        DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/${src} WORKING_DIRECTORY ${FIXTURE_DIR} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${out})
    pg_dwarf_dumps(${out})
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} PARENT_SCOPE)
endfunction()

set(PG_BUILD_ID 0123456789abcdef0123456789abcdef01234567)
pg_dwarf_fixture(dwarf_c_x64_o2_d5 dwarf_basic.c x86_64-linux-gnu CFLAGS -O2 -gdwarf-5 -funwind-tables
                 LFLAGS --eh-frame-hdr --build-id=0x${PG_BUILD_ID})
pg_dwarf_fixture(dwarf_c_x64_o0_d4 dwarf_basic.c x86_64-linux-gnu CFLAGS -O0 -gdwarf-4)
pg_dwarf_fixture(dwarf_c_x64_o0_d5_dw64 dwarf_basic.c x86_64-linux-gnu CFLAGS -O0 -gdwarf-5 -gdwarf64)
pg_dwarf_fixture(dwarf_c_x64_o1_d3 dwarf_basic.c x86_64-linux-gnu CFLAGS -O1 -gdwarf-3 -funwind-tables)
pg_dwarf_fixture(dwarf_c_x86_o2_d4 dwarf_basic.c i686-linux-gnu CFLAGS -O2 -gdwarf-4 -funwind-tables LFLAGS --eh-frame-hdr)
pg_dwarf_fixture(dwarf_c_x86_o0_d5 dwarf_basic.c i686-linux-gnu CFLAGS -O0 -gdwarf-5)
pg_dwarf_fixture(dwarf_c_x86_o1_d2 dwarf_basic.c i686-linux-gnu CFLAGS -O1 -gdwarf-2)
pg_dwarf_fixture(dwarf_cpp_x64_o2_d5 dwarf_cpp.cpp x86_64-linux-gnu CFLAGS -O2 -gdwarf-5 -fexceptions -fno-rtti
                 LFLAGS --eh-frame-hdr)
pg_dwarf_fixture(dwarf_cpp_x86_o0_d4 dwarf_cpp.cpp i686-linux-gnu CFLAGS -O0 -gdwarf-4 -fexceptions -fno-rtti
                 LFLAGS --eh-frame-hdr)
pg_dwarf_fixture(dwarf_cpp_x64_o0_d4_tu dwarf_cpp.cpp x86_64-linux-gnu CFLAGS -O0 -gdwarf-4 -fdebug-types-section
                 -fexceptions -fno-rtti)
pg_dwarf_fixture(dwarf_cpp_x64_o2_d5_tu dwarf_cpp.cpp x86_64-linux-gnu CFLAGS -O2 -gdwarf-5 -fdebug-types-section
                 -fexceptions -fno-rtti)

# Separate debug file: stripped binary with .gnu_debuglink + the --only-keep-debug file, also placed in a
# build-id tree (<root>/.build-id/01/23...67.debug); and a copy with zlib-compressed debug sections.
set(PG_DWARF_MAIN ${FIXTURE_DIR}/dwarf_c_x64_o2_d5.elf)
string(SUBSTRING ${PG_BUILD_ID} 0 2 PG_BUILD_ID_DIR)
string(SUBSTRING ${PG_BUILD_ID} 2 -1 PG_BUILD_ID_REST)
set(PG_BUILD_ID_FILE ${FIXTURE_DIR}/debugroot/.build-id/${PG_BUILD_ID_DIR}/${PG_BUILD_ID_REST}.debug)
add_custom_command(OUTPUT ${FIXTURE_DIR}/dwarf_c_x64.debug ${FIXTURE_DIR}/dwarf_c_x64_strip.elf ${PG_BUILD_ID_FILE}
    COMMAND ${PG_OBJCOPY} --only-keep-debug ${PG_DWARF_MAIN} ${FIXTURE_DIR}/dwarf_c_x64.debug
    COMMAND ${PG_OBJCOPY} --strip-debug --add-gnu-debuglink=dwarf_c_x64.debug ${PG_DWARF_MAIN} ${FIXTURE_DIR}/dwarf_c_x64_strip.elf
    COMMAND ${CMAKE_COMMAND} -E make_directory ${FIXTURE_DIR}/debugroot/.build-id/${PG_BUILD_ID_DIR}
    COMMAND ${CMAKE_COMMAND} -E copy ${FIXTURE_DIR}/dwarf_c_x64.debug ${PG_BUILD_ID_FILE}
    DEPENDS ${PG_DWARF_MAIN} WORKING_DIRECTORY ${FIXTURE_DIR} VERBATIM)
add_custom_command(OUTPUT ${FIXTURE_DIR}/dwarf_c_x64_zlib.elf
    COMMAND ${PG_OBJCOPY} --compress-debug-sections=zlib ${PG_DWARF_MAIN} ${FIXTURE_DIR}/dwarf_c_x64_zlib.elf
    DEPENDS ${PG_DWARF_MAIN} VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/dwarf_c_x64.debug ${FIXTURE_DIR}/dwarf_c_x64_strip.elf ${PG_BUILD_ID_FILE}
     ${FIXTURE_DIR}/dwarf_c_x64_zlib.elf)

# Split DWARF: skeleton in the executable, full unit in dwarf_c_split.dwo.
set(PG_SPLIT ${FIXTURE_DIR}/dwarf_c_split)
add_custom_command(OUTPUT ${PG_SPLIT}.elf ${PG_SPLIT}.dwo
    COMMAND ${PG_CLANG} --target=x86_64-linux-gnu ${PG_DWARF_CFLAGS} -O2 -gdwarf-5 -gsplit-dwarf
            -c ${CMAKE_SOURCE_DIR}/tests/fixtures/dwarf_basic.c -o ${PG_SPLIT}.o
    COMMAND ${PG_LD_LLD} -e _start ${PG_SPLIT}.o -o ${PG_SPLIT}.elf
    DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/dwarf_basic.c WORKING_DIRECTORY ${FIXTURE_DIR} VERBATIM)
add_custom_command(OUTPUT ${PG_SPLIT}.dwo.info.txt
    COMMAND ${PG_DWARFDUMP} --debug-info ${PG_SPLIT}.dwo > ${PG_SPLIT}.dwo.info.txt
    DEPENDS ${PG_SPLIT}.dwo VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_SPLIT}.elf ${PG_SPLIT}.dwo ${PG_SPLIT}.dwo.info.txt)
pg_dwarf_dumps(${PG_SPLIT}.elf)

# PE with DWARF (MinGW: long section names through the COFF string table) and a Mach-O object (__DWARF segment).
set(PG_DWARF_PE ${FIXTURE_DIR}/dwarf_c_pe64.exe)
add_custom_command(OUTPUT ${PG_DWARF_PE}
    COMMAND ${PG_CLANG} --target=x86_64-w64-mingw32 ${PG_DWARF_CFLAGS} -O2 -gdwarf-4
            -c ${CMAKE_SOURCE_DIR}/tests/fixtures/dwarf_basic.c -o ${FIXTURE_DIR}/dwarf_c_pe64.o
    COMMAND ${PG_LD_LLD} -m i386pep --entry=_start --subsystem=console ${FIXTURE_DIR}/dwarf_c_pe64.o -o ${PG_DWARF_PE}
    DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/dwarf_basic.c VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_DWARF_PE})
pg_dwarf_dumps(${PG_DWARF_PE})
set(PG_DWARF_MACHO ${FIXTURE_DIR}/dwarf_c_macho.o)
add_custom_command(OUTPUT ${PG_DWARF_MACHO}
    COMMAND ${PG_CLANG} --target=x86_64-apple-macos11 ${PG_DWARF_CFLAGS} -O2 -gdwarf-4
            -c ${CMAKE_SOURCE_DIR}/tests/fixtures/dwarf_basic.c -o ${PG_DWARF_MACHO}
    DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/dwarf_basic.c VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_DWARF_MACHO})
pg_dwarf_dumps(${PG_DWARF_MACHO})

# Go: pclntab fixtures when a Go toolchain is installed (tests skip otherwise). GOTOOLCHAIN=local: never download.
find_program(PG_GO go)
if(PG_GO)
    function(pg_go_fixture name goos goarch ext)
        set(out ${FIXTURE_DIR}/${name}.${ext})
        add_custom_command(OUTPUT ${out}
            COMMAND ${CMAKE_COMMAND} -E env GOOS=${goos} GOARCH=${goarch} CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=
                    GO111MODULE=off ${PG_GO} build -trimpath -o ${out} ${CMAKE_SOURCE_DIR}/tests/fixtures/go_hello.go
            COMMAND ${PG_NM} ${out} > ${out}.nm.txt
            DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/go_hello.go VERBATIM)
        set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${out} PARENT_SCOPE)
    endfunction()
    pg_go_fixture(go_linux_amd64 linux amd64 elf)
    pg_go_fixture(go_linux_386 linux 386 elf)
    pg_go_fixture(go_windows_amd64 windows amd64 exe)
    # Go's DWARF is zlib-compressed; an uncompressed copy exercises the DWARF reader on a real producer.
    add_custom_command(OUTPUT ${FIXTURE_DIR}/go_linux_amd64_plain.elf
        COMMAND ${PG_OBJCOPY} --decompress-debug-sections ${FIXTURE_DIR}/go_linux_amd64.elf ${FIXTURE_DIR}/go_linux_amd64_plain.elf
        DEPENDS ${FIXTURE_DIR}/go_linux_amd64.elf VERBATIM)
    list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/go_linux_amd64_plain.elf)
endif()
