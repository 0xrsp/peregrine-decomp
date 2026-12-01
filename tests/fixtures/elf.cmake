# ELF / COFF object / archive fixtures (DESIGN.md §11, M9). Freestanding sources (no libc) built with clang + ld.lld
# for x86-64 and i386: static executables (with symbols, stripped, stripped without unwind tables), PIE, a shared
# object with symbol versions, a dynamically linked PIE (PLT / GOT / IRELATIVE / init_array), relocatable objects
# and ar archives; COFF objects (normal + bigobj) from clang-cl and .lib archives / an import library from llvm-lib.
# Ground truth: llvm-nm of the unstripped builds (<name>.nm.txt).
find_program(PG_CLANG clang HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LD_LLD ld.lld HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LLVM_AR llvm-ar HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LLVM_LIB llvm-lib HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LLVM_NM llvm-nm HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_LLVM_OBJCOPY llvm-objcopy HINTS ${LLVM_BIN} REQUIRED)
set(PG_FX_SRC ${CMAKE_SOURCE_DIR}/tests/fixtures)

# Object from a fixture source: pg_elf_cc(<out> <src> <triple> <flags...>)
function(pg_elf_cc out src triple)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${out}
        COMMAND ${PG_CLANG} --target=${triple} -ffreestanding -fno-stack-protector ${ARGN} -c ${PG_FX_SRC}/${src}
                -o ${FIXTURE_DIR}/${out}
        DEPENDS ${PG_FX_SRC}/${src} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${FIXTURE_DIR}/${out} PARENT_SCOPE)
endfunction()

# ld.lld link: pg_elf_ld(<out> INPUTS <files in FIXTURE_DIR...> FLAGS <ld.lld flags...>) + an nm dump of the result
function(pg_elf_ld out)
    cmake_parse_arguments(L "" "" "INPUTS;FLAGS;DEPS" ${ARGN})
    set(ins "")
    foreach(i ${L_INPUTS})
        list(APPEND ins ${FIXTURE_DIR}/${i})
    endforeach()
    set(deps "")
    foreach(i ${L_DEPS})
        list(APPEND deps ${PG_FX_SRC}/${i})
    endforeach()
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${out}
        COMMAND ${PG_LD_LLD} ${L_FLAGS} ${ins} -o ${FIXTURE_DIR}/${out}
        DEPENDS ${ins} ${deps} VERBATIM)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${out}.nm.txt
        COMMAND ${PG_LLVM_NM} -n --defined-only -S ${FIXTURE_DIR}/${out} > ${FIXTURE_DIR}/${out}.nm.txt
        DEPENDS ${FIXTURE_DIR}/${out} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${FIXTURE_DIR}/${out} ${FIXTURE_DIR}/${out}.nm.txt PARENT_SCOPE)
endfunction()

# Stripped copy: pg_elf_strip(<out> <in> <objcopy flags...>)
function(pg_elf_strip out in)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${out}
        COMMAND ${PG_LLVM_OBJCOPY} ${ARGN} ${FIXTURE_DIR}/${in} ${FIXTURE_DIR}/${out}
        DEPENDS ${FIXTURE_DIR}/${in} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${FIXTURE_DIR}/${out} PARENT_SCOPE)
endfunction()

# nm dump of an object (names only matter there): pg_nm(<file>)
function(pg_nm file)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/${file}.nm.txt
        COMMAND ${PG_LLVM_NM} -n --defined-only -S ${FIXTURE_DIR}/${file} > ${FIXTURE_DIR}/${file}.nm.txt
        DEPENDS ${FIXTURE_DIR}/${file} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${FIXTURE_DIR}/${file}.nm.txt PARENT_SCOPE)
endfunction()

foreach(arch x64 x86)
    if(arch STREQUAL "x64")
        set(t x86_64-linux-gnu)
        set(interp /lib64/ld-linux-x86-64.so.2)
        set(ibt -fcf-protection=branch)
    else()
        set(t i686-linux-gnu)
        set(interp /lib/ld-linux.so.2)
        set(ibt "")
    endif()
    # Static executables: symbols + unwind tables, stripped, stripped without unwind tables, -O0, PIE.
    pg_elf_cc(elf_basic_${arch}_eh.o elf_basic.c ${t} -O2 -fno-pic -fasynchronous-unwind-tables)
    pg_elf_cc(elf_basic_${arch}_noeh.o elf_basic.c ${t} -O2 -fno-pic -fno-asynchronous-unwind-tables -fno-unwind-tables)
    pg_elf_cc(elf_basic_${arch}_od.o elf_basic.c ${t} -O0 -fno-pic -fasynchronous-unwind-tables)
    pg_elf_cc(elf_basic_${arch}_pic.o elf_basic.c ${t} -O2 -fPIE -fasynchronous-unwind-tables)
    pg_elf_ld(elf_basic_${arch}.elf INPUTS elf_basic_${arch}_eh.o FLAGS -e _start --eh-frame-hdr --build-id=sha1)
    pg_elf_ld(elf_basic_${arch}_noeh.elf INPUTS elf_basic_${arch}_noeh.o FLAGS -e _start)
    pg_elf_ld(elf_basic_${arch}_od.elf INPUTS elf_basic_${arch}_od.o FLAGS -e _start --eh-frame-hdr)
    pg_elf_ld(elf_basic_${arch}_pie.elf INPUTS elf_basic_${arch}_pic.o FLAGS -pie --no-dynamic-linker -e _start --eh-frame-hdr)
    pg_elf_strip(elf_basic_${arch}_strip.elf elf_basic_${arch}.elf --strip-all)
    pg_elf_strip(elf_basic_${arch}_noeh_strip.elf elf_basic_${arch}_noeh.elf --strip-all)
    pg_elf_strip(elf_basic_${arch}_pie_strip.elf elf_basic_${arch}_pie.elf --strip-all)
    # Shared object with versions + a dynamically linked PIE against it (+ stripped, and with the sections gone).
    pg_elf_cc(elf_lib_${arch}.o elf_lib.c ${t} -O2 -fPIC -fasynchronous-unwind-tables)
    pg_elf_cc(elf_dyn_${arch}.o elf_dyn.c ${t} -O2 -fPIE -fasynchronous-unwind-tables ${ibt})
    pg_elf_ld(libfx_${arch}.so INPUTS elf_lib_${arch}.o DEPS elf_lib.map
              FLAGS -shared --version-script ${PG_FX_SRC}/elf_lib.map -soname libfx.so --eh-frame-hdr)
    pg_elf_ld(elf_dyn_${arch}.elf INPUTS elf_dyn_${arch}.o libfx_${arch}.so
              FLAGS -pie -e _start --dynamic-linker ${interp} --eh-frame-hdr --build-id=sha1)
    pg_elf_strip(elf_dyn_${arch}_strip.elf elf_dyn_${arch}.elf --strip-all)
    pg_elf_strip(elf_dyn_${arch}_nosec.elf elf_dyn_${arch}.elf --strip-sections)
    # Archive of objects (long member names -> GNU name table) and a BSD-format copy.
    pg_nm(elf_basic_${arch}_eh.o)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/libfx_${arch}.a ${FIXTURE_DIR}/libfx_${arch}_bsd.a
        COMMAND ${CMAKE_COMMAND} -E rm -f ${FIXTURE_DIR}/libfx_${arch}.a ${FIXTURE_DIR}/libfx_${arch}_bsd.a
        COMMAND ${PG_LLVM_AR} rcs ${FIXTURE_DIR}/libfx_${arch}.a ${FIXTURE_DIR}/elf_basic_${arch}_eh.o ${FIXTURE_DIR}/elf_lib_${arch}.o
        COMMAND ${PG_LLVM_AR} --format=bsd rcs ${FIXTURE_DIR}/libfx_${arch}_bsd.a ${FIXTURE_DIR}/elf_basic_${arch}_eh.o
                ${FIXTURE_DIR}/elf_lib_${arch}.o
        DEPENDS ${FIXTURE_DIR}/elf_basic_${arch}_eh.o ${FIXTURE_DIR}/elf_lib_${arch}.o VERBATIM)
    list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/libfx_${arch}.a ${FIXTURE_DIR}/libfx_${arch}_bsd.a)
endforeach()
# x86-64 PIE with an IBT PLT (.plt + .plt.sec, endbr64 / bnd jmp stubs).
pg_elf_ld(elf_dyn_x64_ibt.elf INPUTS elf_dyn_x64.o libfx_x64.so FLAGS -pie -z now -z force-ibt -e _start --dynamic-linker /lib64/ld-linux-x86-64.so.2)

# COFF objects (clang-cl, the non-Linux branch of elf_basic.c), a bigobj, a static .lib and an import library.
foreach(arch x64 x86)
    if(arch STREQUAL "x64")
        set(t x86_64-pc-windows-msvc)
        set(m x64)
    else()
        set(t i686-pc-windows-msvc)
        set(m x86)
    endif()
    foreach(v basic extra bigobj)
        set(src elf_basic.c)
        set(extra "")
        if(v STREQUAL "extra")
            set(src coff_extra.c)
        elseif(v STREQUAL "bigobj")
            set(extra /bigobj)
        endif()
        set(out ${FIXTURE_DIR}/coff_${v}_${arch}.obj)
        add_custom_command(OUTPUT ${out}
            COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=${t} /c /O2 /GS- /Gy /Zl ${extra} -Fo${out} ${PG_FX_SRC}/${src}
            DEPENDS ${PG_FX_SRC}/${src} VERBATIM)
        list(APPEND FIXTURE_OUTPUTS ${out})
        pg_nm(coff_${v}_${arch}.obj)
    endforeach()
    add_custom_command(OUTPUT ${FIXTURE_DIR}/fxcoff_${arch}.lib
        COMMAND ${PG_LLVM_LIB} -nologo /out:${FIXTURE_DIR}/fxcoff_${arch}.lib ${FIXTURE_DIR}/coff_basic_${arch}.obj
                ${FIXTURE_DIR}/coff_extra_${arch}.obj
        DEPENDS ${FIXTURE_DIR}/coff_basic_${arch}.obj ${FIXTURE_DIR}/coff_extra_${arch}.obj VERBATIM)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/fximp_${arch}.lib
        COMMAND ${PG_LLVM_LIB} -nologo /machine:${m} /def:${PG_FX_SRC}/fximp.def /out:${FIXTURE_DIR}/fximp_${arch}.lib
        DEPENDS ${PG_FX_SRC}/fximp.def VERBATIM)
    list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/fxcoff_${arch}.lib ${FIXTURE_DIR}/fximp_${arch}.lib)
endforeach()

# DWARF attach (program_attach_dwarf): -g build with symbols stripped (names only from DWARF), copies with
# zlib / zstd compressed debug sections, and a separate debug file found through .gnu_debuglink.
pg_elf_cc(elf_dwarf_x64.o elf_basic.c x86_64-linux-gnu -O2 -g -fno-pic -fno-asynchronous-unwind-tables)
pg_elf_ld(elf_dwarf_x64.elf INPUTS elf_dwarf_x64.o FLAGS -e _start)
pg_elf_strip(elf_dwarf_x64_nosym.elf elf_dwarf_x64.elf --strip-unneeded --keep-section=.debug_*)
pg_elf_strip(elf_dwarf_x64_zlib.elf elf_dwarf_x64_nosym.elf --compress-debug-sections=zlib)
pg_elf_strip(elf_dwarf_x64_zstd.elf elf_dwarf_x64_nosym.elf --compress-debug-sections=zstd)
add_custom_command(OUTPUT ${FIXTURE_DIR}/elf_dwarf_x64.debug ${FIXTURE_DIR}/elf_dwarf_x64_link.elf
    COMMAND ${PG_LLVM_OBJCOPY} --only-keep-debug ${FIXTURE_DIR}/elf_dwarf_x64.elf ${FIXTURE_DIR}/elf_dwarf_x64.debug
    COMMAND ${PG_LLVM_OBJCOPY} --strip-all --add-gnu-debuglink=elf_dwarf_x64.debug ${FIXTURE_DIR}/elf_dwarf_x64.elf
            ${FIXTURE_DIR}/elf_dwarf_x64_link.elf
    DEPENDS ${FIXTURE_DIR}/elf_dwarf_x64.elf WORKING_DIRECTORY ${FIXTURE_DIR} VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/elf_dwarf_x64.debug ${FIXTURE_DIR}/elf_dwarf_x64_link.elf)

# Freestanding C++ (Itanium RTTI / EH): static executables with the ABI stubs of elf_cppabi.c (+ stripped) and a
# shared object importing the C++ runtime like a libstdc++ user.
foreach(arch x64 x86)
    if(arch STREQUAL "x64")
        set(t x86_64-linux-gnu)
    else()
        set(t i686-linux-gnu)
    endif()
    pg_elf_cc(elf_cpp_${arch}.o elf_cpp.cpp ${t} -O2 -fno-pic -fexceptions -frtti -fasynchronous-unwind-tables)
    pg_elf_cc(elf_cppabi_${arch}.o elf_cppabi.c ${t} -O2 -fno-pic)
    pg_elf_cc(elf_cpp_${arch}_pic.o elf_cpp.cpp ${t} -O2 -fPIC -fexceptions -frtti -fasynchronous-unwind-tables)
    pg_elf_ld(elf_cpp_${arch}.elf INPUTS elf_cpp_${arch}.o elf_cppabi_${arch}.o FLAGS -e _start --eh-frame-hdr)
    pg_elf_strip(elf_cpp_${arch}_strip.elf elf_cpp_${arch}.elf --strip-all)
    pg_elf_ld(libfxcpp_${arch}.so INPUTS elf_cpp_${arch}_pic.o FLAGS -shared --eh-frame-hdr -soname libfxcpp.so)
endforeach()

# Low-level facts: syscalls (block / predecessor eax), overlapping instruction streams.
foreach(arch x64 x86)
    if(arch STREQUAL "x64")
        set(t x86_64-linux-gnu)
    else()
        set(t i686-linux-gnu)
    endif()
    pg_elf_cc(elf_lowlevel_${arch}.o elf_lowlevel.c ${t} -O2 -fno-pic)
    pg_elf_ld(elf_lowlevel_${arch}.elf INPUTS elf_lowlevel_${arch}.o FLAGS -e _start)
endforeach()

# Mach-O objects in a BSD / darwin ar archive (members go to macho_load through archive_load).
add_custom_command(OUTPUT ${FIXTURE_DIR}/libfxmacho.a
    COMMAND ${CMAKE_COMMAND} -E rm -f ${FIXTURE_DIR}/libfxmacho.a
    COMMAND ${PG_LLVM_AR} --format=darwin rcs ${FIXTURE_DIR}/libfxmacho.a ${FIXTURE_DIR}/macho_basic_x64_o2.o
            ${FIXTURE_DIR}/macho_dylib_x64.o
    DEPENDS ${FIXTURE_DIR}/macho_basic_x64_o2.o ${FIXTURE_DIR}/macho_dylib_x64.o VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${FIXTURE_DIR}/libfxmacho.a)
