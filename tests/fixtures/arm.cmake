# Cross-compiled freestanding ARM64 / ARM32 / Thumb-2 / ARMNT fixtures (zero external SDKs).
# Outputs live under ${FIXTURE_DIR}/arm/ with llvm-nm / llvm-pdbutil ground-truth dumps.
find_program(PG_ARM_CLANG clang HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_LD_LLD ld.lld HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_LD64 ld64.lld HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_LLD_LINK lld-link HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_LIPO llvm-lipo HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_NM llvm-nm HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_OBJCOPY llvm-objcopy HINTS ${LLVM_BIN} REQUIRED)
find_program(PG_ARM_STRIP llvm-strip HINTS ${LLVM_BIN} REQUIRED)

set(PG_ARM_SRC ${CMAKE_SOURCE_DIR}/tests/fixtures/arm)
set(PG_ARM_DIR ${FIXTURE_DIR}/arm)
file(MAKE_DIRECTORY ${PG_ARM_DIR})

function(pg_arm_elf_cc out src triple)
    set(obj ${PG_ARM_DIR}/${out})
    add_custom_command(OUTPUT ${obj}
        COMMAND ${PG_ARM_CLANG} --target=${triple} -ffreestanding -fno-stack-protector ${ARGN}
                -c ${PG_ARM_SRC}/${src} -o ${obj}
        DEPENDS ${PG_ARM_SRC}/${src} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${obj} PARENT_SCOPE)
endfunction()

function(pg_arm_elf_ld out)
    cmake_parse_arguments(L "" "" "INPUTS;FLAGS" ${ARGN})
    set(ins "")
    foreach(i ${L_INPUTS})
        list(APPEND ins ${PG_ARM_DIR}/${i})
    endforeach()
    set(bin ${PG_ARM_DIR}/${out})
    add_custom_command(OUTPUT ${bin}
        COMMAND ${PG_ARM_LD_LLD} ${L_FLAGS} ${ins} -o ${bin}
        DEPENDS ${ins} VERBATIM)
    add_custom_command(OUTPUT ${bin}.nm.txt
        COMMAND ${PG_ARM_NM} -n --defined-only -S ${bin} > ${bin}.nm.txt
        DEPENDS ${bin} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${bin} ${bin}.nm.txt PARENT_SCOPE)
endfunction()

function(pg_arm_nm file)
    set(bin ${PG_ARM_DIR}/${file})
    add_custom_command(OUTPUT ${bin}.nm.txt
        COMMAND ${PG_ARM_NM} -n --defined-only -S ${bin} > ${bin}.nm.txt
        DEPENDS ${bin} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${bin}.nm.txt PARENT_SCOPE)
endfunction()

# ---- 1. ARM64 ELF (static, PIE, stripped, shared + PLT/GOT, DWARF, relocatable object) ----
pg_arm_elf_cc(arm64_obj.o arm_basic.c aarch64-linux-gnu -O2 -fno-pic -fasynchronous-unwind-tables)
pg_arm_nm(arm64_obj.o)
pg_arm_elf_ld(arm64_static.elf INPUTS arm64_obj.o FLAGS -e _start --eh-frame-hdr --build-id=sha1)
add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_stripped.elf
    COMMAND ${PG_ARM_OBJCOPY} --strip-all ${PG_ARM_DIR}/arm64_static.elf ${PG_ARM_DIR}/arm64_stripped.elf
    DEPENDS ${PG_ARM_DIR}/arm64_static.elf VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_ARM_DIR}/arm64_stripped.elf)

pg_arm_elf_cc(arm64_pie.o arm_basic.c aarch64-linux-gnu -O2 -fPIE -fasynchronous-unwind-tables)
pg_arm_elf_ld(arm64_pie.elf INPUTS arm64_pie.o FLAGS -pie --no-dynamic-linker -e _start --eh-frame-hdr)

pg_arm_elf_cc(arm64_dwarf.o arm_basic.c aarch64-linux-gnu -O2 -g -fno-pic -fasynchronous-unwind-tables)
pg_arm_elf_ld(arm64_dwarf.elf INPUTS arm64_dwarf.o FLAGS -e _start --eh-frame-hdr)

pg_arm_elf_cc(arm64_lib.o arm_lib.c aarch64-linux-gnu -O2 -fPIC -fasynchronous-unwind-tables)
pg_arm_elf_ld(arm64_shared.so INPUTS arm64_lib.o FLAGS -shared -soname libarmfx.so --eh-frame-hdr)
pg_arm_elf_cc(arm64_dyn.o arm_dyn.c aarch64-linux-gnu -O2 -fPIE -fasynchronous-unwind-tables)
pg_arm_elf_ld(arm64_dyn.elf INPUTS arm64_dyn.o arm64_shared.so
              FLAGS -pie -e _start --dynamic-linker /lib/ld-linux-aarch64.so.1 --eh-frame-hdr)

# ---- 2. ARM32 / Thumb-2 / Interworking ELF (+ .ARM.exidx, mapping symbols, PLT/GOT) ----
pg_arm_elf_cc(arm32_arm.o arm_basic.c armv7a-linux-gnueabihf -O2 -marm -fno-pic -funwind-tables)
pg_arm_nm(arm32_arm.o)
pg_arm_elf_ld(arm32_arm.elf INPUTS arm32_arm.o FLAGS -e _start)

pg_arm_elf_cc(arm32_thumb.o arm_basic.c armv7a-linux-gnueabihf -O2 -mthumb -fno-pic -funwind-tables)
pg_arm_nm(arm32_thumb.o)
pg_arm_elf_ld(arm32_thumb.elf INPUTS arm32_thumb.o FLAGS -e _start)

pg_arm_elf_cc(arm32_interwork.o arm_interwork.c armv7a-linux-gnueabihf -O2 -fno-pic -funwind-tables)
pg_arm_nm(arm32_interwork.o)
pg_arm_elf_ld(arm32_interwork.elf INPUTS arm32_interwork.o FLAGS -e _start)

pg_arm_elf_cc(arm32_lib.o arm_lib.c armv7a-linux-gnueabihf -O2 -marm -fPIC -funwind-tables)
pg_arm_elf_ld(arm32_shared.so INPUTS arm32_lib.o FLAGS -shared -soname libarm32fx.so)
pg_arm_elf_cc(arm32_dyn.o arm_dyn.c armv7a-linux-gnueabihf -O2 -marm -fPIE -funwind-tables)
pg_arm_elf_ld(arm32_dyn.elf INPUTS arm32_dyn.o arm32_shared.so
              FLAGS -pie -e _start --dynamic-linker /lib/ld-linux-armhf.so.3)

# ---- 3. ARM64 & ARMNT PE + PDB (.pdata / .xdata + llvm-pdbutil ground truth) ----
function(pg_arm_pe name triple machine)
    set(obj ${PG_ARM_DIR}/${name}.obj)
    set(exe ${PG_ARM_DIR}/${name}.exe)
    set(pdb ${PG_ARM_DIR}/${name}.pdb)
    set(syms ${PG_ARM_DIR}/${name}.syms.txt)
    add_custom_command(OUTPUT ${obj}
        COMMAND ${CMAKE_CXX_COMPILER} -nologo --target=${triple} /c /O2 /GS- /Z7 /clang:-ffreestanding
                /clang:-funwind-tables -Fo${obj} ${PG_ARM_SRC}/arm_basic.c
        DEPENDS ${PG_ARM_SRC}/arm_basic.c VERBATIM)
    add_custom_command(OUTPUT ${exe} ${pdb}
        COMMAND ${PG_ARM_LLD_LINK} /nologo /MACHINE:${machine} /NODEFAULTLIB /ENTRY:_start /SUBSYSTEM:CONSOLE
                /DEBUG /PDB:${pdb} /PDBALTPATH:%_PDB% /OUT:${exe} ${obj}
        DEPENDS ${obj} VERBATIM)
    add_custom_command(OUTPUT ${syms}
        COMMAND ${LLVM_PDBUTIL} dump --symbols ${pdb} > ${syms}
        DEPENDS ${pdb} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${obj} ${exe} ${pdb} ${syms} PARENT_SCOPE)
endfunction()

pg_arm_pe(arm64_pe aarch64-pc-windows-msvc ARM64)
pg_arm_pe(armnt_pe thumbv7a-pc-windows-msvc ARM)

# ---- 4. ARM64 Mach-O (executable, chained fixups, ObjC __objc_stubs, .o, universal x86_64+arm64 fat) ----
add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho.o
    COMMAND ${PG_ARM_CLANG} --target=arm64-apple-macos13 -ffreestanding -fno-stack-protector -O2
            -fasynchronous-unwind-tables -c ${PG_ARM_SRC}/arm_basic.c -o ${PG_ARM_DIR}/arm64_macho.o
    DEPENDS ${PG_ARM_SRC}/arm_basic.c VERBATIM)
add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho.o.nm.txt
    COMMAND ${PG_ARM_NM} ${PG_ARM_DIR}/arm64_macho.o > ${PG_ARM_DIR}/arm64_macho.o.nm.txt
    DEPENDS ${PG_ARM_DIR}/arm64_macho.o VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_ARM_DIR}/arm64_macho.o ${PG_ARM_DIR}/arm64_macho.o.nm.txt)

add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho
    COMMAND ${PG_ARM_LD64} -arch arm64 -platform_version macos 13.0 13.0 -undefined dynamic_lookup
            -e __start ${PG_ARM_DIR}/arm64_macho.o -o ${PG_ARM_DIR}/arm64_macho
    DEPENDS ${PG_ARM_DIR}/arm64_macho.o VERBATIM)
add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho.nm.txt ${PG_ARM_DIR}/arm64_macho.stripped
    COMMAND ${PG_ARM_NM} ${PG_ARM_DIR}/arm64_macho > ${PG_ARM_DIR}/arm64_macho.nm.txt
    COMMAND ${PG_ARM_STRIP} ${PG_ARM_DIR}/arm64_macho -o ${PG_ARM_DIR}/arm64_macho.stripped
    DEPENDS ${PG_ARM_DIR}/arm64_macho VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_ARM_DIR}/arm64_macho ${PG_ARM_DIR}/arm64_macho.nm.txt ${PG_ARM_DIR}/arm64_macho.stripped)

add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho_cf
    COMMAND ${PG_ARM_LD64} -arch arm64 -platform_version macos 13.0 13.0 -undefined dynamic_lookup
            -fixup_chains -e __start ${PG_ARM_DIR}/arm64_macho.o -o ${PG_ARM_DIR}/arm64_macho_cf
    DEPENDS ${PG_ARM_DIR}/arm64_macho.o VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_ARM_DIR}/arm64_macho_cf)

add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho_objc.o
    COMMAND ${PG_ARM_CLANG} --target=arm64-apple-macos13 -ffreestanding -fno-stack-protector -O2
            -fobjc-runtime=macosx -fobjc-msgsend-selector-stubs
            -c ${CMAKE_SOURCE_DIR}/tests/fixtures/macho_objc.m -o ${PG_ARM_DIR}/arm64_macho_objc.o
    DEPENDS ${CMAKE_SOURCE_DIR}/tests/fixtures/macho_objc.m VERBATIM)
add_custom_command(OUTPUT ${PG_ARM_DIR}/arm64_macho_objc ${PG_ARM_DIR}/arm64_macho_objc.stripped
    COMMAND ${PG_ARM_LD64} -arch arm64 -platform_version macos 13.0 13.0 -undefined dynamic_lookup
            -fixup_chains -e _start ${PG_ARM_DIR}/arm64_macho_objc.o -o ${PG_ARM_DIR}/arm64_macho_objc
    COMMAND ${PG_ARM_STRIP} ${PG_ARM_DIR}/arm64_macho_objc -o ${PG_ARM_DIR}/arm64_macho_objc.stripped
    DEPENDS ${PG_ARM_DIR}/arm64_macho_objc.o VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_ARM_DIR}/arm64_macho_objc.o ${PG_ARM_DIR}/arm64_macho_objc ${PG_ARM_DIR}/arm64_macho_objc.stripped)

add_custom_command(OUTPUT ${PG_ARM_DIR}/x64_macho_pair.o ${PG_ARM_DIR}/x64_macho_pair
    COMMAND ${PG_ARM_CLANG} --target=x86_64-apple-macos13 -ffreestanding -fno-stack-protector -O2
            -c ${PG_ARM_SRC}/arm_basic.c -o ${PG_ARM_DIR}/x64_macho_pair.o
    COMMAND ${PG_ARM_LD64} -arch x86_64 -platform_version macos 13.0 13.0 -undefined dynamic_lookup
            -e __start ${PG_ARM_DIR}/x64_macho_pair.o -o ${PG_ARM_DIR}/x64_macho_pair
    DEPENDS ${PG_ARM_SRC}/arm_basic.c VERBATIM)
add_custom_command(OUTPUT ${PG_ARM_DIR}/universal_x64_arm64.macho
    COMMAND ${PG_ARM_LIPO} -create ${PG_ARM_DIR}/x64_macho_pair ${PG_ARM_DIR}/arm64_macho
            -output ${PG_ARM_DIR}/universal_x64_arm64.macho
    DEPENDS ${PG_ARM_DIR}/x64_macho_pair ${PG_ARM_DIR}/arm64_macho VERBATIM)
list(APPEND FIXTURE_OUTPUTS ${PG_ARM_DIR}/universal_x64_arm64.macho)
