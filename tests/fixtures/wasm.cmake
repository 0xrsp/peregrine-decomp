# WebAssembly fixtures (docs/MANAGED.md 3.1), built by the build with the LLVM on this machine: freestanding C from
# tests/fixtures/managed/wasm/src/c compiled by clang --target=wasm32 / wasm64 and linked by wasm-ld (via the clang
# driver). Ground truth per module: <name>.objdump.txt = `llvm-objdump -d -h -t` (instructions, sections, symbols
# from the name section). The offline .wat fixtures (wat2wasm) are committed under tests/fixtures/managed/wasm/.
find_program(PG_WASM_CLANG clang HINTS ${LLVM_BIN})
find_program(PG_WASM_LD wasm-ld HINTS ${LLVM_BIN})
find_program(PG_WASM_OBJDUMP llvm-objdump HINTS ${LLVM_BIN})
if(NOT PG_WASM_CLANG OR NOT PG_WASM_LD OR NOT PG_WASM_OBJDUMP)
    message(STATUS "wasm fixtures skipped: clang / wasm-ld / llvm-objdump not found next to ${CMAKE_CXX_COMPILER}")
    return()
endif()

set(PG_WASM_SRC ${CMAKE_SOURCE_DIR}/tests/fixtures/managed/wasm/src/c)
set(PG_WASM_LINK -nostdlib -ffreestanding -Wl,--no-entry -Wl,--export-dynamic -Wl,--allow-undefined)

# <name>.wasm (or .o with -c in the flags) from <src> + <name>.objdump.txt.
function(pg_wasm name src ext target)
    set(out ${FIXTURE_DIR}/${name}.${ext})
    set(dump ${FIXTURE_DIR}/${name}.objdump.txt)
    add_custom_command(OUTPUT ${out}
        COMMAND ${PG_WASM_CLANG} --target=${target} ${ARGN} -o ${out} ${PG_WASM_SRC}/${src}
        DEPENDS ${PG_WASM_SRC}/${src} VERBATIM)
    add_custom_command(OUTPUT ${dump}
        COMMAND ${PG_WASM_OBJDUMP} -d -h -t ${out} > ${dump}
        DEPENDS ${out} VERBATIM)
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${out} ${dump} PARENT_SCOPE)
endfunction()

pg_wasm(wasm_basic_o2       wasm_basic.c   wasm wasm32 -O2 -mbulk-memory ${PG_WASM_LINK})
pg_wasm(wasm_basic_o0       wasm_basic.c   wasm wasm32 -O0 ${PG_WASM_LINK})
pg_wasm(wasm_basic_g        wasm_basic.c   wasm wasm32 -O1 -g -mbulk-memory ${PG_WASM_LINK})
pg_wasm(wasm_basic_stripped wasm_basic.c   wasm wasm32 -O2 -mbulk-memory ${PG_WASM_LINK} -Wl,--strip-all)
pg_wasm(wasm_basic64_o2     wasm_basic.c   wasm wasm64 -O2 -mbulk-memory ${PG_WASM_LINK})
pg_wasm(wasm_basic_obj      wasm_basic.c   o    wasm32 -O2 -mbulk-memory -ffreestanding -c)
pg_wasm(wasm_simd_o2        wasm_simd.c    wasm wasm32 -O2 -msimd128 ${PG_WASM_LINK})
pg_wasm(wasm_atomics_o2     wasm_atomics.c wasm wasm32 -O2 -matomics -mbulk-memory ${PG_WASM_LINK}
        -Wl,--shared-memory -Wl,--max-memory=1048576)
pg_wasm(wasm_tail_mv_o2     wasm_tail_mv.c wasm wasm32 -O2 -mtail-call -mmultivalue -Xclang -target-abi -Xclang experimental-mv
        ${PG_WASM_LINK})
