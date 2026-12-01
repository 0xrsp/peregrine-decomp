# llvm-pdbutil dumps of some fixture PDBs: ground truth for the own PDB reader (tests/test_pdb.cpp).
#   <name>.types.txt    --types --ids        <name>.publics.txt  --publics      <name>.globals.txt  --globals
#   <name>.modules.txt  --modules            <name>.lines.txt    --l --il
# (<name>.syms.txt with --symbols comes from pg_fixture in CMakeLists.txt.)
foreach(name basic_x64_o2 basic_x86_o2 cpp_x64_o2 cpp_x86_o2 dll_x64_o2)
    set(pdb ${FIXTURE_DIR}/${name}.pdb)
    set(outs "")
    foreach(kind types publics globals modules lines)
        if(kind STREQUAL "types")
            set(args --types --ids)
        elseif(kind STREQUAL "lines")
            set(args --l --il)
        else()
            set(args --${kind})
        endif()
        set(out ${FIXTURE_DIR}/${name}.${kind}.txt)
        add_custom_command(OUTPUT ${out}
            COMMAND ${LLVM_PDBUTIL} dump ${args} ${pdb} > ${out}
            DEPENDS ${pdb} VERBATIM)
        list(APPEND outs ${out})
    endforeach()
    set(FIXTURE_OUTPUTS ${FIXTURE_OUTPUTS} ${outs})
endforeach()
