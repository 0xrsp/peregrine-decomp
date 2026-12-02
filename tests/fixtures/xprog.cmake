# Cross-program fixtures (projects, DESIGN.md §6.15): an exe importing the dll fixture's exports through its import
# library (lld writes dll_<arch>_o2.lib next to the dll). The link has to wait for the dll, so the dependency is
# appended to pg_fixture's command.
foreach(arch x64 x86)
    pg_fixture(xprog_${arch}_o2 xprog.c ${arch} O2 exe LFLAGS ${FIXTURE_DIR}/dll_${arch}_o2.lib)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/xprog_${arch}_o2.exe APPEND DEPENDS ${FIXTURE_DIR}/dll_${arch}_o2.dll)
    # Run-time imports of the same dll (GetProcAddress, lazy_importer-style hashes): no import of it at all.
    pg_fixture(dynimp_${arch}_o2 dynimp.c ${arch} O2 exe)
    # A DLL handing out a table of function pointers it looked up, and a program calling through it.
    pg_fixture(tabdll_${arch}_o2 tabdll.cpp ${arch} O2 dll CFLAGS /LD)
    pg_fixture(tabuse_${arch}_o2 tabuse.cpp ${arch} O2 exe LFLAGS ${FIXTURE_DIR}/tabdll_${arch}_o2.lib)
    add_custom_command(OUTPUT ${FIXTURE_DIR}/tabuse_${arch}_o2.exe APPEND DEPENDS ${FIXTURE_DIR}/tabdll_${arch}_o2.dll)
endforeach()
