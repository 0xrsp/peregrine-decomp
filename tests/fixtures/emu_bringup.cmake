# Emulator bring-up targets (tests/test_emu_bringup.cpp, docs/notes/emu-bringup.md): threads on the deterministic
# scheduler, C++ exceptions through the real unwinder, and the printf program against the dynamic CRT (/MD:
# vcruntime140.dll + ucrtbase through the api-ms-win-crt sets, from the DLL folder).
pg_fixture(emu_threads_x64 emu_threads.c x64 O2 exe)
pg_fixture(emu_cppeh_x64 emu_cppeh.cpp x64 O2 exe CFLAGS /EHsc)
pg_fixture(emu_hello_md_x64 emu_hello.c x64 O2 exe CFLAGS /MD)
pg_fixture(emu_behave_x64 emu_behave.c x64 O2 exe LFLAGS advapi32.lib)
pg_fixture(emu_tpool_x64 emu_tpool.c x64 O2 exe)
