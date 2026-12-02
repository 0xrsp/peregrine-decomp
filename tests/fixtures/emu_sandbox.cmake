# Emulator sandbox environment targets (tests/test_emu_sandbox.cpp, docs/notes/emu-sandbox.md): a downloader-like
# program against the fake network / stubs, HTTP through wininet and winhttp, and two unsynchronized threads for the
# deterministic scheduler.
pg_fixture(emu_net_x64 emu_net.c x64 O2 exe LFLAGS ws2_32.lib advapi32.lib user32.lib ole32.lib)
pg_fixture(emu_inet_x64 emu_inet.c x64 O2 exe LFLAGS wininet.lib winhttp.lib)
pg_fixture(emu_sched_x64 emu_sched.c x64 O2 exe)
