# Emulator sandbox targets (tests/test_emu_win_process.cpp, emu_run): small x64 console programs for the Windows
# process bring-up. emu_nocrt has no CRT (kernel32 only: console write, a file round trip, exit code 42), emu_hello
# uses the static CRT (printf, stdio files, return 7 from main).
pg_fixture(emu_nocrt_x64 emu_nocrt.c x64 O2 exe CFLAGS /GS- LFLAGS /NODEFAULTLIB /ENTRY:emu_start /SUBSYSTEM:CONSOLE kernel32.lib)
pg_fixture(emu_hello_x64 emu_hello.c x64 O2 exe)
