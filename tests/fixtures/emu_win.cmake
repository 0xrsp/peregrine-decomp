# Emulator sandbox dummy programs (x64, run by the Windows bring-up tests; expected output in tests/emu_win_expect.h):
# emu_nocrt without any C runtime (kernel32 + advapi32 only, entry `start`), emu_hello and emu_files with the static
# CRT. /Od keeps the code close to the source for stepping; /GS- because emu_nocrt has no CRT to provide the cookie.
pg_fixture(emu_nocrt emu_nocrt.c x64 Od exe CFLAGS /GS- LFLAGS /NODEFAULTLIB /ENTRY:start /SUBSYSTEM:CONSOLE kernel32.lib advapi32.lib)
pg_fixture(emu_hello emu_hello.c x64 O2 exe)
pg_fixture(emu_files emu_files.c x64 O2 exe)
