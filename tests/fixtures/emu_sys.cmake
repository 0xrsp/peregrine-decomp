# Emulator sandbox dummy programs (x64, run by the Windows bring-up tests; expected output in tests/emu_win_expect.h):
# emu_sys_nocrt without any C runtime (kernel32 + advapi32 only, entry `start`), emu_sys_hello and emu_sys_files with the static
# CRT. /Od keeps the code close to the source for stepping; /GS- because emu_sys_nocrt has no CRT to provide the cookie.
pg_fixture(emu_sys_nocrt emu_sys_nocrt.c x64 Od exe CFLAGS /GS- LFLAGS /NODEFAULTLIB /ENTRY:start /SUBSYSTEM:CONSOLE kernel32.lib advapi32.lib)
pg_fixture(emu_sys_hello emu_sys_hello.c x64 O2 exe)
pg_fixture(emu_sys_files emu_sys_files.c x64 O2 exe)
