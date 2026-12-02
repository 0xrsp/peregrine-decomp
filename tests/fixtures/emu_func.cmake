# Function-mode emulator fixture (tests/test_emu_target.cpp): emu_func.c, x64 /O2 and /Od, no /GS cookie checks.
pg_fixture(emu_func_x64_o2 emu_func.c x64 O2 exe CFLAGS /GS-)
pg_fixture(emu_func_x64_od emu_func.c x64 Od exe CFLAGS /GS-)
