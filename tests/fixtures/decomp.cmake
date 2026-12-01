# Decompiler fixtures (tests/test_decomp.cpp): purpose-written functions, x64 / x86, /O2 / /Od.
pg_fixture(decomp_x64_o2 decomp.c x64 O2 exe)
pg_fixture(decomp_x64_od decomp.c x64 Od exe)
pg_fixture(decomp_x86_o2 decomp.c x86 O2 exe)
pg_fixture(decomp_x86_od decomp.c x86 Od exe)
# Control Flow Guard: guarded indirect calls, an address getter, zeroing after a call.
pg_fixture(cfg_x64_o2 cfg.c x64 O2 exe CFLAGS /guard:cf LFLAGS /guard:cf)
pg_fixture(cfg_x86_o2 cfg.c x86 O2 exe CFLAGS /guard:cf LFLAGS /guard:cf)
