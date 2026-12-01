# Stack pointer / register input fixtures (tests/test_decomp_stackreg.cpp): alloca, realignment, __chkstk frames.
pg_fixture(stackreg_x64_o2 stackreg.c x64 O2 exe)
pg_fixture(stackreg_x86_o2 stackreg.c x86 O2 exe)
