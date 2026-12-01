# Flag / multi-output intrinsic fixtures (tests/test_decomp_flags.cpp): overflow checks, carries, atomics, cpuid.
pg_fixture(flags_x64_o2 flags.c x64 O2 exe)
pg_fixture(flags_x86_o2 flags.c x86 O2 exe)
