# Partial register writes (tests/test_decomp_partreg.cpp): byte writes into wider registers / stack slots, x64 / x86.
pg_fixture(partreg_x64_o2 partreg.c x64 O2 exe)
pg_fixture(partreg_x86_o2 partreg.c x86 O2 exe)
