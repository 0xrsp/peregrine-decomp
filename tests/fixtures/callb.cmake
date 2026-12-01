# Call boundary fixtures (tests/test_decomp_callb.cpp): call outputs, saved registers vs stack arguments, variadics.
pg_fixture(callb_x64_o2 callb.c x64 O2 exe)
pg_fixture(callb_x86_o2 callb.c x86 O2 exe)
