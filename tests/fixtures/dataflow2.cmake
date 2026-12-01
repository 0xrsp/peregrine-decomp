# Data-flow leftovers (tests/test_decomp_dataflow2.cpp): noreturn from caller evidence, stack argument widths, wide
# stack stores, sbb / mxcsr idioms, void and float return kinds, buffer end addresses, x64 / x86.
pg_fixture(dataflow2_x64_o2 dataflow2.c x64 O2 exe)
pg_fixture(dataflow2_x86_o2 dataflow2.c x86 O2 exe)
