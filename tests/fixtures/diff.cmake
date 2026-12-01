# Diff fixtures (tests/test_diff.cpp): two versions of one program with a few functions changed / removed / added.
pg_fixture(diff_a_x64_o2 diff_a.c x64 O2 exe)
pg_fixture(diff_b_x64_o2 diff_b.c x64 O2 exe)
pg_fixture(diff_a_x86_o2 diff_a.c x86 O2 exe)
pg_fixture(diff_b_x86_o2 diff_b.c x86 O2 exe)
