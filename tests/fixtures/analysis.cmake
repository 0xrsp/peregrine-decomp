# Analysis-depth fixtures (switch tables, EH metadata, RTTI, stack frames): tests/test_depth.cpp.
pg_fixture(switch_x64_o2  switch.c  x64 O2 exe)
pg_fixture(switch_x64_od  switch.c  x64 Od exe)
pg_fixture(switch_x86_o2  switch.c  x86 O2 exe)
pg_fixture(switch_x86_od  switch.c  x86 Od exe)
pg_fixture(frames_x64_o2  frames.c  x64 O2 exe)
pg_fixture(frames_x64_od  frames.c  x64 Od exe)
pg_fixture(frames_x86_o2  frames.c  x86 O2 exe)
pg_fixture(frames_x86_od  frames.c  x86 Od exe)
