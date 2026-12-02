# Unity IL2CPP fixtures (tests/test_il2cpp.cpp): il2cpp_fx.c as a "GameAssembly.dll" per metadata layout version.
# The matching global-metadata.dat files are written by the test (synthetic, from il2cpp_model.h).
foreach(v 240 242 245 271 272 290 291 310 350 380 390)
    pg_fixture(il2fx_v${v}_x64 il2cpp_fx.c x64 O2 dll CFLAGS /LD /DIL2_VER=${v})
endforeach()
pg_fixture(il2fx_v242_x86 il2cpp_fx.c x86 O2 dll CFLAGS /LD /DIL2_VER=242)
pg_fixture(il2fx_v290_x86 il2cpp_fx.c x86 O2 dll CFLAGS /LD /DIL2_VER=290)
pg_fixture(il2fx_v390_x86 il2cpp_fx.c x86 O2 dll CFLAGS /LD /DIL2_VER=390)
