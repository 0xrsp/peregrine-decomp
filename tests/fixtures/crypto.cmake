# Crypto constant fixture (tests/test_crypto.cpp): crypto.c + the generated crypto_tables.h, x64 and x86 /O2.
pg_fixture(crypto_x64_o2 crypto.c x64 O2 exe)
pg_fixture(crypto_x86_o2 crypto.c x86 O2 exe)
