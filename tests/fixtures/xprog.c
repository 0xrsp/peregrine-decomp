// Fixture: an exe importing dll.c's exports (by name and the NONAME ordinal 7) for cross-program navigation in
// projects. Linked against the dll fixture's import library; the dll sits next to it in the fixture directory.
__declspec(dllimport) int fx_exported_add(int a, int b);
__declspec(dllimport) int fx_exported_mul(int a, int b);
__declspec(dllimport) int fx_by_ordinal(int a);

__declspec(noinline) static int use_both(int x) {
    return fx_exported_add(x, 3) + fx_exported_mul(x, 5);
}

int main(int argc, char** argv) {
    (void)argv;
    return use_both(argc) + fx_by_ordinal(argc) + fx_exported_add(argc, argc + 1);
}
