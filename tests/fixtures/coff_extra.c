// Fixture: second COFF object for the .lib archive (with elf_basic.c built for Windows): an external call, a
// dllimport reference (__imp_ slot), a static function only reachable through a pointer, and data.
__declspec(dllimport) int fx_imported_value(int x);
int fx_external_helper(int x);           // defined nowhere: an undefined symbol of the object

static int fx_extra_static(int x) { return x * 5 + 1; }
int (*fx_extra_ptr)(int) = fx_extra_static;
int fx_extra_table[4] = { 1, 2, 3, 4 };

__declspec(noinline) int fx_extra_entry(int x) {
    return fx_external_helper(x) + fx_imported_value(x) + fx_extra_ptr(x) + fx_extra_table[x & 3];
}

__declspec(noinline) int fx_extra_second(int x) {
    return fx_extra_entry(x + 1) * 2;
}
