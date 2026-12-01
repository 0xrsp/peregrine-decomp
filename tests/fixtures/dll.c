// Fixture: DLL with named exports and an ordinal-only export (/EXPORT:fx_by_ordinal,@7,NONAME).
#include <windows.h>

__declspec(dllexport) int fx_exported_add(int a, int b) { return a + b; }
__declspec(dllexport) int fx_exported_mul(int a, int b) { return a * b; }
int fx_by_ordinal(int a) { return a ^ 0x55; }

BOOL WINAPI DllMain(HINSTANCE module, DWORD reason, LPVOID reserved) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(module);
    return TRUE;
}
