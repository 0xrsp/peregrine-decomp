// MSI custom-action DLL for the WiX fixtures (docs/MANAGED.md 3.11: DLL custom actions open as native members).
// Entry points take an MSIHANDLE (UINT) and return ERROR_SUCCESS. No msi.lib import: the fixture only needs a
// realistic export table and a little code. No CRT.
#include <windows.h>

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

__declspec(dllexport) UINT __stdcall CaImmediate(UINT install)
{
    (void)install;
    OutputDebugStringA("pg custom action: immediate\n");
    return ERROR_SUCCESS;
}

__declspec(dllexport) UINT __stdcall CaDeferredSystem(UINT install)
{
    (void)install;
    // Deferred + no-impersonate: runs as LocalSystem in the real installer.
    WCHAR dir[MAX_PATH];
    if (GetSystemDirectoryW(dir, MAX_PATH)) OutputDebugStringW(dir);
    return ERROR_SUCCESS;
}
