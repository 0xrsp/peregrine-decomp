// Tiny NSIS plugin DLL (x86) for the NSIS fixtures: `pgplug::Hello` pops one string off the NSIS stack and
// pushes it back with a prefix. Plugin ABI (NSIS docs, "Plugin DLLs"): exported cdecl
// void f(HWND parent, int string_size, TCHAR* variables, stack_t** stacktop, extra_parameters* extra).
// Built twice (ANSI / Unicode) because the stack strings are TCHAR. No CRT.
#include <windows.h>

#ifdef PG_UNICODE
typedef WCHAR PgChar;
#define PG_TEXT(s) L##s
#else
typedef char PgChar;
#define PG_TEXT(s) s
#endif

typedef struct PgStack { struct PgStack* next; PgChar text[1]; } PgStack;

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID reserved)
{
    (void)inst; (void)reason; (void)reserved;
    return TRUE;
}

__declspec(dllexport) void __cdecl Hello(HWND parent, int string_size, PgChar* variables, PgStack** stacktop,
                                         void* extra)
{
    (void)parent; (void)variables; (void)extra;
    static const PgChar prefix[] = PG_TEXT("pgplug says: ");
    if (!stacktop || !*stacktop || string_size <= 0) return;
    PgStack* top = *stacktop;
    PgStack* node = (PgStack*)GlobalAlloc(GPTR, sizeof(PgStack) + (SIZE_T)string_size * sizeof(PgChar));
    if (!node) return;
    int n = 0;
    for (int i = 0; prefix[i] && n < string_size - 1; i++) node->text[n++] = prefix[i];
    for (int i = 0; top->text[i] && n < string_size - 1; i++) node->text[n++] = top->text[i];
    node->text[n] = 0;
    *stacktop = top->next;
    GlobalFree(top);
    node->next = *stacktop;
    *stacktop = node;
}
