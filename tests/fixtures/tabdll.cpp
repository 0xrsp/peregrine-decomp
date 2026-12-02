// Fixture (C++, plain C exports): a DLL that fills a table of function pointers of another library with one call and hands the table out (how
// Source 2's tier0 loads SDL3: Plat_GetProcAddresses / Plat_LoadSDL). The loop and the null check keep the table's
// address in a register across joins and a conditional move.
#include <windows.h>

// A C++ method too: its import is called by its demangled name (FxComment::Append).
struct __declspec(dllexport) FxComment {
    char text[64];
    int len;
    __declspec(noinline) void Append(const char* s);
};

void FxComment::Append(const char* s) {
    while (*s && len < 63) text[len++] = *s++;
    text[len] = 0;
}

extern "C" {

#ifdef _WIN64
#define FX_DLL "dll_x64_o2.dll"
#else
#define FX_DLL "dll_x86_o2.dll"
#endif

static const char* const g_names[] = { "fx_exported_add", "fx_exported_mul", "fx_table_third" };
static void* g_table[3];
static HMODULE g_module;
static volatile LONG g_state;

__declspec(dllexport) __declspec(noinline) HMODULE fx_GetProcAddresses(const char* lib, int count, const char* const* names,
                                                                       size_t size, void** table) {
    HMODULE m = LoadLibraryA(lib);
    if (size != count * sizeof(void*) || !m) return NULL;
    for (int i = 0; i < count; ++i) table[i] = (void*)GetProcAddress(m, names[i]);
    return m;
}

__declspec(dllexport) __declspec(noinline) void** fx_load_table(void) {
    if (g_state != 2) {
        LONG s;
        while ((s = InterlockedCompareExchange(&g_state, 1, 0)) != 0) {
            if (s != 1) return g_module ? g_table : NULL;
            Sleep(0);
        }
        g_module = fx_GetProcAddresses(FX_DLL, 3, g_names, sizeof(g_table), g_table);
        g_state = 2;
    }
    return g_module ? g_table : NULL;
}

// Not a table: the same shape of function, the pointer comes from its argument.
__declspec(dllexport) __declspec(noinline) void** fx_other_pointer(void** p) { return g_module ? p : NULL; }

// Through the table in the same program.
__declspec(dllexport) __declspec(noinline) int fx_use_table(int x) {
    void** t = fx_load_table();
    return t ? ((int (*)(int, int))t[1])(x, 7) + 1 : 0;
}

}  // extern "C"
