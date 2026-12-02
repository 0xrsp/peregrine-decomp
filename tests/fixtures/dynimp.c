// Fixture: run-time imports (analysis/dynimport.h) of the dll fixture and of system DLLs, never run, only analysed:
// LoadLibrary + GetProcAddress by name and by ordinal, the module handle and a resolved pointer kept in globals, a
// resolver wrapper, GetModuleHandleW, and lazy_importer-style lookups: a PEB walk over every module's export names
// hashed with FNV-1a from a per-site basis, compared against a constant (LAZY_IMPORTER_KHASH randomizes both).
#include <windows.h>
#include <intrin.h>

#ifdef _WIN64
#define FX_DLL "dll_x64_o2.dll"
#else
#define FX_DLL "dll_x86_o2.dll"
#endif

// FNV-1a("fx_exported_mul", 0x2F6B19C7) and FNV-1a("GetTickCount64", 0x5D21E0A3).
#define LI_MUL_BASIS 0x2F6B19C7u
#define LI_MUL_HASH 0x3D76EBFCu
#define LI_TICK_BASIS 0x5D21E0A3u
#define LI_TICK_HASH 0x6FA16531u

typedef int (*binop)(int, int);
typedef int (*unop)(int);
typedef DWORD(WINAPI* tick_fn)(void);
typedef ULONGLONG(WINAPI* tick64_fn)(void);

static HMODULE g_fx;            // handle global (hmod_dll_x64_o2)
static binop g_add;             // pointer global (dyn_fx_exported_add)

__declspec(noinline) static void load(void) {
    g_fx = LoadLibraryA(FX_DLL);
    g_add = (binop)GetProcAddress(g_fx, "fx_exported_add");
}

__declspec(noinline) static FARPROC resolve(const char* name) {     // a resolver wrapper
    return GetProcAddress(g_fx, name);
}

__declspec(noinline) static int use_direct(int x) {
    binop mul = (binop)GetProcAddress(g_fx, "fx_exported_mul");      // called right away
    return mul(x, 5) + 1;
}

__declspec(noinline) static int use_ordinal(int x) {
    unop f = (unop)GetProcAddress(g_fx, (LPCSTR)7);
    return f(x) + 2;
}

__declspec(noinline) static int use_wrapper(int x) {
    binop add = (binop)resolve("fx_exported_add");
    return add(x, 1) + 3;
}

__declspec(noinline) static DWORD use_system(void) {
    tick_fn t = (tick_fn)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "GetTickCount");
    return t() + 4;
}

// ---- lazy_importer style ----

struct li_ustr { unsigned short len, max; wchar_t* buf; };
struct li_entry {
    struct li_entry* next;
    struct li_entry* prev;
    void* other[4];
    char* base;
    void* entry;
    void* size;
    struct li_ustr full, name;
};
struct li_ldr { unsigned long len, init; void* ss; struct li_entry* first; };
struct li_peb { unsigned char r1[2], dbg, r2; void* r3[2]; struct li_ldr* ldr; };

static __forceinline const struct li_peb* li_peb(void) {
#ifdef _WIN64
    return (const struct li_peb*)__readgsqword(0x60);
#else
    return (const struct li_peb*)__readfsdword(0x30);
#endif
}

static __forceinline void* li_find(unsigned basis, unsigned hash) {
    struct li_entry* e = li_peb()->ldr->first;
    for (;;) {
        char* base = e->base;
        IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
        IMAGE_EXPORT_DIRECTORY* ed = (IMAGE_EXPORT_DIRECTORY*)(base + nt->OptionalHeader.DataDirectory[0].VirtualAddress);
        if ((char*)ed != base) {
            unsigned long i = ed->NumberOfNames;
            while (i--) {
                const char* n = base + ((unsigned long*)(base + ed->AddressOfNames))[i];
                unsigned h = basis;
                for (; *n; ++n) h = (h ^ (unsigned char)*n) * 16777619u;
                if (h == hash)
                    return base + ((unsigned long*)(base + ed->AddressOfFunctions))[((unsigned short*)(base + ed->AddressOfNameOrdinals))[i]];
            }
        }
        e = e->next;
    }
}

__declspec(noinline) static int use_lazy(int x) {
    return ((binop)li_find(LI_MUL_BASIS, LI_MUL_HASH))(x, 9) + 5;
}

__declspec(noinline) static ULONGLONG use_lazy_system(void) {
    return ((tick64_fn)li_find(LI_TICK_BASIS, LI_TICK_HASH))() + 6;
}

int main(int argc, char** argv) {
    (void)argv;
    load();
    return g_add(argc, 2) + use_direct(argc) + use_ordinal(argc) + use_wrapper(argc) + (int)use_system() + use_lazy(argc) +
           (int)use_lazy_system();
}
