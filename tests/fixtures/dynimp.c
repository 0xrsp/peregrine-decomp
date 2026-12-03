// Fixture: run-time imports (analysis/dynimport.h) of the dll fixture and of system DLLs, never run, only analysed:
// LoadLibrary + GetProcAddress by name and by ordinal, the module handle and a resolved pointer kept in globals, a
// resolver wrapper, GetModuleHandleW, and lazy_importer-style lookups: a PEB walk over every module's export names
// hashed with FNV-1a from a per-site basis, compared against a constant (LAZY_IMPORTER_KHASH randomizes both).
#include <windows.h>
#include <intrin.h>
#include <stdio.h>

#pragma comment(lib, "opengl32")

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
static HMODULE g_self;          // GetModuleHandleA(NULL): main process executable, not a DI_MODULE
static binop g_add;             // pointer global (dyn_fx_exported_add)

__declspec(noinline) static void load(void) {
    g_fx = LoadLibraryA(FX_DLL);
    g_self = GetModuleHandleA(NULL);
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

// Another library's lookup function, itself found by GetProcAddress: called right away, then through its global
// (never run: the dll doesn't export these). And an imported one whose only argument is the name.
typedef FARPROC(*get_fn)(HMODULE, const char*);
static get_fn g_get;            // dyn_fx_GetModuleProcAddress
static binop g_via1, g_via2;    // dyn_fx_via_result, dyn_fx_via_global
static binop g_gl;              // dyn_glFxture

__declspec(noinline) static int load_via(void) {
    g_get = (get_fn)GetProcAddress(g_fx, "fx_GetModuleProcAddress");
    if (!g_get) return 0;
    g_via1 = (binop)g_get(g_fx, "fx_via_result");
    g_via2 = (binop)g_get(g_fx, "fx_via_global");
    g_gl = (binop)wglGetProcAddress("glFxture");
    return g_via1 && g_via2 && g_gl;
}

// Libraries named indirectly: the handle through GetModuleHandleEx's out-parameter, paths built in stack buffers.
__declspec(noinline) static int use_handle_ex(void) {
    HMODULE h = NULL;
    FARPROC f = NULL;
    if (GetModuleHandleExW(0, L"fx_handle_ex.dll", &h)) f = GetProcAddress(h, "fx_from_handle_ex");
    if (h) FreeLibrary(h);
    return f != NULL;
}

__declspec(noinline) static int use_built_path(const wchar_t* dir) {    // how Source 2's launcher loads tier0
    wchar_t name[MAX_PATH], path[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, "fx_built", -1, name, MAX_PATH);
    swprintf_s(path, MAX_PATH, L"%s\\%s.dll", dir, name);
    return GetProcAddress(LoadLibraryExW(path, NULL, 8), "fx_from_built") != NULL;
}

__declspec(noinline) static int use_appended_path(void) {
    char path[MAX_PATH];
    GetSystemDirectoryA(path, MAX_PATH);
    lstrcatA(path, "\\fx_append.dll");
    return GetProcAddress(LoadLibraryA(path), "fx_from_append") != NULL;
}

__declspec(noinline) static int use_process_module(void) {
    FARPROC f1 = GetProcAddress(GetModuleHandleW(NULL), "fx_from_process");
    FARPROC f2 = GetProcAddress(g_self, "fx_from_process_global");
    return (f1 != NULL) + (f2 != NULL);
}

__declspec(noinline) static int use_process_ex(void) {
    HMODULE ex = NULL;
    FARPROC f = NULL;
    if (GetModuleHandleExW(0, NULL, &ex)) f = GetProcAddress(ex, "fx_from_process_ex");
    return f != NULL;
}

__declspec(noinline) static int use_unknown_path(void) {                // the name comes from outside: stays unknown
    char path[MAX_PATH];
    GetEnvironmentVariableA("FX_PLUGIN", path, MAX_PATH);
    OutputDebugStringA(path);
    return GetProcAddress(LoadLibraryA(path), "fx_from_unknown") != NULL;
}

// The handle from either of two calls (GetModuleHandle, else LoadLibrary): it reaches the lookups over a join (enough
// of them that the compiler doesn't copy them into both paths).
static FARPROC g_numa[7];        // dyn_GetCurrentProcessorNumberEx, ...
__declspec(noinline) static int use_joined_handle(void) {
    HMODULE h = GetModuleHandleA("kernel32.dll");
    int loaded = 0;
    if (!h) {
        h = LoadLibraryA("kernel32.dll");
        loaded = 1;
        if (!h) return 0;
    }
    g_numa[0] = GetProcAddress(h, "GetCurrentProcessorNumberEx");
    g_numa[1] = GetProcAddress(h, "GetNumaProcessorNodeEx");
    g_numa[2] = GetProcAddress(h, "GetNumaNodeProcessorMaskEx");
    g_numa[3] = GetProcAddress(h, "GetNumaProcessorNode");
    g_numa[4] = GetProcAddress(h, "GetNumaNodeProcessorMask");
    g_numa[5] = GetProcAddress(h, "GetNumaHighestNodeNumber");
    g_numa[6] = GetProcAddress(h, "GetLargePageMinimum");
    if (loaded) FreeLibrary(h);
    return g_numa[5] != NULL;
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

// Struct-field handle reload across calls / zero-init branch, multi-round module-loader wrappers, caller field
// propagation, %ENV% path building, and leading "::" prefix stripping (Crashpad style).
typedef struct {
    HMODULE h;
    FARPROC f1, f2;
} ModHolder;

__declspec(noinline) static int use_struct_handle(ModHolder* m, int cond) {
    m->h = NULL;
    if (cond) m->h = LoadLibraryW(L"fx_struct.dll");
    m->f1 = GetProcAddress(m->h, "fx_from_struct1");
    m->f2 = GetProcAddress(m->h, "fx_from_struct2");
    return m->f1 != NULL && m->f2 != NULL;
}

static HMODULE g_cached_mod;
__declspec(noinline) static HMODULE load_mod_helper(const wchar_t* name) {
    HMODULE h = NULL;
    if (!GetModuleHandleExW(0, name, &h)) h = LoadLibraryExW(name, NULL, 8);
    return h;
}
__declspec(noinline) static HMODULE get_cached_mod(void) {
    if (!g_cached_mod) g_cached_mod = load_mod_helper(L"fx_wrapped_mod.dll");
    return g_cached_mod;
}
__declspec(noinline) static FARPROC resolve_cached(const char* name) {
    HMODULE h = get_cached_mod();
    return h ? GetProcAddress(h, name) : NULL;
}
__declspec(noinline) static int use_mod_wrapper(void) {
    return resolve_cached("fx_from_mod_wrapper") != NULL;
}

__declspec(noinline) static int use_caller_field_inner(ModHolder* m) {
    m->f1 = GetProcAddress(m->h, "fx_from_caller_field");
    return m->f1 != NULL;
}
__declspec(noinline) static int use_caller_field(ModHolder* m) {
    m->h = LoadLibraryW(L"fx_caller_field.dll");
    return use_caller_field_inner(m);
}

__declspec(noinline) static int use_env_path(void) {
    wchar_t path[MAX_PATH];
    ExpandEnvironmentStringsW(L"%SystemRoot%\\system32\\fx_env.dll", path, MAX_PATH);
    return GetProcAddress(LoadLibraryExW(path, NULL, 8), "fx_from_env") != NULL;
}

__declspec(noinline) static FARPROC resolve_colon(const wchar_t* dll, const char* name) {
    HMODULE h = LoadLibraryW(dll);
    if (!h) return NULL;
    if (name[0] == ':' && name[1] == ':') name += 2;
    return GetProcAddress(h, name);
}
__declspec(noinline) static int use_colon_wrapper(void) {
    return resolve_colon(L"fx_colon.dll", "::fx_from_colon") != NULL;
}

int main(int argc, char** argv) {
    (void)argv;
    ModHolder mh = { 0 };
    load();
    argc += use_handle_ex() + use_built_path(L"C:") + use_appended_path() + use_process_module() + use_process_ex() +
            use_unknown_path() + use_joined_handle() + use_struct_handle(&mh, argc) + use_mod_wrapper() +
            use_caller_field(&mh) + use_env_path() + use_colon_wrapper();
    if (load_via()) argc += g_via1(argc, 3) + g_via2(argc, 4) + g_gl(argc, 5);
    return g_add(argc, 2) + use_direct(argc) + use_ordinal(argc) + use_wrapper(argc) + (int)use_system() + use_lazy(argc) +
           (int)use_lazy_system();
}
