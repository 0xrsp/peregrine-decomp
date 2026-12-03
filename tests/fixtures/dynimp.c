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

// Chromium / ANGLE Vulkan loader pattern: string_view -> FilePath (SSO wstring) -> 2-level LoadLibraryExW wrapper ->
// *a1 out-param reload across destructor -> GetProcAddress("vkGetInstanceProcAddr") -> *a2 calls to vk* functions.
struct fx_wview { const wchar_t* data; size_t len; };
struct fx_fpath { union { wchar_t buf[8]; wchar_t* ptr; } u; size_t len; size_t cap; };
typedef FARPROC(*vk_get_fn)(void*, const char*);
typedef int(*vk_ver_fn)(unsigned int*);

static volatile wchar_t* g_sink_w;
static HMODULE g_vk_mod;
static vk_get_fn g_vk_get;
static vk_get_fn g_vk_dev_get;
static FARPROC g_vk_create;
static FARPROC g_vk_cmd_draw;

// Non-static so clang keeps the real ABI: &sv stack string_view, *a1 / *a2 pointer-param reloads across dtor.
__declspec(noinline) void fx_fpath_init(struct fx_fpath* dst, const struct fx_wview* sv) {
    dst->u.ptr = (wchar_t*)sv->data;
    dst->len = sv->len;
    dst->cap = sv->len + 1;
}

__declspec(noinline) void fx_fpath_dtor(struct fx_fpath* p) {
    g_sink_w = p->u.ptr;
    p->len = 0;
}

__declspec(noinline) HMODULE fx_load_native_helper(const struct fx_fpath* path, DWORD* err, DWORD flags) {
    const wchar_t* p = path->cap >= 8 ? path->u.ptr : path->u.buf;
    HMODULE h = LoadLibraryExW(p, NULL, flags);
    if (!h && err) *err = GetLastError();
    return h;
}

__declspec(noinline) HMODULE fx_load_native(const struct fx_fpath* path, DWORD* err) {
    return fx_load_native_helper(path, err, 0);
}

__declspec(noinline) int use_vulkan_loader(HMODULE* a1, vk_get_fn* a2, FARPROC* a3, unsigned int* a4) {
    *a4 = 0;
    struct fx_wview sv;
    sv.data = L"vulkan-1.dll";
    sv.len = 12;
    struct fx_fpath fp;
    fx_fpath_init(&fp, &sv);
    DWORD err = 0;
    *a1 = fx_load_native(&fp, &err);
    fx_fpath_dtor(&fp);
    if (*a1 != NULL) {
        *a2 = (vk_get_fn)GetProcAddress(*a1, "vkGetInstanceProcAddr");
        if (*a2 != NULL) {
            *a4 = 0x400000;
            vk_ver_fn v4 = (vk_ver_fn)(*a2)(NULL, "vkEnumerateInstanceVersion");
            if (!v4) return 0;
            if (v4(a4) == 0 && *a4 >= 0x401000) {
                *a3 = (*a2)(NULL, "vkCreateInstance");
                return *a3 != NULL;
            }
        }
    }
    return 0;
}

__declspec(noinline) static int use_vulkan_device(void* dev) {
    g_vk_dev_get = (vk_get_fn)g_vk_get(NULL, "vkGetDeviceProcAddr");
    if (!g_vk_dev_get) return 0;
    g_vk_cmd_draw = g_vk_dev_get(dev, "vkCmdDraw");
    return g_vk_cmd_draw != NULL;
}

// Multi-hop Chromium VulkanInstance pattern: cmov DLL choice (vulkan-1.dll vs vk_swiftshader.dll) -> FilePath ->
// 2 forwarding wrappers -> LoadNativeLibrary -> BindUnownedFunctionPointers(tbl, HMODULE) reloading tbl->get_proc.
struct fx_vk_tbl {
    void* pad[3];
    vk_get_fn get_proc;
    FARPROC enum_ext;
    FARPROC enum_layer;
    HMODULE mod;
};
static struct fx_vk_tbl g_vk_tbl;

__declspec(noinline) int fx_bind_vk_table(struct fx_vk_tbl* tbl, HMODULE mod) {
    tbl->mod = mod;
    vk_get_fn gp = (vk_get_fn)GetProcAddress(mod, "vkGetInstanceProcAddr");
    tbl->get_proc = gp;
    if (!gp) return 0;
    FARPROC f1 = gp(NULL, "vkEnumerateInstanceExtensionProperties");
    tbl->enum_ext = f1;
    if (!f1) return 0;
    FARPROC f2 = tbl->get_proc(NULL, "vkEnumerateInstanceLayerProperties");
    tbl->enum_layer = f2;
    return f2 != NULL;
}

__declspec(noinline) int fx_vk_load_wrap(struct fx_vk_tbl* tbl, const struct fx_fpath* path) {
    DWORD err = 0;
    HMODULE h = fx_load_native(path, &err);
    if (!h) return 0;
    return fx_bind_vk_table(tbl, h);
}

__declspec(noinline) int fx_vk_init_wrap(struct fx_vk_tbl* tbl, const struct fx_fpath* path) {
    return fx_vk_load_wrap(tbl, path);
}

__declspec(noinline) int use_vulkan_cmov_chain(int use_sw) {
    struct fx_wview sv;
    sv.data = use_sw ? L"vk_swiftshader.dll" : L"vulkan-1.dll";
    sv.len = use_sw ? 18 : 12;
    struct fx_fpath fp;
    fx_fpath_init(&fp, &sv);
    int ok = fx_vk_init_wrap(&g_vk_tbl, &fp);
    fx_fpath_dtor(&fp);
    return ok;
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

// TensorFlow Lite style: NULL-handle probe followed by two fallback .pyd LoadLibraryW calls.
__declspec(noinline) static int use_pyd_fallback(int x) {
    unop fn = (unop)GetProcAddress(NULL, "TF_AcquireFlexDelegate");
    if (!fn) {
        HMODULE h = LoadLibraryW(L"_pywrap_tensorflow_internal.pyd");
        if (!h) {
            h = LoadLibraryW(L"_pywrap_tensorflow_interpreter_wrapper.pyd");
            if (!h) return 0;
        }
        fn = (unop)GetProcAddress(h, "TF_AcquireFlexDelegate");
        if (!fn) return 0;
    }
    return fn(x);
}

// NSS / Chromium style: caller fills struct handle field (`t->h = LoadLibraryW(L"nss3.dll")`) and passes
// fallback-joined HMODULE arguments (`plds4.dll` / `nspr4.dll`, falling back to `t->h`) into a larger init helper.
typedef struct {
    FARPROC f[9];
    HMODULE h;
} NssTable;

__declspec(noinline) int fx_nss_init(NssTable* t, const wchar_t* dir, HMODULE h_plds, HMODULE h_nspr) {
    (void)dir;
    t->f[0] = GetProcAddress(t->h, "NSS_Init");
    t->f[1] = GetProcAddress(t->h, "NSS_Shutdown");
    t->f[2] = GetProcAddress(t->h, "PK11_GetInternalKeySlot");
    t->f[3] = GetProcAddress(t->h, "PK11_FreeSlot");
    t->f[4] = GetProcAddress(t->h, "PK11_Authenticate");
    t->f[5] = GetProcAddress(t->h, "PK11SDR_Decrypt");
    t->f[6] = GetProcAddress(t->h, "SECITEM_FreeItem");
    t->f[7] = GetProcAddress(h_plds, "PL_ArenaFinish");
    t->f[8] = GetProcAddress(h_nspr, "PR_Cleanup");
    if (t->f[0] && t->f[1] && t->f[2] && t->f[3] && t->f[4] && t->f[5] && t->f[6] && t->f[7] && t->f[8]) return 1;
    if (t->h) FreeLibrary(t->h);
    t->h = NULL;
    return 0;
}

__declspec(noinline) int use_nss_loader(NssTable* t, const wchar_t* dir) {
    HMODULE h = LoadLibraryW(L"nss3.dll");
    t->h = h;
    if (!h) return 0;
    HMODULE plds = GetModuleHandleW(L"plds4.dll");
    HMODULE nspr = GetModuleHandleW(L"nspr4.dll");
    if (!plds) {
        plds = t->h;
        nspr = plds;
    }
    return fx_nss_init(t, dir, plds, nspr);
}

// 5-way versioned DLL fallback chain (Dear ImGui XInput pattern).
static FARPROC g_xinput_caps, g_xinput_state;
__declspec(noinline) static int use_xinput_fallback(void) {
    HMODULE h = LoadLibraryA("xinput1_4.dll");
    if (!h) h = LoadLibraryA("xinput1_3.dll");
    if (!h) h = LoadLibraryA("xinput9_1_0.dll");
    if (!h) h = LoadLibraryA("xinput1_2.dll");
    if (!h) h = LoadLibraryA("xinput1_1.dll");
    if (!h) return 0;
    g_xinput_caps = GetProcAddress(h, "XInputGetCapabilities");
    g_xinput_state = GetProcAddress(h, "XInputGetState");
    return g_xinput_caps != NULL && g_xinput_state != NULL;
}

// Lazy-initialized struct-field HMODULE (`if (!a1->h) a1->h = LoadLibraryA("dsound.dll")`) with intermediate branches
// and calls before subsequent GetProcAddress(a1->h, ...) reloads.
typedef struct {
    char pad0[0x3D1];
    char inited;
    char pad1[10];
    int ver;
    HMODULE h;
    FARPROC create;
    FARPROC enum_w;
    void* pad2;
    FARPROC cap_enum_w;
    FARPROC cap_create;
} DsoundCtx;

static volatile DWORD g_dsound_sink;
__declspec(noinline) void fx_dsound_probe(const char* path) {
    g_dsound_sink = GetFileAttributesA(path);
}

__declspec(noinline) int fx_dsound_init(DsoundCtx* a1) {
    char sysdir[260];
    char d3dpath[512];
    if (a1->inited == 0) {
        if (a1->h == NULL) {
            a1->h = LoadLibraryA("dsound.dll");
        }
        a1->ver = 3;
        FARPROC v1 = GetProcAddress(a1->h, "DirectSoundCreate8");
        a1->create = v1;
        if (v1 != NULL) {
            a1->ver = 8;
        } else {
            FARPROC v4 = GetProcAddress(a1->h, "DirectSoundCreate");
            a1->create = v4;
            if (v4 == NULL) return 60;
        }
        a1->enum_w = GetProcAddress(a1->h, "DirectSoundEnumerateW");
        if (a1->ver >= 8 && GetSystemDirectoryA(sysdir, 260) != 0) {
            lstrcpyA(d3dpath, sysdir);
            lstrcatA(d3dpath, "\\d3d9.dll");
            fx_dsound_probe(d3dpath);
        }
        FARPROC v3 = GetProcAddress(a1->h, "DirectSoundCaptureCreate8");
        a1->cap_create = v3;
        if (v3 != NULL) {
            a1->cap_create = GetProcAddress(a1->h, "DirectSoundCaptureCreate");
        }
        a1->cap_enum_w = GetProcAddress(a1->h, "DirectSoundCaptureEnumerateW");
        a1->inited = 1;
    }
    return 0;
}

// StackWalker-style large-frame (__chkstk) multi-branch built-path + fallback LoadLibraryA into lazy struct field.
typedef struct {
    void* cb;
    HMODULE h;
    FARPROC cleanup;
    FARPROC init;
    FARPROC walk;
    FARPROC get_opts;
    FARPROC set_opts;
    FARPROC sym_path;
} DbgHelpCtx;

__declspec(noinline) void fx_strcat_s(char* dst, size_t cap, const char* src) {
    size_t n = 0;
    while (n < cap && dst[n]) ++n;
    while (n + 1 < cap && *src) dst[n++] = *src++;
    if (n < cap) dst[n] = 0;
}

__declspec(noinline) int fx_dbghelp_init(DbgHelpCtx* a1) {
    char path[4096];
    char user[1024];
    char search[2048];
    if (a1->cb == NULL) return 0;
    if (GetModuleFileNameA(NULL, path, sizeof(path)) != 0) {
        fx_strcat_s(path, sizeof(path), ".local");
        if (GetFileAttributesA(path) == INVALID_FILE_ATTRIBUTES) {
            if (a1->h != NULL) goto resolve;
            if (GetEnvironmentVariableA("ProgramFiles", path, sizeof(path)) != 0) {
                fx_strcat_s(path, sizeof(path), "\\Debugging Tools for Windows (x64)\\dbghelp.dll");
                if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) {
                    a1->h = LoadLibraryA(path);
                }
            }
            if (a1->h != NULL) goto resolve;
            if (GetEnvironmentVariableA("ProgramFiles", path, sizeof(path)) != 0) {
                fx_strcat_s(path, sizeof(path), "\\Debugging Tools for Windows\\dbghelp.dll");
                if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) {
                    a1->h = LoadLibraryA(path);
                }
            }
            if (a1->h != NULL) goto resolve;
            if (GetEnvironmentVariableA("ProgramFiles", path, sizeof(path)) != 0) {
                fx_strcat_s(path, sizeof(path), "\\Debugging Tools for Windows 64-Bit\\dbghelp.dll");
                if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) {
                    a1->h = LoadLibraryA(path);
                }
            }
        }
    }
    if (a1->h == NULL) {
        HMODULE h = LoadLibraryA("dbghelp.dll");
        a1->h = h;
        if (h == NULL) return 0;
    }
resolve:
    a1->init = GetProcAddress(a1->h, "SymInitialize");
    a1->cleanup = GetProcAddress(a1->h, "SymCleanup");
    a1->walk = GetProcAddress(a1->h, "StackWalk64");
    a1->get_opts = GetProcAddress(a1->h, "SymGetOptions");
    a1->set_opts = GetProcAddress(a1->h, "SymSetOptions");
    a1->sym_path = GetProcAddress(a1->h, "SymGetSearchPath");
    if (a1->init && a1->cleanup && a1->walk && a1->get_opts && a1->set_opts) {
        search[0] = 0;
        GetCurrentDirectoryA(sizeof(user), user);
        return user[0] != 0 && search[0] == 0;
    }
    FreeLibrary(a1->h);
    a1->h = NULL;
    return 0;
}

int main(int argc, char** argv) {
    (void)argv;
    ModHolder mh = { 0 };
    NssTable nss = { 0 };
    DsoundCtx ds = { 0 };
    DbgHelpCtx dh = { &argc };
    load();
    argc += use_handle_ex() + use_built_path(L"C:") + use_appended_path() + use_process_module() + use_process_ex() +
            use_unknown_path() + use_joined_handle() + use_struct_handle(&mh, argc) + use_mod_wrapper() +
            use_caller_field(&mh) + use_env_path() + use_colon_wrapper() + use_pyd_fallback(argc) +
            use_nss_loader(&nss, L"C:") + use_xinput_fallback() + fx_dsound_init(&ds) + fx_dbghelp_init(&dh);
    unsigned int vk_ver = 0;
    if (use_vulkan_loader(&g_vk_mod, &g_vk_get, &g_vk_create, &vk_ver)) argc += use_vulkan_device(argv);
    argc += use_vulkan_cmov_chain(argc > 99);
    if (load_via()) argc += g_via1(argc, 3) + g_via2(argc, 4) + g_gl(argc, 5);
    return g_add(argc, 2) + use_direct(argc) + use_ordinal(argc) + use_wrapper(argc) + (int)use_system() + use_lazy(argc) +
           (int)use_lazy_system();
}
