// Fixture: run-time imports through LoadLibrary / GetModuleHandle / GetProcAddress (analysis/dynimport.h DI_MODULE /
// DI_PROC), built by tools/gen_lazyimp_fixtures.ps1 with several compilers like lazyimp.cpp: handle and pointer
// globals, a call of the result, a resolver wrapper, an ordinal, GetModuleHandleEx, wide library names, many
// arguments. Every lookup site is a named noinline function; run, the program checks each one and prints a truth line
// per lookup (the format of lazyimp.cpp):
//     <function rva> <function> <kind> <dll> <export|#ordinal|-> <flags> <slot rva|->
// flags: c = the result is called, s = kept in the global `slot`, w = through the wrapper resolve().
// No CRT: own entry point, output through WriteFile.
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>

#if defined(_MSC_VER)
#define SITE __declspec(noinline)
#else
#define SITE __attribute__((noinline, noipa))
#endif

void* __cdecl memset(void* d, int c, size_t n);
size_t __cdecl strlen(const char* s);
#if defined(_MSC_VER) && !defined(__clang__)
#pragma function(memset, strlen)
#endif
void* __cdecl memset(void* d, int c, size_t n) {
    volatile unsigned char* p = (volatile unsigned char*)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
size_t __cdecl strlen(const char* s) {      // compilers turn counting loops into calls of it
    const volatile char* p = s;
    while (*p) ++p;
    return (size_t)(p - s);
}

enum { F_CALL = 1, F_SLOT = 2, F_WRAP = 4 };
typedef struct {
    const char* kind;               // "proc" (DI_PROC) / "module" (DI_MODULE)
    unsigned char flags;
    const char* dll;
    const char* name;               // export, "#n" by ordinal, null for modules
    void* const* slot;
} Row;

typedef u_short(WINAPI* htons_fn)(u_short);
typedef DWORD(WINAPI* dword_fn)(void);
typedef int(WINAPI* metrics_fn)(int);
typedef BOOL(WINAPI* acquire_fn)(HCRYPTPROV*, LPCSTR, LPCSTR, DWORD, DWORD);
typedef BOOL(WINAPI* release_fn)(HCRYPTPROV, DWORD);

HMODULE g_ws2;                      // hmod_ws2_32
HMODULE g_k32;                      // hmod_kernel32
htons_fn g_htons;                   // dyn_htons
dword_fn g_tick;                    // dyn_GetTickCount

// ---- sites -----------------------------------------------------------------------------------------------------

SITE int s_load(void) {             // handles and a pointer kept in globals
    g_ws2 = LoadLibraryA("ws2_32.dll");
    g_k32 = GetModuleHandleW(L"kernel32.dll");
    g_htons = (htons_fn)GetProcAddress(g_ws2, "htons");
    return g_ws2 && g_k32 && g_htons && LoadLibraryA("user32.dll");
}
static const Row r_load[] = {
    { "module", F_SLOT, "ws2_32.dll", 0, (void* const*)&g_ws2 },
    { "module", 0, "user32.dll" },
    { "module", F_SLOT, "kernel32.dll", 0, (void* const*)&g_k32 },
    { "proc", F_SLOT, "ws2_32.dll", "htons", (void* const*)&g_htons },
};

SITE int s_direct(void) {           // looked up and called at once
    dword_fn f = (dword_fn)GetProcAddress(GetModuleHandleA("kernel32.dll"), "GetCurrentProcessId");
    return f && f() != 0;
}
static const Row r_direct[] = { { "module", 0, "kernel32.dll" }, { "proc", F_CALL, "kernel32.dll", "GetCurrentProcessId" } };

SITE int s_global_handle(void) {    // through the handle global, kept in a pointer global
    g_tick = (dword_fn)GetProcAddress(g_k32, "GetTickCount");
    return g_tick != 0;
}
static const Row r_global_handle[] = { { "proc", F_SLOT, "kernel32.dll", "GetTickCount", (void* const*)&g_tick } };

SITE FARPROC resolve(const char* name) { return GetProcAddress(g_k32, name); }     // a resolver wrapper

SITE int s_wrapper(void) {
    dword_fn tid = (dword_fn)resolve("GetCurrentThreadId");
    dword_fn ver = (dword_fn)resolve("GetVersion");
    return tid && ver && tid() != 0 && ver() != 0;
}
static const Row r_wrapper[] = { { "proc", F_CALL | F_WRAP, "kernel32.dll", "GetCurrentThreadId" },
                                 { "proc", F_CALL | F_WRAP, "kernel32.dll", "GetVersion" } };

SITE int s_ordinal(void) {          // ws2_32 ordinal 9: htons
    htons_fn f = (htons_fn)GetProcAddress(g_ws2, (LPCSTR)9);
    return f && f(0x1234) == 0x3412;
}
static const Row r_ordinal[] = { { "proc", F_CALL, "ws2_32.dll", "#9" } };

SITE int s_handle_ex(void) {        // the handle through GetModuleHandleEx's out-parameter
    HMODULE u32 = 0;
    metrics_fn f = 0;
    if (GetModuleHandleExA(0, "user32.dll", &u32)) f = (metrics_fn)GetProcAddress(u32, "GetSystemMetrics");
    const int ok = f && f(SM_CMONITORS) >= 0;
    if (u32) FreeLibrary(u32);
    return ok;
}
static const Row r_handle_ex[] = { { "module", 0, "user32.dll" }, { "proc", F_CALL, "user32.dll", "GetSystemMetrics" } };

SITE int s_wide_crypt(void) {       // a wide library name, five arguments
    HMODULE adv = LoadLibraryW(L"advapi32.dll");
    acquire_fn acq = (acquire_fn)GetProcAddress(adv, "CryptAcquireContextA");
    release_fn rel = (release_fn)GetProcAddress(adv, "CryptReleaseContext");
    HCRYPTPROV prov = 0;
    if (!acq || !rel || !acq(&prov, 0, 0, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) return 0;
    return rel(prov, 0);
}
static const Row r_wide_crypt[] = { { "module", 0, "advapi32.dll" },
                                    { "proc", F_CALL, "advapi32.dll", "CryptAcquireContextA" },
                                    { "proc", F_CALL, "advapi32.dll", "CryptReleaseContext" } };

SITE unsigned use_globals(void) {   // calls through the pointer globals
    return (unsigned)g_htons(0x0102) + (g_tick() ? 1u : 0u);
}

// ---- output ------------------------------------------------------------------------------------------------------

static HANDLE g_out;
static int g_fail;
static const char* g_image;

static void put(const char* s) {
    DWORD n = 0, w;
    while (s[n]) ++n;
    WriteFile(g_out, s, n, &w, 0);
}

static void put_hex(unsigned v) {
    char b[9];
    int i;
    for (i = 7; i >= 0; --i, v >>= 4) b[i] = "0123456789ABCDEF"[v & 15];
    b[8] = 0;
    put(b);
}

static void run_site(int (*fn)(void), const char* name, const Row* rows, unsigned n) {
    const int ok = fn();
    unsigned k;
    if (!ok) g_fail = 1;
    for (k = 0; k < n; ++k) {
        const Row* r = &rows[k];
        char f[4];
        unsigned m = 0;
        put(ok ? "" : "FAIL ");
        put_hex((unsigned)((const char*)fn - g_image));
        put("\t");
        put(name);
        put("\t");
        put(r->kind);
        put("\t");
        put(r->dll);
        put("\t");
        put(r->name ? r->name : "-");
        put("\t");
        if (r->flags & F_CALL) f[m++] = 'c';
        if (r->flags & F_SLOT) f[m++] = 's';
        if (r->flags & F_WRAP) f[m++] = 'w';
        if (!m) f[m++] = '-';
        f[m] = 0;
        put(f);
        put("\t");
        if (r->slot) put_hex((unsigned)((const char*)r->slot - g_image));
        else put("-");
        put("\r\n");
    }
}
#define RUN(fn, rows) run_site(fn, #fn, rows, sizeof(rows) / sizeof(rows[0]))

void __cdecl entry(void) {
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_image = (const char*)GetModuleHandleW(0);
    RUN(s_load, r_load);
    RUN(s_direct, r_direct);
    RUN(s_global_handle, r_global_handle);
    RUN(s_wrapper, r_wrapper);
    RUN(s_ordinal, r_ordinal);
    RUN(s_handle_ex, r_handle_ex);
    RUN(s_wide_crypt, r_wide_crypt);
    if (use_globals() != 0x0201 + 1) g_fail = 1;
    put(g_fail ? "checksum FAIL\r\n" : "checksum ok\r\n");
    ExitProcess(g_fail ? 1 : 0);
}
