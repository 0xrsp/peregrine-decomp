// Fixture: run-time imports through lazy_importer.h (FNV-1a export hashes, PEB walk), built by several compilers
// (tools/gen_lazyimp_fixtures.ps1). Every lookup site sits in a named noinline function; the table next to each one
// says what it resolves. Run, the program checks every resolved pointer against a plain by-name lookup of the same
// export (no hashing; forwarders followed for the forwarded() variants) and prints one truth line per row:
//     <function rva> <function> <kind> <dll> <export|-> <flags> <slot rva|->
// then `checksum XXXXXXXX` (only deterministic results) and exits 0 when every row resolved right.
// Only harmless calls: queries, conversions, a heap block, a critical section, a page of memory, WSAStartup.
// No CRT: own entry point, memset / memcpy, output through WriteFile.
#include "lazyimp.h"
#include "lazy_importer.h"

extern "C" void* __cdecl memset(void* d, int c, size_t n);
extern "C" void* __cdecl memcpy(void* d, const void* s, size_t n);
extern "C" size_t __cdecl strlen(const char* s);
#if defined(_MSC_VER) && !defined(__clang__)
#pragma function(memset, memcpy, strlen)
#endif
extern "C" void* __cdecl memset(void* d, int c, size_t n) {
    volatile unsigned char* p = (volatile unsigned char*)d;
    while (n--) *p++ = (unsigned char)c;
    return d;
}
extern "C" void* __cdecl memcpy(void* d, const void* s, size_t n) {
    volatile unsigned char* p = (volatile unsigned char*)d;
    const unsigned char* q = (const unsigned char*)s;
    while (n--) *p++ = *q++;
    return d;
}
extern "C" size_t __cdecl strlen(const char* s) {     // compilers turn counting loops into calls of it
    const volatile char* p = s;
    while (*p) ++p;
    return (size_t)(p - s);
}

#if defined(_M_IX86) && defined(_MSC_VER) && !defined(__clang__)
// x86 /Od shifts the 64-bit offset / hash pair (get_offset) through the CRT helper: EDX:EAX >> CL.
extern "C" __declspec(naked) void _aullshr(void) {
    __asm {
        cmp cl, 64
        jae zero
        cmp cl, 32
        jae big
        shrd eax, edx, cl
        shr edx, cl
        ret
    big:
        mov eax, edx
        xor edx, edx
        and cl, 31
        shr eax, cl
        ret
    zero:
        xor eax, eax
        xor edx, edx
        ret
    }
}
#endif

unsigned g_sum = 17;

// Pointers kept in globals by the sites (slot truth) and called later by use_globals().
decltype(&GetTickCount64) g_tick64;
decltype(&QueryPerformanceCounter) g_qpc;
decltype(&NtClose) g_nt_close;
decltype(&WSAStartup) g_wsa_startup;
decltype(&WSACleanup) g_wsa_cleanup;
decltype(&WSAGetLastError) g_wsa_error;

// ---- sites -----------------------------------------------------------------------------------------------------

// Three lookups of LoadLibraryA in one function (get / safe / cached), each called with a constant library name.
SITE void s_load_libs(void** out) {
    auto a = LI_FN(LoadLibraryA).get();
    out[0] = (void*)a;
    out[1] = (void*)a("user32.dll");
    auto b = LI_FN(LoadLibraryA).safe();
    out[2] = (void*)b;
    out[3] = (void*)b("advapi32.dll");
    auto c = LI_FN(LoadLibraryA).cached();
    out[4] = (void*)c;
    out[5] = (void*)c("ws2_32.dll");
}
static const Row r_load_libs[] = {
    { K_HASH, F_CALL, "kernel32.dll", "LoadLibraryA" }, { K_MODULE, 0, "user32.dll" },
    { K_HASH, F_CALL, "kernel32.dll", "LoadLibraryA" }, { K_MODULE, 0, "advapi32.dll" },
    { K_HASH, F_CALL | F_CACHE, "kernel32.dll", "LoadLibraryA" }, { K_MODULE, 0, "ws2_32.dll" },
};

SITE void s_tick(void** out) {          // operator(): resolve and call
    out[0] = LI_FN(GetTickCount)() ? LI_OK : nullptr;
}
static const Row r_tick[] = { { K_HASH, F_CALL, "kernel32.dll", "GetTickCount" } };

SITE void s_strlen_loop(void** out) {   // the lookup inside a loop
    static const char* const strs[] = { "alpha", "beta", "gamma!" };
    int n = 0;
    for (int i = 0; i < 3; ++i) n += LI_FN(lstrlenA)(strs[i]);
    li_add((unsigned)n);
    out[0] = n == 15 ? LI_OK : nullptr;
}
static const Row r_strlen_loop[] = { { K_HASH, F_CALL, "kernel32.dll", "lstrlenA" } };

SITE void s_ids(void** out) {
    auto pid = LI_FN(GetCurrentProcessId).safe();
    auto tid = LI_FN(GetCurrentThreadId).get();
    out[0] = (void*)pid;
    out[1] = (void*)tid;
    if (pid() == 0 || tid() == 0) out[0] = nullptr;
}
static const Row r_ids[] = { { K_HASH, F_CALL, "kernel32.dll", "GetCurrentProcessId" },
                             { K_HASH, F_CALL, "kernel32.dll", "GetCurrentThreadId" } };

SITE void s_version_cached(void** out) {
    auto v = LI_FN(GetVersion).cached();
    out[0] = (void*)v;
    if (!v()) out[0] = nullptr;
}
static const Row r_version_cached[] = { { K_HASH, F_CALL | F_CACHE, "kernel32.dll", "GetVersion" } };

// A heap block: GetProcessHeap, then forwarded exports (kernel32 -> NTDLL.Rtl*), then a plain one.
SITE void s_heap(void** out) {
    auto gph = LI_FN(GetProcessHeap).safe_cached();
    out[0] = (void*)gph;
    HANDLE heap = gph();
    auto alloc = LI_FN(HeapAlloc).forwarded();
    out[1] = (void*)alloc;
    void* p = alloc(heap, HEAP_ZERO_MEMORY, 64);
    auto size = LI_FN(HeapSize).forwarded_cached();
    out[2] = (void*)size;
    li_add((unsigned)size(heap, 0, p));
    auto hfree = LI_FN(HeapFree).get();
    out[3] = (void*)hfree;
    li_add(hfree(heap, 0, p) ? 1u : 0u);
}
static const Row r_heap[] = {
    { K_HASH, F_CALL | F_CACHE, "kernel32.dll", "GetProcessHeap" }, { K_HASH, F_CALL | F_FWD, "kernel32.dll", "HeapAlloc" },
    { K_HASH, F_CALL | F_FWD | F_CACHE, "kernel32.dll", "HeapSize" }, { K_HASH, F_CALL, "kernel32.dll", "HeapFree" },
};

SITE void s_crit(void** out) {          // four forwarded lookups in one function
    CRITICAL_SECTION cs;
    auto init = LI_FN(InitializeCriticalSection).forwarded_safe();
    out[0] = (void*)init;
    init(&cs);
    auto enter = LI_FN(EnterCriticalSection).forwarded();
    out[1] = (void*)enter;
    enter(&cs);
    auto leave = LI_FN(LeaveCriticalSection).forwarded_safe_cached();
    out[2] = (void*)leave;
    leave(&cs);
    auto del = LI_FN(DeleteCriticalSection).forwarded();
    out[3] = (void*)del;
    del(&cs);
}
static const Row r_crit[] = {
    { K_HASH, F_CALL | F_FWD, "kernel32.dll", "InitializeCriticalSection" },
    { K_HASH, F_CALL | F_FWD, "kernel32.dll", "EnterCriticalSection" },
    { K_HASH, F_CALL | F_FWD | F_CACHE, "kernel32.dll", "LeaveCriticalSection" },
    { K_HASH, F_CALL | F_FWD, "kernel32.dll", "DeleteCriticalSection" },
};

SITE void s_nt_crc(void** out) {
    static const char data[] = "lazy importer fixture";
    auto crc = LI_FN(RtlComputeCrc32).nt();
    out[0] = (void*)crc;
    li_add(crc(0, data, sizeof(data) - 1));
}
static const Row r_nt_crc[] = { { K_HASH, F_CALL, "ntdll.dll", "RtlComputeCrc32" } };

SITE void s_nt_status(void** out) {
    auto f = LI_FN(RtlNtStatusToDosError).nt_safe();
    out[0] = (void*)f;
    if (f((LONG)0xC0000005) != ERROR_NOACCESS) out[0] = nullptr;
}
static const Row r_nt_status[] = { { K_HASH, F_CALL, "ntdll.dll", "RtlNtStatusToDosError" } };

SITE void s_nt_mem(void** out) {        // six and four arguments
    PVOID base = nullptr;
    SIZE_T size = 4096;
    auto alloc = LI_FN(NtAllocateVirtualMemory).nt_cached();
    out[0] = (void*)alloc;
    LONG st = alloc((HANDLE)-1, &base, 0, &size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    li_add(st == 0 && base ? 1u : 0u);
    if (base) ((volatile char*)base)[5] = 7;
    size = 0;
    auto vfree = LI_FN(NtFreeVirtualMemory).nt_safe_cached();
    out[1] = (void*)vfree;
    li_add(vfree((HANDLE)-1, &base, &size, MEM_RELEASE) == 0 ? 2u : 0u);
}
static const Row r_nt_mem[] = { { K_HASH, F_CALL | F_CACHE, "ntdll.dll", "NtAllocateVirtualMemory" },
                                { K_HASH, F_CALL | F_CACHE, "ntdll.dll", "NtFreeVirtualMemory" } };

SITE void s_nt_query(void** out) {
    ULONG_PTR info[6] = {};
    ULONG got = 0;
    auto q = LI_FN(NtQueryInformationProcess).get();
    out[0] = (void*)q;
    li_add(q((HANDLE)-1, 0, info, sizeof(info), &got) == 0 && got == sizeof(info) ? 3u : 0u);
}
static const Row r_nt_query[] = { { K_HASH, F_CALL, "ntdll.dll", "NtQueryInformationProcess" } };

SITE void s_nt_misc(void** out) {
    auto y = LI_FN(NtYieldExecution).safe();
    out[0] = (void*)y;
    y();
    auto t = LI_FN(NtGetTickCount).forwarded();     // not forwarded: the forwarded() walk ends at once
    out[1] = (void*)t;
    t();
    ULONG seed = 12345;
    auto r = LI_FN(RtlRandomEx).get();
    out[2] = (void*)r;
    if (r(&seed) == r(&seed)) out[2] = nullptr;     // not in the checksum: RtlRandomEx mixes in process state
    RTL_OSVERSIONINFOW vi = {};
    vi.dwOSVersionInfoSize = sizeof(vi);
    auto gv = LI_FN(RtlGetVersion).nt_safe_cached();
    out[3] = (void*)gv;
    if (gv(&vi) != 0 || vi.dwMajorVersion < 6) out[3] = nullptr;
}
static const Row r_nt_misc[] = {
    { K_HASH, F_CALL, "ntdll.dll", "NtYieldExecution" }, { K_HASH, F_CALL | F_FWD, "ntdll.dll", "NtGetTickCount" },
    { K_HASH, F_CALL, "ntdll.dll", "RtlRandomEx" }, { K_HASH, F_CALL | F_CACHE, "ntdll.dll", "RtlGetVersion" },
};

// in(module): the module by the hash of its name, then its exports. Six and eight arguments.
SITE void s_in_kernel32(void** out) {
    wchar_t w[32];
    char a[32];
    const char* k32 = LI_MODULE("kernel32.dll").get<const char*>();
    out[0] = (void*)k32;
    auto mb = LI_FN(MultiByteToWideChar).in(k32);
    out[1] = (void*)mb;
    int n = mb(CP_ACP, 0, "conversion", -1, w, 32);
    const char* k32b = LI_MODULE("KERNEL32.DLL").safe<const char*>();
    out[2] = (void*)k32b;
    auto wc = LI_FN(WideCharToMultiByte).in_safe(k32b);
    out[3] = (void*)wc;
    int m = wc(CP_ACP, 0, w, -1, a, 32, nullptr, nullptr);
    const char* k32c = LI_MODULE("kernel32.dll").cached<const char*>();
    out[4] = (void*)k32c;
    auto cmp = LI_FN(CompareStringA).in_cached(k32c);
    out[5] = (void*)cmp;
    li_add((unsigned)(n + m + cmp(LOCALE_INVARIANT, 0, a, -1, "conversion", -1)));
}
static const Row r_in_kernel32[] = {
    { K_MODHASH, 0, "kernel32.dll" }, { K_HASH, F_CALL, "kernel32.dll", "MultiByteToWideChar" },
    { K_MODHASH, 0, "kernel32.dll" }, { K_HASH, F_CALL, "kernel32.dll", "WideCharToMultiByte" },
    { K_MODHASH, F_CACHE, "kernel32.dll" }, { K_HASH, F_CALL | F_CACHE, "kernel32.dll", "CompareStringA" },
};

SITE void s_user32(void** out) {        // a variadic export with many arguments, an operator() call
    char buf[64];
    const char* user32 = LI_MODULE("user32.dll").get<const char*>();
    out[0] = (void*)user32;
    auto gsm = LI_FN(GetSystemMetrics).in(user32);
    out[1] = (void*)gsm;
    gsm(SM_CXSCREEN);
    auto dct = LI_FN(GetDoubleClickTime).safe();
    out[2] = (void*)dct;
    dct();
    out[3] = LI_FN(GetKeyboardType)(0) >= 0 ? LI_OK : nullptr;
    int n = LI_FN(wsprintfA)(buf, "%d.%d.%d.%d:%u/%s#%x", 127, 0, 0, 1, 8080u, "x", 0xABCDu);
    li_add((unsigned)n);
    out[4] = n == 21 && buf[20] == 'd' ? LI_OK : nullptr;
}
static const Row r_user32[] = {
    { K_MODHASH, 0, "user32.dll" }, { K_HASH, F_CALL, "user32.dll", "GetSystemMetrics" },
    { K_HASH, F_CALL, "user32.dll", "GetDoubleClickTime" }, { K_HASH, F_CALL, "user32.dll", "GetKeyboardType" },
    { K_HASH, F_CALL, "user32.dll", "wsprintfA" },
};

SITE void s_crypt(void** out) {
    HCRYPTPROV prov = 0;
    BYTE rnd[8];
    auto acq = LI_FN(CryptAcquireContextA).safe();
    out[0] = (void*)acq;
    if (acq(&prov, nullptr, nullptr, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
        auto gen = LI_FN(CryptGenRandom).get();
        out[1] = (void*)gen;
        gen(prov, sizeof(rnd), rnd);
        auto rel = LI_FN(CryptReleaseContext).cached();
        out[2] = (void*)rel;
        rel(prov, 0);
    }
}
static const Row r_crypt[] = { { K_HASH, F_CALL, "advapi32.dll", "CryptAcquireContextA" },
                               { K_HASH, F_CALL, "advapi32.dll", "CryptGenRandom" },
                               { K_HASH, F_CALL | F_CACHE, "advapi32.dll", "CryptReleaseContext" } };

SITE void s_privilege(void** out) {
    LUID luid = {};
    const char* adv = LI_MODULE("advapi32.dll").get<const char*>();
    out[0] = (void*)adv;
    auto f = LI_FN(LookupPrivilegeValueA).in_safe(adv);
    out[1] = (void*)f;
    li_add(f(nullptr, "SeShutdownPrivilege", &luid) ? luid.LowPart : 0u);
}
static const Row r_privilege[] = { { K_MODHASH, 0, "advapi32.dll" }, { K_HASH, F_CALL, "advapi32.dll", "LookupPrivilegeValueA" } };

SITE void s_ws_loop(void** out) {       // a lookup in a loop and three more in the same function
    unsigned s = 0;
    for (unsigned i = 0; i < 4; ++i) s += LI_FN(htons)((u_short)(0x1234 + i));
    s ^= LI_FN(ntohl)(0x11223344u);
    s += LI_FN(htonl)(0x01020304u);
    s += LI_FN(ntohs)((u_short)0xBEEF);
    li_add(s);
    out[0] = out[1] = out[2] = out[3] = s == 0x4837E618u ? LI_OK : nullptr;
}
static const Row r_ws_loop[] = {
    { K_HASH, F_CALL, "ws2_32.dll", "htons" }, { K_HASH, F_CALL, "ws2_32.dll", "ntohl" },
    { K_HASH, F_CALL, "ws2_32.dll", "htonl" }, { K_HASH, F_CALL, "ws2_32.dll", "ntohs" },
};

SITE void s_ws_globals(void** out) {    // kept in globals, called by use_globals()
    g_wsa_startup = LI_FN(WSAStartup).get();
    g_wsa_cleanup = LI_FN(WSACleanup).safe();
    g_wsa_error = LI_FN(WSAGetLastError).get();
    out[0] = (void*)g_wsa_startup;
    out[1] = (void*)g_wsa_cleanup;
    out[2] = (void*)g_wsa_error;
}
static const Row r_ws_globals[] = {
    { K_HASH, F_SLOT, "ws2_32.dll", "WSAStartup", (void* const*)&g_wsa_startup },
    { K_HASH, F_SLOT, "ws2_32.dll", "WSACleanup", (void* const*)&g_wsa_cleanup },
    { K_HASH, F_SLOT, "ws2_32.dll", "WSAGetLastError", (void* const*)&g_wsa_error },
};

SITE void s_inet(void** out) {
    const char* ws = LI_MODULE("ws2_32.dll").cached<const char*>();
    out[0] = (void*)ws;
    auto f = LI_FN(inet_addr).in_safe_cached(ws);
    out[1] = (void*)f;
    li_add((unsigned)f("127.0.0.1"));
}
static const Row r_inet[] = { { K_MODHASH, F_CACHE, "ws2_32.dll" }, { K_HASH, F_CALL | F_CACHE, "ws2_32.dll", "inet_addr" } };

SITE void s_k32_globals(void** out) {   // get<T>(), and a global filled from nt()
    g_tick64 = LI_FN(GetTickCount64).get<decltype(&GetTickCount64)>();
    g_qpc = LI_FN(QueryPerformanceCounter).safe();
    g_nt_close = LI_FN(NtClose).nt();
    out[0] = (void*)g_tick64;
    out[1] = (void*)g_qpc;
    out[2] = (void*)g_nt_close;
}
static const Row r_k32_globals[] = {
    { K_HASH, F_SLOT, "kernel32.dll", "GetTickCount64", (void* const*)&g_tick64 },
    { K_HASH, F_SLOT, "kernel32.dll", "QueryPerformanceCounter", (void* const*)&g_qpc },
    { K_HASH, F_SLOT, "ntdll.dll", "NtClose", (void* const*)&g_nt_close },
};

SITE void s_modules(void** out) {       // module lookups alone
    out[0] = (void*)LI_MODULE("ntdll.dll").get();
    out[1] = (void*)LI_MODULE("kernelbase.dll").safe();
    out[2] = (void*)LI_MODULE("ws2_32.dll").in(li::detail::ldr_data_entry());
}
static const Row r_modules[] = { { K_MODHASH, 0, "ntdll.dll" }, { K_MODHASH, 0, "kernelbase.dll" }, { K_MODHASH, 0, "ws2_32.dll" } };

SITE void s_sleep_loop(void** out) {
    for (int i = 0; i < 2; ++i) LI_FN(Sleep)(0);
    out[0] = LI_OK;
}
static const Row r_sleep_loop[] = { { K_HASH, F_CALL, "kernel32.dll", "Sleep" } };

SITE void s_fn_def(void** out) {        // LI_FN_DEF: a type named like the export
    typedef UINT(WINAPI * GetOEMCP)(void);
    auto f = LI_FN_DEF(GetOEMCP).get();
    out[0] = (void*)f;
    if (!f()) out[0] = nullptr;
}
static const Row r_fn_def[] = { { K_HASH, F_CALL, "kernel32.dll", "GetOEMCP" } };

// Calls through the globals (decompiled: the exports' names at the calls).
SITE unsigned use_globals(void) {
    WSADATA wsa;
    LARGE_INTEGER pc;
    unsigned r = 0;
    r += g_wsa_startup(MAKEWORD(2, 2), &wsa) == 0 ? 1u : 0u;
    r += g_wsa_error() == 0 ? 2u : 0u;
    r += g_wsa_cleanup() == 0 ? 4u : 0u;
    r += g_qpc(&pc) ? 8u : 0u;
    r += g_tick64() ? 16u : 0u;
    r += g_nt_close((HANDLE)(ULONG_PTR)0x7FFFFFF0) != 0 ? 32u : 0u;     // an invalid handle: an error status
    return r;
}

// ---- reference lookups (by name, no hashing) and output ------------------------------------------------------

static HANDLE g_out;
static bool g_fail;
static const char* g_image;

static void put(const char* s) {
    DWORD n = 0, w;
    while (s[n]) ++n;
    WriteFile(g_out, s, n, &w, nullptr);
}

static void put_hex(unsigned v, int digits) {
    char b[9];
    for (int i = digits - 1; i >= 0; --i, v >>= 4) b[i] = "0123456789ABCDEF"[v & 15];
    b[digits] = 0;
    put(b);
}

static char lower(char c) { return c >= 'A' && c <= 'Z' ? (char)(c | 32) : c; }

static bool same_name(const wchar_t* w, unsigned wlen, const char* a, unsigned alen) {
    if (wlen != alen) return false;
    for (unsigned i = 0; i < alen; ++i)
        if (w[i] > 0x7F || lower((char)w[i]) != lower(a[i])) return false;
    return true;
}

static const char* ref_module(const char* dll, unsigned len) {
    const li::detail::win::PEB_LDR_DATA_T* l = li::detail::ldr();
    const char* head = (const char*)&l->InLoadOrderModuleList;
    for (const char* p = l->InLoadOrderModuleList.Flink; p != head;) {
        auto* e = (const li::detail::win::LDR_DATA_TABLE_ENTRY_T*)p;
        if (e->DllBase && same_name(e->BaseDllName.Buffer, e->BaseDllName.Length / 2, dll, len)) return e->DllBase;
        p = e->InLoadOrderLinks.Flink;
    }
    return nullptr;
}

static unsigned slen(const char* s) {
    unsigned n = 0;
    while (s[n]) ++n;
    return n;
}

static bool seq(const char* a, const char* b, unsigned n) {     // a[0..n) == b, b NUL-terminated
    for (unsigned i = 0; i < n; ++i)
        if (a[i] != b[i]) return false;
    return !b[n];
}

static const char* ref_export(const char* dll, unsigned dll_len, const char* name, unsigned name_len, bool follow) {
    const char* base = ref_module(dll, dll_len);
    if (!base) return nullptr;
    const li::detail::exports_directory ex(base);
    for (unsigned long i = 0; ex && i < ex.size(); ++i) {
        if (!seq(ex.name(i), name, name_len) || ex.name(i)[name_len]) continue;
        const char* addr = ex.address(i);
        if (!ex.is_forwarded(addr)) return addr;
        if (!follow) return nullptr;
        char mod[64];                   // "NTDLL.RtlAllocateHeap" -> ntdll.dll!RtlAllocateHeap
        unsigned k = 0;
        while (addr[k] && addr[k] != '.' && k < 50) { mod[k] = addr[k]; ++k; }
        if (addr[k] != '.') return nullptr;
        const char* fn = addr + k + 1;
        mod[k] = '.'; mod[k + 1] = 'd'; mod[k + 2] = 'l'; mod[k + 3] = 'l'; mod[k + 4] = 0;
        return ref_export(mod, k + 4, fn, slen(fn), true);
    }
    return nullptr;
}

void run_site(site_fn fn, const char* name, const Row* rows, unsigned n) {
    void* out[8] = {};
    fn(out);
    for (unsigned k = 0; k < n; ++k) {
        const Row& r = rows[k];
        const char* want = r.kind == K_HASH ? ref_export(r.dll, slen(r.dll), r.name, slen(r.name), (r.flags & F_FWD) != 0)
                                            : ref_module(r.dll, slen(r.dll));
        const bool ok = out[k] == LI_OK ? r.kind == K_HASH : want && out[k] == want;
        if (!ok) g_fail = true;
        put(ok ? "" : "FAIL ");
        put_hex((unsigned)((const char*)fn - g_image), 8);
        put("\t");
        put(name);
        put(r.kind == K_HASH ? "\thash\t" : r.kind == K_MODHASH ? "\tmodhash\t" : "\tmodule\t");
        put(r.dll);
        put("\t");
        put(r.name ? r.name : "-");
        put("\t");
        char f[8];
        unsigned m = 0;
        if (r.flags & F_CALL) f[m++] = 'c';
        if (r.flags & F_SLOT) f[m++] = 's';
        if (r.flags & F_CACHE) f[m++] = 'k';
        if (r.flags & F_FWD) f[m++] = 'f';
        if (r.flags & F_NOCASE) f[m++] = 'i';
        if (!m) f[m++] = '-';
        f[m] = 0;
        put(f);
        put("\t");
        if (r.slot) put_hex((unsigned)((const char*)r.slot - g_image), 8);
        else put("-");
        put("\r\n");
    }
}

extern "C" void __cdecl entry(void) {
    g_out = GetStdHandle(STD_OUTPUT_HANDLE);
    g_image = li::detail::ldr_data_entry()->DllBase;
    RUN(s_load_libs, r_load_libs);
    RUN(s_tick, r_tick);
    RUN(s_strlen_loop, r_strlen_loop);
    RUN(s_ids, r_ids);
    RUN(s_version_cached, r_version_cached);
    RUN(s_heap, r_heap);
    RUN(s_crit, r_crit);
    RUN(s_nt_crc, r_nt_crc);
    RUN(s_nt_status, r_nt_status);
    RUN(s_nt_mem, r_nt_mem);
    RUN(s_nt_query, r_nt_query);
    RUN(s_nt_misc, r_nt_misc);
    RUN(s_in_kernel32, r_in_kernel32);
    RUN(s_user32, r_user32);
    RUN(s_crypt, r_crypt);
    RUN(s_privilege, r_privilege);
    RUN(s_ws_loop, r_ws_loop);
    RUN(s_ws_globals, r_ws_globals);
    RUN(s_inet, r_inet);
    RUN(s_k32_globals, r_k32_globals);
    RUN(s_modules, r_modules);
    RUN(s_sleep_loop, r_sleep_loop);
    RUN(s_fn_def, r_fn_def);
    run_ci_sites();
    const unsigned g = use_globals();
    if (g != 63) g_fail = true;
    li_add(g);
    put("checksum ");
    put_hex(g_sum, 8);
    put(g_fail ? " FAIL\r\n" : "\r\n");
    ExitProcess(g_fail ? 1 : 0);
}
