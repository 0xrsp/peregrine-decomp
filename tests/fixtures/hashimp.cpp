// Fixture: API hashing schemes besides lazy_importer's (that one is in dynimp.c), for analysis/apihash.h. Each block
// re-implements how one library or malware family finds exports: a PEB walk, a hash of every export / module name,
// a compare against a constant computed here at compile time. Never run, only analysed (tests/test_apihash.cpp).
//   msf_api       Metasploit block_api: ror13(module UTF-16 upper + NUL) + ror13(function + NUL), `push hash; call`
//   rl_resolve    ReflectiveLoader: ror13 module hash (UTF-16, folded) and three function hashes in one walk
//   crc_api       CRC-32 of the export name, the hash passed as an argument
//   sdbm_api      sdbm (h * 65599 + c), the hash passed as an argument
//   rg_syscall    RecycledGate: djb2 compared against the argument XOR 0x41424344
//   hells_gate    Hell's Gate: djb2-64 (seed 0x7734773477347734) table of Nt functions, SSN read from the stub
//   sw_Nt*        SysWhispers2: stubs storing a seeded ROR8 hash of the Zw name, a dispatcher, an address-sorted list
//   g_sysc        inline_syscall: FNV-1a hashes of the names without their first two characters, in a `_sysc` section
//   obf_find      obfusheader.h 2.0: salted multiply-xor hash, __TIME__ digit sum 309 ("12:34:56")
#include <windows.h>
#include <intrin.h>

namespace {

typedef unsigned u32;
typedef unsigned long long u64;

// ---- loader structures (both architectures) ----

struct ustr { unsigned short len, max; wchar_t* buf; };
struct ldr_entry {
    ldr_entry* next;            // InLoadOrderLinks
    ldr_entry* prev;
    void* mem[2];               // InMemoryOrderLinks
    void* init[2];
    char* base;                 // DllBase
    void* entry;
    void* size;
    ustr full, name;            // FullDllName, BaseDllName
};
struct ldr_data { unsigned long len, inited; void* ss; ldr_entry* first; };
struct peb_t { unsigned char r1[2], dbg, r2; void* r3[2]; ldr_data* ldr; };

__forceinline peb_t* peb() {
#ifdef _WIN64
    return (peb_t*)__readgsqword(0x60);
#else
    return (peb_t*)__readfsdword(0x30);
#endif
}

struct exports_t {
    unsigned long count;
    unsigned long* names;
    unsigned long* funcs;
    unsigned short* ords;
};

__forceinline bool exports_of(char* base, exports_t* e) {
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)(base + ((IMAGE_DOS_HEADER*)base)->e_lfanew);
    const DWORD rva = nt->OptionalHeader.DataDirectory[0].VirtualAddress;
    if (!rva) return false;
    IMAGE_EXPORT_DIRECTORY* ed = (IMAGE_EXPORT_DIRECTORY*)(base + rva);
    e->count = ed->NumberOfNames;
    e->names = (unsigned long*)(base + ed->AddressOfNames);
    e->funcs = (unsigned long*)(base + ed->AddressOfFunctions);
    e->ords = (unsigned short*)(base + ed->AddressOfNameOrdinals);
    return true;
}

// ---- compile-time hashes ----

constexpr u32 ror(u32 v, u32 r) { return (v >> r) | (v << (32 - r)); }

constexpr u32 msf_hash(const char* mod, const char* fn) {
    u32 m = 0;
    for (const char* p = mod; *p; ++p) {
        const u32 c = (unsigned char)*p;
        m = ror(m, 13) + (c >= 'a' ? c - 0x20 : c);
        m = ror(m, 13);         // the high byte of the UTF-16 character
    }
    m = ror(m, 13);             // UTF-16 NUL
    m = ror(m, 13);
    u32 f = 0;
    for (const char* p = fn;; ++p) {
        f = ror(f, 13) + (unsigned char)*p;
        if (!*p) break;
    }
    return m + f;
}

constexpr u32 rl_hash(const char* s) {      // ReflectiveLoader: no NUL
    u32 h = 0;
    for (; *s; ++s) h = ror(h, 13) + (unsigned char)*s;
    return h;
}

constexpr u32 rl_module(const char* s) {    // UTF-16 bytes, bytes >= 'a' folded
    u32 h = 0;
    for (; *s; ++s) {
        const u32 c = (unsigned char)*s;
        h = ror(h, 13) + (c >= 'a' ? c - 0x20 : c);
        h = ror(h, 13);
    }
    return h;
}

constexpr u32 crc32(const char* s) {
    u32 h = 0xFFFFFFFFu;
    for (; *s; ++s) {
        h ^= (unsigned char)*s;
        for (int b = 0; b < 8; ++b) h = (h & 1) ? (h >> 1) ^ 0xEDB88320u : h >> 1;
    }
    return ~h;
}

constexpr u32 sdbm(const char* s) {
    u32 h = 0;
    for (; *s; ++s) h = h * 65599u + (unsigned char)*s;
    return h;
}

constexpr u32 djb2(const char* s) {
    u32 h = 5381;
    for (; *s; ++s) h = h * 33 + (unsigned char)*s;
    return h;
}

constexpr u64 djb2_64c(const char* s) {
    u64 h = 0x7734773477347734ull;
    for (; *s; ++s) h = (h << 5) + h + (unsigned char)*s;
    return h;
}

constexpr u32 SW2_SEED = 0x5C2F8A1Du;
constexpr u32 sw2(const char* s) {
    u32 h = SW2_SEED;
    for (u32 i = 0; s[i]; ++i) h ^= ((unsigned char)s[i] | (u32)(unsigned char)s[i + 1] << 8) + ror(h, 8);
    return h;
}

constexpr u32 fnv_skip2(const char* s) {
    u32 h = 2166136261u;
    for (s += 2; *s; ++s) h = (h ^ (unsigned char)*s) * 16777619u;
    return h;
}

// obfusheader.h 2.0 with __TIME__ "12:34:56": digit characters sum to 309.
constexpr u32 OBF_SALT = (309u * 0x9E3779B9u) ^ 0x5BF03635u;
constexpr u64 obf_draw(u32 i) {
    return ((((u64)OBF_SALT * 0xD1B54A32D192ED03ull + (u64)i * 0xA95317C4DEA7883Full) ^
             (((u64)OBF_SALT * 0xD1B54A32D192ED03ull + (u64)i * 0xA95317C4DEA7883Full) >> 31)) *
            0x94D049BB133111EBull);
}
constexpr u32 obf_mul(u32 i) { return (u32)(((obf_draw(i) ^ (obf_draw(i) >> 29)) | 0x81800001ull) & 0xFFFDFFFFull); }
constexpr u32 obf_hash(const char* s) {
    u32 h = obf_mul(1);
    for (; *s; ++s) h = (h ^ (unsigned char)*s) * obf_mul(2);
    return (h ^ OBF_SALT) * obf_mul(3);
}

template <u32 V> struct k32 { static constexpr u32 value = V; };
template <u64 V> struct k64 { static constexpr u64 value = V; };
#define C32(e) (k32<(e)>::value)
#define C64(e) (k64<(e)>::value)

// ---- Metasploit block_api ----

__declspec(noinline) void* msf_api(u32 hash) {
    ldr_entry* e = peb()->ldr->first;
    for (;;) {
        ldr_entry* m = (ldr_entry*)((char*)e->mem[0] - 2 * sizeof(void*));      // InMemoryOrderLinks walk
        const unsigned char* n = (const unsigned char*)m->name.buf;
        u32 mh = 0;
        for (u32 i = 0; i < (u32)m->name.len + 2; ++i) {
            u32 c = n[i];
            if (c >= 'a') c -= 0x20;
            mh = _rotr(mh, 13) + c;
        }
        exports_t x;
        if (m->base && exports_of(m->base, &x))
            for (unsigned long i = x.count; i--;) {
                const char* s = m->base + x.names[i];
                u32 fh = 0;
                do fh = _rotr(fh, 13) + (unsigned char)*s; while (*s++);
                if (mh + fh == hash) return m->base + x.funcs[x.ords[i]];
            }
        e = m->next;
    }
}

typedef DWORD(WINAPI* tick_fn)(void);
typedef HMODULE(WINAPI* load_fn)(const char*);
typedef BOOL(WINAPI* beep_fn)(DWORD, DWORD);

__declspec(noinline) int use_msf() {
    DWORD t = ((tick_fn)msf_api(C32(msf_hash("kernel32.dll", "GetTickCount"))))();
    ((beep_fn)msf_api(C32(msf_hash("kernel32.dll", "Beep"))))(440, 10);
    return (int)t;
}

// ---- ReflectiveLoader ----

void* g_load;
void* g_getproc;
void* g_valloc;

__declspec(noinline) int rl_resolve() {
    int found = 0;
    for (ldr_entry* e = peb()->ldr->first; e->base && found < 3; e = e->next) {
        const unsigned char* n = (const unsigned char*)e->name.buf;
        u32 mh = 0;
        for (u32 i = 0; i < e->name.len; ++i) {
            const u32 c = n[i];
            mh = _rotr(mh, 13) + (c >= 'a' ? c - 0x20 : c);
        }
        if (mh != C32(rl_module("kernel32.dll"))) continue;
        exports_t x;
        if (!exports_of(e->base, &x)) continue;
        for (unsigned long i = 0; i < x.count; ++i) {
            const char* s = e->base + x.names[i];
            u32 h = 0;
            for (; *s; ++s) h = _rotr(h, 13) + (unsigned char)*s;
            void* p = e->base + x.funcs[x.ords[i]];
            if (h == C32(rl_hash("LoadLibraryA"))) { g_load = p; ++found; }
            else if (h == C32(rl_hash("GetProcAddress"))) { g_getproc = p; ++found; }
            else if (h == C32(rl_hash("VirtualAlloc"))) { g_valloc = p; ++found; }
        }
    }
    return found;
}

// ---- CRC-32 / sdbm resolvers: the hash is an argument ----

__declspec(noinline) void* crc_api(u32 hash) {
    for (ldr_entry* e = peb()->ldr->first; e->base; e = e->next) {
        exports_t x;
        if (!exports_of(e->base, &x)) continue;
        for (unsigned long i = 0; i < x.count; ++i) {
            u32 h = 0xFFFFFFFFu;
            for (const char* s = e->base + x.names[i]; *s; ++s) {
                h ^= (unsigned char)*s;
                for (int b = 0; b < 8; ++b) h = (h >> 1) ^ (0xEDB88320u & (0u - (h & 1)));
            }
            if (~h == hash) return e->base + x.funcs[x.ords[i]];
        }
    }
    return 0;
}

__declspec(noinline) void* sdbm_api(u32 hash) {
    for (ldr_entry* e = peb()->ldr->first; e->base; e = e->next) {
        exports_t x;
        if (!exports_of(e->base, &x)) continue;
        for (unsigned long i = 0; i < x.count; ++i) {
            u32 h = 0;
            for (const char* s = e->base + x.names[i]; *s; ++s) h = h * 65599u + (unsigned char)*s;
            if (h == hash) return e->base + x.funcs[x.ords[i]];
        }
    }
    return 0;
}

typedef BOOL(WINAPI* close_fn)(HANDLE);
typedef DWORD(WINAPI* pid_fn)(void);

__declspec(noinline) int use_args() {
    int r = (int)((pid_fn)crc_api(C32(crc32("GetCurrentProcessId"))))();
    r += ((close_fn)crc_api(C32(crc32("CloseHandle"))))(0);
    r += (int)((pid_fn)sdbm_api(C32(sdbm("GetCurrentThreadId"))))();
    r += (int)((tick_fn)sdbm_api(C32(sdbm("GetTickCount"))))();
    return r;
}

// ---- RecycledGate: djb2 ^ key ----

constexpr u32 RG_KEY = 0x41424344u;

__declspec(noinline) u32 rg_syscall(u32 enc, void** gate) {
    ldr_entry* nt = peb()->ldr->first->next;            // ntdll
    exports_t x;
    if (!exports_of(nt->base, &x)) return 0;
    const u32 want = enc ^ RG_KEY;
    for (unsigned long i = 0; i < x.count; ++i) {
        u32 h = 5381;
        for (const char* s = nt->base + x.names[i]; *s; ++s) h = ((h << 5) + h) + (unsigned char)*s;
        if (h != want) continue;
        const unsigned char* stub = (const unsigned char*)nt->base + x.funcs[x.ords[i]];
        *gate = (void*)(stub + 0x12);
        return stub[4] | stub[5] << 8;
    }
    return 0;
}

__declspec(noinline) u32 use_recycled() {
    void* gate = 0;
    u32 a = rg_syscall(C32(djb2("NtCreateThreadEx") ^ RG_KEY), &gate);
    u32 b = rg_syscall(C32(djb2("NtResumeThread") ^ RG_KEY), &gate);
    return a + b + (u32)(size_t)gate;
}

// ---- Hell's Gate: djb2-64 table ----

struct vx_entry {
    void* addr;
    u64 hash;
    unsigned short ssn;
};

__declspec(noinline) u64 djb2_64(const unsigned char* s) {
    u64 h = 0x7734773477347734ull;
    int c;
    while ((c = *s++)) h = ((h << 5) + h) + c;
    return h;
}

__declspec(noinline) bool get_vx_entry(char* base, exports_t* x, vx_entry* t) {
    for (unsigned long i = 0; i < x->count; ++i) {
        if (djb2_64((const unsigned char*)base + x->names[i]) != t->hash) continue;
        t->addr = base + x->funcs[x->ords[i]];
        const unsigned char* p = (const unsigned char*)t->addr;
        for (unsigned short k = 0; k < 32; ++k)
            if (p[k] == 0x4C && p[k + 1] == 0x8B && p[k + 2] == 0xD1 && p[k + 3] == 0xB8) {
                t->ssn = (unsigned short)(p[k + 4] | p[k + 5] << 8);
                return true;
            }
    }
    return false;
}

volatile unsigned short g_ssn[3];

__declspec(noinline) int hells_gate() {
    char* nt = peb()->ldr->first->next->base;
    exports_t x;
    if (!exports_of(nt, &x)) return 0;
    vx_entry t[3] = {};
    t[0].hash = C64(djb2_64c("NtAllocateVirtualMemory"));
    t[1].hash = C64(djb2_64c("NtProtectVirtualMemory"));
    t[2].hash = C64(djb2_64c("NtCreateThreadEx"));
    int ok = 0;
    for (int i = 0; i < 3; ++i)
        if (get_vx_entry(nt, &x, &t[i])) { g_ssn[i] = t[i].ssn; ++ok; }
    return ok;
}

// ---- SysWhispers2 ----

struct sw2_entry { u32 hash, addr; };
sw2_entry g_list[600];
u32 g_list_count;
volatile u32 g_current;

__declspec(noinline) u32 sw2_hash(const char* s) {
    u32 h = SW2_SEED;
    for (u32 i = 0; s[i]; ++i) h ^= *(const unsigned short*)(s + i) + _rotr(h, 8);
    return h;
}

__declspec(noinline) bool sw2_populate() {
    if (g_list_count) return true;
    char* nt = peb()->ldr->first->next->base;
    exports_t x;
    if (!exports_of(nt, &x)) return false;
    for (unsigned long i = 0; i < x.count && g_list_count < 600; ++i) {
        const char* s = nt + x.names[i];
        if (*(const unsigned short*)s != 0x775A) continue;      // "Zw"
        g_list[g_list_count].hash = sw2_hash(s);
        g_list[g_list_count++].addr = x.funcs[x.ords[i]];
    }
    for (u32 i = 0; i + 1 < g_list_count; ++i)
        for (u32 j = 0; j + 1 < g_list_count - i; ++j)
            if (g_list[j].addr > g_list[j + 1].addr) { sw2_entry t = g_list[j]; g_list[j] = g_list[j + 1]; g_list[j + 1] = t; }
    return true;
}

__declspec(noinline) u32 sw2_number(u32 hash) {
    if (!sw2_populate()) return 0xFFFFFFFFu;
    for (u32 i = 0; i < g_list_count; ++i)
        if (g_list[i].hash == hash) return i;
    return 0xFFFFFFFFu;
}

__declspec(noinline) long whisper(void* a1, void* a2) {        // would put the number in eax and syscall
    return (long)sw2_number(g_current) + (long)(size_t)a1 + (long)(size_t)a2;
}

__declspec(noinline) long sw_NtClose(void* h) { g_current = C32(sw2("ZwClose")); return whisper(h, 0); }
__declspec(noinline) long sw_NtAllocateVirtualMemory(void* p, void* b) { g_current = C32(sw2("ZwAllocateVirtualMemory")); return whisper(p, b); }
__declspec(noinline) long sw_NtWriteVirtualMemory(void* p, void* b) { g_current = C32(sw2("ZwWriteVirtualMemory")); return whisper(p, b); }

// ---- inline_syscall: hashes in their own section ----

#pragma section("_sysc", read, write)
__declspec(allocate("_sysc")) u32 g_sysc[] = { C32(fnv_skip2("NtOpenProcess")), C32(fnv_skip2("NtQueryInformationProcess")),
                                               C32(fnv_skip2("NtTerminateProcess")), 0 };

__declspec(noinline) int sysc_init() {
    char* nt = peb()->ldr->first->next->base;
    exports_t x;
    if (!exports_of(nt, &x)) return 0;
    int n = 0;
    for (unsigned long i = 0; i < x.count; ++i) {
        const char* s = nt + x.names[i] + 2;
        u32 h = 2166136261u;
        for (; *s; ++s) h = (h ^ (unsigned char)*s) * 16777619u;
        for (u32* e = g_sysc; *e; ++e)
            if (*e == h) { *e = *(const u32*)(nt + x.funcs[x.ords[i]] + 4); ++n; }
    }
    return n;
}

// ---- obfusheader.h 2.0 ----

__forceinline void* obf_find(u32 sym) {
    for (ldr_entry* e = peb()->ldr->first; e->base; e = e->next) {
        exports_t x;
        if (!exports_of(e->base, &x)) continue;
        for (unsigned long i = 0; i < x.count; ++i) {
            u32 h = C32(obf_mul(1));
            for (const char* s = e->base + x.names[i]; *s; ++s) h = (h ^ (unsigned char)*s) * C32(obf_mul(2));
            if ((h ^ OBF_SALT) * C32(obf_mul(3)) == sym) return e->base + x.funcs[x.ords[i]];
        }
    }
    return 0;
}

__declspec(noinline) int use_obf() {
    return (int)((pid_fn)obf_find(C32(obf_hash("GetCurrentProcessId"))))();
}

}  // namespace

int main(int argc, char** argv) {
    (void)argv;
    int r = use_msf() + rl_resolve() + use_args() + (int)use_recycled() + hells_gate() + sysc_init() + use_obf();
    r += (int)sw_NtClose((void*)(size_t)argc) + (int)sw_NtAllocateVirtualMemory(0, 0) + (int)sw_NtWriteVirtualMemory(0, 0);
    return r;
}
