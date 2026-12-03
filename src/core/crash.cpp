// Debug crash reporter (DESIGN.md §6.21).
// Writes a self-contained text crash report (.txt + latest.txt) and optional minidump (.dmp) on unhandled SEH
// exceptions, CRT aborts, assertions, invalid-parameter and purecall errors. All report formatting runs on a
// pre-created writer thread with a clean stack and static buffers (no heap allocations for the text report),
// with SEH guards around DbgHelp / memory reads so even heap corruption or stack overflow produces a report.
#include "core/crash.h"
#include "core/file.h"
#include "core/ram_budget.h"
#include "core/timer.h"
#include <Zydis.h>
#include <windows.h>
#include <dbghelp.h>
#include <psapi.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <atomic>
#ifdef _DEBUG
#include <crtdbg.h>
#endif

namespace {

constexpr u32 CRASH_MAX_MODULES = 256;
constexpr u32 CRASH_MAX_FRAMES = 64;
constexpr u32 CRASH_THREAD_FRAMES = 32;
constexpr u32 CRASH_MAX_CRUMBS = 64;
constexpr u32 CRASH_MAX_CTX = 16;
constexpr u32 CRASH_STACK_GUARANTEE = 32 * 1024;
constexpr u32 CRASH_WRITER_STACK = 256 * 1024;

typedef LONG(NTAPI* CrashNtGetNextThreadFn)(HANDLE, HANDLE, ACCESS_MASK, ULONG, ULONG, HANDLE*);
typedef HRESULT(WINAPI* CrashSetThreadDescFn)(HANDLE, PCWSTR);
typedef HRESULT(WINAPI* CrashGetThreadDescFn)(HANDLE, PWSTR*);
typedef int(WINAPI* CrashMessageBoxWFn)(HWND, LPCWSTR, LPCWSTR, UINT);

struct CrashDbgHelp {
    HMODULE dll;
    decltype(&SymInitializeW) init;
    decltype(&SymCleanup) cleanup;
    decltype(&SymSetOptions) set_options;
    decltype(&SymFromAddr) from_addr;
    decltype(&SymGetLineFromAddr64) line_from_addr;
    decltype(&SymAddrIncludeInlineTrace) inline_count;
    decltype(&SymQueryInlineTrace) inline_query;
    decltype(&SymFromInlineContext) from_inline;
    decltype(&SymGetLineFromInlineContext) line_from_inline;
    decltype(&MiniDumpWriteDump) minidump;
};

struct CrashModule {
    u64 base, end;
    const RUNTIME_FUNCTION* funcs;
    u32 func_count;
    char name[128];
    char path[MAX_PATH];
};

struct CrashCrumb {
    std::atomic<u64> seq;
    u64 ms;
    u32 tid;
    char tag[24];
    char msg[160];
};

struct CrashCtxSlot {
    char key[32];
    char val[256];
};

struct CrashWriter {
    HANDLE h;
    char buf[16384];
    u32 pos;
};

struct CrashRequest {
    const char* kind;
    const char* detail;
    DWORD tid;
    EXCEPTION_POINTERS* ep;
    u32 skip_frames;
};

struct CrashState {
    bool initialized;
    bool show_dialog;
    bool write_minidump;
    char app_name[64];
    wchar_t dir[1024];
    wchar_t exe_dir[1024];
    wchar_t exe_path[1024];
    wchar_t last_txt[1200];
    wchar_t last_dmp[1200];
    char summary_loc[256];
    u64 start_ms;
    DWORD main_tid;
    DWORD writer_tid;
    HANDLE writer_thread;
    HANDLE ev_crash;
    HANDLE ev_done;
    HANDLE ev_stop;
    LPTOP_LEVEL_EXCEPTION_FILTER prev_filter;
    _invalid_parameter_handler prev_invalid_param;
    _purecall_handler prev_purecall;
    void (*prev_sigabrt)(int);
    CrashDbgHelp sym;
    CrashNtGetNextThreadFn next_thread;
    CrashSetThreadDescFn set_thread_desc;
    CrashGetThreadDescFn get_thread_desc;
    CrashRequest req;
    CrashModule modules[CRASH_MAX_MODULES];
    u32 module_count;
    CrashWriter writer;
    char last_crt_msg[512];
};

}  // namespace

static CrashState s_crash;
static std::atomic<LONG> s_in_crash{0};
static CrashCrumb s_crumbs[CRASH_MAX_CRUMBS];
static std::atomic<u64> s_crumb_next{0};
static CrashCtxSlot s_ctx_slots[CRASH_MAX_CTX];
static std::atomic<LONG> s_ctx_lock{0};

// ---- buffered file writer (no heap allocations) ----

static void cw_init(CrashWriter* w, HANDLE h) {
    w->h = h;
    w->pos = 0;
}

static void cw_flush(CrashWriter* w) {
    if (!w->pos || w->h == INVALID_HANDLE_VALUE) return;
    DWORD written = 0;
    WriteFile(w->h, w->buf, w->pos, &written, nullptr);
    w->pos = 0;
}

static void cw_write(CrashWriter* w, const char* data, u32 len) {
    if (!len || w->h == INVALID_HANDLE_VALUE) return;
    while (len) {
        const u32 room = (u32)sizeof(w->buf) - w->pos;
        const u32 take = len < room ? len : room;
        memcpy(w->buf + w->pos, data, take);
        w->pos += take;
        data += take;
        len -= take;
        if (w->pos == sizeof(w->buf)) cw_flush(w);
    }
}

static void cw_str(CrashWriter* w, const char* s) {
    if (s) cw_write(w, s, (u32)strlen(s));
}

static void cw_printf(CrashWriter* w, const char* fmt, ...) {
    char tmp[2048];
    va_list ap;
    va_start(ap, fmt);
    const int n = _vsnprintf_s(tmp, sizeof(tmp), _TRUNCATE, fmt, ap);
    va_end(ap);
    if (n > 0) cw_write(w, tmp, (u32)n);
    else if (n < 0) cw_write(w, tmp, (u32)strlen(tmp));
}

static void write_stderr_raw(const char* s) {
    if (!s || !*s) return;
    OutputDebugStringA(s);
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        WriteFile(h, s, (DWORD)strlen(s), &written, nullptr);
    }
}

// ---- safe memory reads & annotations ----

static bool safe_read_bytes(u64 addr, void* out, u32 len) {
    if (!addr || !len) return false;
    __try {
        memcpy(out, (const void*)addr, len);
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static bool safe_read_u64(u64 addr, u64* out) {
    return safe_read_bytes(addr, out, sizeof(u64));
}

static const char* exception_name(DWORD code) {
    switch (code) {
        case EXCEPTION_ACCESS_VIOLATION:         return "EXCEPTION_ACCESS_VIOLATION";
        case EXCEPTION_DATATYPE_MISALIGNMENT:    return "EXCEPTION_DATATYPE_MISALIGNMENT";
        case EXCEPTION_BREAKPOINT:               return "EXCEPTION_BREAKPOINT";
        case EXCEPTION_SINGLE_STEP:              return "EXCEPTION_SINGLE_STEP";
        case EXCEPTION_ARRAY_BOUNDS_EXCEEDED:    return "EXCEPTION_ARRAY_BOUNDS_EXCEEDED";
        case EXCEPTION_FLT_DENORMAL_OPERAND:     return "EXCEPTION_FLT_DENORMAL_OPERAND";
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:       return "EXCEPTION_FLT_DIVIDE_BY_ZERO";
        case EXCEPTION_FLT_INEXACT_RESULT:       return "EXCEPTION_FLT_INEXACT_RESULT";
        case EXCEPTION_FLT_INVALID_OPERATION:    return "EXCEPTION_FLT_INVALID_OPERATION";
        case EXCEPTION_FLT_OVERFLOW:             return "EXCEPTION_FLT_OVERFLOW";
        case EXCEPTION_FLT_STACK_CHECK:          return "EXCEPTION_FLT_STACK_CHECK";
        case EXCEPTION_FLT_UNDERFLOW:            return "EXCEPTION_FLT_UNDERFLOW";
        case EXCEPTION_INT_DIVIDE_BY_ZERO:       return "EXCEPTION_INT_DIVIDE_BY_ZERO";
        case EXCEPTION_INT_OVERFLOW:             return "EXCEPTION_INT_OVERFLOW";
        case EXCEPTION_PRIV_INSTRUCTION:         return "EXCEPTION_PRIV_INSTRUCTION";
        case EXCEPTION_IN_PAGE_ERROR:            return "EXCEPTION_IN_PAGE_ERROR";
        case EXCEPTION_ILLEGAL_INSTRUCTION:      return "EXCEPTION_ILLEGAL_INSTRUCTION";
        case EXCEPTION_NONCONTINUABLE_EXCEPTION: return "EXCEPTION_NONCONTINUABLE_EXCEPTION";
        case EXCEPTION_STACK_OVERFLOW:           return "EXCEPTION_STACK_OVERFLOW";
        case EXCEPTION_INVALID_DISPOSITION:      return "EXCEPTION_INVALID_DISPOSITION";
        case EXCEPTION_GUARD_PAGE:               return "EXCEPTION_GUARD_PAGE";
        case EXCEPTION_INVALID_HANDLE:           return "EXCEPTION_INVALID_HANDLE";
        case 0xC0000420u:                        return "STATUS_ASSERTION_FAILURE";
        case 0xC000000Du:                        return "STATUS_INVALID_PARAMETER";
        case 0x40000015u:                        return "STATUS_FATAL_APP_EXIT";
        case 0xC0000374u:                        return "STATUS_HEAP_CORRUPTION";
        default:                                 return "UNKNOWN_EXCEPTION";
    }
}

static const char* sentinel_hint(u64 v) {
    const u32 lo = (u32)v;
    const u32 hi = (u32)(v >> 32);
    if (v == 0) return nullptr;
    if (lo == 0xCCCCCCCCu || hi == 0xCCCCCCCCu) return "MSVC debug uninitialized stack (0xCC)";
    if (lo == 0xCDCDCDCDu || hi == 0xCDCDCDCDu) return "MSVC debug uninitialized heap (0xCD)";
    if (lo == 0xDDDDDDDDu || hi == 0xDDDDDDDDu) return "MSVC debug freed heap / use-after-free (0xDD)";
    if (lo == 0xFDFDFDFDu || hi == 0xFDFDFDFDu) return "MSVC debug heap guard / buffer overflow (0xFD)";
    if (lo == 0xFEEEFEEEu || hi == 0xFEEEFEEEu) return "Win32 HeapFree memory / use-after-free (0xFEEE)";
    if (lo == 0xBAADF00Du || hi == 0xBAADF00Du) return "Win32 LocalAlloc uninitialized (0xBAADF00D)";
    if (lo == 0xABABABABu || hi == 0xABABABABu) return "Win32 HeapAlloc guard (0xAB)";
    return nullptr;
}

static const char* mem_state_name(DWORD s) {
    switch (s) {
        case MEM_COMMIT:  return "MEM_COMMIT";
        case MEM_RESERVE: return "MEM_RESERVE";
        case MEM_FREE:    return "MEM_FREE";
        default:          return "?";
    }
}

static const char* mem_type_name(DWORD t) {
    switch (t) {
        case MEM_IMAGE:   return "MEM_IMAGE";
        case MEM_MAPPED:  return "MEM_MAPPED";
        case MEM_PRIVATE: return "MEM_PRIVATE";
        default:          return "-";
    }
}

static const char* mem_protect_name(DWORD p) {
    switch (p & 0xFFu) {
        case PAGE_NOACCESS:          return "PAGE_NOACCESS";
        case PAGE_READONLY:          return "PAGE_READONLY";
        case PAGE_READWRITE:         return "PAGE_READWRITE";
        case PAGE_WRITECOPY:         return "PAGE_WRITECOPY";
        case PAGE_EXECUTE:           return "PAGE_EXECUTE";
        case PAGE_EXECUTE_READ:      return "PAGE_EXECUTE_READ";
        case PAGE_EXECUTE_READWRITE: return "PAGE_EXECUTE_READWRITE";
        case PAGE_EXECUTE_WRITECOPY: return "PAGE_EXECUTE_WRITECOPY";
        default:                     return "0";
    }
}

// ---- modules + lock-free .pdata unwinding ----

static void scan_modules() {
    HMODULE mods[CRASH_MAX_MODULES];
    DWORD need = 0;
    s_crash.module_count = 0;
    if (!K32EnumProcessModules(GetCurrentProcess(), mods, sizeof(mods), &need)) return;
    u32 n = need / (u32)sizeof(HMODULE);
    if (n > CRASH_MAX_MODULES) n = CRASH_MAX_MODULES;
    for (u32 i = 0; i < n; ++i) {
        const u8* base = (const u8*)mods[i];
        CrashModule m = {};
        __try {
            const IMAGE_DOS_HEADER* dos = (const IMAGE_DOS_HEADER*)base;
            if (dos->e_magic != IMAGE_DOS_SIGNATURE) continue;
            const IMAGE_NT_HEADERS64* nt = (const IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
            if (nt->Signature != IMAGE_NT_SIGNATURE) continue;
            const IMAGE_DATA_DIRECTORY& dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
            m.base = (u64)base;
            m.end = (u64)base + nt->OptionalHeader.SizeOfImage;
            if (dir.VirtualAddress && dir.Size) {
                m.funcs = (const RUNTIME_FUNCTION*)(base + dir.VirtualAddress);
                m.func_count = dir.Size / (u32)sizeof(RUNTIME_FUNCTION);
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            continue;
        }
        wchar_t wpath[MAX_PATH] = {};
        if (GetModuleFileNameW(mods[i], wpath, ARRAY_COUNT(wpath))) {
            utf8_from_wide(m.path, sizeof(m.path), wpath);
            const char* slash = strrchr(m.path, '\\');
            strncpy_s(m.name, slash ? slash + 1 : m.path, _TRUNCATE);
        } else {
            strcpy_s(m.name, "?");
        }
        s_crash.modules[s_crash.module_count++] = m;
    }
}

static const CrashModule* find_module(u64 pc) {
    for (u32 i = 0; i < s_crash.module_count; ++i)
        if (pc >= s_crash.modules[i].base && pc < s_crash.modules[i].end) return &s_crash.modules[i];
    return nullptr;
}

static const RUNTIME_FUNCTION* find_pdata_func(const CrashModule* m, u32 rva) {
    if (!m || !m->funcs || !m->func_count) return nullptr;
    u32 lo = 0, hi = m->func_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (m->funcs[mid].EndAddress <= rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < m->func_count && m->funcs[lo].BeginAddress <= rva ? &m->funcs[lo] : nullptr;
}

// Unwinds `ctx` into `out_pc`/`out_sp` (up to `cap`), also optionally capturing the bottom frames and total depth
// if the stack exceeds `cap` (useful for stack-overflow recursion). Lock-free and zero-allocation.
static u32 unwind_stack(const CONTEXT* in_ctx, u64* out_pc, u64* out_sp, u32 cap, u32* total_depth, u64* tail_pc, u32 tail_cap,
                        u32* tail_count) {
    CONTEXT c = *in_ctx;
    u32 n = 0;
    u32 depth = 0;
    u32 tail_ring_pos = 0;
    u64 tail_ring[16] = {};
    if (tail_cap > ARRAY_COUNT(tail_ring)) tail_cap = ARRAY_COUNT(tail_ring);
    __try {
        while (depth < 4096) {
            if (depth > 0 && !c.Rip) break;
            if (n < cap) {
                out_pc[n] = c.Rip;
                if (out_sp) out_sp[n] = c.Rsp;
                ++n;
            } else if (tail_cap) {
                tail_ring[tail_ring_pos % tail_cap] = c.Rip;
                ++tail_ring_pos;
            }
            ++depth;

            const u64 prev_sp = c.Rsp;
            const u64 prev_ip = c.Rip;
            const u64 lookup_ip = depth > 1 ? c.Rip - 1 : c.Rip;
            const CrashModule* m = find_module(lookup_ip);
            const RUNTIME_FUNCTION* rf = m ? find_pdata_func(m, (u32)(lookup_ip - m->base)) : nullptr;
            if (rf) {
                void* handler_data = nullptr;
                u64 establisher = 0;
                RtlVirtualUnwind(UNW_FLAG_NHANDLER, m->base, c.Rip, (RUNTIME_FUNCTION*)rf, &c, &handler_data, &establisher,
                                 nullptr);
            } else {
                // Leaf function, JIT frame, or invalid/NULL call target at frame 0: pop return address from RSP.
                u64 ret = 0;
                if (!safe_read_u64(c.Rsp, &ret)) break;
                c.Rip = ret;
                c.Rsp += 8;
            }
            if (c.Rsp < prev_sp || (c.Rsp == prev_sp && c.Rip == prev_ip)) break;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
    if (total_depth) *total_depth = depth;
    if (tail_pc && tail_count && tail_cap && tail_ring_pos) {
        const u32 have = tail_ring_pos < tail_cap ? tail_ring_pos : tail_cap;
        const u32 start = tail_ring_pos > tail_cap ? tail_ring_pos - tail_cap : 0;
        for (u32 i = 0; i < have; ++i) tail_pc[i] = tail_ring[(start + i) % tail_cap];
        *tail_count = have;
    } else if (tail_count) {
        *tail_count = 0;
    }
    return n;
}

// ---- DbgHelp symbolization ----

static void load_dbghelp_dll() {
    CrashDbgHelp& s = s_crash.sym;
    if (s.dll) return;
    s.dll = LoadLibraryExW(L"dbghelp.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!s.dll) return;
#define PG_CSYM(field, name) s.field = (decltype(s.field))(void*)GetProcAddress(s.dll, name)
    PG_CSYM(init, "SymInitializeW");
    PG_CSYM(cleanup, "SymCleanup");
    PG_CSYM(set_options, "SymSetOptions");
    PG_CSYM(from_addr, "SymFromAddr");
    PG_CSYM(line_from_addr, "SymGetLineFromAddr64");
    PG_CSYM(inline_count, "SymAddrIncludeInlineTrace");
    PG_CSYM(inline_query, "SymQueryInlineTrace");
    PG_CSYM(from_inline, "SymFromInlineContext");
    PG_CSYM(line_from_inline, "SymGetLineFromInlineContext");
    PG_CSYM(minidump, "MiniDumpWriteDump");
#undef PG_CSYM
}

static bool init_dbghelp_syms(bool* need_cleanup) {
    *need_cleanup = false;
    CrashDbgHelp& s = s_crash.sym;
    if (!s.dll || !s.init || !s.set_options || !s.from_addr) return false;
    __try {
        s.set_options(SYMOPT_UNDNAME | SYMOPT_LOAD_LINES | SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS);
        if (s.init(GetCurrentProcess(), s_crash.exe_dir[0] ? s_crash.exe_dir : nullptr, TRUE)) {
            *need_cleanup = true;
            return true;
        }
        // SymInitializeW fails if already initialized (e.g. profiler); symbols may still resolve.
        return true;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

static const char* shorten_source_path(const char* file) {
    if (!file) return "?";
    if (const char* p = strstr(file, "\\src\\")) return p + 1;
    if (const char* p = strstr(file, "\\tests\\")) return p + 1;
    if (const char* p = strstr(file, "\\third_party\\")) return p + 1;
    return file;
}

static void format_short_path(const char* file, char* out, u32 cap) {
    strncpy_s(out, cap, shorten_source_path(file), _TRUNCATE);
    for (char* p = out; *p; ++p)
        if (*p == '\\') *p = '/';
}

// Formats one address as "mod!Func+0x12 (src/foo.cpp:42)" or "mod+0x1234" or "0x0".
static bool format_addr_sym(u64 pc, bool adjust_callsite, bool syms_ok, char* out, u32 cap) {
    const u64 query_pc = adjust_callsite && pc ? pc - 1 : pc;
    const CrashModule* m = find_module(query_pc);
    const char* mod = m ? m->name : nullptr;
    if (syms_ok && s_crash.sym.from_addr && query_pc) {
        __try {
            alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + 512];
            SYMBOL_INFO* si = (SYMBOL_INFO*)buf;
            memset(si, 0, sizeof(SYMBOL_INFO));
            si->SizeOfStruct = sizeof(SYMBOL_INFO);
            si->MaxNameLen = 512;
            u64 disp = 0;
            if (s_crash.sym.from_addr(GetCurrentProcess(), query_pc, &disp, si) && si->Address <= query_pc && disp < 0x1000000ull) {
                IMAGEHLP_LINE64 line = { sizeof(line) };
                DWORD ldisp = 0;
                if (s_crash.sym.line_from_addr && s_crash.sym.line_from_addr(GetCurrentProcess(), query_pc, &ldisp, &line)) {
                    char fpath[256];
                    format_short_path(line.FileName, fpath, sizeof(fpath));
                    snprintf(out, cap, "%s!%s+0x%llX (%s:%lu)", mod ? mod : "?", si->Name, (unsigned long long)disp, fpath,
                             (unsigned long)line.LineNumber);
                } else {
                    snprintf(out, cap, "%s!%s+0x%llX", mod ? mod : "?", si->Name, (unsigned long long)disp);
                }
                return true;
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    if (m) {
        snprintf(out, cap, "%s+0x%llX", m->name, (unsigned long long)(pc - m->base));
        return true;
    }
    snprintf(out, cap, "0x%016llX", (unsigned long long)pc);
    return false;
}

static void write_frame(CrashWriter* w, u32 idx, u64 pc, u64 sp, bool adjust_callsite, bool syms_ok) {
    const u64 query_pc = adjust_callsite && pc ? pc - 1 : pc;
    const CrashModule* m = find_module(query_pc);
    const char* mod = m ? m->name : "?";
    // Inline frames innermost-first when PDB has inline info.
    if (syms_ok && s_crash.sym.inline_count && s_crash.sym.inline_query && s_crash.sym.from_inline && query_pc) {
        __try {
            const HANDLE proc = GetCurrentProcess();
            const DWORD inlined = s_crash.sym.inline_count(proc, query_pc);
            DWORD ictx = 0, base_idx = 0;
            if (inlined && s_crash.sym.inline_query(proc, query_pc, 0, query_pc, query_pc, &ictx, &base_idx)) {
                alignas(SYMBOL_INFO) char buf[sizeof(SYMBOL_INFO) + 512];
                SYMBOL_INFO* si = (SYMBOL_INFO*)buf;
                for (DWORD i = 0; i < inlined && i < 16; ++i) {
                    memset(si, 0, sizeof(SYMBOL_INFO));
                    si->SizeOfStruct = sizeof(SYMBOL_INFO);
                    si->MaxNameLen = 512;
                    u64 disp = 0;
                    if (!s_crash.sym.from_inline(proc, query_pc, ictx + i, &disp, si)) continue;
                    IMAGEHLP_LINE64 line = { sizeof(line) };
                    DWORD ldisp = 0;
                    if (s_crash.sym.line_from_inline &&
                        s_crash.sym.line_from_inline(proc, query_pc, ictx + i, 0, &ldisp, &line)) {
                        char fpath[256];
                        format_short_path(line.FileName, fpath, sizeof(fpath));
                        cw_printf(w, "  #%02u [inline]           %s!%s (%s:%lu)\n", idx, mod, si->Name, fpath,
                                  (unsigned long)line.LineNumber);
                    } else {
                        cw_printf(w, "  #%02u [inline]           %s!%s\n", idx, mod, si->Name);
                    }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }
    char desc[512];
    format_addr_sym(pc, adjust_callsite, syms_ok, desc, sizeof(desc));
    if (sp) cw_printf(w, "  #%02u 0x%016llX (rsp=0x%016llX) %s\n", idx, (unsigned long long)pc, (unsigned long long)sp, desc);
    else cw_printf(w, "  #%02u 0x%016llX %s\n", idx, (unsigned long long)pc, desc);
}

// ---- faulting instruction disassembly (Zydis) ----

static void write_disasm_at_rip(CrashWriter* w, u64 rip) {
    if (!rip) return;
    MEMORY_BASIC_INFORMATION mbi = {};
    if (!VirtualQuery((LPCVOID)rip, &mbi, sizeof(mbi)) || mbi.State != MEM_COMMIT ||
        (mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD))) {
        cw_printf(w, "  (RIP 0x%016llX is not readable memory: state=%s protect=%s)\n", (unsigned long long)rip,
                  mem_state_name(mbi.State), mem_protect_name(mbi.Protect));
        return;
    }
    u8 bytes[64] = {};
    u32 avail = sizeof(bytes);
    const u64 region_end = (u64)mbi.BaseAddress + mbi.RegionSize;
    if (region_end > rip && region_end - rip < avail) avail = (u32)(region_end - rip);
    if (!safe_read_bytes(rip, bytes, avail)) {
        cw_str(w, "  (failed to read instruction bytes at RIP)\n");
        return;
    }
    ZydisDecoder dec;
    ZydisFormatter fmt;
    ZydisDecoderInit(&dec, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    u32 off = 0;
    for (u32 k = 0; k < 6 && off < avail; ++k) {
        ZydisDecodedInstruction insn;
        ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT_VISIBLE];
        ZydisDecoderContext dctx;
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&dec, &dctx, bytes + off, avail - off, &insn))) break;
        if (insn.operand_count_visible &&
            !ZYAN_SUCCESS(ZydisDecoderDecodeOperands(&dec, &dctx, &insn, ops, insn.operand_count_visible)))
            break;
        char text[128] = {};
        if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&fmt, &insn, ops, insn.operand_count_visible, text, sizeof(text),
                                                          rip + off, nullptr)))
            strcpy_s(text, "?");
        char hex[48] = {};
        u32 hp = 0;
        for (u8 b = 0; b < insn.length && hp + 3 < sizeof(hex); ++b)
            hp += (u32)snprintf(hex + hp, sizeof(hex) - hp, "%02X ", bytes[off + b]);
        cw_printf(w, "  %s 0x%016llX  %-28s  %s\n", k == 0 ? "=>" : "  ", (unsigned long long)(rip + off), hex, text);
        off += insn.length;
    }
}

// ---- thread helpers ----

static void get_thread_name_utf8(HANDLE h, char* out, u32 cap) {
    out[0] = 0;
    if (!s_crash.get_thread_desc || !h) return;
    __try {
        PWSTR desc = nullptr;
        if (SUCCEEDED(s_crash.get_thread_desc(h, &desc)) && desc) {
            if (desc[0]) utf8_from_wide(out, cap, desc);
            LocalFree(desc);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
    }
}

static void write_other_threads(CrashWriter* w, DWORD crash_tid, bool syms_ok) {
    if (!s_crash.next_thread) {
        cw_str(w, "  (NtGetNextThread unavailable)\n");
        return;
    }
    const ACCESS_MASK access = THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_QUERY_LIMITED_INFORMATION;
    HANDLE prev = nullptr, h = nullptr;
    u32 count = 0;
    while (s_crash.next_thread(GetCurrentProcess(), prev, access, 0, 0, &h) >= 0) {
        if (prev) CloseHandle(prev);
        prev = h;
        const DWORD tid = GetThreadId(h);
        if (!tid || tid == crash_tid || tid == s_crash.writer_tid) continue;
        ++count;

        // Suspend -> capture context + lock-free unwind -> Resume immediately before any heap/DbgHelp calls!
        u64 frames[CRASH_THREAD_FRAMES] = {};
        u32 nframes = 0;
        bool got_ctx = false;
        if (SuspendThread(h) != (DWORD)-1) {
            CONTEXT tctx = {};
            tctx.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
            if (GetThreadContext(h, &tctx)) {
                got_ctx = true;
                nframes = unwind_stack(&tctx, frames, nullptr, ARRAY_COUNT(frames), nullptr, nullptr, 0, nullptr);
            }
            ResumeThread(h);
        }

        char tname[128] = {};
        get_thread_name_utf8(h, tname, sizeof(tname));
        const char* role = tid == s_crash.main_tid ? " [main]" : "";
        if (tname[0]) cw_printf(w, "\nThread %lu (%s)%s:\n", (unsigned long)tid, tname, role);
        else cw_printf(w, "\nThread %lu%s:\n", (unsigned long)tid, role);
        if (!got_ctx) {
            cw_str(w, "  (failed to suspend or read thread context)\n");
        } else if (!nframes) {
            cw_str(w, "  (empty stack)\n");
        } else {
            for (u32 i = 0; i < nframes; ++i) write_frame(w, i, frames[i], 0, i > 0, syms_ok);
        }
        cw_flush(w);
    }
    if (prev) CloseHandle(prev);
    if (!count) cw_str(w, "  (no other threads)\n");
}

// ---- register & stack dump ----

static void write_reg_line(CrashWriter* w, const char* name, u64 val, bool syms_ok) {
    const char* hint = sentinel_hint(val);
    const CrashModule* m = !hint ? find_module(val) : nullptr;
    if (hint) {
        cw_printf(w, "  %-4s = 0x%016llX  [%s]\n", name, (unsigned long long)val, hint);
    } else if (m) {
        char sym[256];
        format_addr_sym(val, false, syms_ok, sym, sizeof(sym));
        cw_printf(w, "  %-4s = 0x%016llX  [%s]\n", name, (unsigned long long)val, sym);
    } else {
        cw_printf(w, "  %-4s = 0x%016llX\n", name, (unsigned long long)val);
    }
}

static void write_registers(CrashWriter* w, const CONTEXT* c, bool syms_ok) {
    write_reg_line(w, "RIP", c->Rip, syms_ok);
    write_reg_line(w, "RSP", c->Rsp, syms_ok);
    write_reg_line(w, "RBP", c->Rbp, syms_ok);
    write_reg_line(w, "RAX", c->Rax, syms_ok);
    write_reg_line(w, "RBX", c->Rbx, syms_ok);
    write_reg_line(w, "RCX", c->Rcx, syms_ok);
    write_reg_line(w, "RDX", c->Rdx, syms_ok);
    write_reg_line(w, "RSI", c->Rsi, syms_ok);
    write_reg_line(w, "RDI", c->Rdi, syms_ok);
    write_reg_line(w, "R8",  c->R8,  syms_ok);
    write_reg_line(w, "R9",  c->R9,  syms_ok);
    write_reg_line(w, "R10", c->R10, syms_ok);
    write_reg_line(w, "R11", c->R11, syms_ok);
    write_reg_line(w, "R12", c->R12, syms_ok);
    write_reg_line(w, "R13", c->R13, syms_ok);
    write_reg_line(w, "R14", c->R14, syms_ok);
    write_reg_line(w, "R15", c->R15, syms_ok);
    cw_printf(w, "  EFL  = 0x%08lX\n", (unsigned long)c->EFlags);
}

static void write_stack_words(CrashWriter* w, u64 rsp, bool syms_ok) {
    if (!rsp) return;
    for (u32 i = 0; i < 16; ++i) {
        const u64 addr = rsp + (u64)i * 8;
        u64 val = 0;
        if (!safe_read_u64(addr, &val)) {
            cw_printf(w, "  [rsp+0x%02X] 0x%016llX = <unreadable>\n", i * 8, (unsigned long long)addr);
            break;
        }
        const char* hint = sentinel_hint(val);
        const CrashModule* m = !hint ? find_module(val) : nullptr;
        if (hint) {
            cw_printf(w, "  [rsp+0x%02X] 0x%016llX = 0x%016llX  [%s]\n", i * 8, (unsigned long long)addr,
                      (unsigned long long)val, hint);
        } else if (m) {
            char sym[256];
            format_addr_sym(val, false, syms_ok, sym, sizeof(sym));
            cw_printf(w, "  [rsp+0x%02X] 0x%016llX = 0x%016llX  [%s]\n", i * 8, (unsigned long long)addr,
                      (unsigned long long)val, sym);
        } else {
            cw_printf(w, "  [rsp+0x%02X] 0x%016llX = 0x%016llX\n", i * 8, (unsigned long long)addr,
                      (unsigned long long)val);
        }
    }
}

// ---- directory & filename creation ----

static void make_dir_tree(const wchar_t* dir) {
    wchar_t tmp[1024];
    wcsncpy_s(tmp, dir, _TRUNCATE);
    for (wchar_t* p = tmp; *p; ++p) {
        if (*p == L'/' || *p == L'\\') {
            if (p == tmp || (p == tmp + 2 && tmp[1] == L':')) continue;
            const wchar_t saved = *p;
            *p = 0;
            CreateDirectoryW(tmp, nullptr);
            *p = saved;
        }
    }
    CreateDirectoryW(tmp, nullptr);
}

static bool dir_is_writable(const wchar_t* dir) {
    make_dir_tree(dir);
    wchar_t probe[1100];
    if (_snwprintf_s(probe, ARRAY_COUNT(probe), _TRUNCATE, L"%s\\.pg_probe_%lu", dir, (unsigned long)GetCurrentProcessId()) < 0)
        return false;
    HANDLE h = CreateFileW(probe, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
                           nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    CloseHandle(h);
    return true;
}

static void resolve_crash_dir(const wchar_t* override_dir, wchar_t* out, u32 cap) {
    out[0] = 0;
    if (override_dir && override_dir[0]) {
        wcsncpy_s(out, cap, override_dir, _TRUNCATE);
        make_dir_tree(out);
        return;
    }
    wchar_t env[1024] = {};
    const DWORD en = GetEnvironmentVariableW(L"PEREGRINE_CRASH_DIR", env, ARRAY_COUNT(env));
    if (en && en < ARRAY_COUNT(env)) {
        wcsncpy_s(out, cap, env, _TRUNCATE);
        make_dir_tree(out);
        return;
    }
    if (s_crash.exe_dir[0]) {
        wchar_t cand[1024];
        if (_snwprintf_s(cand, ARRAY_COUNT(cand), _TRUNCATE, L"%s\\crashes", s_crash.exe_dir) > 0 && dir_is_writable(cand)) {
            wcsncpy_s(out, cap, cand, _TRUNCATE);
            return;
        }
    }
    wchar_t local[1024] = {};
    const DWORD ln = GetEnvironmentVariableW(L"LOCALAPPDATA", local, ARRAY_COUNT(local));
    if (ln && ln < ARRAY_COUNT(local)) {
        wchar_t cand[1024];
        if (_snwprintf_s(cand, ARRAY_COUNT(cand), _TRUNCATE, L"%s\\peregrine\\crashes", local) > 0 && dir_is_writable(cand)) {
            wcsncpy_s(out, cap, cand, _TRUNCATE);
            return;
        }
    }
    wchar_t tmp[MAX_PATH + 1] = {};
    const DWORD tn = GetTempPathW(ARRAY_COUNT(tmp), tmp);
    if (tn && tn < ARRAY_COUNT(tmp)) {
        _snwprintf_s(out, cap, _TRUNCATE, L"%speregrine-crashes", tmp);
        make_dir_tree(out);
    }
}

static HANDLE create_unique_report_files(wchar_t* txt_path, u32 txt_cap, wchar_t* dmp_path, u32 dmp_cap) {
    SYSTEMTIME st = {};
    GetLocalTime(&st);
    wchar_t appw[64] = {};
    wide_from_utf8(appw, ARRAY_COUNT(appw), s_crash.app_name[0] ? s_crash.app_name : "peregrine");
    const DWORD pid = GetCurrentProcessId();
    make_dir_tree(s_crash.dir);
    for (u32 seq = 0; seq < 64; ++seq) {
        if (seq == 0) {
            _snwprintf_s(txt_path, txt_cap, _TRUNCATE, L"%s\\crash-%04u%02u%02u-%02u%02u%02u-%s-pid%lu.txt", s_crash.dir,
                         st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, appw, (unsigned long)pid);
            _snwprintf_s(dmp_path, dmp_cap, _TRUNCATE, L"%s\\crash-%04u%02u%02u-%02u%02u%02u-%s-pid%lu.dmp", s_crash.dir,
                         st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, appw, (unsigned long)pid);
        } else {
            _snwprintf_s(txt_path, txt_cap, _TRUNCATE, L"%s\\crash-%04u%02u%02u-%02u%02u%02u-%s-pid%lu-%u.txt", s_crash.dir,
                         st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, appw, (unsigned long)pid, seq);
            _snwprintf_s(dmp_path, dmp_cap, _TRUNCATE, L"%s\\crash-%04u%02u%02u-%02u%02u%02u-%s-pid%lu-%u.dmp", s_crash.dir,
                         st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond, appw, (unsigned long)pid, seq);
        }
        HANDLE h = CreateFileW(txt_path, GENERIC_WRITE, FILE_SHARE_READ, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (h != INVALID_HANDLE_VALUE) return h;
    }
    return INVALID_HANDLE_VALUE;
}

// ---- main report generator (runs on clean writer thread stack) ----

static void write_crash_report() {
    const CrashRequest& r = s_crash.req;
    s_crash.last_txt[0] = 0;
    s_crash.last_dmp[0] = 0;
    s_crash.summary_loc[0] = 0;

    HANDLE h = create_unique_report_files(s_crash.last_txt, ARRAY_COUNT(s_crash.last_txt), s_crash.last_dmp,
                                          ARRAY_COUNT(s_crash.last_dmp));
    if (h == INVALID_HANDLE_VALUE) return;

    CrashWriter* w = &s_crash.writer;
    cw_init(w, h);

    // 1. Scan loaded modules (for .pdata unwinding + module+offset fallback).
    scan_modules();

    // 2. Initialize DbgHelp symbols (guarded by SEH inside init_dbghelp_syms).
    bool need_sym_cleanup = false;
    const bool syms_ok = init_dbghelp_syms(&need_sym_cleanup);

    // 3. Header & environment.
    SYSTEMTIME loc = {}, utc = {};
    GetLocalTime(&loc);
    GetSystemTime(&utc);
    const u64 uptime_ms = GetTickCount64() - s_crash.start_ms;
    char exe8[1024] = {};
    utf8_from_wide(exe8, sizeof(exe8), s_crash.exe_path);
    char cmd8[2048] = {};
    if (const wchar_t* cmdw = GetCommandLineW()) utf8_from_wide(cmd8, sizeof(cmd8), cmdw);

    cw_str(w, "========================================================================\n");
    cw_str(w, "PEREGRINE CRASH REPORT\n");
    cw_str(w, "========================================================================\n");
    cw_printf(w, "Time (local):   %04u-%02u-%02u %02u:%02u:%02u.%03u\n", loc.wYear, loc.wMonth, loc.wDay, loc.wHour, loc.wMinute,
              loc.wSecond, loc.wMilliseconds);
    cw_printf(w, "Time (UTC):     %04u-%02u-%02uT%02u:%02u:%02u.%03uZ\n", utc.wYear, utc.wMonth, utc.wDay, utc.wHour, utc.wMinute,
              utc.wSecond, utc.wMilliseconds);
    cw_printf(w, "App:            %s (PID %lu, uptime %.3f s)\n", s_crash.app_name[0] ? s_crash.app_name : "peregrine",
              (unsigned long)GetCurrentProcessId(), (f64)uptime_ms / 1000.0);
    cw_printf(w, "Build:          %s, x64, built %s %s\n",
#ifdef _DEBUG
              "Debug",
#else
              "Release",
#endif
              __DATE__, __TIME__);
    cw_printf(w, "Executable:     %s\n", exe8);
    cw_printf(w, "Command line:   %s\n", cmd8);
    cw_printf(w, "Debugger:       %s\n", IsDebuggerPresent() ? "attached" : "none");

    PROCESS_MEMORY_COUNTERS pmc = {};
    pmc.cb = sizeof(pmc);
    if (K32GetProcessMemoryInfo(GetCurrentProcess(), &pmc, sizeof(pmc))) {
        cw_printf(w, "Process memory: WS=%.1f MiB, PeakWS=%.1f MiB, Commit=%.1f MiB, PageFaults=%lu\n",
                  (f64)pmc.WorkingSetSize / (f64)MiB, (f64)pmc.PeakWorkingSetSize / (f64)MiB,
                  (f64)pmc.PagefileUsage / (f64)MiB, (unsigned long)pmc.PageFaultCount);
    }
    MEMORYSTATUSEX msx = {};
    msx.dwLength = sizeof(msx);
    if (GlobalMemoryStatusEx(&msx)) {
        cw_printf(w, "System memory:  %lu%% load, AvailPhys=%.1f / %.1f GiB\n", (unsigned long)msx.dwMemoryLoad,
                  (f64)msx.ullAvailPhys / (f64)GiB, (f64)msx.ullTotalPhys / (f64)GiB);
    }
    cw_printf(w, "RAM budget:     limit=%u GiB%s\n", ram_budget_get_gb(), ram_budget_sys_low_ram() ? " (low-RAM guard active)" : "");
    cw_flush(w);

    // 4. Exception / fault details.
    cw_str(w, "\n--- EXCEPTION ----------------------------------------------------------\n");
    const EXCEPTION_RECORD* er = r.ep ? r.ep->ExceptionRecord : nullptr;
    const CONTEXT* ctx = r.ep ? r.ep->ContextRecord : nullptr;
    const DWORD code = er ? er->ExceptionCode : 0;
    const u64 fault_pc = er ? (u64)er->ExceptionAddress : (ctx ? ctx->Rip : 0);

    char thread_name[128] = {};
    if (HANDLE th = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, r.tid)) {
        get_thread_name_utf8(th, thread_name, sizeof(thread_name));
        CloseHandle(th);
    }

    cw_printf(w, "Kind:           %s\n", r.kind ? r.kind : "SEH");
    cw_printf(w, "Code:           0x%08lX (%s)\n", (unsigned long)code, exception_name(code));
    if (r.detail && r.detail[0]) cw_printf(w, "Detail:         %s\n", r.detail);
    if (s_crash.last_crt_msg[0] && (!r.detail || strcmp(r.detail, s_crash.last_crt_msg) != 0))
        cw_printf(w, "Last CRT msg:   %s\n", s_crash.last_crt_msg);
    cw_printf(w, "Thread:         TID %lu%s%s%s\n", (unsigned long)r.tid, thread_name[0] ? " (" : "", thread_name,
              thread_name[0] ? (r.tid == s_crash.main_tid ? ") [main]" : ")") : (r.tid == s_crash.main_tid ? " [main]" : ""));

    format_addr_sym(fault_pc, false, syms_ok, s_crash.summary_loc, sizeof(s_crash.summary_loc));
    cw_printf(w, "Address:        0x%016llX  %s\n", (unsigned long long)fault_pc, s_crash.summary_loc);

    if (er && (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR) && er->NumberParameters >= 2) {
        const ULONG_PTR op = er->ExceptionInformation[0];
        const u64 target = (u64)er->ExceptionInformation[1];
        const char* op_name = op == 0 ? "READ" : op == 1 ? "WRITE" : op == 8 ? "EXECUTE (DEP)" : "ACCESS";
        cw_printf(w, "Fault access:   %s at 0x%016llX", op_name, (unsigned long long)target);
        if (target == 0) cw_str(w, "  [NULL pointer dereference]");
        else if (target < 0x10000ull) cw_printf(w, "  [near-NULL dereference: offset +0x%llX]", (unsigned long long)target);
        else if (target >= 0xFFFFFFFFFFFF0000ull)
            cw_printf(w, "  [near-NULL negative offset: -0x%llX]", (unsigned long long)(0ull - target));
        else if (const char* hint = sentinel_hint(target)) cw_printf(w, "  [%s]", hint);
        cw_str(w, "\n");
        if (code == EXCEPTION_IN_PAGE_ERROR && er->NumberParameters >= 3)
            cw_printf(w, "In-page status: 0x%08lX\n", (unsigned long)er->ExceptionInformation[2]);

        MEMORY_BASIC_INFORMATION mbi = {};
        if (VirtualQuery((LPCVOID)target, &mbi, sizeof(mbi))) {
            cw_printf(w, "Target page:    base=0x%016llX size=0x%llX state=%s protect=%s%s type=%s\n",
                      (unsigned long long)mbi.BaseAddress, (unsigned long long)mbi.RegionSize, mem_state_name(mbi.State),
                      mem_protect_name(mbi.Protect), (mbi.Protect & PAGE_GUARD) ? "|PAGE_GUARD" : "",
                      mem_type_name(mbi.Type));
        }
    }
    cw_flush(w);

    // 5. Runtime context & breadcrumbs (lock-free read of static memory).
    cw_str(w, "\n--- RUNTIME CONTEXT ----------------------------------------------------\n");
    bool any_ctx = false;
    for (u32 i = 0; i < CRASH_MAX_CTX; ++i) {
        const CrashCtxSlot& sl = s_ctx_slots[i];
        if (!sl.key[0]) continue;
        char k[32], v[256];
        memcpy(k, sl.key, sizeof(k));
        k[sizeof(k) - 1] = 0;
        memcpy(v, sl.val, sizeof(v));
        v[sizeof(v) - 1] = 0;
        cw_printf(w, "  %-18s %s\n", k, v);
        any_ctx = true;
    }
    if (!any_ctx) cw_str(w, "  (none)\n");

    cw_str(w, "\n--- RECENT BREADCRUMBS (oldest -> newest) ------------------------------\n");
    const u64 end_seq = s_crumb_next.load(std::memory_order_acquire);
    const u64 start_seq = end_seq > CRASH_MAX_CRUMBS ? end_seq - CRASH_MAX_CRUMBS : 0;
    bool any_crumb = false;
    for (u64 s = start_seq; s < end_seq; ++s) {
        const CrashCrumb& cb = s_crumbs[s & (CRASH_MAX_CRUMBS - 1)];
        if (cb.seq.load(std::memory_order_acquire) != s + 1) continue;
        char tag[24], msg[160];
        memcpy(tag, cb.tag, sizeof(tag));
        tag[sizeof(tag) - 1] = 0;
        memcpy(msg, cb.msg, sizeof(msg));
        msg[sizeof(msg) - 1] = 0;
        cw_printf(w, "  [%8.3fs tid=%-5lu %-12s] %s\n", (f64)cb.ms / 1000.0, (unsigned long)cb.tid, tag, msg);
        any_crumb = true;
    }
    if (!any_crumb) cw_str(w, "  (none)\n");
    cw_flush(w);

    // 6. Crashing thread stack trace.
    cw_str(w, "\n--- CRASHING THREAD STACK ----------------------------------------------\n");
    if (ctx) {
        u64 pcs[CRASH_MAX_FRAMES] = {};
        u64 sps[CRASH_MAX_FRAMES] = {};
        u64 tail_pcs[8] = {};
        u32 total_depth = 0, tail_count = 0;
        const u32 n = unwind_stack(ctx, pcs, sps, CRASH_MAX_FRAMES, &total_depth, tail_pcs, ARRAY_COUNT(tail_pcs), &tail_count);
        const u32 start_i = r.skip_frames < n ? r.skip_frames : 0;
        for (u32 i = start_i; i < n; ++i) write_frame(w, i - start_i, pcs[i], sps[i], i > 0, syms_ok);
        if (total_depth > n) {
            const u32 omitted = total_depth - n - tail_count;
            cw_printf(w, "  ... (%u frames omitted; total stack depth %u) ...\n", omitted, total_depth);
            for (u32 i = 0; i < tail_count; ++i)
                write_frame(w, total_depth - tail_count + i - start_i, tail_pcs[i], 0, true, syms_ok);
        }
        // Update summary location to the first real user frame if we skipped internal CRT/crash wrapper frames.
        if (start_i > 0 && start_i < n)
            format_addr_sym(pcs[start_i], true, syms_ok, s_crash.summary_loc, sizeof(s_crash.summary_loc));
    } else {
        cw_str(w, "  (no CPU context available)\n");
    }
    cw_flush(w);

    // 7. Faulting instruction disassembly + CPU registers + top of stack.
    if (ctx) {
        cw_str(w, "\n--- DISASSEMBLY AT RIP -------------------------------------------------\n");
        write_disasm_at_rip(w, ctx->Rip);
        cw_str(w, "\n--- REGISTERS ----------------------------------------------------------\n");
        write_registers(w, ctx, syms_ok);
        cw_str(w, "\n--- STACK MEMORY (top 16 qwords at RSP) --------------------------------\n");
        write_stack_words(w, ctx->Rsp, syms_ok);
        cw_flush(w);
    }

    // 8. All other threads' stacks (vital for diagnosing data races / use-after-free).
    cw_str(w, "\n--- ALL OTHER THREADS --------------------------------------------------\n");
    write_other_threads(w, r.tid, syms_ok);
    cw_flush(w);

    // 9. Loaded modules.
    cw_str(w, "\n--- LOADED MODULES -----------------------------------------------------\n");
    for (u32 i = 0; i < s_crash.module_count; ++i) {
        const CrashModule& m = s_crash.modules[i];
        cw_printf(w, "  0x%016llX - 0x%016llX  %-28s  %s\n", (unsigned long long)m.base, (unsigned long long)m.end, m.name,
                  m.path);
    }
    cw_flush(w);

    if (need_sym_cleanup && s_crash.sym.cleanup) {
        __try {
            s_crash.sym.cleanup(GetCurrentProcess());
        } __except (EXCEPTION_EXECUTE_HANDLER) {
        }
    }

    // 10. Optional minidump (.dmp) alongside the text log.
    bool dmp_ok = false;
    if (s_crash.write_minidump && s_crash.sym.minidump && r.ep) {
        HANDLE dh = CreateFileW(s_crash.last_dmp, GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (dh != INVALID_HANDLE_VALUE) {
            MINIDUMP_EXCEPTION_INFORMATION mei = {};
            mei.ThreadId = r.tid;
            mei.ExceptionPointers = r.ep;
            mei.ClientPointers = FALSE;
            const MINIDUMP_TYPE dtype = (MINIDUMP_TYPE)(MiniDumpNormal | MiniDumpWithIndirectlyReferencedMemory |
                                                        MiniDumpWithThreadInfo | MiniDumpWithUnloadedModules);
            __try {
                dmp_ok = s_crash.sym.minidump(GetCurrentProcess(), GetCurrentProcessId(), dh, dtype, &mei, nullptr, nullptr) != 0;
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                dmp_ok = false;
            }
            CloseHandle(dh);
            if (!dmp_ok) DeleteFileW(s_crash.last_dmp);
        }
    }
    if (!dmp_ok) s_crash.last_dmp[0] = 0;

    if (dmp_ok) {
        char dmp8[1200] = {};
        utf8_from_wide(dmp8, sizeof(dmp8), s_crash.last_dmp);
        cw_printf(w, "\nMinidump:       %s\n", dmp8);
        cw_flush(w);
    }

    CloseHandle(h);
    w->h = INVALID_HANDLE_VALUE;

    // Keep <dir>\latest.txt pointing to the most recent crash report for quick access.
    wchar_t latest[1200];
    if (_snwprintf_s(latest, ARRAY_COUNT(latest), _TRUNCATE, L"%s\\latest.txt", s_crash.dir) > 0)
        CopyFileW(s_crash.last_txt, latest, FALSE);

    // Emit concise banner to stderr + OutputDebugString.
    char txt8[1200] = {};
    utf8_from_wide(txt8, sizeof(txt8), s_crash.last_txt);
    char banner[1600];
    snprintf(banner, sizeof(banner),
             "\n[%s] FATAL CRASH: %s (0x%08lX) at %s\n[%s] Crash report written to: %s\n",
             s_crash.app_name[0] ? s_crash.app_name : "peregrine", exception_name(code), (unsigned long)code,
             s_crash.summary_loc[0] ? s_crash.summary_loc : "?", s_crash.app_name[0] ? s_crash.app_name : "peregrine", txt8);
    write_stderr_raw(banner);
}

static void maybe_show_crash_dialog(DWORD code) {
    if (!s_crash.show_dialog || !s_crash.last_txt[0] || IsDebuggerPresent()) return;
    if (GetEnvironmentVariableW(L"PEREGRINE_NO_CRASH_DIALOG", nullptr, 0) > 0) return;
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    if (!u32) u32 = LoadLibraryW(L"user32.dll");
    if (!u32) return;
    CrashMessageBoxWFn msgbox = (CrashMessageBoxWFn)(void*)GetProcAddress(u32, "MessageBoxW");
    if (!msgbox) return;
    wchar_t locw[256] = {}, namew[128] = {}, body[2048] = {};
    wide_from_utf8(locw, ARRAY_COUNT(locw), s_crash.summary_loc[0] ? s_crash.summary_loc : "?");
    wide_from_utf8(namew, ARRAY_COUNT(namew), exception_name(code));
    if (s_crash.last_dmp[0]) {
        _snwprintf_s(body, ARRAY_COUNT(body), _TRUNCATE,
                     L"Peregrine encountered a fatal crash:\n\n%s (0x%08lX)\nat %s\n\nCrash log saved to:\n%s\n\nMinidump:\n%s\n\n"
                     L"(Also copied to latest.txt in the same folder.)",
                     namew, (unsigned long)code, locw, s_crash.last_txt, s_crash.last_dmp);
    } else {
        _snwprintf_s(body, ARRAY_COUNT(body), _TRUNCATE,
                     L"Peregrine encountered a fatal crash:\n\n%s (0x%08lX)\nat %s\n\nCrash log saved to:\n%s\n\n"
                     L"(Also copied to latest.txt in the same folder.)",
                     namew, (unsigned long)code, locw, s_crash.last_txt);
    }
    msgbox(nullptr, body, L"Peregrine Debug Crash Report", MB_OK | MB_ICONERROR | MB_SYSTEMMODAL);
}

static DWORD WINAPI crash_writer_thread(void*) {
    crash_thread_init(L"crash-writer");
    HANDLE waits[2] = { s_crash.ev_crash, s_crash.ev_stop };
    const DWORD r = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    if (r == WAIT_OBJECT_0) {
        write_crash_report();
        SetEvent(s_crash.ev_done);
    }
    return 0;
}

static void dispatch_crash(const char* kind, const char* detail, EXCEPTION_POINTERS* ep, u32 skip_frames) {
    const DWORD tid = GetCurrentThreadId();
    // If the writer thread itself faults recursively, bail immediately.
    if (tid == s_crash.writer_tid) TerminateProcess(GetCurrentProcess(), ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 1u);

    if (s_in_crash.exchange(1, std::memory_order_acq_rel) != 0) {
        // Another thread is already writing the report: pause so we don't kill the process mid-flush.
        Sleep(30000);
        return;
    }

    s_crash.req.kind = kind;
    s_crash.req.detail = detail;
    s_crash.req.tid = tid;
    s_crash.req.ep = ep;
    s_crash.req.skip_frames = skip_frames;

    if (s_crash.writer_thread && s_crash.ev_crash && s_crash.ev_done) {
        SetEvent(s_crash.ev_crash);
        WaitForSingleObject(s_crash.ev_done, 30000);
    } else {
        write_crash_report();
    }

    const DWORD code = ep && ep->ExceptionRecord ? ep->ExceptionRecord->ExceptionCode : 1u;
    maybe_show_crash_dialog(code);
}

// ---- exception & CRT handlers ----

static LONG WINAPI unhandled_exception_filter(EXCEPTION_POINTERS* ep) {
    dispatch_crash("Unhandled SEH exception", nullptr, ep, 0);
    // Return EXCEPTION_CONTINUE_SEARCH so debuggers still break and the OS exits with the true exception code.
    return EXCEPTION_CONTINUE_SEARCH;
}

static void dispatch_synthetic(const char* kind, const char* detail, DWORD code, u32 skip_frames) {
    CONTEXT ctx = {};
    RtlCaptureContext(&ctx);
    EXCEPTION_RECORD rec = {};
    rec.ExceptionCode = code;
    rec.ExceptionFlags = EXCEPTION_NONCONTINUABLE;
    rec.ExceptionAddress = (void*)ctx.Rip;
    EXCEPTION_POINTERS ep = { &rec, &ctx };
    dispatch_crash(kind, detail, &ep, skip_frames);
    TerminateProcess(GetCurrentProcess(), code);
}

static void sigabrt_handler(int) {
    dispatch_synthetic("SIGABRT (abort)", s_crash.last_crt_msg[0] ? s_crash.last_crt_msg : nullptr, 0x40000015u, 2);
}

static void invalid_param_handler(const wchar_t* expr, const wchar_t* func, const wchar_t* file, unsigned int line, uintptr_t) {
    char e8[160] = {}, fn8[128] = {}, f8[160] = {}, detail[512] = {};
    if (expr) utf8_from_wide(e8, sizeof(e8), expr);
    if (func) utf8_from_wide(fn8, sizeof(fn8), func);
    if (file) utf8_from_wide(f8, sizeof(f8), file);
    snprintf(detail, sizeof(detail), "expr=\"%s\" func=%s at %s:%u", e8[0] ? e8 : "?", fn8[0] ? fn8 : "?", f8[0] ? f8 : "?", line);
    dispatch_synthetic("CRT invalid parameter", detail, 0xC000000Du, 2);
}

static void purecall_handler() {
    dispatch_synthetic("CRT pure virtual call", nullptr, 0x40000015u, 2);
}

#ifdef _DEBUG
static int crt_report_common(int report_type, const char* msg8, int* return_value) {
    if (report_type != _CRT_ASSERT && report_type != _CRT_ERROR) return FALSE;
    if (msg8 && msg8[0]) {
        strncpy_s(s_crash.last_crt_msg, msg8, _TRUNCATE);
        size_t len = strlen(s_crash.last_crt_msg);
        while (len && (s_crash.last_crt_msg[len - 1] == '\n' || s_crash.last_crt_msg[len - 1] == '\r'))
            s_crash.last_crt_msg[--len] = 0;
    }
    if (IsDebuggerPresent()) return FALSE;      // let the debugger break normally
    if (return_value) *return_value = 0;
    dispatch_synthetic(report_type == _CRT_ASSERT ? "CRT assertion failed" : "CRT debug error",
                       s_crash.last_crt_msg[0] ? s_crash.last_crt_msg : nullptr, 0xC0000420u, 3);
    return TRUE;
}

static int crt_report_hook(int report_type, char* message, int* return_value) {
    return crt_report_common(report_type, message, return_value);
}

static int crt_report_hook_w(int report_type, wchar_t* message, int* return_value) {
    char buf[512] = {};
    if (message) utf8_from_wide(buf, sizeof(buf), message);
    return crt_report_common(report_type, buf, return_value);
}
#endif

// ---- public API ----

void crash_thread_init(const wchar_t* name) {
    ULONG stack_sz = CRASH_STACK_GUARANTEE;
    SetThreadStackGuarantee(&stack_sz);
    if (name && name[0]) {
        CrashSetThreadDescFn fn = s_crash.set_thread_desc;
        if (!fn) fn = (CrashSetThreadDescFn)(void*)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetThreadDescription");
        if (fn) fn(GetCurrentThread(), name);
    }
}

void crash_init(const CrashConfig* cfg) {
    if (s_crash.initialized) return;
    memset(&s_crash, 0, sizeof(s_crash));
    s_crash.initialized = true;
    s_crash.start_ms = GetTickCount64();
    s_crash.main_tid = GetCurrentThreadId();
    s_crash.show_dialog = cfg ? cfg->show_dialog : false;
    s_crash.write_minidump = cfg ? cfg->write_minidump : true;
    strncpy_s(s_crash.app_name, cfg && cfg->app_name && cfg->app_name[0] ? cfg->app_name : "peregrine", _TRUNCATE);

    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    if (k32) {
        s_crash.set_thread_desc = (CrashSetThreadDescFn)(void*)GetProcAddress(k32, "SetThreadDescription");
        s_crash.get_thread_desc = (CrashGetThreadDescFn)(void*)GetProcAddress(k32, "GetThreadDescription");
    }
    if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll"))
        s_crash.next_thread = (CrashNtGetNextThreadFn)(void*)GetProcAddress(ntdll, "NtGetNextThread");

    const DWORD n = GetModuleFileNameW(nullptr, s_crash.exe_path, ARRAY_COUNT(s_crash.exe_path));
    if (n && n < ARRAY_COUNT(s_crash.exe_path)) {
        wcsncpy_s(s_crash.exe_dir, s_crash.exe_path, _TRUNCATE);
        if (wchar_t* slash = wcsrchr(s_crash.exe_dir, L'\\')) *slash = 0;
    }
    resolve_crash_dir(cfg ? cfg->dir : nullptr, s_crash.dir, ARRAY_COUNT(s_crash.dir));
    load_dbghelp_dll();

    // Reserve emergency stack space for stack overflows on the main thread.
    ULONG stack_sz = CRASH_STACK_GUARANTEE;
    SetThreadStackGuarantee(&stack_sz);

    // Pre-create dormant crash-writer thread with a clean stack.
    s_crash.ev_crash = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    s_crash.ev_done = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    s_crash.ev_stop = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (s_crash.ev_crash && s_crash.ev_done && s_crash.ev_stop) {
        s_crash.writer_thread =
            CreateThread(nullptr, CRASH_WRITER_STACK, crash_writer_thread, nullptr, 0, &s_crash.writer_tid);
    }

    if (!IsDebuggerPresent()) {
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
        _set_error_mode(_OUT_TO_STDERR);
    }
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
    s_crash.prev_filter = SetUnhandledExceptionFilter(unhandled_exception_filter);
    s_crash.prev_invalid_param = _set_invalid_parameter_handler(invalid_param_handler);
    s_crash.prev_purecall = _set_purecall_handler(purecall_handler);
    s_crash.prev_sigabrt = signal(SIGABRT, sigabrt_handler);
#ifdef _DEBUG
    _CrtSetReportHook2(_CRT_RPTHOOK_INSTALL, crt_report_hook);
    _CrtSetReportHookW2(_CRT_RPTHOOK_INSTALL, crt_report_hook_w);
#endif
}

void crash_set_show_dialog(bool show) {
    s_crash.show_dialog = show;
}

void crash_shutdown() {
    if (!s_crash.initialized) return;
#ifdef _DEBUG
    _CrtSetReportHookW2(_CRT_RPTHOOK_REMOVE, crt_report_hook_w);
    _CrtSetReportHook2(_CRT_RPTHOOK_REMOVE, crt_report_hook);
#endif
    SetUnhandledExceptionFilter(s_crash.prev_filter);
    _set_invalid_parameter_handler(s_crash.prev_invalid_param);
    _set_purecall_handler(s_crash.prev_purecall);
    if (s_crash.prev_sigabrt != SIG_ERR) signal(SIGABRT, s_crash.prev_sigabrt);

    if (s_crash.writer_thread) {
        if (s_crash.ev_stop) SetEvent(s_crash.ev_stop);
        WaitForSingleObject(s_crash.writer_thread, 2000);
        CloseHandle(s_crash.writer_thread);
        s_crash.writer_thread = nullptr;
    }
    if (s_crash.ev_crash) { CloseHandle(s_crash.ev_crash); s_crash.ev_crash = nullptr; }
    if (s_crash.ev_done) { CloseHandle(s_crash.ev_done); s_crash.ev_done = nullptr; }
    if (s_crash.ev_stop) { CloseHandle(s_crash.ev_stop); s_crash.ev_stop = nullptr; }
    if (s_crash.sym.dll) { FreeLibrary(s_crash.sym.dll); s_crash.sym = {}; }
    s_crash.initialized = false;
}

void crash_breadcrumb_always(const char* tag, const char* fmt, ...) {
    const u64 idx = s_crumb_next.fetch_add(1, std::memory_order_relaxed);
    CrashCrumb& cb = s_crumbs[idx & (CRASH_MAX_CRUMBS - 1)];
    cb.seq.store(0, std::memory_order_relaxed);     // mark in-progress
    cb.ms = s_crash.start_ms ? GetTickCount64() - s_crash.start_ms : 0;
    cb.tid = GetCurrentThreadId();
    strncpy_s(cb.tag, tag ? tag : "", _TRUNCATE);
    if (fmt) {
        va_list ap;
        va_start(ap, fmt);
        _vsnprintf_s(cb.msg, sizeof(cb.msg), _TRUNCATE, fmt, ap);
        va_end(ap);
    } else {
        cb.msg[0] = 0;
    }
    cb.seq.store(idx + 1, std::memory_order_release);
}

void crash_context_set_always(const char* key, const char* val) {
    if (!key || !key[0]) return;
    while (s_ctx_lock.exchange(1, std::memory_order_acquire) != 0) YieldProcessor();
    u32 free_idx = CRASH_MAX_CTX;
    for (u32 i = 0; i < CRASH_MAX_CTX; ++i) {
        if (s_ctx_slots[i].key[0] && !strcmp(s_ctx_slots[i].key, key)) {
            if (val && val[0]) strncpy_s(s_ctx_slots[i].val, val, _TRUNCATE);
            else {
                s_ctx_slots[i].key[0] = 0;
                s_ctx_slots[i].val[0] = 0;
            }
            s_ctx_lock.store(0, std::memory_order_release);
            return;
        }
        if (!s_ctx_slots[i].key[0] && free_idx == CRASH_MAX_CTX) free_idx = i;
    }
    if (free_idx < CRASH_MAX_CTX && val && val[0]) {
        strncpy_s(s_ctx_slots[free_idx].key, key, _TRUNCATE);
        strncpy_s(s_ctx_slots[free_idx].val, val, _TRUNCATE);
    }
    s_ctx_lock.store(0, std::memory_order_release);
}

const wchar_t* crash_dir() {
    return s_crash.dir;
}
