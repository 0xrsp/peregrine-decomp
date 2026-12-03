// Dynamic loader and driver for vendored TinyCC (libtcc) DLLs (cmake/tcc.cmake).
#include "export/tcc_driver.h"
#include <windows.h>
#include <atomic>
#include <stdio.h>
#include <string.h>

namespace {

// Opaque TinyCC compilation context and error callback matching third_party/tcc/libtcc.h.
struct TccState;
using TccErrorFn = void (*)(void* opaque, const char* msg);

using FnTccNew           = TccState* (*)(void);
using FnTccDelete        = void (*)(TccState*);
using FnTccSetErrorFunc  = void (*)(TccState*, void*, TccErrorFn);
using FnTccSetOptions    = int (*)(TccState*, const char*);
using FnTccSetOutputType = int (*)(TccState*, int);
using FnTccCompileString = int (*)(TccState*, const char*);
using FnTccOutputFile    = int (*)(TccState*, const char*);
using FnTccDefineSymbol  = void (*)(TccState*, const char*, const char*);

constexpr int kTccOutputObj = 3; // TCC_OUTPUT_OBJ in third_party/tcc/libtcc.h
constexpr u32 kTccMaxObjSize = 64u * 1024u * 1024u;

enum TccSlot : int {
    TCC_SLOT_NONE    = -1,
    TCC_SLOT_X64_PE  = 0,
    TCC_SLOT_X86_PE  = 1,
    TCC_SLOT_X64_ELF = 2,
    TCC_SLOT_X86_ELF = 3,
    TCC_SLOT_COUNT   = 4,
};

constexpr const wchar_t* kTccDllNames[TCC_SLOT_COUNT] = {
    L"pg_tcc_x64_pe.dll",
    L"pg_tcc_x86_pe.dll",
    L"pg_tcc_x64_elf.dll",
    L"pg_tcc_x86_elf.dll",
};

constexpr const char* kTccDllNamesA[TCC_SLOT_COUNT] = {
    "pg_tcc_x64_pe.dll",
    "pg_tcc_x86_pe.dll",
    "pg_tcc_x64_elf.dll",
    "pg_tcc_x86_elf.dll",
};

struct TccDll {
    HMODULE mod;
    FnTccNew           tcc_new;
    FnTccDelete        tcc_delete;
    FnTccSetErrorFunc  tcc_set_error_func;
    FnTccSetOptions    tcc_set_options;
    FnTccSetOutputType tcc_set_output_type;
    FnTccCompileString tcc_compile_string;
    FnTccOutputFile    tcc_output_file;
    FnTccDefineSymbol  tcc_define_symbol;
    bool loaded;
};

struct TccErrBuf {
    char* buf;
    u32 cap;
    u32 len;
};

// TinyCC uses process-global compilation state inside each DLL; serialize all calls.
SRWLOCK g_tcc_lock = SRWLOCK_INIT;
TccDll g_tcc_dlls[TCC_SLOT_COUNT] = {};
std::atomic<u32> g_tmp_seq{0};

void set_err(char* err, u32 err_cap, const char* msg) {
    if (!err || !err_cap) return;
    snprintf(err, err_cap, "%s", msg ? msg : "unknown TinyCC error");
}

void tcc_error_cb(void* opaque, const char* msg) {
    TccErrBuf* eb = (TccErrBuf*)opaque;
    if (!eb || !eb->buf || !eb->cap || !msg) return;
    const u32 avail = eb->cap - 1 > eb->len ? (eb->cap - 1 - eb->len) : 0;
    if (!avail) return;
    const int n = snprintf(eb->buf + eb->len, avail + 1, "%s%s", eb->len ? "\n" : "", msg);
    if (n > 0) eb->len += (u32)n < avail ? (u32)n : avail;
}

TccSlot select_slot(Arch arch, Format format) {
    const bool is_pe  = (format == FMT_PE || format == FMT_COFF_OBJ);
    const bool is_elf = (format == FMT_ELF || format == FMT_ELF_REL);
    if (!is_pe && !is_elf) return TCC_SLOT_NONE;
    if (arch == ARCH_X64) return is_pe ? TCC_SLOT_X64_PE : TCC_SLOT_X64_ELF;
    if (arch == ARCH_X86) return is_pe ? TCC_SLOT_X86_PE : TCC_SLOT_X86_ELF;
    return TCC_SLOT_NONE;
}

bool build_dll_path(TccSlot slot, wchar_t* out, u32 cap) {
    const DWORD n = GetModuleFileNameW(nullptr, out, cap);
    if (n == 0 || n >= cap) return false;
    DWORD sep = n;
    while (sep > 0 && out[sep - 1] != L'\\' && out[sep - 1] != L'/') --sep;
    const wchar_t* name = kTccDllNames[slot];
    const size_t name_len = wcslen(name);
    if (sep + name_len + 1 > cap) return false;
    memcpy(out + sep, name, (name_len + 1) * sizeof(wchar_t));
    return true;
}

// Caller must hold g_tcc_lock exclusively.
TccDll* ensure_loaded_locked(TccSlot slot, char* err, u32 err_cap) {
    TccDll* d = &g_tcc_dlls[slot];
    if (d->loaded) return d;

    wchar_t path[1024];
    if (!build_dll_path(slot, path, ARRAY_COUNT(path))) {
        set_err(err, err_cap, "TinyCC: failed to resolve executable directory");
        return nullptr;
    }

    HMODULE mod = LoadLibraryW(path);
    if (!mod) {
        if (err && err_cap) {
            snprintf(err, err_cap, "TinyCC: could not load %s (Win32 error %lu)",
                     kTccDllNamesA[slot], (unsigned long)GetLastError());
        }
        return nullptr;
    }

    TccDll loaded = {};
    loaded.mod                 = mod;
    loaded.tcc_new             = (FnTccNew)GetProcAddress(mod, "tcc_new");
    loaded.tcc_delete          = (FnTccDelete)GetProcAddress(mod, "tcc_delete");
    loaded.tcc_set_error_func  = (FnTccSetErrorFunc)GetProcAddress(mod, "tcc_set_error_func");
    loaded.tcc_set_options     = (FnTccSetOptions)GetProcAddress(mod, "tcc_set_options");
    loaded.tcc_set_output_type = (FnTccSetOutputType)GetProcAddress(mod, "tcc_set_output_type");
    loaded.tcc_compile_string  = (FnTccCompileString)GetProcAddress(mod, "tcc_compile_string");
    loaded.tcc_output_file     = (FnTccOutputFile)GetProcAddress(mod, "tcc_output_file");
    loaded.tcc_define_symbol   = (FnTccDefineSymbol)GetProcAddress(mod, "tcc_define_symbol");
    if (!loaded.tcc_new || !loaded.tcc_delete || !loaded.tcc_set_error_func ||
        !loaded.tcc_set_options || !loaded.tcc_set_output_type ||
        !loaded.tcc_compile_string || !loaded.tcc_output_file || !loaded.tcc_define_symbol) {
        FreeLibrary(mod);
        if (err && err_cap) {
            snprintf(err, err_cap, "TinyCC: %s is missing required libtcc exports", kTccDllNamesA[slot]);
        }
        return nullptr;
    }
    loaded.loaded = true;
    *d = loaded;
    return d;
}

bool make_temp_obj_path(wchar_t* wpath, u32 wcap, char* apath, u32 acap, char* err, u32 err_cap) {
    wchar_t raw_dir[MAX_PATH + 1];
    const DWORD n = GetTempPathW(MAX_PATH, raw_dir);
    if (n == 0 || n >= MAX_PATH) {
        set_err(err, err_cap, "TinyCC: GetTempPathW failed");
        return false;
    }

    wchar_t short_dir[MAX_PATH + 1];
    const DWORD sn = GetShortPathNameW(raw_dir, short_dir, MAX_PATH);
    const wchar_t* base_dir = (sn > 0 && sn < MAX_PATH) ? short_dir : raw_dir;

    const u32 pid = (u32)GetCurrentProcessId();
    const u32 seq = g_tmp_seq.fetch_add(1, std::memory_order_relaxed);
    const size_t blen = wcslen(base_dir);
    const bool need_sep = blen > 0 && base_dir[blen - 1] != L'\\' && base_dir[blen - 1] != L'/';
    const int wn = _snwprintf(wpath, wcap, L"%s%spg_tcc_%u_%u.o", base_dir, need_sep ? L"\\" : L"", pid, seq);
    if (wn <= 0 || (u32)wn >= wcap) {
        set_err(err, err_cap, "TinyCC: temp object path too long");
        return false;
    }

    BOOL used_default = FALSE;
    const int an = WideCharToMultiByte(CP_ACP, 0, wpath, -1, apath, (int)acap, nullptr, &used_default);
    if (an <= 0 || used_default) {
        set_err(err, err_cap, "TinyCC: temp path cannot be represented in ANSI code page");
        return false;
    }
    return true;
}

bool read_file_into_vec(const wchar_t* path, Vec<u8>* out, char* err, u32 err_cap) {
    HANDLE h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        if (err && err_cap) {
            snprintf(err, err_cap, "TinyCC: failed to open generated object file (Win32 error %lu)",
                     (unsigned long)GetLastError());
        }
        return false;
    }

    LARGE_INTEGER fsz = {};
    if (!GetFileSizeEx(h, &fsz) || fsz.QuadPart <= 0 || fsz.QuadPart > (LONGLONG)kTccMaxObjSize) {
        CloseHandle(h);
        set_err(err, err_cap, "TinyCC: generated object file is empty or too large");
        return false;
    }

    const u32 total = (u32)fsz.QuadPart;
    if (!vec_reserve(out, total)) {
        CloseHandle(h);
        set_err(err, err_cap, "TinyCC: out of memory reading object file");
        return false;
    }

    u32 got = 0;
    while (got < total) {
        DWORD chunk = 0;
        if (!ReadFile(h, out->data + got, total - got, &chunk, nullptr) || chunk == 0) {
            CloseHandle(h);
            out->count = 0;
            set_err(err, err_cap, "TinyCC: failed reading generated object file");
            return false;
        }
        got += chunk;
    }
    CloseHandle(h);
    out->count = total;
    return true;
}

} // namespace

bool tcc_available(Arch arch, Format format) {
    const TccSlot slot = select_slot(arch, format);
    if (slot == TCC_SLOT_NONE) return false;
    AcquireSRWLockExclusive(&g_tcc_lock);
    const bool ok = ensure_loaded_locked(slot, nullptr, 0) != nullptr;
    ReleaseSRWLockExclusive(&g_tcc_lock);
    return ok;
}

bool tcc_compile_to_obj(Arch arch, Format format, const char* source, Vec<u8>* out_obj, char* err, u32 err_cap) {
    if (err && err_cap) err[0] = 0;
    if (!source || !out_obj) {
        set_err(err, err_cap, "TinyCC: invalid arguments");
        return false;
    }
    out_obj->count = 0;

    const TccSlot slot = select_slot(arch, format);
    if (slot == TCC_SLOT_NONE) {
        set_err(err, err_cap, "TinyCC: unsupported architecture or binary format (requires x86/x64 PE or ELF)");
        return false;
    }

    wchar_t tmp_wpath[MAX_PATH + 64];
    char tmp_apath[MAX_PATH * 2];
    if (!make_temp_obj_path(tmp_wpath, ARRAY_COUNT(tmp_wpath), tmp_apath, ARRAY_COUNT(tmp_apath), err, err_cap)) {
        return false;
    }

    TccErrBuf eb = { err, err_cap, 0 };
    bool compiled = false;

    AcquireSRWLockExclusive(&g_tcc_lock);
    TccDll* dll = ensure_loaded_locked(slot, err, err_cap);
    if (dll) {
        TccState* s = dll->tcc_new();
        if (!s) {
            set_err(err, err_cap, "TinyCC: tcc_new() failed");
        } else {
            dll->tcc_set_error_func(s, &eb, tcc_error_cb);
            if (dll->tcc_set_output_type(s, kTccOutputObj) != 0) {
                if (!eb.len) set_err(err, err_cap, "TinyCC: tcc_set_output_type(TCC_OUTPUT_OBJ) failed");
            } else if (dll->tcc_compile_string(s, source) != 0) {
                if (!eb.len) set_err(err, err_cap, "TinyCC: compilation failed");
            } else if (dll->tcc_output_file(s, tmp_apath) != 0) {
                if (!eb.len) set_err(err, err_cap, "TinyCC: tcc_output_file() failed");
            } else {
                compiled = true;
            }
            dll->tcc_delete(s);
        }
    }
    ReleaseSRWLockExclusive(&g_tcc_lock);

    if (!compiled) {
        DeleteFileW(tmp_wpath);
        return false;
    }

    const bool read_ok = read_file_into_vec(tmp_wpath, out_obj, err, err_cap);
    DeleteFileW(tmp_wpath);
    if (read_ok && err && err_cap) err[0] = 0; // clear any non-fatal compiler warnings on success
    return read_ok;
}
