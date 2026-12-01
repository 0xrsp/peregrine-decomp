// Demangler entry point: scheme detection, the per-thread scratch arena, x86 C decorations and the shared output
// helpers. The schemes live in itanium.cpp, msvc.cpp and rust.cpp.
#include "demangle/internal.h"
#include <string.h>

static thread_local Arena t_scratch;
static thread_local u8* t_work;          // DEM_WORK_SIZE bytes at the start of t_scratch
static thread_local u64 t_mark;          // arena position after the workspace

void dem_putn(DemOut* o, const char* s, u64 n) {
    if (o->overflow) return;
    if (o->len + n >= o->cap) {
        u64 room = o->cap - 1 - o->len;
        memcpy(o->buf + o->len, s, room);
        o->len += (u32)room;
        o->overflow = true;
        return;
    }
    memcpy(o->buf + o->len, s, n);
    o->len += (u32)n;
}

void dem_puts(DemOut* o, const char* s) { dem_putn(o, s, strlen(s)); }

void dem_putu(DemOut* o, u64 v) {
    char tmp[24];
    u32 n = 0;
    do {
        tmp[n++] = (char)('0' + v % 10);
        v /= 10;
    } while (v);
    while (n) dem_putc(o, tmp[--n]);
}

void dem_puti(DemOut* o, i64 v) {
    if (v < 0) {
        dem_putc(o, '-');
        dem_putu(o, 0 - (u64)v);
    } else {
        dem_putu(o, (u64)v);
    }
}

void* dem_alloc(Arena* a, u64 size) {
    if (size > DEM_MAX_SCRATCH || a->used + size > DEM_MAX_SCRATCH) return nullptr;
    return arena_push(a, size, 8);
}

void demangle_thread_release() {
    arena_free(&t_scratch);
    t_work = nullptr;
    t_mark = 0;
}

static bool starts(const char* s, u32 n, const char* p) {
    u32 k = (u32)strlen(p);
    return n >= k && memcmp(s, p, k) == 0;
}

static bool all_digits(const char* s, u32 n) {
    if (!n) return false;
    for (u32 i = 0; i < n; ++i)
        if (s[i] < '0' || s[i] > '9') return false;
    return true;
}

// x86 C decorations. Finds the plain name inside `_name@N` (stdcall), `@name@N` (fastcall) or `name@@N` (vectorcall).
static bool c_decoration(const char* s, u32 n, u32* name_start, u32* name_len) {
    if (n < 3) return false;
    u32 at = n;
    while (at > 0 && s[at - 1] != '@') --at;
    // The suffix is the argument size in bytes: short, a multiple of 4 (keeps __real@<hex> constants out).
    u32 nd = n - at;
    if (at == 0 || nd > 4 || !all_digits(s + at, nd) || (nd > 1 && s[at] == '0')) return false;
    u32 bytes = 0;
    for (u32 i = at; i < n; ++i) bytes = bytes * 10 + (u32)(s[i] - '0');
    if (bytes % 4) return false;
    u32 end = at - 1;                                   // index of the last '@'
    u32 start;
    if (s[0] == '@') start = 1;                         // fastcall
    else if (end >= 1 && s[end - 1] == '@') { start = 0; --end; }   // vectorcall
    else if (s[0] == '_') start = 1;                    // stdcall
    else return false;
    if (end <= start) return false;
    for (u32 i = start; i < end; ++i) {
        char c = s[i];
        if (c == '@' || c == '?' || c == ' ' || (u8)c < 0x20) return false;
    }
    *name_start = start;
    *name_len = end - start;
    return true;
}

static DemangleKind kind_of(const char* s, u32 n) {
    if (n < 2) return DEM_NONE;
    if (s[0] == '?') return DEM_MSVC;
    if (s[0] == '.' && s[1] && strchr("?$_PQRSATUVWYXCDEFGHIJKMNO", s[1])) return DEM_MSVC;     // RTTI type names
    u32 u = 0;
    while (u < n && s[u] == '_') ++u;
    if (u >= 1 && u <= 4 && u < n && s[u] == 'Z') return dem_is_rust_legacy(s, n) ? DEM_RUST_LEGACY : DEM_ITANIUM;
    if ((u == 1 || u == 2) && u + 1 < n && s[u] == 'R' && s[u + 1] && strchr("CMXYNIB", s[u + 1])) return DEM_RUST_V0;
    u32 a, b;
    if (c_decoration(s, n, &a, &b)) return DEM_MSVC_C;
    return DEM_NONE;
}

DemangleKind demangle_kind(const char* name) {
    if (!name) return DEM_NONE;
    u32 n = (u32)strnlen(name, DEM_MAX_INPUT + 1);
    if (n > DEM_MAX_INPUT) return DEM_NONE;
    if (starts(name, n, "__imp_")) {
        DemangleKind k = kind_of(name + 6, n - 6);
        if (k != DEM_NONE) return k;
    }
    return kind_of(name, n);
}

const char* demangle_kind_name(DemangleKind k) {
    switch (k) {
    case DEM_NONE: return "none";
    case DEM_MSVC: return "msvc";
    case DEM_MSVC_C: return "msvc-c";
    case DEM_ITANIUM: return "itanium";
    case DEM_RUST_LEGACY: return "rust-legacy";
    case DEM_RUST_V0: return "rust-v0";
    }
    return "?";
}

static bool run(DemangleKind k, const char* s, u32 n, DemOut* o, u32 flags, Arena* a) {
    a->used = t_mark;
    switch (k) {
    case DEM_MSVC: return dem_msvc(s, n, o, flags, a, t_work);
    case DEM_ITANIUM: return dem_itanium(s, n, o, flags, a, t_work);
    case DEM_RUST_LEGACY: return dem_rust_legacy(s, n, o, flags);
    case DEM_RUST_V0: {
        if (s[1] == '_') { ++s; --n; }                  // Mach-O: one extra leading underscore
        return dem_rust_v0(s, n, o, flags);
    }
    case DEM_MSVC_C: {
        u32 start, len;
        if (!c_decoration(s, n, &start, &len)) return false;
        dem_putn(o, s + start, len);
        return !o->overflow;
    }
    case DEM_NONE: break;
    }
    return false;
}

bool demangle_n(const char* mangled, u32 len, char* out, u32 cap, u32 flags) {
    if (cap) out[0] = 0;
    if (!mangled || !out || cap == 0 || len > DEM_MAX_INPUT) return false;
    if (!t_scratch.base) {
        if (!arena_init(&t_scratch, DEM_MAX_SCRATCH + MiB)) return false;
        t_work = (u8*)arena_push(&t_scratch, DEM_WORK_SIZE, 64);
        if (!t_work) {
            arena_free(&t_scratch);
            return false;
        }
        t_mark = t_scratch.used;
    }

    DemOut o;
    dem_out_init(&o, out, cap);
    const char* s = mangled;
    u32 n = len;
    DemangleKind k = kind_of(s, n);
    u32 prefix_len = 0;
    if (starts(s, n, "__imp_")) {
        DemangleKind inner = kind_of(s + 6, n - 6);
        if (inner != DEM_NONE) {
            k = inner;
            dem_puts(&o, "import thunk for ");
            prefix_len = o.len;
            s += 6;
            n -= 6;
        }
    }
    bool ok = k != DEM_NONE && run(k, s, n, &o, flags, &t_scratch);
    if (!ok && (flags & DEM_NAME_ONLY) && !o.overflow && k != DEM_NONE) {
        // Some forms only demangle in full (e.g. Itanium block invocations): a full name beats a mangled label.
        o.len = prefix_len;
        ok = run(k, s, n, &o, flags & ~DEM_NAME_ONLY, &t_scratch);
    }
    if (!ok) {
        if (o.overflow && (flags & DEM_TRUNCATE) && cap >= 4 && o.len + 1 >= cap) {
            memcpy(out + cap - 4, "...", 4);
            return true;
        }
        out[0] = 0;
        return false;
    }
    out[o.len] = 0;
    return true;
}

bool demangle(const char* mangled, char* out, u32 cap, u32 flags) {
    if (!mangled) {
        if (cap && out) out[0] = 0;
        return false;
    }
    size_t n = strnlen(mangled, DEM_MAX_INPUT + 1);
    if (n > DEM_MAX_INPUT) {
        if (cap && out) out[0] = 0;
        return false;
    }
    return demangle_n(mangled, (u32)n, out, cap, flags);
}
