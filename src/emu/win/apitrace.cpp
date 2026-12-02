// DLL-boundary API trace with typed arguments (apitrace.h).
#include "emu/win/apitrace.h"
#include "emu/win/boot.h"
#include "emu/win/sandbox.h"
#include "types/types.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct WinApiMod {
    u64 lo, hi;
    u32 first, count;           // WinApiTrace.exports [first, first + count), sorted by rva
    u32 name;                   // module name offset in WinApiTrace.names
};

struct WinApiExport {
    u32 rva;
    u32 name;                   // offset in WinApiTrace.names, 0 = by ordinal only
    u32 ordinal;
    u32 decl;                   // prototype (decl index in libs->libs[lib]); 0 = none
    u8 lib;
    u8 looked_up;
};

struct WinApiPending {          // a recorded call that has not returned yet
    u32 tid;
    u32 call;                   // WinApiTrace.calls index
    u64 ret, rsp;               // return address and rsp at entry
};

namespace {

constexpr u32 MAX_MODS = 256, MAX_EXPORTS = 65536, MAX_PENDING = 1024, MAX_TYPED_ARGS = 16;
constexpr u32 STR_MAX = 160;    // characters of a string argument shown
constexpr u64 USER_TOP = 0x800000000000ull;

u32 add_name(WinApiTrace* t, const char* s, u32 n) {
    if (!t->names.count && !vec_push(&t->names, (char)0)) return 0;
    const u32 off = t->names.count;
    if (!vec_reserve(&t->names, t->names.count + n + 1)) return 0;
    memcpy(t->names.data + off, s, n);
    t->names.data[off + n] = 0;
    t->names.count += n + 1;
    return off;
}
u32 add_cstr(WinApiTrace* t, const char* s) { return add_name(t, s, (u32)strlen(s)); }

bool rd(Emu* e, u64 va, void* out, u32 n) { return emu_mem_peek(&e->mem, va, out, n) == n; }

int cmp_export(const void* a, const void* b) {
    const u32 x = ((const WinApiExport*)a)->rva, y = ((const WinApiExport*)b)->rva;
    return x < y ? -1 : x > y;
}

// Indexes the image mapped at `base` (export directory read from guest memory, every value bounds-checked).
i32 index_module(WinApiTrace* t, u64 base) {
    if (t->mods.count >= MAX_MODS) return -1;
    WinProcess* p = t->proc;
    Emu* e = p->emu;
    u32 lfanew = 0, size_of_image = 0, exp_rva = 0, exp_size = 0;
    u16 mz = 0;
    if (!rd(e, base, &mz, 2) || mz != 0x5A4D || !rd(e, base + 0x3C, &lfanew, 4) || lfanew > 0x1000) return -1;
    if (!rd(e, base + lfanew + 0x50, &size_of_image, 4) || !size_of_image) return -1;
    rd(e, base + lfanew + 0x88, &exp_rva, 4);         // PE32+ DataDirectory[0]
    rd(e, base + lfanew + 0x8C, &exp_size, 4);
    WinApiMod m = {};
    m.lo = base;
    m.hi = base + size_of_image;
    m.first = t->exports.count;
    char modname[64] = "?";
    u64 nb;
    win_image_name_at(p, base, modname, sizeof(modname), &nb);
    m.name = add_cstr(t, modname);
    u32 dir[10];
    if (exp_rva && exp_rva < size_of_image && rd(e, base + exp_rva, dir, sizeof(dir))) {
        const u32 nfuncs = dir[5] < MAX_EXPORTS ? dir[5] : MAX_EXPORTS, nnames = dir[6] < MAX_EXPORTS ? dir[6] : MAX_EXPORTS;
        const u32 funcs = dir[7], names = dir[8], ords = dir[9], ord_base = dir[4];
        // name of each function index first (names point at function indexes through the ordinal table)
        u32* name_of = (u32*)calloc(nfuncs ? nfuncs : 1, sizeof(u32));
        if (name_of) {
            for (u32 i = 0; i < nnames; ++i) {
                u32 nrva = 0;
                u16 ord = 0;
                if (!rd(e, base + names + 4ull * i, &nrva, 4) || !rd(e, base + ords + 2ull * i, &ord, 2)) continue;
                if (ord >= nfuncs || name_of[ord] || !nrva || nrva >= size_of_image) continue;
                char s[80];
                const u32 got = emu_mem_peek(&e->mem, base + nrva, s, sizeof(s) - 1);
                s[got] = 0;
                name_of[ord] = add_name(t, s, (u32)strnlen(s, got));
            }
            for (u32 i = 0; i < nfuncs; ++i) {
                u32 rva = 0;
                if (!rd(e, base + funcs + 4ull * i, &rva, 4) || !rva || rva >= size_of_image) continue;
                if (rva >= exp_rva && rva < exp_rva + exp_size) continue;      // forwarder string
                if (!vec_push(&t->exports, WinApiExport{ rva, name_of[i], ord_base + i, 0, 0, 0 })) break;
            }
            free(name_of);
        }
        qsort(t->exports.data + m.first, t->exports.count - m.first, sizeof(WinApiExport), cmp_export);
    }
    m.count = t->exports.count - m.first;
    if (!vec_push(&t->mods, m)) return -1;
    return (i32)t->mods.count - 1;
}

// Module containing va (indexed on first use), -1 when va is not in an image.
i32 module_at(WinApiTrace* t, u64 va) {
    for (u32 i = 0; i < t->mods.count; ++i)
        if (va >= t->mods.data[i].lo && va < t->mods.data[i].hi) return (i32)i;
    EmuMemInfo mi;
    if (!emu_mem_query(&t->proc->emu->mem, va, &mi) || mi.type != EMU_MEM_IMAGE || !mi.alloc_base) return -1;
    return index_module(t, mi.alloc_base);
}

WinApiExport* export_at(WinApiTrace* t, const WinApiMod& m, u64 va) {
    const u32 rva = (u32)(va - m.lo);
    u32 lo = m.first, hi = m.first + m.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (t->exports.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < m.first + m.count && t->exports.data[lo].rva == rva ? &t->exports.data[lo] : nullptr;
}

u32 cur_tid(WinProcess* p) { return p->cur < p->threads.count ? p->threads.data[p->cur].tid : 0; }

// ---- typed values ----

struct Buf {
    char* s;
    u32 cap, n;
};
void put(Buf* b, const char* fmt, ...) {
    if (b->n + 1 >= b->cap) return;
    va_list ap;
    va_start(ap, fmt);
    const int w = vsnprintf(b->s + b->n, b->cap - b->n, fmt, ap);
    va_end(ap);
    if (w > 0) b->n = b->n + (u32)w < b->cap ? b->n + (u32)w : b->cap - 1;
}

// String argument: quoted, escaped, at most STR_MAX characters.
void put_string(Buf* b, Emu* e, u64 va, bool wide) {
    put(b, wide ? "L\"" : "\"");
    u32 i = 0;
    for (; i < STR_MAX; ++i) {
        u16 ch = 0;
        if (emu_mem_peek(&e->mem, va + (wide ? 2ull * i : i), &ch, wide ? 2 : 1) != (wide ? 2u : 1u)) {
            put(b, "<unreadable>");
            break;
        }
        if (!ch) break;
        if (ch == '"' || ch == '\\') put(b, "\\%c", (char)ch);
        else if (ch == '\n') put(b, "\\n");
        else if (ch == '\r') put(b, "\\r");
        else if (ch == '\t') put(b, "\\t");
        else if (ch >= 0x20 && ch < 0x7F) put(b, "%c", (char)ch);
        else if (ch < 0x100) put(b, "\\x%02X", ch);
        else {
            wchar_t w[2] = { (wchar_t)ch, 0 };
            char u[8];
            if (utf8_from_wide(u, sizeof(u), w)) put(b, "%s", u);
            else put(b, "\\u%04X", ch);
        }
    }
    put(b, i == STR_MAX ? "\"..." : "\"");
}

void put_sockaddr(Buf* b, Emu* e, u64 va) {
    u8 sa[28];
    if (!rd(e, va, sa, 16)) {
        put(b, "0x%llX", (unsigned long long)va);
        return;
    }
    const u16 fam = (u16)(sa[0] | sa[1] << 8), port = (u16)(sa[2] << 8 | sa[3]);
    if (fam == 2) put(b, "{AF_INET %u.%u.%u.%u:%u}", sa[4], sa[5], sa[6], sa[7], port);
    else if (fam == 23 && rd(e, va, sa, 28)) put(b, "{AF_INET6 [%02X%02X:%02X%02X:...]:%u}", sa[8], sa[9], sa[10], sa[11], port);
    else put(b, "{family %u}", fam);
}

void put_guid(Buf* b, Emu* e, u64 va) {
    u8 g[16];
    if (!rd(e, va, g, 16)) {
        put(b, "0x%llX", (unsigned long long)va);
        return;
    }
    u32 d1;
    u16 d2, d3;
    memcpy(&d1, g, 4);
    memcpy(&d2, g + 4, 2);
    memcpy(&d3, g + 6, 2);
    put(b, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13],
        g[14], g[15]);
}

// Pointee of a pointer type is const (through typedefs): input strings are shown, output buffers only by address.
bool pointee_const(const TypeTable* lib, u32 id) {
    for (u32 guard = 0; guard < 16 && id; ++guard) {
        const Type* t = type_get(lib, id);
        if (t->kind == TK_QUAL) {
            if (t->extra & Q_CONST) return true;
            id = t->base;
        } else if (t->kind == TK_TYPEDEF) {
            id = t->base;
        } else {
            return false;
        }
    }
    return false;
}

// One value of C type `type` (table `lib`) whose register / stack bits are `raw`. Strings behind non-const pointers
// are read only for return values (`is_ret`): an argument's output buffer is not filled yet at entry.
void put_value(Buf* b, const TypeTable* lib, u32 type, u64 raw, Emu* e, bool is_ret = false) {
    const u32 r = types_resolve(lib, type);
    const Type* ty = type_get(lib, r);
    switch (ty->kind) {
    case TK_POINTER: {
        if (!raw) {
            put(b, "NULL");
            return;
        }
        const u32 pt = types_resolve(lib, ty->base);
        const Type* pty = type_get(lib, pt);
        const bool str_ok = is_ret || pointee_const(lib, ty->base);
        if (pt == T_CHAR && str_ok) return put_string(b, e, raw, false);
        if ((pt == T_WCHAR || pt == T_CHAR16) && str_ok) return put_string(b, e, raw, true);
        if (pty->kind == TK_STRUCT && pty->name) {
            const char* n = types_str(lib, pty->name);
            if (!strcmp(n, "sockaddr") || !strcmp(n, "sockaddr_in")) return put_sockaddr(b, e, raw);
            if (!strcmp(n, "_GUID")) return put_guid(b, e, raw);
        }
        put(b, "0x%llX", (unsigned long long)raw);
        return;
    }
    case TK_BOOL:
    case TK_CHAR:
    case TK_INT: {
        const u32 sz = ty->size ? ty->size : 8;
        u64 v = sz >= 8 ? raw : raw & ((1ull << (sz * 8)) - 1);
        if (ty->flags & TF_SIGNED) {
            if (sz < 8 && (v >> (sz * 8 - 1)) & 1) v |= ~0ull << (sz * 8);
            const i64 s = (i64)v;
            if (s > -0x10000 && s < 0x10000) put(b, "%lld", (long long)s);
            else put(b, "0x%llX", (unsigned long long)v);
        } else if (v < 0x10000) {
            put(b, "%llu", (unsigned long long)v);
        } else {
            put(b, "0x%llX", (unsigned long long)v);
        }
        return;
    }
    case TK_ENUM: {
        const u32 sz = ty->size ? ty->size : 4;
        const u64 v = sz >= 8 ? raw : raw & ((1ull << (sz * 8)) - 1);
        const Const* c = type_consts(lib, ty);
        for (u32 i = 0; i < ty->count; ++i) {
            const u64 cv = sz >= 8 ? c[i].value : c[i].value & ((1ull << (sz * 8)) - 1);
            if (cv == v) {
                put(b, "%s", types_str(lib, c[i].name));
                return;
            }
        }
        put(b, "%llu", (unsigned long long)v);
        return;
    }
    case TK_FLOAT: {
        if (ty->size == 4) {
            float f;
            const u32 lo = (u32)raw;
            memcpy(&f, &lo, 4);
            put(b, "%g", (double)f);
        } else {
            double d;
            memcpy(&d, &raw, 8);
            put(b, "%g", d);
        }
        return;
    }
    default: put(b, "0x%llX", (unsigned long long)raw); return;
    }
}

const TypeTable* proto_of(WinApiTrace* t, WinApiExport* x, ProtoInfo* info) {
    if (!t->libs || !x->name) return nullptr;
    if (!x->looked_up) {
        x->looked_up = 1;
        const TypeTable* lib = nullptr;
        x->decl = typelibs_find_proto(t->libs, win_api_str(t, x->name), &lib);
        x->lib = 0;
        for (u32 i = 0; lib && i < t->libs->count; ++i)
            if (&t->libs->libs[i] == lib) x->lib = (u8)i;
        if (!lib) x->decl = 0;
    }
    if (!x->decl) return nullptr;
    const TypeTable* lib = &t->libs->libs[x->lib];
    const Decl& d = lib->decls.data[x->decl];
    if (!types_proto_info(lib, d.type, info)) return nullptr;
    return lib;
}

// Typed arguments of a call entering export `x` (rsp = the entry stack: [rsp] is the return address).
void type_args(WinApiTrace* t, WinApiCall* c, WinApiExport* x, Emu* e) {
    ProtoInfo info;
    const TypeTable* lib = proto_of(t, x, &info);
    if (!lib) return;
    c->typed = true;
    c->arg_first = t->args.count;
    const u64 rsp = e->cpu.gpr[EMU_RSP];
    static const u8 regs[4] = { EMU_RCX, EMU_RDX, EMU_R8, EMU_R9 };
    const u32 n = info.param_count < MAX_TYPED_ARGS ? info.param_count : MAX_TYPED_ARGS;
    for (u32 i = 0; i < n && i < PROTO_MAX_PARAMS; ++i) {
        const ProtoValue& pv = info.params[i];
        u64 raw = 0;
        if (i < 4) raw = pv.vclass == VC_FLOAT ? e->cpu.xmm[i].q[0] : e->cpu.gpr[regs[i]];
        else rd(e, rsp + 8 + 8ull * i, &raw, 8);
        char text[400];
        Buf b = { text, sizeof(text), 0 };
        text[0] = 0;
        put_value(&b, lib, pv.type, raw, e);
        char tname[96];
        types_print(lib, pv.type, nullptr, tname, sizeof(tname));
        WinApiArg a = {};
        a.name = pv.name ? add_cstr(t, types_str(lib, pv.name)) : 0;
        a.type = add_cstr(t, tname);
        a.value = add_name(t, text, b.n);
        a.raw = raw;
        if (!vec_push(&t->args, a)) break;
        ++c->arg_count;
    }
}

void type_ret(WinApiTrace* t, WinApiCall* c, Emu* e) {
    c->rax = e->cpu.gpr[EMU_RAX];
    c->returned = true;
    if (!c->typed) return;
    const i32 mi = module_at(t, c->target);
    if (mi < 0) return;
    WinApiExport* x = export_at(t, t->mods.data[mi], c->target);
    ProtoInfo info;
    const TypeTable* lib = x ? proto_of(t, x, &info) : nullptr;
    if (!lib || info.ret.vclass == VC_VOID) return;
    char text[400];
    Buf b = { text, sizeof(text), 0 };
    text[0] = 0;
    put_value(&b, lib, info.ret.type, info.ret.vclass == VC_FLOAT ? e->cpu.xmm[0].q[0] : c->rax, e, true);
    c->ret_text = add_name(t, text, b.n);
}

// Execution arrived at `va` from another module / region: a call returning?
void check_returns(WinApiTrace* t, Emu* e, u64 va) {
    const u32 tid = cur_tid(t->proc);
    const u64 rsp = e->cpu.gpr[EMU_RSP];
    for (u32 i = t->pending.count; i-- > 0;) {
        WinApiPending& w = t->pending.data[i];
        if (w.tid != tid) continue;
        if (w.ret == va && w.rsp + 8 == rsp) {
            if (w.call < t->calls.count) type_ret(t, &t->calls.data[w.call], e);
            t->pending.data[i] = t->pending.data[--t->pending.count];
            return;
        }
        if (w.rsp + 8 < rsp) {          // the stack is above this call's frame: it can no longer return normally
            t->pending.data[i] = t->pending.data[--t->pending.count];
            continue;
        }
        return;
    }
}

void record(WinApiTrace* t, Emu* e, u64 va, const WinApiMod& m, WinApiExport* ex) {
    ++t->total;
    if (t->calls.count >= t->limit) return;
    if (t->calls.count && t->calls.data[t->calls.count - 1].icount == e->icount &&
        t->calls.data[t->calls.count - 1].target == va)
        return;                         // seen by the stub hook and by this hook
    WinApiCall* c = vec_push(&t->calls);
    if (!c) return;
    *c = {};
    WinProcess* p = t->proc;
    c->icount = e->icount;
    c->target = va;
    emu_mem_peek(&e->mem, e->cpu.gpr[EMU_RSP], &c->ret, 8);
    c->args[0] = e->cpu.gpr[EMU_RCX];
    c->args[1] = e->cpu.gpr[EMU_RDX];
    c->args[2] = e->cpu.gpr[EMU_R8];
    c->args[3] = e->cpu.gpr[EMU_R9];
    c->tid = cur_tid(p);
    const char* mod = win_api_str(t, m.name);
    if (ex->name) snprintf(c->name, sizeof(c->name), "%s!%s", mod, win_api_str(t, ex->name));
    else snprintf(c->name, sizeof(c->name), "%s!#%u", mod, ex->ordinal);
    const u32 index = t->calls.count - 1;
    type_args(t, &t->calls.data[index], ex, e);
    if (t->pending.count >= MAX_PENDING) {
        memmove(t->pending.data, t->pending.data + 1, (t->pending.count - 1) * sizeof(WinApiPending));
        --t->pending.count;
    }
    vec_push(&t->pending, WinApiPending{ c->tid, index, t->calls.data[index].ret, e->cpu.gpr[EMU_RSP] });
}

// Previous code was the sample's image or memory outside any image (unpacked / injected code).
bool from_sample(const WinApiTrace* t) {
    if (!t->cur_hi) return false;
    return t->cur < 0 || t->cur_lo == t->sample_lo;
}

// The transition logic shared by the per-instruction hook and the stub hook.
void on_transition(WinApiTrace* t, Emu* e, u64 va) {
    const bool sample_caller = from_sample(t);
    if (t->pending.count) check_returns(t, e, va);
    const i32 mi = module_at(t, va);
    if (mi < 0) {
        // code outside images: remember its region so the next instructions there are not transitions
        EmuMemInfo info;
        t->cur = -1;
        if (emu_mem_query(&e->mem, va, &info) && info.size) {
            t->cur_lo = info.base;
            t->cur_hi = info.base + info.size;
        } else {
            t->cur_lo = va & ~0xFFFull;
            t->cur_hi = t->cur_lo + 0x1000;
        }
        return;
    }
    const WinApiMod m = t->mods.data[mi];
    t->cur = mi;
    t->cur_lo = m.lo;
    t->cur_hi = m.hi;
    if (t->mode != WIN_TRACE_ALL && (!sample_caller || m.lo == t->sample_lo)) return;
    WinApiExport* ex = export_at(t, m, va);
    if (ex) record(t, e, va, m, ex);
}

u32 on_insn(Emu* e, u64 va, void* user) {
    WinApiTrace* t = (WinApiTrace*)user;
    if (va >= t->cur_lo && va < t->cur_hi) return EMU_HOOK_CONTINUE;
    on_transition(t, e, va);
    return EMU_HOOK_CONTINUE;
}

}  // namespace

bool win_api_trace_start(WinProcess* p, WinApiTrace* t, u32 limit, u8 mode) {
    t->proc = p;
    t->limit = limit;
    t->mode = mode ? mode : WIN_TRACE_SAMPLE;
    t->cur = -1;
    if (p->boot) {
        t->sample_lo = p->boot->image_base;
        t->sample_hi = p->boot->image_base + p->boot->image_info.size;
    }
    add_cstr(t, "");
    t->libs = (TypeLibSet*)calloc(1, sizeof(TypeLibSet));
    if (t->libs && !typelibs_open(t->libs, ABI_WIN64)) {
        free(t->libs);
        t->libs = nullptr;
    }
    t->hook = emu_hook_code(p->emu, 0x10000, USER_TOP, on_insn, t);
    if (WinSandbox* s = win_sandbox(p)) s->trace = t;
    return t->hook != 0;
}

void win_api_trace_free(WinProcess* p, WinApiTrace* t) {
    if (t->hook && p && p->emu) emu_hook_code_remove(p->emu, t->hook);
    if (WinSandbox* s = p ? win_sandbox(p) : nullptr)
        if (s->trace == t) s->trace = nullptr;
    if (t->libs) {
        typelibs_close(t->libs);
        free(t->libs);
    }
    vec_free(&t->calls);
    vec_free(&t->args);
    vec_free(&t->mods);
    vec_free(&t->exports);
    vec_free(&t->names);
    vec_free(&t->pending);
    *t = {};
}

void win_api_trace_stub_hit(WinApiTrace* t, Emu* e, u64 va) {
    if (!t || !t->hook) return;
    if (!(va >= t->cur_lo && va < t->cur_hi)) on_transition(t, e, va);
    // The stub returns straight to the caller: make the next instruction a transition so the return is seen.
    t->cur_lo = t->cur_hi = 0;
    t->cur = -1;
}

u32 win_api_call_format(const WinApiTrace* t, const WinApiCall* c, char* out, u32 cap) {
    if (!cap) return 0;
    Buf b = { out, cap, 0 };
    out[0] = 0;
    put(&b, "%s(", c->name);
    if (c->typed) {
        for (u32 i = 0; i < c->arg_count; ++i) {
            const WinApiArg& a = t->args.data[c->arg_first + i];
            const char* n = win_api_str(t, a.name);
            put(&b, "%s%s%s%s", i ? ", " : "", n, *n ? "=" : "", win_api_str(t, a.value));
        }
    } else {
        put(&b, "%llX, %llX, %llX, %llX", (unsigned long long)c->args[0], (unsigned long long)c->args[1],
            (unsigned long long)c->args[2], (unsigned long long)c->args[3]);
    }
    put(&b, ")");
    if (c->ret_text) put(&b, " = %s", win_api_str(t, c->ret_text));
    else if (c->returned && !c->typed) put(&b, " = 0x%llX", (unsigned long long)c->rax);
    return b.n;
}
