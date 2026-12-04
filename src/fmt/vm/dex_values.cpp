// Dex encoded values, annotations, try / catch tables, debug info and access flags (dex.h). Every read goes through
// a VmReader over the container; nesting is capped (DEX_MAX_DEPTH) and loops are bounded by the input size.
#include "fmt/vm/dex.h"
#include "fmt/vm/kotlin_meta.h"
#include "fmt/vm/reader.h"
#include "core/arena.h"
#include "core/vec.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

namespace {

struct Out {
    char* buf;
    u32 cap, n;
    void put(const char* s, u32 len) {
        if (!cap || n + 1 >= cap) return;
        if (len > cap - 1 - n) len = cap - 1 - n;
        memcpy(buf + n, s, len);
        n += len;
        buf[n] = 0;
    }
    void str(const char* s) { put(s, (u32)strlen(s)); }
    void fmt(const char* f, ...) {
        char t[128];
        va_list ap;
        va_start(ap, f);
        const int k = vsnprintf(t, sizeof(t), f, ap);
        va_end(ap);
        if (k > 0) put(t, (u32)(k < (int)sizeof(t) ? k : (int)sizeof(t) - 1));
    }
};

VmReader container(const u8* mem, const DexFile* f, u32 off) { return vr_make(mem + f->base, f->size, off); }

// Value bytes of an encoded_value: n = value_arg + 1 bytes, little-endian.
u64 read_le(VmReader* r, u32 n) {
    u64 v = 0;
    for (u32 i = 0; i < n; ++i) v |= (u64)vr_u8(r) << (8 * i);
    return v;
}
i64 sign_extend(u64 v, u32 bytes) {
    const u32 bits = bytes * 8;
    if (bits >= 64) return (i64)v;
    const u64 m = 1ull << (bits - 1);
    return (i64)((v ^ m) - m);
}

// Quoted, escaped UTF-8 text of a dex string (capped).
void put_string(Out* o, const u8* mem, const DexFile* f, u32 idx) {
    char t[512];
    const u32 n = dex_string_text(mem, f, idx, t, sizeof(t));
    o->str("\"");
    for (u32 i = 0; i < n; ++i) {
        const u8 c = (u8)t[i];
        if (c == '"' || c == '\\') { const char e[2] = { '\\', (char)c }; o->put(e, 2); }
        else if (c == '\n') o->str("\\n");
        else if (c == '\t') o->str("\\t");
        else if (c == '\r') o->str("\\r");
        else if (c < 0x20) o->fmt("\\u%04x", c);
        else o->put((const char*)&c, 1);
    }
    o->str("\"");
}

bool value_text(const u8* mem, const DexFile* f, VmReader* r, Out* o, u32 depth);

bool annotation_body(const u8* mem, const DexFile* f, VmReader* r, Out* o, u32 depth, u32* type_out) {
    const u32 type_idx = vr_uleb32(r);
    const u32 size = vr_uleb32(r);
    if (r->bad) return false;
    if (type_out) *type_out = type_idx;
    for (u32 i = 0; i < size; ++i) {
        if (r->bad || i > 4096) return false;
        if (i) o->str(", ");
        const u32 name = vr_uleb32(r);
        char t[256];
        dex_string_text(mem, f, name, t, sizeof(t));
        o->str(t);
        o->str("=");
        if (!value_text(mem, f, r, o, depth + 1)) return false;
    }
    return !r->bad;
}

bool value_text(const u8* mem, const DexFile* f, VmReader* r, Out* o, u32 depth) {
    if (depth > DEX_MAX_DEPTH) return false;
    const u8 hdr = vr_u8(r);
    if (r->bad) return false;
    const u8 type = hdr & 0x1F, arg = hdr >> 5;
    const u32 n = arg + 1u;
    char t[768];
    switch (type) {
        case 0x00: o->fmt("%d", (i8)vr_u8(r)); break;                                    // byte
        case 0x02: o->fmt("%d", (i32)sign_extend(read_le(r, n), n)); break;              // short
        case 0x03: {                                                                      // char
            const u32 c = (u32)read_le(r, n);
            if (c >= 0x20 && c < 0x7F && c != '\'' && c != '\\') o->fmt("'%c'", (char)c);
            else o->fmt("'\\u%04x'", c);
            break;
        }
        case 0x04: o->fmt("%d", (i32)sign_extend(read_le(r, n), n)); break;              // int
        case 0x06: o->fmt("%lldL", (long long)sign_extend(read_le(r, n), n)); break;     // long
        case 0x10: {                                                                      // float: zero-extended right
            if (arg > 3) return false;
            const u32 bits = (u32)(read_le(r, n) << (8 * (4 - n)));
            float x;
            memcpy(&x, &bits, 4);
            o->fmt("%gf", (double)x);
            break;
        }
        case 0x11: {
            const u64 bits = read_le(r, n) << (8 * (8 - n));
            double x;
            memcpy(&x, &bits, 8);
            o->fmt("%g", x);
            break;
        }
        case 0x15: dex_proto_text(mem, f, (u32)read_le(r, n), t, sizeof(t)); o->str(t); break;
        case 0x16: dex_method_handle_text(mem, f, (u32)read_le(r, n), t, sizeof(t)); o->str(t); break;
        case 0x17: put_string(o, mem, f, (u32)read_le(r, n)); break;
        case 0x18: dex_type_text(mem, f, (u32)read_le(r, n), t, sizeof(t)); o->str(t); break;
        case 0x19: dex_field_text(mem, f, (u32)read_le(r, n), false, t, sizeof(t)); o->str(t); break;
        case 0x1a: dex_method_text(mem, f, (u32)read_le(r, n), false, t, sizeof(t)); o->str(t); break;
        case 0x1b: o->str(".enum "); dex_field_text(mem, f, (u32)read_le(r, n), false, t, sizeof(t)); o->str(t); break;
        case 0x1c: {                                                                      // array
            const u32 count = vr_uleb32(r);
            o->str("{");
            for (u32 i = 0; i < count; ++i) {
                if (r->bad || i > 65536) return false;
                if (i) o->str(", ");
                if (!value_text(mem, f, r, o, depth + 1)) return false;
            }
            o->str("}");
            break;
        }
        case 0x1d: {                                                                      // annotation
            Out inner = { t, sizeof(t), 0 };
            t[0] = 0;
            u32 type_idx = DEX_NONE;
            if (!annotation_body(mem, f, r, &inner, depth + 1, &type_idx)) return false;
            char ty[256];
            dex_type_text(mem, f, type_idx, ty, sizeof(ty));
            o->str("@");
            o->str(ty);
            o->str("(");
            o->str(t);
            o->str(")");
            break;
        }
        case 0x1e: o->str("null"); break;
        case 0x1f: o->str(arg ? "true" : "false"); break;
        default: return false;
    }
    return !r->bad;
}

}  // namespace

bool dex_encoded_value_text(const u8* mem, const DexFile* f, VmReader* r, char* buf, u32 cap, u32 depth) {
    if (!cap) return false;
    buf[0] = 0;
    Out o = { buf, cap, 0 };
    return value_text(mem, f, r, &o, depth);
}

bool dex_encoded_value_skip(VmReader* r, u32 depth) {
    if (depth > DEX_MAX_DEPTH) return false;
    const u8 hdr = vr_u8(r);
    if (r->bad) return false;
    const u8 type = hdr & 0x1F, arg = hdr >> 5;
    switch (type) {
        case 0x00: vr_skip(r, 1); break;
        case 0x02: case 0x03: case 0x04: case 0x06: case 0x10: case 0x11: case 0x15: case 0x16: case 0x17: case 0x18:
        case 0x19: case 0x1a: case 0x1b:
            vr_skip(r, arg + 1u);
            break;
        case 0x1c: {
            const u32 n = vr_uleb32(r);
            for (u32 i = 0; i < n; ++i)
                if (r->bad || !dex_encoded_value_skip(r, depth + 1)) return false;
            break;
        }
        case 0x1d: {
            vr_uleb32(r);
            const u32 n = vr_uleb32(r);
            for (u32 i = 0; i < n; ++i) {
                vr_uleb32(r);
                if (r->bad || !dex_encoded_value_skip(r, depth + 1)) return false;
            }
            break;
        }
        case 0x1e: case 0x1f: break;
        default: return false;
    }
    return !r->bad;
}

// ---- annotations ----

namespace {

struct AnnCtx {
    const u8* mem;
    const DexFile* f;
    void (*fn)(void*, const DexAnnotation*);
    void* user;
    u32 count;
};

void report_set(AnnCtx* c, u32 set_off, u8 kind, u32 target, u32 param) {
    if (!set_off) return;
    VmReader r = container(c->mem, c->f, set_off);
    const u32 n = vr_u32(&r);
    for (u32 i = 0; i < n && !r.bad && i < 4096 && c->count < 65536; ++i) {
        const u32 off = vr_u32(&r);
        if (r.bad || !off) continue;
        VmReader a = container(c->mem, c->f, off);
        DexAnnotation x = {};
        x.target_kind = kind;
        x.target = target;
        x.param = param;
        x.visibility = vr_u8(&a);
        Out o = { x.text, sizeof(x.text), 0 };
        x.type_idx = DEX_NONE;
        if (!annotation_body(c->mem, c->f, &a, &o, 0, &x.type_idx) && x.type_idx == DEX_NONE) continue;
        ++c->count;
        c->fn(c->user, &x);
    }
}

}  // namespace

u32 dex_class_annotations(const u8* mem, const DexFile* f, u32 class_def, void (*fn)(void* user, const DexAnnotation* a),
                          void* user, bool class_only) {
    if (class_def >= f->h.class_defs_size) return 0;
    VmReader cd = container(mem, f, f->h.class_defs_off + class_def * 32 + 20);
    const u32 dir = vr_u32(&cd);
    if (cd.bad || !dir) return 0;
    AnnCtx c = { mem, f, fn, user, 0 };
    VmReader r = container(mem, f, dir);
    const u32 class_ann = vr_u32(&r), nf = vr_u32(&r), nm = vr_u32(&r), np = vr_u32(&r);
    if (r.bad) return 0;
    report_set(&c, class_ann, 0, class_def, 0);
    if (class_only) return c.count;
    for (u32 i = 0; i < nf && !r.bad && i < 65536; ++i) {
        const u32 idx = vr_u32(&r), off = vr_u32(&r);
        if (!r.bad) report_set(&c, off, 1, idx, 0);
    }
    for (u32 i = 0; i < nm && !r.bad && i < 65536; ++i) {
        const u32 idx = vr_u32(&r), off = vr_u32(&r);
        if (!r.bad) report_set(&c, off, 2, idx, 0);
    }
    for (u32 i = 0; i < np && !r.bad && i < 65536; ++i) {
        const u32 idx = vr_u32(&r), off = vr_u32(&r);
        if (r.bad || !off) continue;
        VmReader l = container(mem, f, off);
        const u32 n = vr_u32(&l);
        for (u32 k = 0; k < n && !l.bad && k < 256; ++k) {
            const u32 set = vr_u32(&l);
            if (!l.bad) report_set(&c, set, 3, idx, k);
        }
    }
    return c.count;
}

// ---- tries ----

u32 dex_tries(const u8* mem, const DexFile* f, u32 code_off, DexTry* out, u32 cap) {
    VmReader r = container(mem, f, code_off);
    vr_skip(&r, 6);
    const u32 tries = vr_u16(&r);
    vr_skip(&r, 4);
    const u32 insns = vr_u32(&r);
    if (r.bad || !tries) return 0;
    const u64 at = (u64)code_off + 16 + (u64)insns * 2 + ((insns & 1) ? 2 : 0);
    if (!vr_seek(&r, at)) return 0;
    const u64 list = at + (u64)tries * 8;
    for (u32 i = 0; i < tries; ++i) {
        const u32 start = vr_u32(&r), count = vr_u16(&r), hoff = vr_u16(&r);
        if (r.bad) return i < cap ? i : cap;
        if (i < cap) out[i] = DexTry{ start, count, (u32)(list + hoff) };
    }
    return tries;
}

u32 dex_try_handlers(const u8* mem, const DexFile* f, u32, const DexTry* t, DexCatch* out, u32 cap) {
    VmReader r = container(mem, f, t->handler_off);
    const i32 size = vr_sleb32(&r);
    if (r.bad || size < -65536 || size > 65536) return 0;
    const u32 typed = (u32)(size < 0 ? -size : size);
    u32 n = 0;
    for (u32 i = 0; i < typed; ++i) {
        const u32 type = vr_uleb32(&r), addr = vr_uleb32(&r);
        if (r.bad) return n < cap ? n : cap;
        if (n < cap) out[n] = DexCatch{ type, addr };
        ++n;
    }
    if (size <= 0) {
        const u32 addr = vr_uleb32(&r);
        if (r.bad) return n < cap ? n : cap;
        if (n < cap) out[n] = DexCatch{ DEX_NONE, addr };
        ++n;
    }
    return n;
}

// ---- debug info ----

bool dex_debug_info(const u8* mem, const DexFile* f, const DexModule* dm, u32 method, DexPosition* pos, u32 pos_cap,
                    u32* pos_count, DexLocal* locals, u32 loc_cap, u32* loc_count) {
    if (pos_count) *pos_count = 0;
    if (loc_count) *loc_count = 0;
    if (!dm || method >= dm->method_count) return false;
    const DexMethodInfo& mi = dm->methods[method];
    if (!mi.code_off || !mi.debug_off) return true;
    VmReader ci = container(mem, f, mi.code_off + 12);
    const u32 insns = vr_u32(&ci);
    VmReader r = container(mem, f, mi.debug_off);
    u32 line = vr_uleb32(&r);
    const u32 nparams = vr_uleb32(&r);
    if (r.bad || nparams > 65536) return false;
    const u32 nregs = mi.registers;

    // Locals state per register (bounded: registers <= 65535).
    struct Live { DexLocal l; bool live, set; };
    Live live_buf[256];
    Live* lv = nregs <= 256 ? live_buf : nullptr;     // more registers: locals are not tracked (positions still are)
    if (lv) memset(lv, 0, sizeof(Live) * (nregs ? nregs : 1));
    u32 nl = 0;
    auto emit = [&](const DexLocal& l) {
        if (locals && nl < loc_cap) locals[nl] = l;
        ++nl;
    };

    // Parameters: "this" (instance methods), then the proto's parameter types with the names of the header.
    DexMethodId id;
    const bool have_id = dex_method_id(mem, f, mi.method_idx, &id);
    u32 arg = nregs >= mi.ins ? nregs - mi.ins : 0;
    if (lv && have_id && !(mi.access & 0x0008)) {
        if (arg < nregs) {
            lv[arg].l = DexLocal{ arg, 0, 0, DEX_LOCAL_THIS, id.class_idx, DEX_NONE };
            lv[arg].live = lv[arg].set = true;
        }
        ++arg;
    }
    u32 ptypes = 0, plist = 0;
    if (have_id) {
        VmReader pr = container(mem, f, f->h.proto_ids_off + id.proto_idx * 12 + 8);
        plist = vr_u32(&pr);
        if (plist) {
            VmReader pl = container(mem, f, plist);
            ptypes = vr_u32(&pl);
            if (pl.bad) ptypes = 0;
        }
    }
    for (u32 i = 0; i < nparams; ++i) {
        const u32 name = vr_uleb32p1(&r);
        if (r.bad) return false;
        if (i >= ptypes) continue;
        VmReader tr = container(mem, f, plist + 4 + i * 2);
        const u32 type = vr_u16(&tr);
        char d[4] = {};
        dex_type_text(mem, f, type, d, sizeof(d));
        if (lv && arg < nregs) {
            lv[arg].l = DexLocal{ arg, 0, 0, name, type, DEX_NONE };
            lv[arg].live = lv[arg].set = true;
        }
        arg += (d[0] == 'J' || d[0] == 'D') ? 2 : 1;
    }

    u32 addr = 0, np = 0;
    for (u32 guard = 0; guard < (1u << 24); ++guard) {
        const u8 op = vr_u8(&r);
        if (r.bad) return false;
        switch (op) {
            case 0x00:                                          // END_SEQUENCE
                for (u32 k = 0; lv && k < nregs; ++k)
                    if (lv[k].live) { lv[k].l.end = insns; emit(lv[k].l); }
                if (pos_count) *pos_count = np;
                if (loc_count) *loc_count = nl;
                return true;
            case 0x01: addr += vr_uleb32(&r); break;
            case 0x02: line += (u32)vr_sleb32(&r); break;
            case 0x03: case 0x04: {
                const u32 reg = vr_uleb32(&r), name = vr_uleb32p1(&r), type = vr_uleb32p1(&r);
                const u32 sig = op == 0x04 ? vr_uleb32p1(&r) : DEX_NONE;
                if (r.bad) return false;
                if (!lv) break;
                if (reg >= nregs) return false;
                if (lv[reg].live) {
                    lv[reg].l.end = addr;
                    if (lv[reg].l.end) emit(lv[reg].l);       // empty ranges of generic parameters are not emitted
                }
                lv[reg].l = DexLocal{ reg, addr, 0, name, type, sig };
                lv[reg].live = lv[reg].set = true;
                break;
            }
            case 0x05: {
                const u32 reg = vr_uleb32(&r);
                if (!lv) break;
                if (reg >= nregs) return false;
                if (lv[reg].live) { lv[reg].l.end = addr; emit(lv[reg].l); lv[reg].live = false; }
                break;
            }
            case 0x06: {
                const u32 reg = vr_uleb32(&r);
                if (!lv) break;
                if (reg >= nregs) return false;
                if (!lv[reg].live && lv[reg].set) { lv[reg].l.start = addr; lv[reg].live = true; }
                break;
            }
            case 0x07: case 0x08: break;
            case 0x09: vr_uleb32(&r); break;
            default: {
                const u32 adj = op - 0x0Au;
                addr += adj / 15;
                line += (u32)(-4 + (i32)(adj % 15));
                if (pos && np < pos_cap) pos[np] = DexPosition{ addr, line };
                ++np;
                break;
            }
        }
    }
    return false;
}

// ---- access flags ----

u32 dex_access_text(u32 flags, u8 kind, char* buf, u32 cap) {
    static const char* const names[3][18] = {
        { "PUBLIC", "PRIVATE", "PROTECTED", "STATIC", "FINAL", "?", "?", "?", "?", "INTERFACE", "ABSTRACT", "?",
          "SYNTHETIC", "ANNOTATION", "ENUM", "?", "VERIFIED", "OPTIMIZED" },
        { "PUBLIC", "PRIVATE", "PROTECTED", "STATIC", "FINAL", "?", "VOLATILE", "TRANSIENT", "?", "?", "?", "?",
          "SYNTHETIC", "?", "ENUM", "?", "?", "?" },
        { "PUBLIC", "PRIVATE", "PROTECTED", "STATIC", "FINAL", "SYNCHRONIZED", "BRIDGE", "VARARGS", "NATIVE", "?",
          "ABSTRACT", "STRICT", "SYNTHETIC", "?", "?", "MIRANDA", "CONSTRUCTOR", "DECLARED_SYNCHRONIZED" },
    };
    if (!cap) return 0;
    buf[0] = 0;
    Out o = { buf, cap, 0 };
    for (u32 i = 0; i < 18; ++i)
        if (flags & (1u << i)) {
            if (o.n) o.str(" ");
            o.str(names[kind < 3 ? kind : 0][i]);
        }
    return o.n;
}

const char* dex_hiddenapi_name(u32 flags) {
    static const char* const names[] = { "whitelist", "greylist", "blacklist", "greylist-max-o", "greylist-max-p",
                                         "greylist-max-q", "greylist-max-r", "greylist-max-s" };
    return flags == DEX_NONE ? nullptr : names[flags & 7];
}

// ---- structured call_site / method_handle ----

bool dex_method_handle_info(const u8* mem, const DexFile* f, u32 idx, u16* kind, u32* target) {
    if (kind) *kind = 0xFFFF;
    if (target) *target = DEX_NONE;
    if (!mem || !f || idx >= f->method_handle_count) return false;
    const u32 at = f->method_handle_off + idx * 8;
    if (at > f->size || f->size - at < 8) return false;
    const u8* p = mem + f->base + at;
    u16 k = 0, tgt = 0;
    memcpy(&k, p, 2);
    memcpy(&tgt, p + 4, 2);
    if (kind) *kind = k;
    if (target) *target = tgt;
    return true;
}

bool dex_call_site_parse(const u8* mem, const DexFile* f, u32 idx, DexCallSite* out) {
    *out = {};
    out->bsm_handle = out->bsm_method = out->name_idx = out->proto_idx = DEX_NONE;
    out->bsm_kind = 0xFFFF;
    if (!mem || !f || idx >= f->call_site_count) return false;
    const u32 at = f->call_site_off + idx * 4;
    if (at > f->size || f->size - at < 4) return false;
    u32 off = 0;
    memcpy(&off, mem + f->base + at, 4);
    if (!off || off >= f->size) return false;
    VmReader r = container(mem, f, off);
    const u32 n = vr_uleb32(&r);
    if (r.bad || n < 3 || n > 256) return false;
    auto read_val = [&](u8* ty_out, u32* val_out) -> bool {
        const u8 hdr = vr_u8(&r);
        if (r.bad) return false;
        const u8 ty = hdr & 0x1Fu, arg = hdr >> 5;
        *ty_out = ty;
        *val_out = 0;
        switch (ty) {
            case 0x00: *val_out = (u32)(i32)(i8)vr_u8(&r); return !r.bad;
            case 0x02: case 0x04: *val_out = (u32)(i32)sign_extend(read_le(&r, arg + 1u), arg + 1u); return !r.bad;
            case 0x03: case 0x15: case 0x16: case 0x17: case 0x18: case 0x19: case 0x1a: case 0x1b:
                *val_out = (u32)read_le(&r, arg + 1u);
                return !r.bad;
            case 0x1e: *val_out = 0; return true;
            case 0x1f: *val_out = arg ? 1u : 0u; return true;
            default: {
                // Rewind 1 byte and skip complex values cleanly.
                if (r.pos > 0) --r.pos;
                return dex_encoded_value_skip(&r, 0);
            }
        }
    };
    u8 t0 = 0, t1 = 0, t2 = 0;
    u32 v0 = 0, v1 = 0, v2 = 0;
    if (!read_val(&t0, &v0) || !read_val(&t1, &v1) || !read_val(&t2, &v2)) return false;
    if (t0 == 0x16) {
        out->bsm_handle = v0;
        u16 mk = 0;
        u32 mt = DEX_NONE;
        if (dex_method_handle_info(mem, f, v0, &mk, &mt)) {
            out->bsm_kind = mk;
            if (mk >= 4 && mk <= 8) out->bsm_method = mt;
        }
    }
    if (t1 == 0x17) out->name_idx = v1;
    if (t2 == 0x15) out->proto_idx = v2;
    for (u32 i = 3; i < n && !r.bad; ++i) {
        u8 ty = 0;
        u32 val = 0;
        if (!read_val(&ty, &val)) break;
        if (out->arg_count < ARRAY_COUNT(out->args)) out->args[out->arg_count++] = DexCallSiteArg{ ty, val };
    }
    return out->bsm_handle != DEX_NONE && out->proto_idx != DEX_NONE;
}

// ---- structured Lkotlin/Metadata; and Ldalvik/annotation/Signature; ----

namespace {

// Finds the annotation_set_item offset for (class_def, target_kind, target_idx):
// target_kind: 0 class, 1 field (field_idx), 2 method (method_idx).
u32 find_ann_set(const u8* mem, const DexFile* f, u32 class_def, u8 target_kind, u32 target_idx) {
    if (!mem || !f || class_def >= f->h.class_defs_size) return 0;
    VmReader cd = container(mem, f, f->h.class_defs_off + class_def * 32 + 20);
    const u32 dir = vr_u32(&cd);
    if (cd.bad || !dir) return 0;
    VmReader r = container(mem, f, dir);
    const u32 class_ann = vr_u32(&r), nf = vr_u32(&r), nm = vr_u32(&r), np = vr_u32(&r);
    (void)np;
    if (r.bad) return 0;
    if (target_kind == 0) return class_ann;
    if (target_kind == 1) {
        for (u32 i = 0; i < nf && !r.bad && i < 65536; ++i) {
            const u32 idx = vr_u32(&r), off = vr_u32(&r);
            if (!r.bad && idx == target_idx) return off;
        }
        return 0;
    }
    if (target_kind == 2) {
        if (!vr_skip(&r, (u64)nf * 8)) return 0;
        for (u32 i = 0; i < nm && !r.bad && i < 65536; ++i) {
            const u32 idx = vr_u32(&r), off = vr_u32(&r);
            if (!r.bad && idx == target_idx) return off;
        }
    }
    return 0;
}

}  // namespace

bool dex_kotlin_meta(const u8* mem, const DexFile* f, u32 class_def, Arena* arena, KotlinMeta* out) {
    *out = {};
    if (!mem || !f || !arena) return false;
    const u32 set_off = find_ann_set(mem, f, class_def, 0, class_def);
    if (!set_off) return false;
    VmReader sr = container(mem, f, set_off);
    const u32 n = vr_u32(&sr);
    char ty[64];
    for (u32 i = 0; i < n && !sr.bad && i < 1024; ++i) {
        const u32 off = vr_u32(&sr);
        if (sr.bad || !off) continue;
        VmReader a = container(mem, f, off);
        vr_u8(&a);                                      // visibility
        const u32 type_idx = vr_uleb32(&a);
        const u32 size = vr_uleb32(&a);
        if (a.bad) continue;
        if (!dex_type_text(mem, f, type_idx, ty, sizeof(ty)) || strcmp(ty, "Lkotlin/Metadata;")) continue;

        KotlinRaw raw = {};
        Vec<const u8*> d1_ptrs = {};
        Vec<u32> d1_lens = {};
        Vec<const char*> d2_strs = {};
        for (u32 k = 0; k < size && !a.bad && k < 64; ++k) {
            const u32 name_idx = vr_uleb32(&a);
            char key[32];
            dex_string_text(mem, f, name_idx, key, sizeof(key));
            const u64 vpos = a.pos;
            const u8 hdr = vr_u8(&a);
            if (a.bad) break;
            const u8 vty = hdr & 0x1Fu, varg = hdr >> 5;
            if (!strcmp(key, "k") && vty == 0x04) {
                raw.kind = (u8)sign_extend(read_le(&a, varg + 1u), varg + 1u);
            } else if ((!strcmp(key, "d1") || !strcmp(key, "d2") || !strcmp(key, "mv")) && vty == 0x1c) {
                const bool is_d1 = !strcmp(key, "d1");
                const bool is_d2 = !strcmp(key, "d2");
                const bool is_mv = !strcmp(key, "mv");
                const u32 cnt = vr_uleb32(&a);
                for (u32 e = 0; e < cnt && !a.bad && e < 65536; ++e) {
                    const u64 ep = a.pos;
                    const u8 eh = vr_u8(&a);
                    const u8 et = eh & 0x1Fu, ea = eh >> 5;
                    if (is_d1 && et == 0x17 && d1_ptrs.count < 4096) {
                        const u32 sid = (u32)read_le(&a, ea + 1u);
                        const u8* sb = nullptr;
                        u32 slen = 0;
                        if (!a.bad && dex_string(mem, f, sid, &sb, &slen, nullptr, nullptr)) {
                            vec_push(&d1_ptrs, sb);
                            vec_push(&d1_lens, slen);
                        }
                    } else if (is_d2 && et == 0x17 && d2_strs.count < 65536) {
                        const u32 sid = (u32)read_le(&a, ea + 1u);
                        const u8* sb = nullptr;
                        u32 slen = 0;
                        if (!a.bad && dex_string(mem, f, sid, &sb, &slen, nullptr, nullptr)) {
                            char* copy = arena_push_array<char>(arena, slen + 4);
                            if (copy) {
                                mutf8_to_utf8(sb, slen, copy, slen + 4, nullptr);
                                vec_push(&d2_strs, (const char*)copy);
                            } else {
                                vec_push(&d2_strs, (const char*)"");
                            }
                        } else {
                            vec_push(&d2_strs, (const char*)"");
                        }
                    } else if (is_mv && et == 0x04 && raw.mv_count < 3) {
                        raw.mv[raw.mv_count++] = (i32)sign_extend(read_le(&a, ea + 1u), ea + 1u);
                    } else {
                        a.pos = ep;
                        if (!dex_encoded_value_skip(&a, 0)) break;
                    }
                }
            } else {
                a.pos = vpos;
                if (!dex_encoded_value_skip(&a, 0)) break;
            }
        }
        raw.d1 = d1_ptrs.data;
        raw.d1_len = d1_lens.data;
        raw.d1_count = d1_ptrs.count;
        raw.d2 = d2_strs.data;
        raw.d2_count = d2_strs.count;
        const bool ok = !a.bad && kotlin_meta_decode(&raw, arena, out);
        vec_free(&d1_ptrs);
        vec_free(&d1_lens);
        vec_free(&d2_strs);
        return ok;
    }
    return false;
}

bool dex_member_signature(const u8* mem, const DexFile* f, u32 class_def, u8 target_kind, u32 target_idx, char* buf, u32 cap) {
    if (!cap) return false;
    buf[0] = 0;
    const u32 set_off = find_ann_set(mem, f, class_def, target_kind, target_idx);
    if (!set_off) return false;
    VmReader sr = container(mem, f, set_off);
    const u32 n = vr_u32(&sr);
    char ty[64];
    for (u32 i = 0; i < n && !sr.bad && i < 1024; ++i) {
        const u32 off = vr_u32(&sr);
        if (sr.bad || !off) continue;
        VmReader a = container(mem, f, off);
        vr_u8(&a);
        const u32 type_idx = vr_uleb32(&a);
        const u32 size = vr_uleb32(&a);
        if (a.bad) continue;
        if (!dex_type_text(mem, f, type_idx, ty, sizeof(ty)) || strcmp(ty, "Ldalvik/annotation/Signature;")) continue;
        Out o = { buf, cap, 0 };
        for (u32 k = 0; k < size && !a.bad && k < 16; ++k) {
            const u32 name_idx = vr_uleb32(&a);
            char key[32];
            dex_string_text(mem, f, name_idx, key, sizeof(key));
            const u64 vpos = a.pos;
            const u8 hdr = vr_u8(&a);
            if (!strcmp(key, "value") && (hdr & 0x1Fu) == 0x1c) {
                const u32 cnt = vr_uleb32(&a);
                char part[512];
                for (u32 e = 0; e < cnt && !a.bad && e < 256; ++e) {
                    const u8 eh = vr_u8(&a);
                    if ((eh & 0x1Fu) != 0x17) return false;
                    const u32 sid = (u32)read_le(&a, (eh >> 5) + 1u);
                    if (a.bad) return false;
                    const u32 plen = dex_string_text(mem, f, sid, part, sizeof(part));
                    o.put(part, plen);
                }
                return o.n > 0;
            }
            a.pos = vpos;
            if (!dex_encoded_value_skip(&a, 0)) break;
        }
        return false;
    }
    return false;
}
