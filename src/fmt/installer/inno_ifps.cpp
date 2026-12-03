// Inno Setup [Code]: the IFPS (RemObjects Pascal Script) image in TSetupHeader.CompiledCodeText. Only the header,
// type table and procedure table are walked, to report the script's procedure names (event procedures with their
// `<event('...')>` attribute); the bytecode itself is out of scope (docs/MANAGED.md §1). Written from the Pascal
// Script binary layout: header {'IFPS', build, types, procs, vars, main proc, import size}, types {base type (bit 7:
// exported name follows), per-type data, name, attributes}, procs {flags (1 external, 2 exported, 4 attributes) ...}.
#include "fmt/installer/inno.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

namespace {

struct IfRd {
    const u8* p;
    u64 n, pos;
    bool bad;
};
bool if_u8(IfRd* r, u8* v) {
    if (r->pos + 1 > r->n) { r->bad = true; return false; }
    *v = r->p[r->pos++];
    return true;
}
bool if_u32(IfRd* r, u32* v) {
    if (r->pos + 4 > r->n) { r->bad = true; return false; }
    memcpy(v, r->p + r->pos, 4);
    r->pos += 4;
    return true;
}
bool if_skip(IfRd* r, u64 k) {
    if (k > r->n - r->pos) { r->bad = true; return false; }
    r->pos += k;
    return true;
}

enum : u8 {
    BT_U8 = 1, BT_S8, BT_U16, BT_S16, BT_U32, BT_S32, BT_SINGLE, BT_DOUBLE, BT_EXTENDED, BT_STRING, BT_RECORD, BT_ARRAY,
    BT_POINTER, BT_PCHAR, BT_RESPOINTER, BT_VARIANT, BT_S64, BT_CHAR, BT_WIDESTRING, BT_WIDECHAR, BT_PROCPTR,
    BT_STATICARRAY, BT_SET, BT_CURRENCY, BT_CLASS, BT_INTERFACE, BT_NOTIFYVARIANT, BT_UNICODESTRING,
};

// One attribute list: count, then {name, field count, fields {type index, value}}. Returns false when a value has a
// type whose size is unknown. The string value of an EVENT attribute is copied to `event` (ASCII of UTF-16).
bool read_attributes(IfRd* r, const u8* bt, u32 types, char* event, u32 event_cap) {
    u32 count;
    if (!if_u32(r, &count) || count > 1000) return false;
    for (u32 i = 0; i < count; ++i) {
        u32 nl;
        if (!if_u32(r, &nl) || nl > r->n - r->pos) return false;
        const bool is_event = nl == 5 && !memcmp(r->p + r->pos, "EVENT", 5);
        r->pos += nl;
        u32 fields;
        if (!if_u32(r, &fields) || fields > 1000) return false;
        for (u32 f = 0; f < fields; ++f) {
            u32 ti;
            if (!if_u32(r, &ti) || ti >= types) return false;
            u32 len = 0;
            switch (bt[ti]) {
            case BT_U8: case BT_S8: case BT_CHAR: if_skip(r, 1); break;
            case BT_U16: case BT_S16: case BT_WIDECHAR: if_skip(r, 2); break;
            case BT_U32: case BT_S32: case BT_SINGLE: if_skip(r, 4); break;
            case BT_DOUBLE: case BT_S64: case BT_CURRENCY: if_skip(r, 8); break;
            case BT_EXTENDED: if_skip(r, 10); break;
            case BT_STRING: case BT_PCHAR:
                if (!if_u32(r, &len) || len > r->n - r->pos) return false;
                if (is_event && event && event_cap) {
                    u32 k = 0;
                    for (; k < len && k + 1 < event_cap; ++k) {
                        const u8 c = r->p[r->pos + k];
                        event[k] = c >= 32 && c < 127 ? (char)c : '?';
                    }
                    event[k] = 0;
                }
                r->pos += len;
                break;
            case BT_WIDESTRING: case BT_UNICODESTRING:
                if (!if_u32(r, &len) || (u64)len * 2 > r->n - r->pos) return false;
                if (is_event && event && event_cap) {
                    u32 k = 0;
                    for (; k < len && k + 1 < event_cap; ++k) {
                        const u8 c = r->p[r->pos + k * 2];
                        event[k] = c >= 32 && c < 127 && !r->p[r->pos + k * 2 + 1] ? (char)c : '?';
                    }
                    event[k] = 0;
                }
                r->pos += (u64)len * 2;
                break;
            default: return false;
            }
            if (r->bad) return false;
        }
    }
    return true;
}

}  // namespace

u32 inno_ifps_procs(const u8* p, u64 n, Arena* a, const char*** out) {
    *out = nullptr;
    if (n < 28 || memcmp(p, "IFPS", 4)) return 0;
    IfRd r = { p, n, 4, false };
    u32 build, types, procs, vars, main_proc, import_size;
    if_u32(&r, &build); if_u32(&r, &types); if_u32(&r, &procs); if_u32(&r, &vars); if_u32(&r, &main_proc); if_u32(&r, &import_size);
    if (r.bad || types > 100000 || procs > 100000) return 0;
    u8* bt = (u8*)arena_push(a, types ? types : 1, 1);
    if (!bt) return 0;
    for (u32 t = 0; t < types && !r.bad; ++t) {
        u8 b;
        if (!if_u8(&r, &b)) break;
        const bool named = b & 0x80;
        b &= 0x7F;
        bt[t] = b;
        u32 k;
        switch (b) {
        case BT_CLASS: case BT_PROCPTR:                         // class name / declaration
            if (if_u32(&r, &k)) if_skip(&r, k);
            break;
        case BT_INTERFACE: if_skip(&r, 16); break;              // GUID
        case BT_SET: if_u32(&r, &k); break;                     // bit size
        case BT_STATICARRAY: if_u32(&r, &k); if_u32(&r, &k); if (build >= 23) if_u32(&r, &k); break;
        case BT_ARRAY: if_u32(&r, &k); break;                   // element type
        case BT_RECORD: {
            u32 c;
            if (if_u32(&r, &c)) { if (c > 100000) r.bad = true; else if_skip(&r, (u64)c * 4); }
            break;
        }
        default: break;
        }
        if (named && if_u32(&r, &k)) if_skip(&r, k);
        if (build >= 21 && !read_attributes(&r, bt, t + 1, nullptr, 0)) r.bad = true;
    }
    if (r.bad) return 0;
    const char** names = arena_push_array<const char*>(a, procs ? procs : 1);
    if (!names) return 0;
    u32 count = 0;
    for (u32 i = 0; i < procs && !r.bad; ++i) {
        u8 flags;
        if (!if_u8(&r, &flags)) break;
        const char* name = nullptr;
        u32 name_len = 0;
        if (flags & 1) {            // external (imported) function: u8 name length + name, declaration when exported
            u8 nl;
            if (!if_u8(&r, &nl) || !if_skip(&r, nl)) break;
            u32 k;
            if (flags & 2) { if (if_u32(&r, &k)) if_skip(&r, k); }
        } else {
            u32 off, len;
            if (!if_u32(&r, &off) || !if_u32(&r, &len)) break;
            if (flags & 2) {        // exported: name + declaration
                u32 nl, dl;
                if (!if_u32(&r, &nl) || nl > n - r.pos) { r.bad = true; break; }
                name = (const char*)p + r.pos;
                name_len = nl;
                r.pos += nl;
                if (!if_u32(&r, &dl) || !if_skip(&r, dl)) break;
            }
        }
        char event[128] = "";
        if ((flags & 4) && !read_attributes(&r, bt, types, event, sizeof(event))) break;
        if (name && name_len && name[0] != '!') {       // "!MAIN": the main body
            char buf[400];
            snprintf(buf, sizeof(buf), event[0] ? "%.*s (event %s)" : "%.*s", (int)(name_len < 256 ? name_len : 256), name, event);
            names[count++] = arena_strdup(a, buf, strlen(buf));
        }
    }
    *out = names;
    return count;
}
