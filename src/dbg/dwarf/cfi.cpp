// .eh_frame / .debug_frame / .eh_frame_hdr parser, CFA rule interpreter and .gcc_except_table (LSDA) parser.
#include "dbg/dwarf/cfi.h"
#include "dbg/dwarf/cursor.h"
#include "core/sort.h"
#include "core/timer.h"
#include "core/vec.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum : u8 { PE_OMIT = 0xFF, PE_INDIRECT = 0x80 };

static void cfi_warn(Cfi* c, const char* fmt, ...) {
    const size_t n = strlen(c->warnings);
    if (n + 4 >= sizeof(c->warnings)) return;
    char msg[128];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof(msg), fmt, ap);
    va_end(ap);
    if (strstr(c->warnings, msg)) return;
    snprintf(c->warnings + n, sizeof(c->warnings) - n, "%s%s", n ? "; " : "", msg);
}

namespace {
struct EncCtx {
    const DwSection* sec;       // section the encoded value lives in (pcrel base)
    u64 data_base, func_base, text_base;
    CfiReadFn read;
    void* user;
    u8 addr_size;
    bool unread;                // an indirect pointer could not be read
};
}  // namespace

static u32 enc_size(u8 enc, u8 addr_size) {
    switch (enc & 0x0F) {
    case 0x00: return addr_size;
    case 0x02: case 0x0A: return 2;
    case 0x03: case 0x0B: return 4;
    case 0x04: case 0x0C: return 8;
    default: return 0;          // leb128: variable
    }
}

// Reads a DW_EH_PE-encoded pointer. `raw` skips the application (pc_range values).
static bool read_encoded(Cur* c, u8 enc, EncCtx* x, u64* out, bool raw = false) {
    *out = 0;
    if (enc == PE_OMIT) return true;
    const u8* at = c->p;
    u64 v;
    switch (enc & 0x0F) {
    case 0x00: v = cur_uN(c, x->addr_size); break;
    case 0x01: v = cur_uleb(c); break;
    case 0x02: v = cur_u16(c); break;
    case 0x03: v = cur_u32(c); break;
    case 0x04: v = cur_u64(c); break;
    case 0x09: v = (u64)cur_sleb(c); break;
    case 0x0A: v = (u64)(i64)(i16)cur_u16(c); break;
    case 0x0B: v = (u64)(i64)(i32)cur_u32(c); break;
    case 0x0C: v = cur_u64(c); break;
    default: c->bad = true; return false;
    }
    if (c->bad) return false;
    if (!raw) {
        switch (enc & 0x70) {
        case 0x00: break;
        case 0x10: v += x->sec->addr + (u64)(at - x->sec->data); break;
        case 0x20: v += x->text_base; break;
        case 0x30: v += x->data_base; break;
        case 0x40: v += x->func_base; break;
        default: c->bad = true; return false;   // aligned / unknown
        }
    }
    if (x->addr_size == 4) v &= 0xFFFFFFFFull;
    if (!raw && (enc & PE_INDIRECT)) {
        u8 buf[8] = {};
        if (x->read && x->read(x->user, v, buf, x->addr_size)) {
            u64 p = 0;
            memcpy(&p, buf, x->addr_size);
            v = p;
        } else {
            x->unread = true;               // keep the address of the pointer slot
        }
    }
    *out = v;
    return true;
}

// ---- entries ----------------------------------------------------------------------------------------------------

namespace {
struct Entry {
    u64 off, body, end;         // entry start, after the CIE id / pointer, end (section offsets)
    u64 cie_off;
    bool is_cie;
};
}  // namespace

static bool next_entry(const DwSection* s, u64 off, bool eh, Entry* e) {
    if (off + 4 > s->size) return false;
    Cur c = cur_make(s->data + off, s->size - off);
    const u32 l32 = cur_u32(&c);
    if (l32 == 0) return false;                         // terminator
    u32 osz = 4;
    u64 len = l32;
    if (l32 == 0xFFFFFFFFu) { len = cur_u64(&c); osz = 8; }
    const u32 id_size = eh ? 4 : osz;                   // .eh_frame CIE_id / CIE_pointer is always 4 bytes (LSB)
    if (c.bad || len > cur_left(&c) || len < id_size) return false;
    const u64 id_at = off + (osz == 8 ? 12 : 4);
    e->off = off;
    e->end = id_at + len;
    const u64 id = cur_uN(&c, id_size);
    e->body = id_at + id_size;
    if (eh) {
        e->is_cie = id == 0;
        e->cie_off = id_at - id;                        // CIE pointer is relative to its own position
        if (id > id_at) e->cie_off = ~0ull;
    } else {
        e->is_cie = osz == 8 ? id == ~0ull : id == 0xFFFFFFFFull;
        e->cie_off = id;
    }
    return true;
}

struct CieKey { u64 off; u32 id; u8 sec; };

namespace {
struct Build {
    Cfi* c;
    const DwarfSections* secs;
    Vec<CfiCie> cies;
    Vec<CieKey> cie_keys;
    Vec<CfiFde> fdes;
    Vec<CfiHdrEntry> hdr;
    Vec<Lsda> lsdas;
    Vec<LsdaSite> sites;
    Vec<LsdaAction> actions;
    Vec<u64> types;
    CfiReadFn read;
    void* user;
    u32 cie_first;              // first cie_keys entry of the section being parsed
    bool oom;
};
}  // namespace

static EncCtx make_ctx(const Build* b, const DwSection* s, u8 addr_size) {
    EncCtx x = {};
    x.sec = s;
    x.text_base = b->secs->sec[DWS_TEXT].addr;
    x.data_base = 0;
    x.read = b->read;
    x.user = b->user;
    x.addr_size = addr_size;
    return x;
}

static void parse_cie(Build* b, u8 sec, const Entry* e) {
    const DwSection* s = &b->secs->sec[sec];
    Cur c = cur_make(s->data + e->body, e->end - e->body);
    CfiCie cie = {};
    cie.offset = e->off;
    cie.sec = sec;
    cie.addr_size = b->secs->addr_size ? b->secs->addr_size : 8;
    cie.lsda_enc = PE_OMIT;
    cie.fde_enc = 0;
    cie.version = cur_u8(&c);
    u32 alen;
    const char* aug = cur_cstr(&c, &alen);
    if (c.bad || !aug || (cie.version != 1 && cie.version != 3 && cie.version != 4)) { cfi_warn(b->c, "bad CIE"); return; }
    if (strstr(aug, "eh")) { cfi_warn(b->c, "unsupported CIE augmentation"); return; }
    if (cie.version >= 4) {
        const u8 asz = cur_u8(&c);
        cur_u8(&c);                                     // segment selector size
        if (asz == 4 || asz == 8) cie.addr_size = asz;
    }
    const u64 ca = cur_uleb(&c);
    cie.code_align = ca > 0xFFFFFFFFull ? 0xFFFFFFFFu : (u32)ca;
    const i64 da = cur_sleb(&c);
    cie.data_align = da < -0x7FFFFFFF || da > 0x7FFFFFFF ? 0 : (i32)da;
    cie.ra_reg = (sec == DWS_EH_FRAME || cie.version >= 3) ? (u32)cur_uleb(&c) : cur_u8(&c);
    if (aug[0] == 'z') {
        cie.flags |= CIEF_AUG_Z;
        const u64 alen2 = cur_uleb(&c);
        if (c.bad || alen2 > cur_left(&c)) { cfi_warn(b->c, "bad CIE augmentation"); return; }
        const u8* aend = c.p + alen2;
        Cur a = { c.p, aend, false };
        EncCtx x = make_ctx(b, s, cie.addr_size);
        for (const char* p = aug + 1; *p && !a.bad; ++p) {
            if (*p == 'L') cie.lsda_enc = cur_u8(&a);
            else if (*p == 'R') cie.fde_enc = cur_u8(&a);
            else if (*p == 'S') cie.flags |= CIEF_SIGNAL;
            else if (*p == 'P') {
                const u8 penc = cur_u8(&a);
                read_encoded(&a, penc, &x, &cie.personality);
                cie.flags |= CIEF_HAS_PERSONALITY;
                if (x.unread) cie.flags |= CIEF_UNREAD_PERSONALITY;
            } else if (*p != 'B' && *p != 'G') break;   // unknown letter: the rest of the data is skipped
        }
        c.p = aend;
    } else if (aug[0]) {
        cfi_warn(b->c, "unknown CIE augmentation '%s'", aug);
        return;
    }
    if (c.bad) { cfi_warn(b->c, "truncated CIE"); return; }
    cie.insn_off = (u32)(c.p - s->data);
    cie.insn_len = (u32)(e->end - (u64)(c.p - s->data));
    const u32 id = b->cies.count;
    if (!vec_push(&b->cies, cie) || !vec_push(&b->cie_keys, CieKey{ e->off, id, sec })) b->oom = true;
}

static u32 cie_lookup(const Build* b, u8 sec, u64 off) {
    u32 lo = b->cie_first, hi = b->cie_keys.count;
    while (lo < hi) {                                   // this section's keys, appended in offset order
        const u32 mid = (lo + hi) / 2;
        if (b->cie_keys.data[mid].off < off) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->cie_keys.count && b->cie_keys.data[lo].sec == sec && b->cie_keys.data[lo].off == off
               ? b->cie_keys.data[lo].id : CFI_NONE;
}

static void parse_fde(Build* b, u8 sec, const Entry* e) {
    const DwSection* s = &b->secs->sec[sec];
    const u32 ci = cie_lookup(b, sec, e->cie_off);
    if (ci == CFI_NONE) { cfi_warn(b->c, "FDE without a valid CIE"); return; }
    const CfiCie* cie = &b->cies.data[ci];
    Cur c = cur_make(s->data + e->body, e->end - e->body);
    EncCtx x = make_ctx(b, s, cie->addr_size);
    CfiFde f = {};
    f.offset = e->off;
    f.cie = ci;
    f.sec = sec;
    f.lsda_id = CFI_NONE;
    u64 range;
    read_encoded(&c, cie->fde_enc, &x, &f.lo);
    read_encoded(&c, cie->fde_enc & 0x0F, &x, &range, true);
    if (cie->flags & CIEF_AUG_Z) {
        const u64 alen = cur_uleb(&c);
        if (c.bad || alen > cur_left(&c)) { cfi_warn(b->c, "bad FDE augmentation"); return; }
        const u8* aend = c.p + alen;
        if (alen && cie->lsda_enc != PE_OMIT) {
            Cur a = { c.p, aend, false };
            read_encoded(&a, cie->lsda_enc, &x, &f.lsda);
        }
        c.p = aend;
    }
    if (c.bad) { cfi_warn(b->c, "truncated FDE"); return; }
    const u64 amax = cie->addr_size == 4 ? 0xFFFFFFFFull : ~0ull;
    f.hi = f.lo + range;
    // Discarded code: empty, tombstone, or address 0 in a linked image (objects legitimately start at 0).
    if (range == 0 || (f.lo == 0 && b->secs->image_base != 0) || f.lo >= amax - 1 || f.hi < f.lo || (cie->addr_size == 4 && f.hi > amax + 1)) {
        ++b->c->dead_fdes;
        return;
    }
    f.insn_off = (u32)(c.p - s->data);
    f.insn_len = (u32)(e->end - (u64)(c.p - s->data));
    if (!vec_push(&b->fdes, f)) b->oom = true;
}

static void parse_frames(Build* b, u8 sec) {
    const DwSection* s = &b->secs->sec[sec];
    if (!s->data || s->size < 8 || s->size > 0xFFFFFFFFull) return;
    const bool eh = sec == DWS_EH_FRAME;
    b->cie_first = b->cie_keys.count;
    Entry e;
    u32 guard = 0;
    for (u64 off = 0; next_entry(s, off, eh, &e) && guard < 10000000; off = e.end, ++guard)
        if (e.is_cie) parse_cie(b, sec, &e);
    guard = 0;
    for (u64 off = 0; next_entry(s, off, eh, &e) && guard < 10000000 && !b->oom; off = e.end, ++guard)
        if (!e.is_cie) parse_fde(b, sec, &e);
}

static void parse_hdr(Build* b) {
    const DwSection* s = &b->secs->sec[DWS_EH_FRAME_HDR];
    if (!s->data || s->size < 4) return;
    Cur c = cur_make(s->data, s->size);
    const u8 version = cur_u8(&c);
    const u8 ptr_enc = cur_u8(&c), count_enc = cur_u8(&c), table_enc = cur_u8(&c);
    if (version != 1) { cfi_warn(b->c, "eh_frame_hdr version %u", version); return; }
    EncCtx x = make_ctx(b, s, b->secs->addr_size ? b->secs->addr_size : 8);
    x.data_base = s->addr;
    u64 ehp, count = 0;
    read_encoded(&c, ptr_enc & 0x7F, &x, &ehp);
    if (count_enc != PE_OMIT) read_encoded(&c, count_enc & 0x7F, &x, &count);
    const u32 esz = enc_size(table_enc, x.addr_size);
    if (c.bad || table_enc == PE_OMIT || !esz) return;
    if (count > cur_left(&c) / (2 * esz)) { cfi_warn(b->c, "eh_frame_hdr table truncated"); count = cur_left(&c) / (2 * esz); }
    for (u64 i = 0; i < count && !c.bad; ++i) {
        CfiHdrEntry h;
        read_encoded(&c, table_enc & 0x7F, &x, &h.lo);
        read_encoded(&c, table_enc & 0x7F, &x, &h.fde_addr);
        if (!c.bad && !vec_push(&b->hdr, h)) { b->oom = true; return; }
    }
}

// ---- LSDA -------------------------------------------------------------------------------------------------------

static void parse_lsda(Build* b, CfiFde* f) {
    const DwSection* s = &b->secs->sec[DWS_EXCEPT_TABLE];
    if (!s->data || f->lsda < s->addr || f->lsda - s->addr >= s->size) return;
    const u64 off = f->lsda - s->addr;
    // Neighbouring FDEs may share one LSDA (a duplicate further away is just parsed twice).
    for (u32 i = b->lsdas.count > 8 ? b->lsdas.count - 8 : 0; i < b->lsdas.count; ++i)
        if (b->lsdas.data[i].addr == f->lsda) { f->lsda_id = i; return; }
    Cur c = cur_make(s->data + off, s->size - off);
    EncCtx x = make_ctx(b, s, b->cies.data[f->cie].addr_size);
    x.func_base = f->lo;
    Lsda l = {};
    l.addr = f->lsda;
    l.lpstart = f->lo;
    const u8 lp_enc = cur_u8(&c);
    if (lp_enc != PE_OMIT) read_encoded(&c, lp_enc, &x, &l.lpstart);
    l.ttype_enc = cur_u8(&c);
    const u8* ttype_base = nullptr;
    if (l.ttype_enc != PE_OMIT) {
        const u64 toff = cur_uleb(&c);
        if (!c.bad && toff <= cur_left(&c)) ttype_base = c.p + toff;
    }
    const u8 cs_enc = cur_u8(&c);
    const u64 cs_len = cur_uleb(&c);
    if (c.bad || cs_len > cur_left(&c)) { cfi_warn(b->c, "bad LSDA header"); return; }
    const u8* cs_end = c.p + cs_len;
    const u8* actions = cs_end;
    const u8* limit = ttype_base && ttype_base > actions ? ttype_base : s->data + s->size;
    l.first_site = b->sites.count;
    l.first_action = b->actions.count;
    l.first_type = b->types.count;

    Vec<u64> act_off = {};                              // action byte offset per action id of this LSDA
    i64 max_filter = 0;
    Cur cs = { c.p, cs_end, false };
    for (u32 n = 0; cs.p < cs.end && !cs.bad && n < 65536 && !b->oom; ++n) {
        u64 start, len, lp;
        read_encoded(&cs, cs_enc, &x, &start, true);
        read_encoded(&cs, cs_enc, &x, &len, true);
        read_encoded(&cs, cs_enc, &x, &lp, true);
        const u64 action = cur_uleb(&cs);
        if (cs.bad) break;
        LsdaSite site = { f->lo + start, f->lo + start + len, lp ? l.lpstart + lp : 0, CFI_NONE };
        // Action chain: collect offsets first, then link from the end.
        u64 chain[64];
        u32 clen = 0;
        if (action) {
            u64 ao = action - 1;
            while (clen < 64) {
                if (ao >= (u64)(limit - actions)) break;
                chain[clen++] = ao;
                Cur a = { actions + ao, limit, false };
                cur_sleb(&a);
                const u64 disp_at = (u64)(a.p - actions);
                const i64 disp = cur_sleb(&a);
                if (a.bad || disp == 0) break;
                const i64 next = (i64)disp_at + disp;
                if (next < 0) break;
                ao = (u64)next;
                bool seen = false;
                for (u32 k = 0; k < clen; ++k) seen |= chain[k] == ao;
                if (seen) break;
            }
        }
        u32 next_id = CFI_NONE;
        for (u32 k = clen; k-- > 0;) {
            u32 id = CFI_NONE;
            for (u32 j = 0; j < act_off.count; ++j)
                if (act_off.data[j] == chain[k]) { id = l.first_action + j; break; }
            if (id == CFI_NONE) {
                Cur a = { actions + chain[k], limit, false };
                LsdaAction act = {};
                act.filter = cur_sleb(&a);
                act.next = next_id;
                act.type = CFI_NONE;
                if (act.filter > max_filter) max_filter = act.filter;
                id = b->actions.count;
                if (!vec_push(&b->actions, act) || !vec_push(&act_off, chain[k])) { b->oom = true; break; }
            }
            next_id = id;
        }
        site.action = next_id;
        if (!vec_push(&b->sites, site)) b->oom = true;
    }
    // Type table: entry i (1-based) sits at ttype_base - i * size, read backwards.
    const u32 tsz = enc_size(l.ttype_enc, x.addr_size);
    if (ttype_base && tsz && max_filter > 0) {
        const u64 n = max_filter > 4096 ? 4096 : (u64)max_filter;
        for (u64 i = 1; i <= n && !b->oom; ++i) {
            u64 v = 0;
            if ((u64)(ttype_base - s->data) >= i * tsz) {
                Cur t = { ttype_base - i * tsz, ttype_base - (i - 1) * tsz, false };
                x.unread = false;
                read_encoded(&t, l.ttype_enc, &x, &v);
            }
            if (!vec_push(&b->types, v)) b->oom = true;
        }
    }
    l.site_count = b->sites.count - l.first_site;
    l.action_count = b->actions.count - l.first_action;
    l.type_count = b->types.count - l.first_type;
    for (u32 i = l.first_action; i < b->actions.count; ++i) {
        LsdaAction* a = &b->actions.data[i];
        if (a->filter > 0 && (u64)a->filter <= l.type_count) a->type = l.first_type + (u32)a->filter - 1;
    }
    vec_free(&act_off);
    f->lsda_id = b->lsdas.count;
    if (!vec_push(&b->lsdas, l)) b->oom = true;
}

// ---- assembly ---------------------------------------------------------------------------------------------------

template <class T> static bool freeze(Arena* a, Vec<T>* v, T** out, u32* count) {
    *count = v->count;
    *out = nullptr;
    if (v->count) {
        *out = arena_push_array<T>(a, v->count);
        if (!*out) return false;
        memcpy(*out, v->data, (size_t)v->count * sizeof(T));
    }
    vec_free(v);
    return true;
}

bool cfi_parse(Cfi* c, const DwarfSections* secs, CfiReadFn read, void* read_user) {
    *c = {};
    const f64 t0 = timer_now();
    if (!secs || (!secs->sec[DWS_EH_FRAME].data && !secs->sec[DWS_FRAME].data)) return false;
    if (!arena_init(&c->arena, 16 * GiB)) return false;
    c->secs = secs;
    Build* b = (Build*)calloc(1, sizeof(Build));
    if (!b) { arena_free(&c->arena); return false; }
    b->c = c;
    b->secs = secs;
    b->read = read;
    b->user = read_user;
    parse_frames(b, DWS_EH_FRAME);
    parse_frames(b, DWS_FRAME);
    parse_hdr(b);

    // Sort by start; for duplicates keep the first (.eh_frame was appended first, radix sort is stable).
    if (b->fdes.count > 1) {
        CfiFde* tmp = (CfiFde*)malloc((size_t)b->fdes.count * sizeof(CfiFde));
        if (tmp) {
            radix_sort(b->fdes.data, tmp, b->fdes.count, [](const CfiFde& f) { return f.lo; });
            free(tmp);
            u32 n = 0;
            for (u32 i = 0; i < b->fdes.count; ++i)
                if (n == 0 || b->fdes.data[n - 1].lo != b->fdes.data[i].lo) b->fdes.data[n++] = b->fdes.data[i];
            b->fdes.count = n;
        } else b->oom = true;
    }
    for (u32 i = 0; i < b->fdes.count && !b->oom; ++i)
        if (b->fdes.data[i].lsda) parse_lsda(b, &b->fdes.data[i]);

    bool ok = !b->oom;
    Arena* a = &c->arena;
    ok = ok && freeze(a, &b->cies, &c->cies, &c->cie_count) && freeze(a, &b->fdes, &c->fdes, &c->fde_count) &&
         freeze(a, &b->hdr, &c->hdr, &c->hdr_count) && freeze(a, &b->lsdas, &c->lsdas, &c->lsda_count) &&
         freeze(a, &b->sites, &c->lsda_sites, &c->lsda_site_count) &&
         freeze(a, &b->actions, &c->lsda_actions, &c->lsda_action_count) &&
         freeze(a, &b->types, &c->lsda_types, &c->lsda_type_count);
    vec_free(&b->cies); vec_free(&b->cie_keys); vec_free(&b->fdes); vec_free(&b->hdr); vec_free(&b->lsdas);
    vec_free(&b->sites); vec_free(&b->actions); vec_free(&b->types);
    free(b);
    if (!ok) {
        arena_free(&c->arena);
        *c = {};
        return false;
    }
    c->parse_ms = (timer_now() - t0) * 1000.0;
    return true;
}

void cfi_free(Cfi* c) {
    arena_free(&c->arena);
    *c = {};
}

const CfiFde* cfi_fde_at(const Cfi* c, u64 addr) {
    u32 lo = 0, hi = c->fde_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (c->fdes[mid].lo <= addr) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return nullptr;
    const CfiFde* f = &c->fdes[lo - 1];
    return addr < f->hi ? f : nullptr;
}

u32 eh_frame_function_starts(const Cfi* c, u64* out, u32 cap) {
    u32 n = 0;
    for (u32 i = 0; i < c->fde_count; ++i) {
        if (i && c->fdes[i].lo == c->fdes[i - 1].lo) continue;
        if (out && n < cap) out[n] = c->fdes[i].lo;
        ++n;
    }
    return n;
}

// ---- CFA interpreter --------------------------------------------------------------------------------------------

enum : u8 {
    CFA_advance_loc = 0x40, CFA_offset = 0x80, CFA_restore = 0xC0,
    CFA_nop = 0x00, CFA_set_loc = 0x01, CFA_advance_loc1 = 0x02, CFA_advance_loc2 = 0x03, CFA_advance_loc4 = 0x04,
    CFA_offset_extended = 0x05, CFA_restore_extended = 0x06, CFA_undefined = 0x07, CFA_same_value = 0x08,
    CFA_register = 0x09, CFA_remember_state = 0x0A, CFA_restore_state = 0x0B, CFA_def_cfa = 0x0C,
    CFA_def_cfa_register = 0x0D, CFA_def_cfa_offset = 0x0E, CFA_def_cfa_expression = 0x0F, CFA_expression = 0x10,
    CFA_offset_extended_sf = 0x11, CFA_def_cfa_sf = 0x12, CFA_def_cfa_offset_sf = 0x13, CFA_val_offset = 0x14,
    CFA_val_offset_sf = 0x15, CFA_val_expression = 0x16, CFA_GNU_args_size = 0x2E,
    CFA_GNU_negative_offset_extended = 0x2F,
};

namespace {
struct Interp {
    const DwSection* s;
    const CfiCie* cie;
    EncCtx x;
    const CfiRow* initial;      // after the CIE program (for restore)
    u64 target;                 // stop before an advance past this address
    u64 loc;
    bool stopped;
};
}  // namespace

static constexpr u32 MAX_REMEMBER = 8;

static void set_rule(CfiRow* r, u64 reg, u8 kind, i64 off, u8 reg2, u32 eoff, u32 elen) {
    if (reg >= CFI_MAX_REGS) return;
    CfiRule* q = &r->regs[reg];
    q->kind = kind;
    q->off = off;
    q->reg = reg2;
    q->expr_off = eoff;
    q->expr_len = elen;
}

// Executes instructions in [off, off + len). Returns false on a malformed program.
static bool run(Interp* in, u32 off, u32 len, CfiRow* row) {
    if ((u64)off + len > in->s->size) return false;
    Cur c = cur_make(in->s->data + off, len);
    CfiRow* stack = nullptr;
    u32 depth = 0;
    const i64 da = in->cie->data_align;
    const u64 ca = in->cie->code_align;
    bool ok = true;
    while (c.p < c.end && !c.bad && ok) {
        const u8 op = cur_u8(&c);
        const u8 hi = op & 0xC0, lo = op & 0x3F;
        u64 adv = 0;
        bool advance = false;
        if (hi == CFA_advance_loc) { adv = lo * ca; advance = true; }
        else if (hi == CFA_offset) set_rule(row, lo, CFR_OFFSET, (i64)cur_uleb(&c) * da, 0, 0, 0);
        else if (hi == CFA_restore) { if (lo < CFI_MAX_REGS) row->regs[lo] = in->initial ? in->initial->regs[lo] : CfiRule{}; }
        else {
            u64 r, r2;
            switch (op) {
            case CFA_nop: break;
            case CFA_set_loc: {
                u64 a;
                read_encoded(&c, in->cie->fde_enc, &in->x, &a);
                if (a < in->loc) { ok = false; break; }
                adv = a - in->loc;
                advance = true;
                break;
            }
            case CFA_advance_loc1: adv = cur_u8(&c) * ca; advance = true; break;
            case CFA_advance_loc2: adv = cur_u16(&c) * ca; advance = true; break;
            case CFA_advance_loc4: adv = cur_u32(&c) * ca; advance = true; break;
            case CFA_offset_extended: r = cur_uleb(&c); set_rule(row, r, CFR_OFFSET, (i64)cur_uleb(&c) * da, 0, 0, 0); break;
            case CFA_restore_extended:
                r = cur_uleb(&c);
                if (r < CFI_MAX_REGS) row->regs[r] = in->initial ? in->initial->regs[r] : CfiRule{};
                break;
            case CFA_undefined: set_rule(row, cur_uleb(&c), CFR_UNDEFINED, 0, 0, 0, 0); break;
            case CFA_same_value: set_rule(row, cur_uleb(&c), CFR_SAME, 0, 0, 0, 0); break;
            case CFA_register: r = cur_uleb(&c); r2 = cur_uleb(&c); set_rule(row, r, CFR_REGISTER, 0, (u8)(r2 > 255 ? 255 : r2), 0, 0); break;
            case CFA_remember_state:
                if (!stack) stack = (CfiRow*)malloc(MAX_REMEMBER * sizeof(CfiRow));
                if (!stack || depth >= MAX_REMEMBER) { ok = false; break; }
                stack[depth++] = *row;
                break;
            case CFA_restore_state:
                if (!depth) { ok = false; break; }
                {
                    const u64 l = row->loc;
                    *row = stack[--depth];
                    row->loc = l;
                }
                break;
            case CFA_def_cfa:
                r = cur_uleb(&c);
                row->cfa_kind = CFA_REG_OFF; row->cfa_reg = (u8)(r > 255 ? 255 : r); row->cfa_off = (i64)cur_uleb(&c);
                break;
            case CFA_def_cfa_sf:
                r = cur_uleb(&c);
                row->cfa_kind = CFA_REG_OFF; row->cfa_reg = (u8)(r > 255 ? 255 : r); row->cfa_off = cur_sleb(&c) * da;
                break;
            case CFA_def_cfa_register: r = cur_uleb(&c); row->cfa_kind = CFA_REG_OFF; row->cfa_reg = (u8)(r > 255 ? 255 : r); break;
            case CFA_def_cfa_offset: row->cfa_off = (i64)cur_uleb(&c); break;
            case CFA_def_cfa_offset_sf: row->cfa_off = cur_sleb(&c) * da; break;
            case CFA_def_cfa_expression: {
                const u64 l = cur_uleb(&c);
                row->cfa_kind = CFA_EXPR;
                row->cfa_expr_off = (u32)(c.p - in->s->data);
                row->cfa_expr_len = (u32)(l > 0xFFFFFFFFull ? 0xFFFFFFFFu : l);
                cur_skip(&c, l);
                break;
            }
            case CFA_expression: case CFA_val_expression: {
                r = cur_uleb(&c);
                const u64 l = cur_uleb(&c);
                const u32 eo = (u32)(c.p - in->s->data);
                cur_skip(&c, l);
                set_rule(row, r, op == CFA_expression ? CFR_EXPR : CFR_VAL_EXPR, 0, 0, eo, (u32)(l > 0xFFFFFFFFull ? 0 : l));
                break;
            }
            case CFA_offset_extended_sf: r = cur_uleb(&c); set_rule(row, r, CFR_OFFSET, cur_sleb(&c) * da, 0, 0, 0); break;
            case CFA_val_offset: r = cur_uleb(&c); set_rule(row, r, CFR_VAL_OFFSET, (i64)cur_uleb(&c) * da, 0, 0, 0); break;
            case CFA_val_offset_sf: r = cur_uleb(&c); set_rule(row, r, CFR_VAL_OFFSET, cur_sleb(&c) * da, 0, 0, 0); break;
            case CFA_GNU_args_size: row->args_size = cur_uleb(&c); break;
            case CFA_GNU_negative_offset_extended: r = cur_uleb(&c); set_rule(row, r, CFR_OFFSET, -(i64)cur_uleb(&c) * da, 0, 0, 0); break;
            default: ok = false; break;          // unknown opcode: operand sizes unknown
            }
        }
        if (advance && ok && !c.bad) {
            const u64 next = in->loc + adv;
            if (next > in->target) {
                row->end = next;
                in->stopped = true;
                break;
            }
            in->loc = next;
            row->loc = next;
        }
    }
    free(stack);
    return ok && !c.bad;
}

bool cfi_row_at(const Cfi* c, u64 addr, CfiRow* out) {
    const CfiFde* f = cfi_fde_at(c, addr);
    if (!f || f->cie >= c->cie_count) return false;
    const CfiCie* cie = &c->cies[f->cie];
    Interp in = {};
    in.s = &c->secs->sec[f->sec];
    in.cie = cie;
    in.x.sec = in.s;
    in.x.addr_size = cie->addr_size;
    in.x.text_base = c->secs->sec[DWS_TEXT].addr;
    in.target = ~0ull;
    in.loc = f->lo;
    CfiRow init = {};
    init.loc = f->lo;
    init.ra_reg = cie->ra_reg;
    if (!run(&in, cie->insn_off, cie->insn_len, &init)) return false;
    *out = init;
    out->loc = f->lo;
    out->end = f->hi;
    in.initial = &init;
    in.target = addr;
    in.loc = f->lo;
    in.stopped = false;
    if (!run(&in, f->insn_off, f->insn_len, out)) return false;
    if (!in.stopped) out->end = f->hi;
    return true;
}
