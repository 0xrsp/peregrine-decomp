// Shared plumbing of the analysis-depth passes: builder state cleanup, label sorting and the read-only queries
// over the published tables (depth.h).
#include "analysis/internal.h"
#include "core/sort.h"
#include <stdio.h>
#include <string.h>

void depth_free(DepthState* d) {
    vec_free(&d->ind_jumps);
    vec_free(&d->switches);
    vec_free(&d->sw_refs);
    vec_free(&d->sw_recent);
    vec_free(&d->sw_jumped);
    vec_free(&d->links);
    vec_free(&d->not_funcs);
    vec_free(&d->eh_sites);
    vec_free(&d->seh_refs);
    vec_free(&d->cxx_refs);
    vec_free(&d->eh_pushes);
    vec_free(&d->eh_funcs);
    vec_free(&d->eh_scopes);
    vec_free(&d->eh_tries);
    vec_free(&d->eh_catches);
    vec_free(&d->eh_unwinds);
    vec_free(&d->eh_ips);
    vec_free(&d->eh_funclets);
    vec_free(&d->eh_sites_it);
    itanium_eh_free(d);
    vec_free(&d->classes);
    vec_free(&d->bases);
    vec_free(&d->vtables);
    vec_free(&d->vslots);
    vec_free(&d->frames);
    vec_free(&d->slots);
    vec_free(&d->labels);
}

bool is_not_func(const Builder* b, Rva rva) {
    const Vec<Rva>& v = b->d.not_funcs;
    u32 lo = 0, hi = v.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (v.data[mid] < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < v.count && v.data[lo] == rva;
}

// Sorted by rva; the first label at an address wins.
void sort_labels(Builder* b) {
    Vec<MetaLabel>* v = &b->d.labels;
    if (v->count > 1) {
        MetaLabel* tmp = (MetaLabel*)malloc((size_t)v->count * sizeof(MetaLabel));
        if (tmp) radix_sort(v->data, tmp, v->count, [](const MetaLabel& l) { return l.rva; });
        free(tmp);
    }
    u32 n = 0;
    for (u32 i = 0; i < v->count; ++i)
        if (!n || v->data[n - 1].rva != v->data[i].rva) v->data[n++] = v->data[i];
    v->count = n;
}

// ---- queries ----

const SwitchTable* an_switch_at(const Analysis* a, Rva jmp) {
    u32 lo = 0, hi = a->switch_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->switches[mid].jmp < jmp) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->switch_count && a->switches[lo].jmp == jmp ? &a->switches[lo] : nullptr;
}

const char* an_label_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->label_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->labels[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->label_count && a->labels[lo].rva == rva ? a->labels[lo].name : nullptr;
}

const Frame* an_frame_of(const Analysis* a, u32 func) {
    return a->frames.frames && func < a->func_count ? &a->frames.frames[func] : nullptr;
}

const EhFunc* an_eh_of(const Analysis* a, Rva func_start) {
    u32 lo = 0, hi = a->eh.func_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->eh.funcs[mid].func < func_start) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->eh.func_count && a->eh.funcs[lo].func == func_start ? &a->eh.funcs[lo] : nullptr;
}

const EhFunclet* an_funclet_at(const Analysis* a, Rva start) {
    u32 lo = 0, hi = a->eh.funclet_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->eh.funclets[mid].start < start) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->eh.funclet_count && a->eh.funclets[lo].start == start ? &a->eh.funclets[lo] : nullptr;
}

const Vtable* an_vtable_at(const Analysis* a, Rva rva) {
    u32 lo = 0, hi = a->rtti.vtable_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->rtti.vtables[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->rtti.vtable_count && a->rtti.vtables[lo].rva == rva ? &a->rtti.vtables[lo] : nullptr;
}

static bool rtti_is_base_rec(const RttiTables& r, u32 derived, u32 base, u32 depth, u32* budget, u32* visited, u32* nvisited) {
    if (derived == base || depth > 16 || derived >= r.class_count || base >= r.class_count) return false;
    if (!*budget) return false;
    for (u32 v = 0; v < *nvisited; ++v)
        if (visited[v] == derived) return false;
    --(*budget);
    if (*nvisited < 512) visited[(*nvisited)++] = derived;
    const RttiClass& k = r.classes[derived];
    for (u32 i = 1; i < k.base_count && (u64)k.first_base + i < r.base_count && *budget; ++i) {
        const u32 bc = r.bases[k.first_base + i].cls;
        if (bc == base) return true;
        if (bc == derived) continue;
        if (rtti_is_base_rec(r, bc, base, depth + 1, budget, visited, nvisited)) return true;
    }
    return false;
}

static bool rtti_is_base(const RttiTables& r, u32 derived, u32 base) {
    u32 budget = 512, nvisited = 0;
    u32 visited[512];
    return rtti_is_base_rec(r, derived, base, 0, &budget, visited, &nvisited);
}

bool an_rtti_is_base(const Analysis* a, u32 derived, u32 base) {
    return a && rtti_is_base(a->rtti, derived, base);
}

// Extracts the bare class name from a C type string ("const struct geo::Shape *" -> "geo::Shape").
static bool strip_class_type(const char* in, char* out, u32 cap) {
    if (!in || !in[0] || !cap) return false;
    const char* s = in;
    const char* e = in + strlen(in);
    auto ws = [](char c) { return c == ' ' || c == '\t'; };
    static const char* const Q[] = { "const", "volatile", "__restrict", "restrict", "__unaligned" };
    for (;;) {
        while (s < e && ws(*s)) ++s;
        while (e > s && ws(e[-1])) --e;
        bool stripped = false;
        for (const char* q : Q) {
            const size_t n = strlen(q);
            if ((size_t)(e - s) > n && !memcmp(s, q, n) && ws(s[n])) { s += n; stripped = true; break; }
            if ((size_t)(e - s) > n && !memcmp(e - n, q, n) && ws(e[-(ptrdiff_t)n - 1])) { e -= n; stripped = true; break; }
        }
        if (e > s && e[-1] == '*') { --e; stripped = true; }
        if (!stripped) break;
    }
    if ((size_t)(e - s) > 7 && !memcmp(s, "struct ", 7)) s += 7;
    else if ((size_t)(e - s) > 6 && !memcmp(s, "class ", 6)) s += 6;
    else if ((size_t)(e - s) > 6 && !memcmp(s, "union ", 6)) s += 6;
    while (s < e && ws(*s)) ++s;
    const size_t n = (size_t)(e - s);
    if (!n || n >= cap) return false;
    memcpy(out, s, n);
    out[n] = 0;
    return true;
}

u32 an_rtti_class_by_name(const Analysis* a, const char* name) {
    if (!a || !a->rtti.class_count || !name || !name[0]) return NONE;
    char clean[256];
    if (!strip_class_type(name, clean, sizeof(clean))) return NONE;
    const RttiTables& r = a->rtti;
    for (u32 i = 0; i < r.class_count; ++i) {
        const RttiClass& k = r.classes[i];
        if ((k.display && !strcmp(k.display, clean)) || (k.name && !strcmp(k.name, clean))) return i;
    }
    // Unqualified DWARF struct name (e.g. "Shape") matching a unique namespaced RTTI class ("geo::Shape").
    if (!strstr(clean, "::")) {
        const size_t clen = strlen(clean);
        u32 hit = NONE;
        for (u32 i = 0; i < r.class_count; ++i) {
            const char* d = r.classes[i].display;
            if (!d) continue;
            const size_t dlen = strlen(d);
            if (dlen > clen + 2 && d[dlen - clen - 2] == ':' && d[dlen - clen - 1] == ':' && !strcmp(d + dlen - clen, clean)) {
                if (hit != NONE) return NONE;
                hit = i;
            }
        }
        return hit;
    }
    return NONE;
}

const Vtable* an_rtti_vtable_of(const Analysis* a, u32 cls, u32 offset) {
    if (!a || cls >= a->rtti.class_count) return nullptr;
    for (u32 i = 0; i < a->rtti.vtable_count; ++i)
        if (a->rtti.vtables[i].cls == cls && a->rtti.vtables[i].offset == offset) return &a->rtti.vtables[i];
    return nullptr;
}

Rva an_vtable_slot(const Analysis* a, const Vtable* vt, u32 slot) {
    if (!a || !vt || slot >= vt->slot_count) return RVA_NONE;
    const Image* img = &a->prog->img;
    const u32 ptr = img->arch == ARCH_X64 ? 8u : 4u;
    u64 va = 0;
    if (!image_read_ptr(img, vt->rva + slot * ptr, &va)) return RVA_NONE;
    const Rva t = image_rva(img, va);
    return t != RVA_NONE && image_is_exec(img, t) ? t : RVA_NONE;
}

// Last `::` outside `<...>` template brackets, or null.
static const char* last_scope(const char* s) {
    int depth = 0;
    const char* last = nullptr;
    for (const char* p = s; *p; ++p) {
        if (*p == '<') ++depth;
        else if (*p == '>' && depth > 0) --depth;
        else if (depth == 0 && p[0] == ':' && p[1] == ':') last = p;
    }
    return last;
}

static void class_leaf(const char* name, char* out, u32 cap) {
    const char* last = last_scope(name);
    const char* s = last ? last + 2 : name;
    const char* e = strchr(s, '<');
    const size_t n = e ? (size_t)(e - s) : strlen(s);
    const size_t cp = n + 1 < cap ? n : (cap ? cap - 1 : 0);
    if (cp) memcpy(out, s, cp);
    if (cap) out[cp] = 0;
}

bool an_rtti_method_name(const Analysis* a, Rva target, char* out, u32 cap) {
    if (!out || !cap) return false;
    out[0] = 0;
    if (!a || target == RVA_NONE) return false;
    const u32 fn = an_func_at(a, target);
    const char* full = fn != NONE ? a->funcs[fn].name : nullptr;
    if (!full) {
        const Symbol* s = program_symbol_at(a->prog, target);
        if (s) full = s->display;
    }
    if (!full || !full[0] || !strncmp(full, "sub_", 4)) return false;
    const char* sc = last_scope(full);
    if (!sc) return false;
    const char* m = sc + 2;
    if (!m[0]) return false;
    if (strstr(m, "deleting destructor")) {
        char cls_buf[128];
        const size_t clen = (size_t)(sc - full);
        if (clen && clen < sizeof(cls_buf)) {
            memcpy(cls_buf, full, clen);
            cls_buf[clen] = 0;
            char leaf[96];
            class_leaf(cls_buf, leaf, sizeof(leaf));
            if (leaf[0]) { snprintf(out, cap, "~%s", leaf); return true; }
        }
        snprintf(out, cap, "dtor");
        return true;
    }
    const char* lp = strchr(m, '(');
    size_t len = lp ? (size_t)(lp - m) : strlen(m);
    while (len && m[len - 1] == ' ') --len;
    if (!len || len >= cap) return false;
    memcpy(out, m, len);
    out[len] = 0;
    return true;
}

static bool derived_at_offset(const RttiTables& r, u32 derived, u32 base, u32 voff) {
    if (derived == base) return voff == 0;
    if (!rtti_is_base(r, derived, base)) return false;
    if (voff == 0) {
        // Primary base chain: base sits at +0 inside derived (direct or transitive).
        const RttiClass& k = r.classes[derived];
        for (u32 i = 1; i < k.base_count && k.first_base + i < r.base_count; ++i) {
            const RttiBase& rb = r.bases[k.first_base + i];
            if (rb.pdisp == -1 && rb.mdisp == 0 && (rb.cls == base || rtti_is_base(r, rb.cls, base))) return true;
        }
        return false;
    }
    const RttiClass& k = r.classes[derived];
    for (u32 i = 1; i < k.base_count && k.first_base + i < r.base_count; ++i) {
        const RttiBase& rb = r.bases[k.first_base + i];
        if (rb.pdisp == -1 && (u32)rb.mdisp == voff && (rb.cls == base || rtti_is_base(r, rb.cls, base))) return true;
    }
    return false;
}

bool an_rtti_vcall_resolve(const Analysis* a, const char* class_or_type, u32 vtable_off, u32 slot, RttiVcallInfo* out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    out->target = RVA_NONE;
    out->proto_rva = RVA_NONE;
    if (!a || !a->rtti.vtable_count) return false;
    const u32 cls = an_rtti_class_by_name(a, class_or_type);
    if (cls == NONE) return false;
    const RttiTables& r = a->rtti;

    const Vtable* own = an_rtti_vtable_of(a, cls, vtable_off);
    const Rva own_t = own ? an_vtable_slot(a, own, slot) : RVA_NONE;

    // Collect every vtable that implements `cls` at offset `vtable_off` (own + derived classes).
    Rva common_t = RVA_NONE;
    bool target_conflict = false;
    char common_m[128] = {};
    bool all_dtor = true;
    bool method_conflict = false;
    u32 seen = 0;

    auto consider = [&](Rva t) {
        if (t == RVA_NONE) return;
        if (out->proto_rva == RVA_NONE) out->proto_rva = t;
        if (common_t == RVA_NONE) common_t = t;
        else if (common_t != t) target_conflict = true;
        char m[128];
        if (!an_rtti_method_name(a, t, m, sizeof(m))) return;
        ++seen;
        if (m[0] != '~') all_dtor = false;
        if (!common_m[0]) snprintf(common_m, sizeof(common_m), "%s", m);
        else if (strcmp(common_m, m)) method_conflict = true;
    };

    if (own_t != RVA_NONE) consider(own_t);
    for (u32 i = 0; i < r.vtable_count; ++i) {
        const Vtable& v = r.vtables[i];
        if (v.cls == NONE || v.cls == cls || v.cls >= r.class_count) continue;
        if (vtable_off ? v.offset != vtable_off : !derived_at_offset(r, v.cls, cls, v.offset)) continue;
        if (vtable_off && !derived_at_offset(r, v.cls, cls, v.offset)) continue;
        consider(an_vtable_slot(a, &v, slot));
    }

    if (common_t != RVA_NONE && !target_conflict) {
        out->target = common_t;
        out->unique = true;
    }
    if (seen && !method_conflict && common_m[0]) {
        snprintf(out->method, sizeof(out->method), "%s", common_m);
    } else if (seen && all_dtor) {
        char leaf[96];
        const char* dn = r.classes[cls].display ? r.classes[cls].display : r.classes[cls].name;
        class_leaf(dn, leaf, sizeof(leaf));
        if (leaf[0]) snprintf(out->method, sizeof(out->method), "~%s", leaf);
    } else if (own_t != RVA_NONE) {
        an_rtti_method_name(a, own_t, out->method, sizeof(out->method));
    }
    return out->method[0] != 0 || out->target != RVA_NONE;
}
