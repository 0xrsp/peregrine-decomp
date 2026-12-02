// Manifest / metadata / resource provider registry and the manifest document (fmt/mf.h).
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

// ---- registry (sorted once: independent of static-init order) ----

static MfReg* s_first;

void mf_register(MfReg* r) {
    r->next = s_first;
    s_first = r;
}

namespace {
struct MfTables {
    const MfManifestProvider* man[64]; u32 man_count;
    const MfTableProvider* tab[64]; u32 tab_count;
    const MfResProvider* res[64]; u32 res_count;
};

template <class T, class Less> void sort_rows(T** rows, u32 n, Less less) {
    for (u32 i = 1; i < n; ++i)
        for (u32 j = i; j > 0 && less(rows[j], rows[j - 1]); --j) {
            T* t = rows[j - 1];
            rows[j - 1] = rows[j];
            rows[j] = t;
        }
}

const MfTables* tables() {
    static const MfTables t = [] {
        MfTables x = {};
        for (MfReg* r = s_first; r; r = r->next) {
            if (r->kind == 0 && x.man_count < 64) x.man[x.man_count++] = (const MfManifestProvider*)r->desc;
            else if (r->kind == 1 && x.tab_count < 64) x.tab[x.tab_count++] = (const MfTableProvider*)r->desc;
            else if (r->kind == 2 && x.res_count < 64) x.res[x.res_count++] = (const MfResProvider*)r->desc;
        }
        sort_rows(x.man, x.man_count, [](const MfManifestProvider* a, const MfManifestProvider* b) {
            return a->order != b->order ? a->order < b->order : strcmp(a->name, b->name) < 0;
        });
        sort_rows(x.tab, x.tab_count, [](const MfTableProvider* a, const MfTableProvider* b) { return strcmp(a->name, b->name) < 0; });
        sort_rows(x.res, x.res_count, [](const MfResProvider* a, const MfResProvider* b) { return strcmp(a->name, b->name) < 0; });
        return x;
    }();
    return &t;
}
}  // namespace

u32 mf_manifest_count() { return tables()->man_count; }
const MfManifestProvider* mf_manifest_at(u32 i) { return i < tables()->man_count ? tables()->man[i] : nullptr; }
u32 mf_tables_count() { return tables()->tab_count; }
const MfTableProvider* mf_tables_at(u32 i) { return i < tables()->tab_count ? tables()->tab[i] : nullptr; }
u32 mf_res_count() { return tables()->res_count; }
const MfResProvider* mf_res_at(u32 i) { return i < tables()->res_count ? tables()->res[i] : nullptr; }

// ---- document ----

static const u32 MAX_NODES = 1u << 20;

static const char* dup(MfDoc* d, const char* s) {
    if (!s) return nullptr;
    const char* r = arena_strdup(d->arena, s, strlen(s));
    return r ? r : "";
}

static u32 add_node(MfDoc* d, u32 parent, u8 kind, const char* key, const char* value) {
    if (parent >= d->nodes.count || d->nodes.count >= MAX_NODES) return MF_NONE;
    if (d->nodes.data[parent].kind == MFN_VALUE) return MF_NONE;
    MfNode n = {};
    n.key = dup(d, key);
    n.value = dup(d, value);
    n.parent = parent;
    n.first_child = n.last_child = n.next = MF_NONE;
    n.kind = kind;
    if (!vec_push(&d->nodes, n)) return MF_NONE;
    const u32 id = d->nodes.count - 1;
    MfNode& p = d->nodes.data[parent];
    if (p.last_child == MF_NONE) p.first_child = id;
    else d->nodes.data[p.last_child].next = id;
    p.last_child = id;
    return id;
}

void mf_init(MfDoc* d, Arena* arena) {
    *d = {};
    d->arena = arena;
    MfNode root = {};
    root.first_child = root.last_child = root.next = root.parent = MF_NONE;
    root.kind = MFN_SECTION;
    vec_push(&d->nodes, root);
}

void mf_free(MfDoc* d) { vec_free(&d->nodes); }

u32 mf_section(MfDoc* d, u32 parent, const char* name) { return add_node(d, parent, MFN_SECTION, name, nullptr); }
u32 mf_list(MfDoc* d, u32 parent, const char* key) { return add_node(d, parent, MFN_LIST, key, nullptr); }
u32 mf_kv(MfDoc* d, u32 parent, const char* key, const char* value) { return add_node(d, parent, MFN_VALUE, key, value ? value : ""); }

u32 mf_item(MfDoc* d, u32 list, const char* value) {
    if (list >= d->nodes.count || d->nodes.data[list].kind != MFN_LIST) return MF_NONE;
    return add_node(d, list, MFN_VALUE, nullptr, value ? value : "");
}

u32 mf_kvf(MfDoc* d, u32 parent, const char* key, const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return mf_kv(d, parent, key, buf);
}

u32 mf_itemf(MfDoc* d, u32 list, const char* fmt, ...) {
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    return mf_item(d, list, buf);
}

u32 mf_find(const MfDoc* d, u32 parent, const char* key) {
    if (parent >= d->nodes.count) return MF_NONE;
    for (u32 c = d->nodes.data[parent].first_child; c != MF_NONE; c = d->nodes.data[c].next)
        if (d->nodes.data[c].key && !strcmp(d->nodes.data[c].key, key)) return c;
    return MF_NONE;
}

u32 mf_section_get(MfDoc* d, u32 parent, const char* name) {
    const u32 s = mf_find(d, parent, name);
    return s != MF_NONE && d->nodes.data[s].kind == MFN_SECTION ? s : mf_section(d, parent, name);
}

u32 mf_build_manifest(const MfSource* src, MfDoc* doc) {
    u32 n = 0;
    for (u32 i = 0; i < mf_manifest_count(); ++i) {
        const MfManifestProvider* p = mf_manifest_at(i);
        if (p->build && p->build(src, doc)) ++n;
    }
    return n;
}

bool mf_res_add(MfResList* l, const MfResource& r) {
    MfResource c = r;
    if (c.name) c.name = arena_strdup(l->arena, c.name, strlen(c.name));
    if (c.note) c.note = arena_strdup(l->arena, c.note, strlen(c.note));
    return vec_push(&l->items, c);
}

const char* mf_cell_text(const MfSource* src, const MfColumn* col, const MfCell* c, char* buf, u32 cap) {
    switch (col->type) {
        case MFC_STR: return c->str ? c->str : "";
        case MFC_I64: snprintf(buf, cap, "%lld", (long long)c->num); break;
        case MFC_HEX: snprintf(buf, cap, "0x%llX", (unsigned long long)c->num); break;
        case MFC_RVA:
            if ((Rva)c->num == RVA_NONE) snprintf(buf, cap, "-");
            else snprintf(buf, cap, "%llX", (unsigned long long)((src && src->img ? src->img->base : 0) + (Rva)c->num));
            break;
        default: snprintf(buf, cap, "%llu", (unsigned long long)c->num); break;
    }
    return buf;
}
