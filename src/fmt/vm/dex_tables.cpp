// Dex `metadata` tables and the standalone-dex manifest section (docs/MANAGED.md §2.6): header fields, map list,
// string / type / proto / field / method ids, class defs, call sites, method handles, annotations and hidden-api
// flags of every logical dex file of the program (rows of all files concatenated, `dex` column = file index).
#include "fmt/vm/dex.h"
#include "fmt/vm/reader.h"
#include "fmt/mf.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

namespace {

enum Tab : u8 { T_HEADER, T_MAP, T_STRINGS, T_TYPES, T_PROTOS, T_FIELDS, T_METHODS, T_CLASSES, T_CALL_SITES, T_HANDLES,
                T_ANNOTATIONS, T_HIDDENAPI, T_COUNT };

constexpr u32 HEADER_ROWS = 24;

// Compact (the element text lives in the arena): a hostile dex can point every set at the same annotations.
struct AnnRow { u32 file; u8 target_kind, visibility; u32 target, param, type_idx; const char* text; };
constexpr u32 ANN_ROWS_MAX = 1u << 18;
constexpr u64 ANN_TEXT_MAX = 32 * MiB;          // element text kept for the table; later rows show "..."

struct State {
    const DexModule* dm;
    const u8* mem;
    AnnRow* anns; u32 ann_count;
    Arena* arena;                           // for the annotation rows, collected on first use
    bool anns_done;
    u32* hidden; u32 hidden_count;          // VmMethod / VmField ids with flags: method id, or 0x80000000 | field id
};

u32 map_count(const u8* mem, const DexFile* f) {
    const u8* d = mem + f->base;
    if (!f->h.map_off || f->h.map_off > f->size - 4) return 0;
    u32 n;
    memcpy(&n, d + f->h.map_off, 4);
    const u32 fit = (f->size - f->h.map_off - 4) / 12;
    return n < fit ? n : fit;
}

u32 count_of(const State* s, u8 t, const DexFile* f) {
    switch (t) {
        case T_HEADER: return HEADER_ROWS;
        case T_MAP: return map_count(s->mem, f);
        case T_STRINGS: return f->h.string_ids_size;
        case T_TYPES: return f->h.type_ids_size;
        case T_PROTOS: return f->h.proto_ids_size;
        case T_FIELDS: return f->h.field_ids_size;
        case T_METHODS: return f->h.method_ids_size;
        case T_CLASSES: return f->class_count;
        case T_CALL_SITES: return f->call_site_count;
        case T_HANDLES: return f->method_handle_count;
        default: return 0;
    }
}

// Row -> (file, index) for the per-file tables.
const DexFile* locate(const State* s, u8 t, u32 row, u32* idx) {
    for (u32 i = 0; i < s->dm->file_count; ++i) {
        const DexFile* f = &s->dm->files[i];
        const u32 n = count_of(s, t, f);
        if (row < n) { *idx = row; return f; }
        row -= n;
    }
    return nullptr;
}

bool applies(const MfSource* s) { return dex_module(s->img->vm) != nullptr; }

// Annotations: collected once, when the annotations table is first asked for (they are spread over the annotation
// directories; a hostile file makes every class point at the same large sets, so the walk stops at the row cap).
void collect_annotations(State* s) {
    if (s->anns_done) return;
    s->anns_done = true;
    struct C { State* s; Arena* a; u32 file, cap; u64 text; };
    C c = { s, s->arena, 0, 0, 0 };
    for (u32 fi = 0; fi < s->dm->file_count && s->ann_count < ANN_ROWS_MAX; ++fi) {
        c.file = fi;
        const DexFile* f = &s->dm->files[fi];
        for (u32 ci = 0; ci < f->class_count && s->ann_count < ANN_ROWS_MAX; ++ci)
            dex_class_annotations(s->mem, f, ci, [](void* user, const DexAnnotation* a) {
                C* c = (C*)user;
                if (c->s->ann_count >= ANN_ROWS_MAX) return;
                if (c->s->ann_count == c->cap) {
                    const u32 n = c->cap ? c->cap * 2 : 64;
                    AnnRow* p = arena_push_array<AnnRow>(c->a, n);
                    if (!p) return;
                    if (c->s->ann_count) memcpy(p, c->s->anns, c->s->ann_count * sizeof(AnnRow));
                    c->s->anns = p;
                    c->cap = n;
                }
                const u64 len = strlen(a->text);
                const char* prev = c->s->ann_count ? c->s->anns[c->s->ann_count - 1].text : nullptr;
                const char* text = prev && !strcmp(prev, a->text) ? prev
                                   : c->text + len < ANN_TEXT_MAX ? arena_strdup(c->a, a->text, len) : "...";
                if (!text) return;
                if (text != prev) c->text += len + 1;
                c->s->anns[c->s->ann_count++] = AnnRow{ c->file, a->target_kind, a->visibility, a->target, a->param, a->type_idx, text };
            }, &c);
    }
}

void* open_state(const MfSource* src) {
    State* s = arena_push_array<State>(src->arena, 1);
    if (!s) return nullptr;
    s->dm = dex_module(src->img->vm);
    s->mem = src->img->mem;
    s->arena = src->arena;
    u32 n = 0;
    for (u32 i = 0; i < s->dm->method_count; ++i) n += s->dm->methods[i].hiddenapi != DEX_NONE;
    for (u32 i = 0; i < s->dm->field_count; ++i) n += s->dm->fields[i].hiddenapi != DEX_NONE;
    s->hidden = n ? arena_push_array<u32>(src->arena, n) : nullptr;
    if (s->hidden) {
        for (u32 i = 0; i < s->dm->field_count; ++i)
            if (s->dm->fields[i].hiddenapi != DEX_NONE) s->hidden[s->hidden_count++] = 0x80000000u | i;
        for (u32 i = 0; i < s->dm->method_count; ++i)
            if (s->dm->methods[i].hiddenapi != DEX_NONE) s->hidden[s->hidden_count++] = i;
    }
    return s;
}

u32 rows_total(const MfSource*, void* st, u8 t) {
    State* s = (State*)st;
    if (!s || !s->dm) return 0;
    if (t == T_ANNOTATIONS) {
        collect_annotations(s);
        return s->ann_count;
    }
    if (t == T_HIDDENAPI) return s->hidden_count;
    u32 n = 0;
    for (u32 i = 0; i < s->dm->file_count; ++i) n += count_of(s, t, &s->dm->files[i]);
    return n;
}

#define ROWS_FN(T) u32 rows_##T(const MfSource* src, void* st) { return rows_total(src, st, T); }
ROWS_FN(T_HEADER) ROWS_FN(T_MAP) ROWS_FN(T_STRINGS) ROWS_FN(T_TYPES) ROWS_FN(T_PROTOS) ROWS_FN(T_FIELDS) ROWS_FN(T_METHODS)
ROWS_FN(T_CLASSES) ROWS_FN(T_CALL_SITES) ROWS_FN(T_HANDLES) ROWS_FN(T_ANNOTATIONS) ROWS_FN(T_HIDDENAPI)
#undef ROWS_FN

// Module id of a map value as text: "-", "type #12", "import #3".
const char* map_text(u32 v, char* buf, u32 cap) {
    if (v == DEX_NONE) snprintf(buf, cap, "-");
    else if (v & DEX_REF) snprintf(buf, cap, "import #%u", v & ~DEX_REF);
    else snprintf(buf, cap, "defined #%u", v);
    return buf;
}

bool cell_header(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_HEADER, row, &i);
    if (!f) return false;
    if (col == 0) { out->num = f->index; return true; }
    const DexHeader& h = f->h;
    static const char* const names[HEADER_ROWS] = {
        "version", "checksum", "signature", "file_size", "header_size", "endian_tag", "link_size", "link_off", "map_off",
        "string_ids_size", "string_ids_off", "type_ids_size", "type_ids_off", "proto_ids_size", "proto_ids_off",
        "field_ids_size", "field_ids_off", "method_ids_size", "method_ids_off", "class_defs_size", "class_defs_off",
        "data_size", "data_off", "container_size / header_offset" };
    if (col == 1) { out->str = names[i]; return true; }
    const u32 vals[HEADER_ROWS] = { h.version, h.checksum, 0, h.file_size, h.header_size, h.endian_tag, h.link_size,
                                    h.link_off, h.map_off, h.string_ids_size, h.string_ids_off, h.type_ids_size,
                                    h.type_ids_off, h.proto_ids_size, h.proto_ids_off, h.field_ids_size, h.field_ids_off,
                                    h.method_ids_size, h.method_ids_off, h.class_defs_size, h.class_defs_off,
                                    h.data_size, h.data_off, 0 };
    if (i == 0) snprintf(buf, cap, "%03u", h.version);
    else if (i == 2) { u32 k = 0; for (u32 b = 0; b < 20 && k + 3 < cap; ++b) k += (u32)snprintf(buf + k, cap - k, "%02x", h.signature[b]); }
    else if (i == 23) snprintf(buf, cap, "%u / 0x%X", h.container_size, h.header_offset);
    else if (strstr(names[i], "off") || i == 1 || i == 5) snprintf(buf, cap, "0x%X", vals[i]);
    else snprintf(buf, cap, "%u", vals[i]);
    out->str = buf;
    return true;
}

bool cell_map(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char*, u32) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_MAP, row, &i);
    if (!f) return false;
    const u8* p = s->mem + f->base + f->h.map_off + 4 + i * 12;
    u16 type;
    u32 size, off;
    memcpy(&type, p, 2);
    memcpy(&size, p + 4, 4);
    memcpy(&off, p + 8, 4);
    switch (col) {
        case 0: out->num = f->index; return true;
        case 1: out->num = type; return true;
        case 2: out->str = dex_map_type_name(type); return out->str != nullptr;
        case 3: out->num = size; return true;
        case 4: out->num = off; return true;
        default: return false;
    }
}

bool cell_strings(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_STRINGS, row, &i);
    if (!f) return false;
    if (col == 0) { out->num = f->index; return true; }
    if (col == 1) { out->num = i; return true; }
    if (col == 2) {
        Rva r;
        if (!dex_string(s->mem, f, i, nullptr, nullptr, &r, nullptr)) return false;
        out->num = r;
        return true;
    }
    dex_string_text(s->mem, f, i, buf, cap);
    out->str = buf;
    return true;
}

bool cell_types(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_TYPES, row, &i);
    if (!f) return false;
    switch (col) {
        case 0: out->num = f->index; return true;
        case 1: out->num = i; return true;
        case 2: dex_type_text(s->mem, f, i, buf, cap); out->str = buf; return true;
        case 3: out->str = map_text(f->type_map ? f->type_map[i] : DEX_NONE, buf, cap); return true;
        default: return false;
    }
}

bool cell_protos(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_PROTOS, row, &i);
    if (!f) return false;
    switch (col) {
        case 0: out->num = f->index; return true;
        case 1: out->num = i; return true;
        case 2: dex_proto_text(s->mem, f, i, buf, cap); out->str = buf; return true;
        default: return false;
    }
}

bool cell_fields(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_FIELDS, row, &i);
    if (!f) return false;
    switch (col) {
        case 0: out->num = f->index; return true;
        case 1: out->num = i; return true;
        case 2: dex_field_text(s->mem, f, i, false, buf, cap); out->str = buf; return true;
        case 3: out->str = map_text(f->field_map ? f->field_map[i] : DEX_NONE, buf, cap); return true;
        default: return false;
    }
}

bool cell_methods(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_METHODS, row, &i);
    if (!f) return false;
    const u32 v = f->method_map ? f->method_map[i] : DEX_NONE;
    const VmModule* m = src->img->vm;
    switch (col) {
        case 0: out->num = f->index; return true;
        case 1: out->num = i; return true;
        case 2: dex_method_text(s->mem, f, i, false, buf, cap); out->str = buf; return true;
        case 3:
            out->num = v == DEX_NONE ? RVA_NONE : (v & DEX_REF) ? ((v & ~DEX_REF) < m->ref_count ? m->refs[v & ~DEX_REF].slot : RVA_NONE)
                                                                 : (v < m->method_count ? m->methods[v].code : RVA_NONE);
            return true;
        case 4: out->str = map_text(v, buf, cap); return true;
        default: return false;
    }
}

bool cell_classes(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_CLASSES, row, &i);
    if (!f) return false;
    const u8* p = s->mem + f->base + f->h.class_defs_off + i * 32;
    u32 v[8];
    memcpy(v, p, 32);
    switch (col) {
        case 0: out->num = f->index; return true;
        case 1: out->num = i; return true;
        case 2: dex_type_text(s->mem, f, v[0], buf, cap); out->str = buf; return true;
        case 3: dex_access_text(v[1], 0, buf, cap); out->str = buf; return true;
        case 4: if (v[2] == DEX_NONE) return false; dex_type_text(s->mem, f, v[2], buf, cap); out->str = buf; return true;
        case 5: {
            if (!v[3] || v[3] > f->size - 4) return false;
            u32 n;
            memcpy(&n, s->mem + f->base + v[3], 4);
            u32 k = 0;
            buf[0] = 0;
            for (u32 j = 0; j < n && j < 64 && v[3] + 4 + j * 2 + 2 <= f->size && k + 4 < cap; ++j) {
                u16 t;
                memcpy(&t, s->mem + f->base + v[3] + 4 + j * 2, 2);
                char d[256];
                dex_type_text(s->mem, f, t, d, sizeof(d));
                k += (u32)snprintf(buf + k, cap - k, "%s%s", j ? ", " : "", d);
                if (k >= cap) k = cap - 1;
            }
            out->str = buf;
            return true;
        }
        case 6: if (v[4] == DEX_NONE) return false; dex_string_text(s->mem, f, v[4], buf, cap); out->str = buf; return true;
        default: return false;
    }
}

bool cell_call_sites(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_CALL_SITES, row, &i);
    if (!f) return false;
    if (col == 0) { out->num = f->index; return true; }
    if (col == 1) { out->num = i; return true; }
    dex_call_site_text(s->mem, f, i, buf, cap);
    out->str = buf;
    return true;
}

bool cell_handles(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    u32 i;
    const DexFile* f = locate(s, T_HANDLES, row, &i);
    if (!f) return false;
    if (col == 0) { out->num = f->index; return true; }
    if (col == 1) { out->num = i; return true; }
    dex_method_handle_text(s->mem, f, i, buf, cap);
    out->str = buf;
    return true;
}

bool cell_annotations(const MfSource*, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    if (row >= s->ann_count) return false;
    const AnnRow& r = s->anns[row];
    const DexFile* f = &s->dm->files[r.file];
    static const char* const vis[] = { "build", "runtime", "system" };
    switch (col) {
        case 0: out->num = r.file; return true;
        case 1:
            if (r.target_kind == 0) {
                u32 ci;
                memcpy(&ci, s->mem + f->base + f->h.class_defs_off + r.target * 32, 4);
                dex_type_text(s->mem, f, ci, buf, cap);
            } else if (r.target_kind == 1) {
                dex_field_text(s->mem, f, r.target, false, buf, cap);
            } else {
                const u32 n = dex_method_text(s->mem, f, r.target, false, buf, cap);
                if (r.target_kind == 3 && n + 16 < cap) snprintf(buf + n, cap - n, " param %u", r.param);
            }
            out->str = buf;
            return true;
        case 2: out->str = r.visibility < 3 ? vis[r.visibility] : "?"; return true;
        case 3: dex_type_text(s->mem, f, r.type_idx, buf, cap); out->str = buf; return true;
        case 4: out->str = r.text; return true;
        default: return false;
    }
}

bool cell_hidden(const MfSource* src, void* st, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const State* s = (const State*)st;
    if (row >= s->hidden_count) return false;
    const u32 x = s->hidden[row];
    const bool field = x & 0x80000000u;
    const u32 id = x & 0x7FFFFFFFu;
    const u32 flags = field ? s->dm->fields[id].hiddenapi : s->dm->methods[id].hiddenapi;
    const u32 file = field ? s->dm->fields[id].file : s->dm->methods[id].file;
    if (file >= s->dm->file_count) return false;
    const DexFile* f = &s->dm->files[file];
    switch (col) {
        case 0: out->num = file; return true;
        case 1:
            if (field) dex_field_text(s->mem, f, s->dm->fields[id].field_idx, false, buf, cap);
            else dex_method_text(s->mem, f, s->dm->methods[id].method_idx, false, buf, cap);
            out->str = buf;
            return true;
        case 2: {
            const char* nm = dex_hiddenapi_name(flags);
            snprintf(buf, cap, "%s%s", nm ? nm : "?", flags & ~7u ? " +domain" : "");
            out->str = buf;
            return true;
        }
        case 3: out->num = flags; return true;
        default: (void)src; return false;
    }
}

const MfColumn c_header[] = { { "dex", MFC_U64, 3 }, { "field", MFC_STR, -32 }, { "value", MFC_STR, 0 } };
const MfColumn c_map[] = { { "dex", MFC_U64, 3 }, { "type", MFC_HEX, 6 }, { "name", MFC_STR, -28 }, { "count", MFC_U64, 8 }, { "offset", MFC_HEX, 10 } };
const MfColumn c_strings[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 6 }, { "at", MFC_RVA, 16 }, { "string", MFC_STR, 0 } };
const MfColumn c_types[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 6 }, { "descriptor", MFC_STR, -48 }, { "resolves to", MFC_STR, 0 } };
const MfColumn c_protos[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 6 }, { "descriptor", MFC_STR, 0 } };
const MfColumn c_fields[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 6 }, { "field", MFC_STR, -60 }, { "resolves to", MFC_STR, 0 } };
const MfColumn c_methods[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 6 }, { "method", MFC_STR, -70 }, { "code / slot", MFC_RVA, 16 }, { "resolves to", MFC_STR, 0 } };
const MfColumn c_classes[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 5 }, { "class", MFC_STR, -44 }, { "access", MFC_STR, -24 },
                               { "super", MFC_STR, -30 }, { "interfaces", MFC_STR, -30 }, { "source", MFC_STR, 0 } };
const MfColumn c_sites[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 5 }, { "call site", MFC_STR, 0 } };
const MfColumn c_handles[] = { { "dex", MFC_U64, 3 }, { "idx", MFC_U64, 5 }, { "method handle", MFC_STR, 0 } };
const MfColumn c_anns[] = { { "dex", MFC_U64, 3 }, { "target", MFC_STR, -50 }, { "visibility", MFC_STR, -8 }, { "type", MFC_STR, -40 }, { "elements", MFC_STR, 0 } };
const MfColumn c_hidden[] = { { "dex", MFC_U64, 3 }, { "member", MFC_STR, -70 }, { "list", MFC_STR, -20 }, { "flags", MFC_HEX, 6 } };

const MfTableDesc s_tables[] = {
    { "header", "dex header fields per logical file", MF_COLS(c_header), rows_T_HEADER, cell_header },
    { "map", "map_list items", MF_COLS(c_map), rows_T_MAP, cell_map },
    { "strings", "string_ids (all strings: names, descriptors, literals)", MF_COLS(c_strings), rows_T_STRINGS, cell_strings },
    { "types", "type_ids and what they resolve to (class defined in the bundle / import)", MF_COLS(c_types), rows_T_TYPES, cell_types },
    { "protos", "proto_ids", MF_COLS(c_protos), rows_T_PROTOS, cell_protos },
    { "field_ids", "field_ids and what they resolve to", MF_COLS(c_fields), rows_T_FIELDS, cell_fields },
    { "method_ids", "method_ids, their code or import slot", MF_COLS(c_methods), rows_T_METHODS, cell_methods },
    { "class_defs", "class defs: access, superclass, interfaces, source file", MF_COLS(c_classes), rows_T_CLASSES, cell_classes },
    { "call_sites", "call_site_ids (invoke-custom bootstraps)", MF_COLS(c_sites), rows_T_CALL_SITES, cell_call_sites },
    { "method_handles", "method_handle items", MF_COLS(c_handles), rows_T_HANDLES, cell_handles },
    { "annotations", "class / field / method / parameter annotations with their elements", MF_COLS(c_anns), rows_T_ANNOTATIONS, cell_annotations },
    { "hiddenapi", "hidden-api restriction flags (dex 039+ boot classpath)", MF_COLS(c_hidden), rows_T_HIDDENAPI, cell_hidden },
};
const MfTableProvider s_dex_tp = { "dex", applies, open_state, MF_COLS(s_tables) };
MF_TABLES_REGISTER(s_dex_tp);

// ---- manifest: dex files of the program ----

bool dex_manifest(const MfSource* src, MfDoc* d) {
    const DexModule* dm = dex_module(src->img->vm);
    if (!dm) return false;
    const u32 sec = mf_section_get(d, MF_ROOT, "Dex");
    mf_kvf(d, sec, "files", "%u", dm->file_count);
    if (dm->producer[0]) mf_kv(d, sec, "producer", dm->producer);
    const u32 l = mf_list(d, sec, "logical files");
    u32 hidden = 0;
    for (u32 i = 0; i < dm->method_count; ++i) hidden += dm->methods[i].hiddenapi != DEX_NONE;
    for (u32 i = 0; i < dm->file_count; ++i) {
        const DexFile& f = dm->files[i];
        const Segment* s = image_segment_at(src->img, f.base);
        mf_itemf(d, l, "%s%s: dex %03u, %u classes, %u methods, %u fields, %u strings, checksum %08x", s ? seg_display_name(s) : "?",
                 f.h.header_offset ? " (+header)" : "", f.h.version, f.h.class_defs_size, f.h.method_ids_size, f.h.field_ids_size,
                 f.h.string_ids_size, f.h.checksum);
    }
    if (hidden) mf_kvf(d, sec, "hidden-api flags", "%u methods", hidden);
    // Count Kotlin classes (Lkotlin/Metadata;) across logical dex files.
    u32 kotlin = 0;
    struct KtScan { const u8* mem; const DexFile* f; bool found; };
    for (u32 fi = 0; fi < dm->file_count; ++fi) {
        const DexFile& f = dm->files[fi];
        for (u32 ci = 0; ci < f.class_count; ++ci) {
            KtScan ks = { src->img->mem, &f, false };
            dex_class_annotations(src->img->mem, &f, ci, [](void* u, const DexAnnotation* a) {
                KtScan* ks = (KtScan*)u;
                if (ks->found || a->target_kind != 0) return;
                char t[64];
                if (dex_type_text(ks->mem, ks->f, a->type_idx, t, sizeof(t)) && !strcmp(t, "Lkotlin/Metadata;")) ks->found = true;
            }, &ks, true);
            if (ks.found) ++kotlin;
        }
    }
    if (kotlin) mf_kvf(d, sec, "Kotlin classes", "%u", kotlin);
    return true;
}
const MfManifestProvider s_dex_mf = { "dex", 100, dex_manifest };
MF_MANIFEST_REGISTER(s_dex_mf);

}  // namespace
