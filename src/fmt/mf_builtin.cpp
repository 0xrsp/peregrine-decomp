// Built-in providers (fmt/mf.h): image / module basics and containers for `manifest`, the module tables and container
// members for `metadata`, PE and module resources for `resources`. Format providers add their own rows.
#include "fmt/mf.h"
#include "fmt/ct.h"
#include "fmt/pe_extra.h"
#include "fmt/vm/isa.h"
#include "fmt/vm/module.h"
#include "core/arena.h"
#include <stdio.h>
#include <string.h>

// ---- manifest ----

static const char* layout_name(u8 l) { return l == LAYOUT_FLAT ? "flat file" : l == LAYOUT_BUNDLE ? "bundle image" : "image"; }

static bool man_module(const MfSource* src, MfDoc* doc) {
    const Image* img = src->img;
    const VmModule* m = img->vm;
    if (!m && isa_is_native(img->isa)) return false;
    const u32 s = mf_section_get(doc, MF_ROOT, "Module");
    mf_kv(doc, s, "format", format_name(img->format));
    mf_kv(doc, s, "isa", isa_name(img->isa));
    mf_kvf(doc, s, "layout", "%s (version %u)", layout_name(img->layout), img->layout_version);
    if (!m) return true;
    if (m->isa != img->isa) mf_kv(doc, s, "code isa", isa_name(m->isa));
    if (m->version) mf_kvf(doc, s, "format version", "0x%X", m->version);
    if (m->producer) mf_kv(doc, s, "producer", m->producer);
    if (m->entry_method < m->method_count) {
        char name[512];
        vm_method_display(m, m->entry_method, name, sizeof(name));
        mf_kv(doc, s, "entry", name);
    }
    mf_kvf(doc, s, "types", "%u", m->type_count);
    mf_kvf(doc, s, "methods", "%u (%u with code)", m->method_count, m->by_code_count);
    mf_kvf(doc, s, "fields", "%u", m->field_count);
    mf_kvf(doc, s, "references", "%u", m->ref_count);
    mf_kvf(doc, s, "literals", "%u", m->string_count);
    if (m->res_count) mf_kvf(doc, s, "resources", "%u", m->res_count);
    if (img->layout == LAYOUT_BUNDLE) {
        const u32 l = mf_list(doc, s, "members");
        for (u32 i = 0; i < img->seg_count; ++i)
            if (img->segs[i].long_name) mf_itemf(doc, l, "%s (%u bytes)", img->segs[i].long_name, img->segs[i].vsize);
    }
    return true;
}

static bool man_containers(const MfSource* src, MfDoc* doc) {
    if (!src->payload_count) return false;
    const u32 s = mf_section_get(doc, MF_ROOT, "Contains");
    for (u32 i = 0; i < src->payload_count; ++i) {
        const ContainerList& l = src->payloads[i];
        char what[200];
        ct_describe(&l, what, sizeof(what));
        const u32 c = mf_section(doc, s, what);
        mf_kv(doc, c, "kind", container_kind_name(l.kind));
        if (l.kind == CT_ZIP && l.subkind) mf_kv(doc, c, "holds", container_subkind_name(l.subkind));
        if (l.version[0]) mf_kv(doc, c, "version", l.version);
        mf_kvf(doc, c, "offset", "0x%llX", (unsigned long long)l.offset);
        mf_kvf(doc, c, "size", "%llu", (unsigned long long)l.src_size);
        mf_kvf(doc, c, "members", "%u", l.count);
        if (l.warnings[0]) mf_kv(doc, c, "warning", l.warnings);
    }
    return true;
}

static bool man_pe(const MfSource* src, MfDoc* doc) {
    if (src->img->format != FMT_PE) return false;
    PeExtra* x = arena_push_array<PeExtra>(src->arena, 1);
    if (!x || !pe_extra_parse(src->img, src->arena, x)) return false;
    bool any = false;
    if (x->version.present) {
        const u32 s = mf_section_get(doc, MF_ROOT, "Version info");
        const PeVersionInfo& v = x->version;
        mf_kvf(doc, s, "file version", "%u.%u.%u.%u", v.file_ms >> 16, v.file_ms & 0xFFFF, v.file_ls >> 16, v.file_ls & 0xFFFF);
        mf_kvf(doc, s, "product version", "%u.%u.%u.%u", v.product_ms >> 16, v.product_ms & 0xFFFF, v.product_ls >> 16,
               v.product_ls & 0xFFFF);
        for (u32 i = 0; i < v.string_count; ++i)
            if (v.strings[i].key && v.strings[i].value) mf_kv(doc, s, v.strings[i].key, v.strings[i].value);
        any = true;
    }
    if (x->clr) {
        const u32 s = mf_section_get(doc, MF_ROOT, ".NET");
        mf_kvf(doc, s, "runtime", "%s (CLR header %u.%u)", x->clr_version, x->clr_major, x->clr_minor);
        mf_kv(doc, s, "kind", x->clr_mixed ? "mixed-mode" : x->clr_il_only ? "IL only" : "native + IL");
        if (x->clr_strong_named) mf_kv(doc, s, "strong name", "signed");
        any = true;
    }
    if (x->manifest) {
        const u32 s = mf_section_get(doc, MF_ROOT, "Windows manifest");
        const char* lvl = strstr(x->manifest, "requestedExecutionLevel");
        if (lvl) {
            const char* q = strstr(lvl, "level=");
            if (q && (q[6] == '"' || q[6] == '\'')) {
                char v[64];
                u32 n = 0;
                for (const char* p = q + 7; *p && *p != q[6] && n + 1 < sizeof(v); ++p) v[n++] = *p;
                v[n] = 0;
                mf_kv(doc, s, "execution level", v);
            }
        }
        mf_kvf(doc, s, "size", "%u bytes", (u32)strlen(x->manifest));
        any = true;
    }
    return any;
}

static const MfManifestProvider s_man_module = { "module", 0, man_module };
static const MfManifestProvider s_man_pe = { "PE version info", 10, man_pe };
static const MfManifestProvider s_man_containers = { "containers", 200, man_containers };
MF_MANIFEST_REGISTER(s_man_module);
MF_MANIFEST_REGISTER(s_man_pe);
MF_MANIFEST_REGISTER(s_man_containers);

// ---- metadata: module tables ----

static bool has_module(const MfSource* src) { return src->img->vm != nullptr; }
static const VmModule* mod(const MfSource* src) { return src->img->vm; }

static const MfColumn s_type_cols[] = { { "id", MFC_U64, 6 }, { "name", MFC_STR, -40 }, { "flags", MFC_HEX, 8 },
                                        { "base", MFC_STR, -30 }, { "methods", MFC_U64, 7 }, { "fields", MFC_U64, 6 } };
static u32 type_rows(const MfSource* s, void*) { return mod(s)->type_count; }
static bool type_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const VmModule* m = mod(s);
    const VmType& t = m->types[row];
    switch (col) {
        case 0: out->num = row; return true;
        case 1: vm_type_display(m, row, buf, cap); out->str = buf; return true;
        case 2: out->num = t.flags; return true;
        case 3: vm_name_display(m, vm_str(m, t.base), buf, cap); out->str = buf; return true;
        case 4: out->num = t.method_count; return true;
        case 5: out->num = t.field_count; return true;
    }
    return false;
}

static const MfColumn s_method_cols[] = { { "id", MFC_U64, 6 }, { "code", MFC_RVA, 10 }, { "size", MFC_U64, 6 },
                                          { "flags", MFC_HEX, 8 }, { "name", MFC_STR, -40 }, { "sig", MFC_STR, 0 } };
static u32 method_rows(const MfSource* s, void*) { return mod(s)->method_count; }
static bool method_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const VmModule* m = mod(s);
    const VmMethod& x = m->methods[row];
    switch (col) {
        case 0: out->num = row; return true;
        case 1: out->num = x.code; return true;
        case 2: out->num = x.code_size; return true;
        case 3: out->num = x.flags; return true;
        case 4: vm_method_display(m, row, buf, cap); out->str = buf; return true;
        case 5: out->str = vm_str(m, x.sig); return true;
    }
    return false;
}

static const MfColumn s_field_cols[] = { { "id", MFC_U64, 6 }, { "type", MFC_STR, -30 }, { "name", MFC_STR, -24 },
                                         { "flags", MFC_HEX, 8 }, { "sig", MFC_STR, -24 }, { "data", MFC_RVA, 10 } };
static u32 field_rows(const MfSource* s, void*) { return mod(s)->field_count; }
static bool field_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const VmModule* m = mod(s);
    const VmField& f = m->fields[row];
    switch (col) {
        case 0: out->num = row; return true;
        case 1: vm_type_display(m, f.type, buf, cap); out->str = buf; return true;
        case 2: out->str = vm_str(m, f.name); return true;
        case 3: out->num = f.flags; return true;
        case 4: out->str = vm_str(m, f.sig); return true;
        case 5: out->num = f.data; return true;
    }
    return false;
}

static const MfColumn s_ref_cols[] = { { "id", MFC_U64, 6 }, { "kind", MFC_STR, -7 }, { "slot", MFC_RVA, 10 },
                                       { "scope", MFC_STR, -16 }, { "name", MFC_STR, -40 }, { "sig", MFC_STR, 0 } };
static u32 ref_rows(const MfSource* s, void*) { return mod(s)->ref_count; }
static bool ref_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const VmModule* m = mod(s);
    const VmRef& r = m->refs[row];
    switch (col) {
        case 0: out->num = row; return true;
        case 1: out->str = vm_ref_kind_name(r.kind); return true;
        case 2: out->num = r.slot; return true;
        case 3: out->str = vm_str(m, r.scope); return true;
        case 4: vm_ref_display(m, row, buf, cap); out->str = buf; return true;
        case 5: out->str = vm_str(m, r.sig); return true;
    }
    return false;
}

static const MfColumn s_lit_cols[] = { { "address", MFC_RVA, 10 }, { "length", MFC_U64, 6 }, { "encoding", MFC_STR, -6 } };
static u32 lit_rows(const MfSource* s, void*) { return mod(s)->string_count; }
static bool lit_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char*, u32) {
    const VmString& x = mod(s)->strings[row];
    static const char* const enc[] = { "utf8", "utf16", "mutf8" };
    switch (col) {
        case 0: out->num = x.rva; return true;
        case 1: out->num = x.len; return true;
        case 2: out->str = x.enc < 3 ? enc[x.enc] : "?"; return true;
    }
    return false;
}

static const MfColumn s_eh_cols[] = { { "try_start", MFC_RVA, 10 }, { "try_end", MFC_RVA, 10 }, { "handler", MFC_RVA, 10 },
                                      { "kind", MFC_STR, -8 }, { "catch", MFC_STR, 0 } };
static u32 eh_rows(const MfSource* s, void*) { return mod(s)->eh_count; }
static bool eh_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    const VmModule* m = mod(s);
    const VmEh& e = m->ehs[row];
    static const char* const kinds[] = { "catch", "finally", "fault", "filter" };
    switch (col) {
        case 0: out->num = e.try_start; return true;
        case 1: out->num = e.try_end; return true;
        case 2: out->num = e.handler; return true;
        case 3: out->str = e.kind < 4 ? kinds[e.kind] : "?"; return true;
        case 4: vm_name_display(m, e.catch_type ? vm_str(m, e.catch_type) : "*", buf, cap); out->str = buf; return true;
    }
    return false;
}

static const MfTableDesc s_module_tables[] = {
    { "types", "Types (classes) of the module", MF_COLS(s_type_cols), type_rows, type_cell },
    { "methods", "Methods with their code ranges", MF_COLS(s_method_cols), method_rows, method_cell },
    { "fields", "Fields", MF_COLS(s_field_cols), field_rows, field_cell },
    { "refs", "Imported types / methods / fields and their slots", MF_COLS(s_ref_cols), ref_rows, ref_cell },
    { "literals", "String literals", MF_COLS(s_lit_cols), lit_rows, lit_cell },
    { "eh", "Exception clauses", MF_COLS(s_eh_cols), eh_rows, eh_cell },
};
static const MfTableProvider s_tab_module = { "module", has_module, nullptr, MF_COLS(s_module_tables) };
MF_TABLES_REGISTER(s_tab_module);

// ---- metadata: container members ----

static bool has_payloads(const MfSource* src) { return src->payload_count != 0; }

static const MfColumn s_member_cols[] = { { "payload", MFC_U64, 3 }, { "index", MFC_U64, 5 }, { "size", MFC_U64, 10 },
                                          { "packed", MFC_U64, 10 }, { "method", MFC_U64, 4 }, { "flags", MFC_STR, -8 },
                                          { "path", MFC_STR, 0 } };
static u32 member_rows(const MfSource* s, void*) {
    u32 n = 0;
    for (u32 i = 0; i < s->payload_count; ++i) n += s->payloads[i].count;
    return n;
}
static bool member_cell(const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap) {
    u32 p = 0;
    while (p < s->payload_count && row >= s->payloads[p].count) row -= s->payloads[p++].count;
    if (p >= s->payload_count) return false;
    const ContainerEntry& e = s->payloads[p].entries[row];
    switch (col) {
        case 0: out->num = p; return true;
        case 1: out->num = row; return true;
        case 2: out->num = e.size; return true;
        case 3: out->num = e.packed; return true;
        case 4: out->num = e.method; return true;
        case 5:
            snprintf(buf, cap, "%s%s%s%s%s%s", e.flags & CE_DIR ? "d" : "", e.flags & CE_IMAGE ? "i" : "", e.flags & CE_VM ? "v" : "",
                     e.flags & CE_CONTAINER ? "c" : "", e.flags & CE_ENCRYPTED ? "E" : "", e.flags & CE_UNSUPPORTED ? "U" : "");
            out->str = buf;
            return true;
        case 6: out->str = e.path; return true;
    }
    return false;
}
static const MfTableDesc s_container_tables[] = {
    { "members", "Members of the contained archives / payloads (flags: d dir, i image, v bytecode, c container, "
                 "E encrypted, U unsupported)", MF_COLS(s_member_cols), member_rows, member_cell },
};
static const MfTableProvider s_tab_containers = { "containers", has_payloads, nullptr, MF_COLS(s_container_tables) };
MF_TABLES_REGISTER(s_tab_containers);

// ---- resources ----

static bool is_pe(const MfSource* src) { return src->img->format == FMT_PE; }

static bool res_pe(const MfSource* src, MfResList* out) {
    PeExtra* x = arena_push_array<PeExtra>(src->arena, 1);
    if (!x || !pe_extra_parse(src->img, src->arena, x)) return false;
    for (u32 i = 0; i < x->res_count; ++i) {
        const PeResource& r = x->res[i];
        char type[64], name[300];
        if (r.type_name) snprintf(type, sizeof(type), "%s", r.type_name);
        else if (const char* t = pe_res_type_name(r.type_id)) snprintf(type, sizeof(type), "%s", t);
        else snprintf(type, sizeof(type), "#%u", r.type_id);
        if (r.name) snprintf(name, sizeof(name), "%s/%s/%u", type, r.name, r.lang);
        else snprintf(name, sizeof(name), "%s/%u/%u", type, r.name_id, r.lang);
        MfResource m = {};
        m.name = name;
        m.type = r.type_name ? "PE named type" : (pe_res_type_name(r.type_id) ? pe_res_type_name(r.type_id) : "PE resource");
        m.rva = r.rva;
        m.size = r.size;
        m.data = r.rva < src->img->mem_size && r.size <= src->img->mem_size - r.rva ? src->img->mem + r.rva : nullptr;
        if (!mf_res_add(out, m)) return false;
    }
    return true;
}

static bool res_module(const MfSource* src, MfResList* out) {
    const VmModule* m = mod(src);
    const Image* img = src->img;
    for (u32 i = 0; i < m->res_count; ++i) {
        const VmRes& r = m->res[i];
        MfResource x = {};
        x.name = vm_str(m, r.name);
        x.type = "module resource";
        x.rva = r.rva;
        x.size = r.size;
        x.data = r.rva < img->mem_size && r.size <= img->mem_size - r.rva ? img->mem + r.rva : nullptr;
        if (!mf_res_add(out, x)) return false;
    }
    return true;
}

static const MfResProvider s_res_pe = { "PE resources", is_pe, res_pe };
static const MfResProvider s_res_module = { "module resources", has_module, res_module };
MF_RES_REGISTER(s_res_pe);
MF_RES_REGISTER(s_res_module);
