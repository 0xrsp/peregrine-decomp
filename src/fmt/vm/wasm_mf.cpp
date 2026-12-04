// WebAssembly manifest + metadata tables (docs/MANAGED.md §2.6, §3.1 T2): the module's description of itself
// (producers, target features, source map, memory / table limits, start, DWARF, component layer) and one raw table per
// section kind (`metadata wasm.<table>`), generated from static column descriptors.
#include "fmt/vm/wasm.h"
#include "fmt/mf.h"
#include <stdio.h>
#include <string.h>

namespace {

const WasmInfo* winfo(const MfSource* s) { return wasm_info_of(s->img); }
const VmModule* wmod(const MfSource* s) { return s->img->vm; }
bool has_wasm(const MfSource* s) { return winfo(s) != nullptr; }

const char* limits_text(const WasmLimits& l, char* buf, u32 cap) {
    u32 n = (u32)snprintf(buf, cap, "%llu", (unsigned long long)l.min);
    if (l.flags & 1 && n < cap) n += snprintf(buf + n, cap - n, "..%llu", (unsigned long long)l.max);
    if (l.flags & 2 && n < cap) n += snprintf(buf + n, cap - n, " shared");
    if (l.flags & 4 && n < cap) n += snprintf(buf + n, cap - n, " i64");
    if (l.flags & 8 && n < cap) snprintf(buf + n, cap - n, " page=%u", 1u << l.page_log2);
    return buf;
}

const char* const COMP_SECTIONS[] = { "custom", "core module", "core instance", "core type", "component", "instance", "alias",
                                     "type", "canon", "start", "import", "export", "value" };
const char* comp_section_name(u8 id) { return id < ARRAY_COUNT(COMP_SECTIONS) ? COMP_SECTIONS[id] : "?"; }

const char* mode_name(u8 mode) { return mode == WSEG_ACTIVE ? "active" : mode == WSEG_PASSIVE ? "passive" : "declarative"; }

const char* init_text(const MfSource* s, u8 kind, u64 v, WasmVal type, char* buf, u32 cap) {
    switch (kind) {
        case WINIT_CONST: {
            const u8 c = wv_code(type);
            if (c == 0x7D) { f32 f; u32 b = (u32)v; memcpy(&f, &b, 4); snprintf(buf, cap, "%.9g", f); }
            else if (c == 0x7C) { f64 f; memcpy(&f, &v, 8); snprintf(buf, cap, "%.17g", f); }
            else if (c == 0x7F) snprintf(buf, cap, "%d", (i32)v);
            else snprintf(buf, cap, "%lld", (long long)v);
            return buf;
        }
        case WINIT_GLOBAL: {
            const WasmInfo* w = winfo(s);
            const u32 nm = w && v < w->global_count ? w->globals[v].name : 0;
            snprintf(buf, cap, "global.get %llu%s%s", (unsigned long long)v, nm ? " " : "", nm ? vm_str(wmod(s), nm) : "");
            return buf;
        }
        case WINIT_REF_NULL: return "ref.null";
        case WINIT_REF_FUNC: snprintf(buf, cap, "ref.func %llu", (unsigned long long)v); return buf;
        case WINIT_EXPR: return "(expression)";
        default: return "";
    }
}

// ---- manifest ----

bool wasm_manifest(const MfSource* src, MfDoc* d) {
    const WasmInfo* w = winfo(src);
    if (!w) return false;
    const VmModule* m = wmod(src);
    const u32 sec = mf_section_get(d, MF_ROOT, "WebAssembly");
    char buf[256];
    if (w->version != 1) {
        mf_kv(d, sec, "kind", "component (component model, layer 1): sections listed only");
        const u32 l = mf_list(d, sec, "sections");
        u32 modules = 0;
        for (u32 i = 0; i < w->sec_count; ++i) {
            const WasmSection& s = w->secs[i];
            modules += s.id == 1;
            mf_itemf(d, l, "%s at 0x%X, %u bytes%s%s", comp_section_name(s.id), s.hdr, s.size,
                     s.name ? " " : "", s.name ? vm_str(m, s.name) : "");
        }
        mf_kvf(d, sec, "core modules", "%u", modules);
        return true;
    }
    mf_kv(d, sec, "kind", "core module");
    mf_kvf(d, sec, "version", "%u", w->version);
    if (w->module_name) mf_kv(d, sec, "module name", vm_str(m, w->module_name));
    mf_kvf(d, sec, "counts", "%u types, %u imports, %u functions (%u imported), %u tables, %u memories, %u globals, %u tags, "
                             "%u exports, %u element segments, %u data segments",
           w->type_count, w->import_count, w->func_count, w->func_imports, w->table_count, w->mem_count, w->global_count,
           w->tag_count, w->export_count, w->elem_count, w->data_count);
    if (w->start != VM_NONE) mf_kvf(d, sec, "start", "func %u %s", w->start, wasm_func_name(m, w->start, buf, sizeof(buf)));
    for (u32 i = 0; i < w->mem_count; ++i) {
        char lim[96], key[32], mapped_note[48] = "";
        snprintf(key, sizeof(key), "memory %u", i);
        const bool is_mapped = w->mem_maps ? w->mem_maps[i].base != RVA_NONE : (i == 0 && w->mem_base != RVA_NONE);
        if (is_mapped) {
            if (i == 0) snprintf(mapped_note, sizeof(mapped_note), ", data mapped in .memory");
            else snprintf(mapped_note, sizeof(mapped_note), ", data mapped in .memory_%u", i);
        }
        mf_kvf(d, sec, key, "%s pages%s%s", limits_text(w->mems[i].lim, lim, sizeof(lim)), i < w->mem_imports ? " (imported)" : "",
               mapped_note);
    }
    for (u32 i = 0; i < w->table_count; ++i) {
        char lim[96], key[32], t[48];
        snprintf(key, sizeof(key), "table %u", i);
        mf_kvf(d, sec, key, "%s %s%s", wasm_val_name(w->tables[i].type, t, sizeof(t)), limits_text(w->tables[i].lim, lim, sizeof(lim)),
               i < w->table_imports ? " (imported)" : "");
    }
    if (w->producer_count) {
        const u32 l = mf_list(d, sec, "producers");
        for (u32 i = 0; i < w->producer_count; ++i)
            mf_itemf(d, l, "%s: %s %s", vm_str(m, w->producers[i].field), vm_str(m, w->producers[i].name),
                     vm_str(m, w->producers[i].version));
    }
    if (w->feature_count) {
        const u32 l = mf_list(d, sec, "target features");
        for (u32 i = 0; i < w->feature_count; ++i) mf_itemf(d, l, "%c%s", w->features[i].prefix, vm_str(m, w->features[i].name));
    }
    if (w->source_map_url) mf_kv(d, sec, "sourceMappingURL", vm_str(m, w->source_map_url));
    if (w->external_debug_info) mf_kv(d, sec, "external_debug_info", vm_str(m, w->external_debug_info));
    if (w->dwarf_sections) mf_kvf(d, sec, "DWARF", "%u .debug_* custom sections", w->dwarf_sections);
    u32 customs = 0;
    for (u32 i = 0; i < w->sec_count; ++i) customs += w->secs[i].id == WSEC_CUSTOM;
    if (customs) {
        const u32 l = mf_list(d, sec, "custom sections");
        for (u32 i = 0; i < w->sec_count; ++i)
            if (w->secs[i].id == WSEC_CUSTOM) mf_itemf(d, l, "%s (%u bytes)", vm_str(m, w->secs[i].name), w->secs[i].size);
    }
    if (w->bad_funcs) mf_kvf(d, sec, "malformed bodies", "%u", w->bad_funcs);
    return true;
}

const MfManifestProvider s_wasm_mf = { "WebAssembly", 100, wasm_manifest };
MF_MANIFEST_REGISTER(s_wasm_mf);

// ---- tables ----

#define CELL_ARGS const MfSource* s, void*, u32 row, u32 col, MfCell* out, char* buf, u32 cap
#define STR(x) (out->str = (x), true)
#define NUM(x) (out->num = (u64)(x), true)

const MfColumn SEC_COLS[] = { { "index", MFC_U64, 5 }, { "id", MFC_U64, 3 }, { "section", MFC_STR, -16 }, { "offset", MFC_HEX, 10 },
                              { "size", MFC_U64, 9 }, { "count", MFC_U64, 7 } };
u32 sec_rows(const MfSource* s, void*) { return winfo(s)->sec_count; }
bool sec_cell(CELL_ARGS) {
    (void)buf; (void)cap;
    const WasmInfo* w = winfo(s);
    const WasmSection& x = w->secs[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return NUM(x.id);
        case 2:
            if (w->version != 1) return STR(x.id == 0 ? vm_str(wmod(s), x.name) : comp_section_name(x.id));
            return STR(x.id == WSEC_CUSTOM ? vm_str(wmod(s), x.name) : wasm_section_name(x.id));
        case 3: return NUM(x.off);
        case 4: return NUM(x.size);
        case 5: return NUM(x.count);
        default: return false;
    }
}

const MfColumn TYPE_COLS[] = { { "index", MFC_U64, 5 }, { "form", MFC_STR, -6 }, { "signature", MFC_STR, -40 }, { "name", MFC_STR, 0 } };
u32 type_rows(const MfSource* s, void*) { return winfo(s)->type_count; }
bool type_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const WasmType& t = w->types[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return STR(t.form == WTF_FUNC ? "func" : t.form == WTF_STRUCT ? "struct" : t.form == WTF_ARRAY ? "array" : "cont");
        case 2: return STR(wasm_type_text(w, row, buf, cap));
        case 3: return STR(vm_str(wmod(s), t.name));
        default: return false;
    }
}

const MfColumn IMP_COLS[] = { { "index", MFC_U64, 5 }, { "kind", MFC_STR, -6 }, { "kind_index", MFC_U64, 5 },
                              { "module", MFC_STR, -16 }, { "field", MFC_STR, -32 }, { "slot", MFC_RVA, 10 }, { "desc", MFC_STR, 0 } };
u32 imp_rows(const MfSource* s, void*) { return winfo(s)->import_count; }
bool imp_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const VmModule* m = wmod(s);
    const WasmImport& x = w->imports[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return STR(wasm_ext_kind_name(x.kind));
        case 2: return NUM(x.index);
        case 3: return STR(vm_str(m, x.module));
        case 4: return STR(vm_str(m, x.field));
        case 5: return NUM(x.ref < m->ref_count ? m->refs[x.ref].slot : RVA_NONE);
        case 6:
            if (x.kind == WEXT_FUNC && x.index < w->func_count) return STR(wasm_type_text(w, w->funcs[x.index].type, buf, cap));
            if (x.kind == WEXT_GLOBAL && x.index < w->global_count) {
                char t[48];
                snprintf(buf, cap, "%s%s", w->globals[x.index].mut ? "mut " : "", wasm_val_name(w->globals[x.index].type, t, sizeof(t)));
                return STR(buf);
            }
            if (x.kind == WEXT_MEMORY && x.index < w->mem_count) return STR(limits_text(w->mems[x.index].lim, buf, cap));
            if (x.kind == WEXT_TABLE && x.index < w->table_count) return STR(limits_text(w->tables[x.index].lim, buf, cap));
            return false;
        default: return false;
    }
}

const MfColumn FUNC_COLS[] = { { "index", MFC_U64, 5 }, { "code", MFC_RVA, 10 }, { "size", MFC_U64, 6 }, { "type", MFC_U64, 4 },
                               { "locals", MFC_U64, 6 }, { "blocks", MFC_U64, 6 }, { "name", MFC_STR, -32 }, { "signature", MFC_STR, 0 } };
u32 func_rows(const MfSource* s, void*) { return winfo(s)->func_count; }
bool func_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const VmModule* m = wmod(s);
    const WasmFunc& f = w->funcs[row];
    const VmMethod* x = f.method < m->method_count ? &m->methods[f.method] : nullptr;
    switch (col) {
        case 0: return NUM(row);
        case 1: return NUM(x ? x->code : RVA_NONE);
        case 2: return NUM(x ? x->code_size : 0);
        case 3: return NUM(f.type);
        case 4: return NUM(f.local_count);
        case 5: return NUM(f.blk_count ? f.blk_count - 1 : 0);
        case 6: return STR(wasm_func_name(m, row, buf, cap));
        case 7: return STR(wasm_type_text(w, f.type, buf, cap));
        default: return false;
    }
}

const MfColumn GLOB_COLS[] = { { "index", MFC_U64, 5 }, { "slot", MFC_RVA, 10 }, { "type", MFC_STR, -10 }, { "mut", MFC_U64, 3 },
                               { "name", MFC_STR, -24 }, { "init", MFC_STR, 0 } };
u32 glob_rows(const MfSource* s, void*) { return winfo(s)->global_count; }
bool glob_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const VmModule* m = wmod(s);
    const WasmGlobal& g = w->globals[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return NUM(g.ref < m->ref_count ? m->refs[g.ref].slot : g.slot);
        case 2: return STR(wasm_val_name(g.type, buf, cap));
        case 3: return NUM(g.mut);
        case 4:
            if (g.ref < m->ref_count) { vm_ref_display(m, g.ref, buf, cap); return STR(buf); }
            return STR(vm_str(m, g.name));
        case 5: return g.ref < m->ref_count ? STR("(imported)") : STR(init_text(s, g.init_kind, g.init, g.type, buf, cap));
        default: return false;
    }
}

const MfColumn EXP_COLS[] = { { "index", MFC_U64, 5 }, { "name", MFC_STR, -32 }, { "kind", MFC_STR, -6 }, { "kind_index", MFC_U64, 5 },
                              { "target", MFC_STR, 0 } };
u32 exp_rows(const MfSource* s, void*) { return winfo(s)->export_count; }
bool exp_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const VmModule* m = wmod(s);
    const WasmExport& x = w->exports[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return STR(vm_str(m, x.name));
        case 2: return STR(wasm_ext_kind_name(x.kind));
        case 3: return NUM(x.index);
        case 4:
            if (x.kind == WEXT_FUNC) return STR(wasm_func_name(m, x.index, buf, cap));
            if (x.kind == WEXT_GLOBAL && x.index < w->global_count) return STR(vm_str(m, w->globals[x.index].name));
            if (x.kind == WEXT_MEMORY && x.index < w->mem_count) return STR(vm_str(m, w->mems[x.index].name));
            if (x.kind == WEXT_TABLE && x.index < w->table_count) return STR(vm_str(m, w->tables[x.index].name));
            if (x.kind == WEXT_TAG && x.index < w->tag_count) return STR(vm_str(m, w->tags[x.index].name));
            return false;
        default: return false;
    }
}

const MfColumn ELEM_COLS[] = { { "index", MFC_U64, 5 }, { "mode", MFC_STR, -11 }, { "table", MFC_U64, 5 }, { "offset", MFC_STR, -16 },
                               { "count", MFC_U64, 6 }, { "type", MFC_STR, -10 }, { "functions", MFC_STR, 0 } };
u32 elem_rows(const MfSource* s, void*) { return winfo(s)->elem_count; }
bool elem_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const WasmElem& e = w->elems[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return STR(mode_name(e.mode));
        case 2: return NUM(e.table);
        case 3: {
            const u8 vt = e.table < w->table_count && (w->tables[e.table].lim.flags & 4) ? 0x7E : 0x7F;
            return e.mode == WSEG_ACTIVE ? STR(init_text(s, e.off_kind, e.offset, vt, buf, cap)) : false;
        }
        case 4: return NUM(e.count);
        case 5: return STR(wasm_val_name(e.type, buf, cap));
        case 6: {
            u32 n = 0;
            buf[0] = 0;
            for (u32 i = 0; i < e.func_count && e.first_func + i < w->elem_func_count; ++i) {
                char nm[96];
                const u32 fi = w->elem_funcs[e.first_func + i];
                if (fi == VM_NONE) snprintf(nm, sizeof(nm), "ref.null");
                else wasm_func_name(wmod(s), fi, nm, sizeof(nm));
                if (n + strlen(nm) + 8 >= cap) { snprintf(buf + n, cap - n, " ..."); break; }
                n += snprintf(buf + n, cap - n, "%s%s", i ? ", " : "", nm);
            }
            return STR(buf);
        }
        default: return false;
    }
}

const MfColumn DATA_COLS[] = { { "index", MFC_U64, 5 }, { "mode", MFC_STR, -8 }, { "memory", MFC_U64, 6 }, { "offset", MFC_STR, -20 },
                               { "size", MFC_U64, 8 }, { "file_off", MFC_HEX, 10 }, { "address", MFC_RVA, 10 }, { "name", MFC_STR, 0 } };
u32 data_rows(const MfSource* s, void*) { return winfo(s)->data_count; }
bool data_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const WasmData& x = w->datas[row];
    switch (col) {
        case 0: return NUM(row);
        case 1: return STR(x.init_placed ? "passive (memory.init)" : mode_name(x.mode));
        case 2: return NUM(x.memory);
        case 3: return x.mode == WSEG_ACTIVE || x.init_placed ? STR(init_text(s, x.off_kind, x.offset, w->addr64 ? 0x7E : 0x7F, buf, cap)) : false;
        case 4: return NUM(x.size);
        case 5: return NUM(x.off);
        case 6: return NUM(x.rva);
        case 7: return STR(vm_str(wmod(s), x.name));
        default: return false;
    }
}

const MfColumn MEM_COLS[] = { { "index", MFC_U64, 5 }, { "kind", MFC_STR, -6 }, { "limits", MFC_STR, -28 }, { "imported", MFC_U64, 8 },
                              { "name", MFC_STR, 0 } };
u32 mem_rows(const MfSource* s, void*) { return winfo(s)->mem_count + winfo(s)->table_count + winfo(s)->tag_count; }
bool mem_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const VmModule* m = wmod(s);
    u32 i = row;
    const char* kind;
    u32 name;
    bool imported;
    if (i < w->mem_count) {
        kind = "memory";
        name = w->mems[i].name;
        imported = i < w->mem_imports;
        if (col == 2) return STR(limits_text(w->mems[i].lim, buf, cap));
    } else if ((i -= w->mem_count) < w->table_count) {
        kind = "table";
        name = w->tables[i].name;
        imported = i < w->table_imports;
        if (col == 2) {
            char t[48], l[96];
            snprintf(buf, cap, "%s %s", wasm_val_name(w->tables[i].type, t, sizeof(t)), limits_text(w->tables[i].lim, l, sizeof(l)));
            return STR(buf);
        }
    } else {
        i -= w->table_count;
        kind = "tag";
        name = w->tags[i].name;
        imported = i < w->tag_imports;
        if (col == 2) return STR(wasm_type_text(w, w->tags[i].type, buf, cap));
    }
    switch (col) {
        case 0: return NUM(i);
        case 1: return STR(kind);
        case 3: return NUM(imported);
        case 4: return STR(vm_str(m, name));
        default: return false;
    }
}

const MfColumn PROD_COLS[] = { { "field", MFC_STR, -14 }, { "name", MFC_STR, -24 }, { "version", MFC_STR, 0 } };
u32 prod_rows(const MfSource* s, void*) { return winfo(s)->producer_count + winfo(s)->feature_count; }
bool prod_cell(CELL_ARGS) {
    const WasmInfo* w = winfo(s);
    const VmModule* m = wmod(s);
    if (row < w->producer_count) {
        const WasmProducer& p = w->producers[row];
        return STR(vm_str(m, col == 0 ? p.field : col == 1 ? p.name : p.version));
    }
    const WasmFeature& f = w->features[row - w->producer_count];
    if (col == 0) return STR("target_feature");
    if (col == 1) { snprintf(buf, cap, "%c%s", f.prefix, vm_str(m, f.name)); return STR(buf); }
    return false;
}

const MfTableDesc WASM_TABLES[] = {
    { "sections", "Module sections (custom sections by name)", MF_COLS(SEC_COLS), sec_rows, sec_cell },
    { "signatures", "Type section: function / struct / array types", MF_COLS(TYPE_COLS), type_rows, type_cell },
    { "imports", "Imports with their index-space position and import slot", MF_COLS(IMP_COLS), imp_rows, imp_cell },
    { "functions", "Function index space (imports first): code, locals, name, signature", MF_COLS(FUNC_COLS), func_rows, func_cell },
    { "globals", "Globals: slot in .globals / .extern, type, initial value", MF_COLS(GLOB_COLS), glob_rows, glob_cell },
    { "exports", "Exports", MF_COLS(EXP_COLS), exp_rows, exp_cell },
    { "elements", "Element segments (table initializers)", MF_COLS(ELEM_COLS), elem_rows, elem_cell },
    { "data", "Data segments and where they sit in the .memory segment", MF_COLS(DATA_COLS), data_rows, data_cell },
    { "memories", "Memories, tables and tags", MF_COLS(MEM_COLS), mem_rows, mem_cell },
    { "producers", "producers + target_features custom sections", MF_COLS(PROD_COLS), prod_rows, prod_cell },
};
const MfTableProvider s_wasm_tp = { "wasm", has_wasm, nullptr, MF_COLS(WASM_TABLES) };
MF_TABLES_REGISTER(s_wasm_tp);

}  // namespace
