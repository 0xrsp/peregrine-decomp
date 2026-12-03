// WebAssembly module reader (docs/MANAGED.md §3.1 T2, M17): every section of the core binary format (type incl. GC
// rec groups / struct / array, import, function, table, memory, tag, global, export, start, element, datacount,
// code, data) and the custom sections `name` (all subsections), `producers`, `target_features`, `sourceMappingURL`,
// `external_debug_info` and `.debug_*` (handed to the DWARF reader by dbg/dwarf/dwarf_program.cpp). Component-model
// binaries (layer 1) are detected and their sections listed only.
//
// Layout (flat, Rva = file offset) + a ".memory" segment with linear memory 0 (active data segments with constant
// offsets), a ".globals" segment (defined globals with their constant initial values) — see fmt/vm/wasm.h.
#include "fmt/vm/wasm.h"
#include "core/arena.h"
#include "core/sort.h"
#include "dbg/dwarf/elf_sections.h"
#include "demangle/demangle.h"
#include "fmt/vm/reader.h"
#include "fmt/vm/vm_format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_ITEMS = 1u << 24;             // per vector (also bounded by the section's bytes)
constexpr u64 MEM_MAP_CAP = 256 * MiB;          // linear memory mapped at most
constexpr u64 MEM_EXTRA = 1 * MiB;              // mapped past the last data segment (bss / stack), within the initial size
constexpr u32 MAX_STRINGS = 1u << 20;

const char* const SEC_NAMES[WSEC_COUNT] = { "custom", "type", "import", "function", "table", "memory", "global", "export",
                                            "start", "element", "code", "data", "datacount", "tag" };
const char* const EXT_NAMES[WEXT_COUNT] = { "func", "table", "memory", "global", "tag" };

struct ConstVal {
    u8 kind;            // WasmInitKind
    u64 v, hi;
};

struct DataSym { u32 segment, offset, size, name; u8 local; };

struct Ld {
    VmLoadCtx* c;
    VmModule* m;
    WasmInfo* w;
    Arena* arena;
    u32 n;              // module bytes
    const u8* d() const { return c->img->mem; }     // re-read: vm_add_segment moves img->mem

    Vec<WasmSection> secs;
    Vec<WasmVal> vals;
    Vec<WasmImport> imports;
    Vec<WasmFunc> funcs;
    Vec<WasmTable> tables;
    Vec<WasmMemory> mems;
    Vec<WasmGlobal> globals;
    Vec<WasmTag> tags;
    Vec<WasmBlk> blks;
    Vec<WasmName> lnames, labels;
    Vec<WasmProducer> prods;
    Vec<WasmFeature> feats;
    Vec<u32> elem_funcs;
    Vec<DataSym> data_syms;         // linking section (relocatable objects): data symbols
    i32 sec_at[WSEC_COUNT];         // first section of each known id (-1)
    u32* fname;                     // name section: function index -> string id (func_count entries)
};

void free_ld(Ld* l) {
    vec_free(&l->secs); vec_free(&l->vals); vec_free(&l->imports); vec_free(&l->funcs); vec_free(&l->tables);
    vec_free(&l->mems); vec_free(&l->globals); vec_free(&l->tags); vec_free(&l->blks); vec_free(&l->lnames);
    vec_free(&l->labels); vec_free(&l->prods); vec_free(&l->feats); vec_free(&l->elem_funcs);
    vec_free(&l->data_syms);
    free(l->fname);
}

template <class T> T* freeze(Ld* l, Vec<T>* v, u32* count) {
    *count = 0;
    if (!v->count) return nullptr;
    T* p = arena_push_array<T>(l->arena, v->count);
    if (!p) return nullptr;
    memcpy(p, v->data, (size_t)v->count * sizeof(T));
    *count = v->count;
    return p;
}

u32 intern_name(Ld* l, VmReader* r) {
    const u32 len = vr_uleb32(r);
    const u8* s = vr_bytes(r, len);
    if (!s) return 0;
    u32 k = 0;
    while (k < len && s[k]) ++k;                    // names may not contain NUL in a C string pool
    return vm_intern(l->m, (const char*)s, k);
}

// Vector count, bounded by what is left (each item takes at least `min_item` bytes).
u32 vec_count(VmReader* r, u32 min_item = 1) {
    const u32 n = vr_uleb32(r);
    if (r->bad) return 0;
    if (n > MAX_ITEMS || (u64)n * min_item > vr_left(r)) { vr_fail(r); return 0; }
    return n;
}

bool read_limits(VmReader* r, WasmLimits* out) {
    *out = {};
    const u8 f = vr_u8(r);
    if (f > 0x0F) return vr_fail(r);
    out->flags = f;
    const u32 bits = f & 4 ? 64 : 32;
    out->min = vr_uleb(r, bits);
    if (f & 1) out->max = vr_uleb(r, bits);
    out->page_log2 = 16;
    if (f & 8) {
        const u32 lg = vr_uleb32(r);
        if (lg > 16) return vr_fail(r);
        out->page_log2 = (u8)lg;
    }
    return !r->bad;
}

// Constant expression (offsets, global inits, element items): evaluated when it is made of constants, extended-const
// arithmetic and global.get of constant globals. Reads up to and including the `end`.
bool read_const(Ld* l, VmReader* r, ConstVal* out) {
    *out = {};
    u64 st[8];
    u32 sp = 0, ops = 0;
    bool constant = true, v128 = false;
    u8 kind = WINIT_NONE;
    for (u32 guard = 0; guard < 4096; ++guard) {
        WasmOp op;
        if (!vr_has(r, 1)) return vr_fail(r);
        if (!wasm_decode_op(r->p + r->pos, (u32)(vr_left(r) < 0xFFFFFFFF ? vr_left(r) : 0xFFFFFFFF), &op)) return vr_fail(r);
        r->pos += op.len;
        if (op.op == 0x0B) {
            if (constant && sp == 1 && kind == WINIT_CONST) { out->kind = WINIT_CONST; if (!v128) out->v = st[0]; }
            else if (ops == 1 && (kind == WINIT_GLOBAL || kind == WINIT_REF_NULL || kind == WINIT_REF_FUNC)) out->kind = kind;
            else out->kind = ops ? (u8)WINIT_EXPR : (u8)WINIT_NONE;
            return true;
        }
        ++ops;
        switch (op.op) {
            case 0x41: case 0x42: case 0x43: case 0x44:
                if (sp < 8) st[sp++] = op.op == 0x41 ? (u64)(u32)op.a : op.a;
                else constant = false;
                if (kind == WINIT_NONE) kind = WINIT_CONST;
                break;
            case WOP_FD + 12:                           // v128.const
                if (sp < 8) st[sp++] = 0;
                if (op.vec_off + 16 <= op.len) {
                    memcpy(&out->v, r->p + r->pos - op.len + op.vec_off, 8);
                    memcpy(&out->hi, r->p + r->pos - op.len + op.vec_off + 8, 8);
                }
                if (kind == WINIT_NONE) kind = WINIT_CONST;
                v128 = true;                            // value kept in out->v / hi, not on the stack
                break;
            case 0x6A: case 0x6B: case 0x6C: case 0x7C: case 0x7D: case 0x7E: {
                if (sp < 2) { constant = false; break; }
                const u64 b = st[--sp], a = st[sp - 1];
                u64 v = op.op == 0x6A || op.op == 0x7C ? a + b : op.op == 0x6B || op.op == 0x7D ? a - b : a * b;
                if (op.op <= 0x6C) v = (u32)v;
                st[sp - 1] = v;
                break;
            }
            case 0x23: {                                // global.get
                const u64 g = op.a;
                if (g < l->globals.count && l->globals.data[g].ref == VM_NONE && l->globals.data[g].init_kind == WINIT_CONST &&
                    !l->globals.data[g].mut) {
                    if (sp < 8) st[sp++] = l->globals.data[g].init;
                    if (kind == WINIT_NONE) kind = WINIT_CONST;
                } else {
                    constant = false;
                    if (kind == WINIT_NONE) { kind = WINIT_GLOBAL; out->v = g; }
                }
                break;
            }
            case 0xD0: constant = false; if (kind == WINIT_NONE) { kind = WINIT_REF_NULL; out->v = op.a; } break;
            case 0xD2: constant = false; if (kind == WINIT_NONE) { kind = WINIT_REF_FUNC; out->v = op.a; } break;
            default: constant = false; kind = WINIT_EXPR; break;
        }
    }
    return vr_fail(r);
}

// ---- sections ----

void sec_type(Ld* l, VmReader* r) {
    const u32 n = vec_count(r);
    Vec<WasmType> types = {};
    auto comp = [&](u8 final_) -> bool {
        // Custom-descriptors proposal: optional 0x4C (describes) / 0x4D (descriptor) prefixes before composite type.
        while (vr_has(r, 1) && (r->p[r->pos] == 0x4C || r->p[r->pos] == 0x4D)) {
            ++r->pos;
            vr_uleb32(r);
        }
        const u8 form = vr_u8(r);
        WasmType t = {};
        t.form = form;
        t.final_ = final_;
        t.first = l->vals.count;
        if (form == WTF_FUNC) {
            for (u32 pass = 0; pass < 2; ++pass) {
                const u32 k = vec_count(r);
                if (k > 0xFFFF) return vr_fail(r);
                for (u32 i = 0; i < k; ++i) {
                    WasmVal v;
                    if (!wasm_read_val(r, &v)) return vr_fail(r);
                    if (!vec_push(&l->vals, v)) return false;
                }
                (pass ? t.results : t.params) = (u16)k;
            }
        } else if (form == WTF_STRUCT || form == WTF_ARRAY) {
            const u32 k = form == WTF_STRUCT ? vec_count(r, 2) : 1;
            if (k > 0xFFFF) return vr_fail(r);
            for (u32 i = 0; i < k; ++i) {
                WasmVal v;
                if (!wasm_read_val(r, &v)) return vr_fail(r);
                const u8 mut = vr_u8(r);
                if (!vec_push(&l->vals, v | (WasmVal)(mut & 1) << 8)) return false;
            }
            t.params = (u16)k;
        } else if (form == WTF_CONT) {
            vr_sleb(r, 33);
        } else {
            return vr_fail(r);
        }
        return !r->bad && vec_push(&types, t);
    };
    auto sub = [&]() -> bool {
        if (!vr_has(r, 1)) return vr_fail(r);
        const u8 b = r->p[r->pos];
        if (b == 0x50 || b == 0x4F) {
            ++r->pos;
            const u32 k = vec_count(r);
            for (u32 i = 0; i < k; ++i) vr_uleb32(r);
            return comp(b == 0x4F);
        }
        return comp(1);
    };
    for (u32 i = 0; i < n && !r->bad; ++i) {
        if (!vr_has(r, 1)) { vr_fail(r); break; }
        if (r->p[r->pos] == 0x4E) {                 // rec group
            ++r->pos;
            const u32 k = vec_count(r);
            for (u32 j = 0; j < k && !r->bad; ++j)
                if (!sub()) break;
        } else if (!sub()) {
            break;
        }
    }
    if (r->bad) vm_warn(l->c, "wasm: type section malformed (%u types read)", types.count);
    l->w->types = freeze(l, &types, &l->w->type_count);
    vec_free(&types);
}

u32 func_type_sig(Ld* l, u32 type) {
    char buf[512];
    // vals are frozen later: format from the live vector through a temporary view
    WasmInfo tmp = *l->w;
    tmp.vals = l->vals.data;
    tmp.val_count = l->vals.count;
    wasm_type_text(&tmp, type, buf, sizeof(buf));
    return vm_intern(l->m, buf);
}

// One import (module, field, kind + description at r) -> the index spaces + a VmRef.
void add_import(Ld* l, VmReader* r, u32 module, u32 field, u8 kind);
bool skip_desc(VmReader* r, u8 kind);

// Imports: plain entries and the compact-import-section groups (`module "" 0x7F vec(field desc)` and
// `module "" 0x7E desc vec(field)`). The count is the number of imports (wabt writes it that way); entries are read
// until the section ends so a writer that counts groups works too.
void sec_import(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 3);
    u32 done = 0;
    for (u32 guard = 0; vr_left(r) && !r->bad && guard < MAX_ITEMS; ++guard) {
        const u32 module = intern_name(l, r);
        const u32 field = intern_name(l, r);
        if (r->bad) break;
        const bool empty = field == 0;
        if (empty && vr_has(r, 1) && (r->p[r->pos] == 0x7F || r->p[r->pos] == 0x7E)) {
            const u8 form = vr_u8(r);
            if (form == 0x7F) {
                const u32 k = vec_count(r, 2);
                for (u32 j = 0; j < k && !r->bad; ++j) {
                    const u32 f = intern_name(l, r);
                    add_import(l, r, module, f, vr_u8(r));
                    ++done;
                }
            } else {
                const u8 kind = vr_u8(r);
                const u64 desc = r->pos;            // one description shared by every field
                if (!skip_desc(r, kind)) break;
                const u32 k = vec_count(r, 1);
                for (u32 j = 0; j < k && !r->bad; ++j) {
                    const u32 f = intern_name(l, r);
                    VmReader dr = *r;
                    dr.pos = desc;
                    add_import(l, &dr, module, f, kind);
                    if (dr.bad) vr_fail(r);
                    ++done;
                }
            }
            continue;
        }
        add_import(l, r, module, field, vr_u8(r));
        ++done;
    }
    if (r->bad) vm_warn(l->c, "wasm: import section malformed");
    else if (done != n) vm_warn(l->c, "wasm: import count %u, %u imports read", n, done);
    l->w->func_imports = l->funcs.count;
    l->w->table_imports = l->tables.count;
    l->w->mem_imports = l->mems.count;
    l->w->global_imports = l->globals.count;
    l->w->tag_imports = l->tags.count;
}

void add_import(Ld* l, VmReader* r, u32 module, u32 field, u8 kind) {
    {
        WasmImport im = {};
        im.module = module;
        im.field = field;
        im.kind = kind;
        VmRef ref = {};
        ref.scope = im.module;
        ref.name = im.field;
        if (r->bad) return;
        switch (im.kind) {
            case WEXT_FUNC: {
                WasmFunc f = {};
                f.type = vr_uleb32(r);
                f.method = VM_NONE;
                f.name = im.field;
                ref.kind = VREF_FUNC;
                ref.sig = func_type_sig(l, f.type);
                f.ref = vm_add_ref(l->m, ref);
                im.index = l->funcs.count;
                im.ref = f.ref;
                vec_push(&l->funcs, f);
                break;
            }
            case WEXT_TABLE: {
                WasmTable t = {};
                if (!wasm_read_val(r, &t.type) || !read_limits(r, &t.lim)) break;
                ref.kind = VREF_TABLE;
                t.ref = im.ref = vm_add_ref(l->m, ref);
                im.index = l->tables.count;
                vec_push(&l->tables, t);
                break;
            }
            case WEXT_MEMORY: {
                WasmMemory mm = {};
                if (!read_limits(r, &mm.lim)) break;
                ref.kind = VREF_MEMORY;
                mm.ref = im.ref = vm_add_ref(l->m, ref);
                im.index = l->mems.count;
                vec_push(&l->mems, mm);
                break;
            }
            case WEXT_GLOBAL: {
                WasmGlobal g = {};
                if (!wasm_read_val(r, &g.type)) break;
                g.mut = vr_u8(r) & 1;
                g.slot = RVA_NONE;
                g.name = im.field;
                char tmp[48];
                ref.kind = VREF_GLOBAL;
                ref.sig = vm_intern(l->m, wasm_val_name(g.type, tmp, sizeof(tmp)));
                g.ref = im.ref = vm_add_ref(l->m, ref);
                im.index = l->globals.count;
                vec_push(&l->globals, g);
                break;
            }
            case WEXT_TAG: {
                WasmTag t = {};
                t.attr = vr_u8(r);
                t.type = vr_uleb32(r);
                ref.kind = VREF_TAG;
                ref.sig = func_type_sig(l, t.type);
                t.ref = im.ref = vm_add_ref(l->m, ref);
                im.index = l->tags.count;
                vec_push(&l->tags, t);
                break;
            }
            default: vr_fail(r); break;
        }
        if (!r->bad) vec_push(&l->imports, im);
    }
}

// Skips an import description of `kind` (compact 0x7E groups share one).
bool skip_desc(VmReader* r, u8 kind) {
    WasmVal v;
    WasmLimits lim;
    switch (kind) {
        case WEXT_FUNC: vr_uleb32(r); break;
        case WEXT_TABLE: if (!wasm_read_val(r, &v) || !read_limits(r, &lim)) return false; break;
        case WEXT_MEMORY: if (!read_limits(r, &lim)) return false; break;
        case WEXT_GLOBAL: if (!wasm_read_val(r, &v)) return false; vr_u8(r); break;
        case WEXT_TAG: vr_u8(r); vr_uleb32(r); break;
        default: return vr_fail(r);
    }
    return !r->bad;
}

void sec_function(Ld* l, VmReader* r) {
    const u32 n = vec_count(r);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmFunc f = {};
        f.type = vr_uleb32(r);
        f.ref = f.method = VM_NONE;
        if (r->bad || !vec_push(&l->funcs, f)) break;
    }
    if (r->bad) vm_warn(l->c, "wasm: function section malformed");
}

void sec_table(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 2);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmTable t = {};
        t.ref = VM_NONE;
        bool init = false;
        if (vr_has(r, 2) && r->p[r->pos] == 0x40 && r->p[r->pos + 1] == 0x00) { r->pos += 2; init = true; }
        if (!wasm_read_val(r, &t.type) || !read_limits(r, &t.lim)) break;
        if (init) {
            ConstVal cv;
            if (!read_const(l, r, &cv)) break;
        }
        vec_push(&l->tables, t);
    }
    if (r->bad) vm_warn(l->c, "wasm: table section malformed");
}

void sec_memory(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 2);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmMemory mm = {};
        mm.ref = VM_NONE;
        if (!read_limits(r, &mm.lim)) break;
        vec_push(&l->mems, mm);
    }
    if (r->bad) vm_warn(l->c, "wasm: memory section malformed");
}

void sec_tag(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 2);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmTag t = {};
        t.ref = VM_NONE;
        t.attr = vr_u8(r);
        t.type = vr_uleb32(r);
        if (!r->bad) vec_push(&l->tags, t);
    }
    if (r->bad) vm_warn(l->c, "wasm: tag section malformed");
}

void sec_global(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 3);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmGlobal g = {};
        g.ref = VM_NONE;
        g.slot = RVA_NONE;
        if (!wasm_read_val(r, &g.type)) break;
        g.mut = vr_u8(r) & 1;
        ConstVal cv;
        if (!read_const(l, r, &cv)) break;
        g.init_kind = cv.kind;
        g.init = cv.v;
        g.init_hi = cv.hi;
        vec_push(&l->globals, g);
    }
    if (r->bad) vm_warn(l->c, "wasm: global section malformed");
}

void sec_export(Ld* l, VmReader* r, Vec<WasmExport>* out) {
    const u32 n = vec_count(r, 3);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmExport e = {};
        e.name = intern_name(l, r);
        e.kind = vr_u8(r);
        e.index = vr_uleb32(r);
        if (r->bad) break;
        if (e.kind >= WEXT_COUNT) { vm_warn(l->c, "wasm: export of unknown kind %u", e.kind); continue; }
        vec_push(out, e);
        if (e.kind == WEXT_FUNC && e.index < l->funcs.count && !l->funcs.data[e.index].export_name)
            l->funcs.data[e.index].export_name = e.name;
    }
    if (r->bad) vm_warn(l->c, "wasm: export section malformed");
}

void sec_element(Ld* l, VmReader* r, Vec<WasmElem>* out) {
    const u32 n = vec_count(r);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmElem e = {};
        const u32 flags = vr_uleb32(r);
        if (flags > 7) { vr_fail(r); break; }
        e.mode = flags & 1 ? (flags & 2 ? WSEG_DECLARATIVE : WSEG_PASSIVE) : WSEG_ACTIVE;
        e.exprs = (flags & 4) != 0;
        e.type = 0x70;
        if ((flags & 3) == 2) e.table = vr_uleb32(r);
        if (!(flags & 1)) {
            ConstVal cv;
            if (!read_const(l, r, &cv)) break;
            e.off_kind = cv.kind;
            e.offset = cv.v;
        }
        if (flags & 3) {                            // elemkind (0x00 = funcref) or reftype
            if (e.exprs) { if (!wasm_read_val(r, &e.type)) break; }
            else if (vr_u8(r) != 0) { vr_fail(r); break; }
        }
        e.count = vec_count(r);
        e.off = (u32)r->pos;
        e.first_func = l->elem_funcs.count;
        for (u32 k = 0; k < e.count && !r->bad; ++k) {
            if (e.exprs) {
                ConstVal cv;
                if (!read_const(l, r, &cv)) break;
                if (cv.kind == WINIT_REF_FUNC) vec_push(&l->elem_funcs, (u32)cv.v);
            } else {
                vec_push(&l->elem_funcs, vr_uleb32(r));
            }
        }
        e.func_count = l->elem_funcs.count - e.first_func;
        if (!r->bad) vec_push(out, e);
    }
    if (r->bad) vm_warn(l->c, "wasm: element section malformed");
}

void sec_data(Ld* l, VmReader* r, Vec<WasmData>* out) {
    const u32 n = vec_count(r);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmData d = {};
        d.rva = RVA_NONE;
        const u32 flags = vr_uleb32(r);
        if (flags > 2) { vr_fail(r); break; }
        if (flags == 2) d.memory = vr_uleb32(r);
        d.mode = flags == 1 ? WSEG_PASSIVE : WSEG_ACTIVE;
        if (flags != 1) {
            ConstVal cv;
            if (!read_const(l, r, &cv)) break;
            d.off_kind = cv.kind;
            d.offset = cv.v;
        }
        d.size = vr_uleb32(r);
        d.off = (u32)r->pos;
        if (!vr_skip(r, d.size)) break;
        vec_push(out, d);
    }
    if (r->bad) vm_warn(l->c, "wasm: data section malformed");
}

// name section (+ extended names): function names into l->fname, the rest straight into the tables.
void sec_names(Ld* l, VmReader* r, WasmElem* elems, u32 elem_count, WasmData* datas, u32 data_count, WasmType* types,
               u32 type_count) {
    while (vr_left(r) && !r->bad) {
        const u8 id = vr_u8(r);
        const u32 size = vr_uleb32(r);
        if (r->bad || size > vr_left(r)) { vr_fail(r); break; }
        VmReader s = vr_make(r->p, r->pos + size, r->pos);
        r->pos += size;
        if (id == 0) { l->w->module_name = intern_name(l, &s); continue; }
        const u32 n = vec_count(&s, 2);
        for (u32 i = 0; i < n && !s.bad; ++i) {
            const u32 idx = vr_uleb32(&s);
            if (id == 2 || id == 3 || id == 10) {       // indirect name maps
                const u32 k = vec_count(&s, 2);
                for (u32 j = 0; j < k && !s.bad; ++j) {
                    WasmName nm = { idx, vr_uleb32(&s), 0 };
                    nm.name = intern_name(l, &s);
                    if (s.bad) break;
                    if (id == 2) vec_push(&l->lnames, nm);
                    else if (id == 3) vec_push(&l->labels, nm);
                }
                continue;
            }
            const u32 name = intern_name(l, &s);
            if (s.bad) break;
            switch (id) {
                case 1: if (idx < l->funcs.count) l->fname[idx] = name; break;
                case 4: if (idx < type_count) types[idx].name = name; break;
                case 5: if (idx < l->tables.count) l->tables.data[idx].name = name; break;
                case 6: if (idx < l->mems.count) l->mems.data[idx].name = name; break;
                case 7: if (idx < l->globals.count) l->globals.data[idx].name = name; break;
                case 8: if (idx < elem_count) elems[idx].name = name; break;
                case 9: if (idx < data_count) datas[idx].name = name; break;
                case 11: if (idx < l->tags.count) l->tags.data[idx].name = name; break;
                default: break;
            }
        }
        if (s.bad) vm_warn(l->c, "wasm: name subsection %u malformed", id);
    }
}

void sec_producers(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 2);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        const u32 field = intern_name(l, r);
        const u32 k = vec_count(r, 2);
        for (u32 j = 0; j < k && !r->bad; ++j) {
            WasmProducer p = { field, 0, 0 };
            p.name = intern_name(l, r);
            p.version = intern_name(l, r);
            if (!r->bad) vec_push(&l->prods, p);
        }
    }
    if (r->bad) vm_warn(l->c, "wasm: producers section malformed");
}

void sec_features(Ld* l, VmReader* r) {
    const u32 n = vec_count(r, 2);
    for (u32 i = 0; i < n && !r->bad; ++i) {
        WasmFeature f = {};
        f.prefix = vr_u8(r);
        f.name = intern_name(l, r);
        if (!r->bad) vec_push(&l->feats, f);
    }
}

// "linking" custom section of relocatable objects (LLVM tool-conventions, Linking.md): the symbol table names
// functions (when there is no name section entry) and data (segment + offset); segment info names data segments.
void sec_linking(Ld* l, VmReader* r) {
    enum { SUB_SEGMENT_INFO = 5, SUB_SYMBOL_TABLE = 8 };
    enum { SYM_FUNCTION, SYM_DATA, SYM_GLOBAL, SYM_SECTION, SYM_TAG, SYM_TABLE };
    enum : u32 { FLAG_LOCAL = 2, FLAG_UNDEFINED = 0x10, FLAG_EXPLICIT_NAME = 0x40 };
    const u32 version = vr_uleb32(r);
    if (r->bad || version != 2) { vm_warn(l->c, "wasm: linking section version %u not read", version); return; }
    while (vr_left(r) && !r->bad) {
        const u8 id = vr_u8(r);
        const u32 size = vr_uleb32(r);
        if (r->bad || size > vr_left(r)) break;
        VmReader s = vr_make(r->p, r->pos + size, r->pos);
        r->pos += size;
        if (id == SUB_SYMBOL_TABLE) {
            const u32 n = vec_count(&s, 2);
            for (u32 i = 0; i < n && !s.bad; ++i) {
                const u8 kind = vr_u8(&s);
                const u32 flags = vr_uleb32(&s);
                if (kind == SYM_DATA) {
                    DataSym d = {};
                    d.name = intern_name(l, &s);
                    d.local = (flags & FLAG_LOCAL) != 0;
                    if (!(flags & FLAG_UNDEFINED)) {
                        d.segment = vr_uleb32(&s);
                        d.offset = vr_uleb32(&s);
                        d.size = vr_uleb32(&s);
                        if (!s.bad && d.name) vec_push(&l->data_syms, d);
                    }
                } else if (kind == SYM_SECTION) {
                    vr_uleb32(&s);
                } else if (kind <= SYM_TABLE) {
                    const u32 index = vr_uleb32(&s);
                    if (!(flags & FLAG_UNDEFINED) || (flags & FLAG_EXPLICIT_NAME)) {
                        const u32 name = intern_name(l, &s);
                        if (kind == SYM_FUNCTION && !(flags & FLAG_UNDEFINED) && index < l->funcs.count && !l->fname[index])
                            l->fname[index] = name;
                        else if (kind == SYM_GLOBAL && index < l->globals.count && !l->globals.data[index].name)
                            l->globals.data[index].name = name;
                    }
                } else {
                    vr_fail(&s);
                }
            }
        } else if (id == SUB_SEGMENT_INFO) {
            const u32 n = vec_count(&s, 3);
            for (u32 i = 0; i < n && !s.bad; ++i) {
                const u32 name = intern_name(l, &s);
                vr_uleb32(&s);                      // alignment
                vr_uleb32(&s);                      // flags
                if (!s.bad && i < l->w->data_count && !l->w->datas[i].name) l->w->datas[i].name = name;
            }
        }
        if (s.bad) { vm_warn(l->c, "wasm: linking subsection %u malformed", id); break; }
    }
}

// reloc.CODE: the immediates that hold memory addresses (relocation types MEMORY_ADDR_*, TLS_*), as Rvas.
void sec_reloc_code(Ld* l, VmReader* r) {
    vr_uleb32(r);                                   // target section index (the code section)
    const u32 n = vec_count(r, 3);
    WasmInfo* w = l->w;
    Vec<Rva> sites = {};
    for (u32 i = 0; i < n && !r->bad; ++i) {
        const u8 type = vr_u8(r);
        const u32 off = vr_uleb32(r);
        vr_uleb32(r);                               // symbol index
        static const u8 ADDEND[] = { 3, 4, 5, 8, 9, 11, 14, 15, 16, 17, 21, 22, 23, 25 };
        static const u8 MEMORY[] = { 3, 4, 5, 11, 14, 15, 16, 17, 21, 23, 25 };
        if (memchr(ADDEND, type, sizeof(ADDEND))) vr_sleb(r, 64);
        if (!r->bad && memchr(MEMORY, type, sizeof(MEMORY)) && (u64)w->code_off + off < l->n) vec_push(&sites, (Rva)(w->code_off + off));
    }
    if (r->bad) vm_warn(l->c, "wasm: reloc.CODE malformed");
    if (sites.count) {
        qsort(sites.data, sites.count, sizeof(Rva), [](const void* a, const void* b) {
            const Rva x = *(const Rva*)a, y = *(const Rva*)b;
            return x < y ? -1 : x > y;
        });
        w->addr_sites = freeze(l, &sites, &w->addr_site_count);
    }
    vec_free(&sites);
}

int cmp_name(const void* a, const void* b) {
    const WasmName& x = *(const WasmName*)a;
    const WasmName& y = *(const WasmName*)b;
    if (x.func != y.func) return x.func < y.func ? -1 : 1;
    return x.index < y.index ? -1 : x.index > y.index;
}

u32 wasm_display(const VmModule* m, u8 what, u32 id, char* buf, u32 cap) {
    if (!cap) return 0;
    buf[0] = 0;
    const char* scope = nullptr;
    const char* name = "";
    if (what == 0 && id < m->method_count) name = vm_str(m, m->methods[id].name);
    else if (what == 2 && id < m->ref_count) { scope = vm_str(m, m->refs[id].scope); name = vm_str(m, m->refs[id].name); }
    u32 n = 0;
    if (scope && scope[0]) n = (u32)snprintf(buf, cap, "%s.", scope);
    if (n >= cap) n = cap - 1;
    if (demangle_kind(name) == DEM_NONE || !demangle(name, buf + n, cap - n, DEM_NAME_ONLY | DEM_TRUNCATE) || !buf[n])
        snprintf(buf + n, cap - n, "%s", name);
    return (u32)strlen(buf);
}

// C strings inside the placed data segments become literals (the generic ASCII scan doesn't run on bytecode images).
void add_strings(Ld* l, const WasmInfo* w) {
    const u8* mem = l->d();
    u32 added = 0;
    for (u32 i = 0; i < w->data_by_off_count && added < MAX_STRINGS; ++i) {
        const WasmData& d = w->datas[w->data_by_off[i]];
        const Rva start = d.rva, end = d.rva + d.size;
        Rva s = start;
        for (Rva p = start; p < end && added < MAX_STRINGS; ++p) {
            const u8 b = mem[p];
            const bool text = (b >= 0x20 && b < 0x7F) || b == '\t' || b == '\n' || b == '\r' || b >= 0x80;
            if (text) continue;
            if (b == 0 && p - s >= 4) {
                bool ok = true;                                     // valid UTF-8, mostly printable
                u32 printable = 0;
                for (Rva q = s; q < p && ok;) {
                    const u8 c = mem[q];
                    u32 k = c < 0x80 ? 1 : (c & 0xE0) == 0xC0 ? 2 : (c & 0xF0) == 0xE0 ? 3 : (c & 0xF8) == 0xF0 ? 4 : 0;
                    if (!k || q + k > p) { ok = false; break; }
                    for (u32 j = 1; j < k; ++j) ok &= (mem[q + j] & 0xC0) == 0x80;
                    printable += c >= 0x20;
                    q += k;
                }
                if (ok && printable * 4 >= (p - s) * 3) {
                    vm_add_string(l->m, VmString{ s, p - s, VSE_UTF8 });
                    ++added;
                }
            }
            s = p + 1;
        }
    }
}

// The linear memory image of memory 0 + the .globals segment + symbols for globals / data segments.
// Shared memories (threads) make wasm-ld emit passive data segments that the start function (__wasm_init_memory)
// copies with `i32.const dst; i32.const 0; i32.const size; memory.init seg 0`: those constant copies place the segment.
void place_passive(Ld* l, WasmInfo* w) {
    bool any = false;
    for (u32 i = 0; i < w->data_count; ++i) any |= w->datas[i].mode == WSEG_PASSIVE && w->datas[i].memory == 0;
    if (!any || w->start == VM_NONE || w->start >= w->func_count) return;
    const WasmFunc& f = w->funcs[w->start];
    if (!f.blk_count || w->blks[f.first_blk].end == RVA_NONE) return;
    const u8* mem = l->d();
    u64 k[3] = {};
    u32 known = 0;
    for (Rva r = w->blks[f.first_blk].start, end = w->blks[f.first_blk].end + 1; r < end;) {
        WasmOp op;
        if (!wasm_decode_op(mem + r, end - r, &op)) break;
        if (op.op == 0x41 || op.op == 0x42) {
            k[0] = k[1]; k[1] = k[2];
            k[2] = op.op == 0x41 ? (u64)(u32)op.a : op.a;
            if (known < 3) ++known;
        } else if (op.op == WOP_FC + 8 && known == 3 && op.a < w->data_count && op.b == 0) {
            WasmData& d = w->datas[op.a];
            if (d.mode == WSEG_PASSIVE && d.memory == 0 && k[1] == 0 && k[2] == d.size && !d.init_placed) {
                d.offset = k[0];
                d.off_kind = WINIT_CONST;
                d.init_placed = 1;
            }
            known = 0;
        } else {
            known = 0;
        }
        r += op.len;
    }
}

void map_memory(Ld* l, WasmInfo* w) {
    place_passive(l, w);
    w->mem_base = RVA_NONE;
    w->globals_rva = RVA_NONE;
    w->data_low = ~0ull;
    if (w->mem_count) {
        const WasmMemory& m0 = w->mems[0];
        w->addr64 = (m0.lim.flags & 4) != 0;
        u64 data_end = 0;
        for (u32 i = 0; i < w->data_count; ++i) {
            const WasmData& d = w->datas[i];
            if ((d.mode != WSEG_ACTIVE && !d.init_placed) || d.memory != 0 || d.off_kind != WINIT_CONST) continue;
            const u64 off = w->addr64 ? d.offset : (u32)d.offset;
            if (off > MEM_MAP_CAP || d.size > MEM_MAP_CAP - off) continue;
            if (off + d.size > data_end) data_end = off + d.size;
        }
        if (data_end) {
            const u64 page = 1ull << m0.lim.page_log2;
            const u64 initial = m0.lim.min > MEM_MAP_CAP / page ? MEM_MAP_CAP : m0.lim.min * page;
            u64 mapped = data_end + MEM_EXTRA < initial ? data_end + MEM_EXTRA : initial;
            if (mapped < data_end) mapped = data_end;
            mapped = (mapped + 15) & ~15ull;
            if (mapped > MEM_MAP_CAP) mapped = MEM_MAP_CAP;
            const Rva base = vm_add_segment(l->c, ".memory", "linear memory 0", (u32)mapped, SEG_READ | SEG_WRITE | SEG_IDATA);
            if (base == RVA_NONE) {
                vm_warn(l->c, "wasm: linear memory (%llu bytes) doesn't fit the image", (unsigned long long)mapped);
            } else {
                w->mem_base = base;
                w->mem_mapped = mapped;
                u8* mem = l->c->img->mem;
                u32 placed = 0;
                for (u32 i = 0; i < w->data_count; ++i) {
                    WasmData& d = w->datas[i];
                    if ((d.mode != WSEG_ACTIVE && !d.init_placed) || d.memory != 0 || d.off_kind != WINIT_CONST) continue;
                    const u64 off = w->addr64 ? d.offset : (u32)d.offset;
                    if (off > mapped || d.size > mapped - off || (u64)d.off + d.size > l->n) continue;
                    memcpy(mem + base + off, mem + d.off, d.size);  // in order: later segments win
                    d.rva = base + (Rva)off;
                    d.offset = off;
                    ++placed;
                    if (off < w->data_low) w->data_low = off;
                }
                w->data_by_off = arena_push_array<u32>(l->arena, placed ? placed : 1);
                if (w->data_by_off) {
                    for (u32 i = 0; i < w->data_count; ++i)
                        if (w->datas[i].rva != RVA_NONE && w->datas[i].size) w->data_by_off[w->data_by_off_count++] = i;
                    qsort_s(w->data_by_off, w->data_by_off_count, sizeof(u32), [](void* ctx, const void* a, const void* b) {
                        const WasmData* ds = (const WasmData*)ctx;
                        const u64 x = ds[*(const u32*)a].offset, y = ds[*(const u32*)b].offset;
                        return x < y ? -1 : x > y;
                    }, w->datas);
                }
            }
        }
    }
    u32 defined = 0;
    for (u32 i = w->global_imports; i < w->global_count; ++i) defined += wv_code(w->globals[i].type) == 0x7B ? 2 : 1;
    if (defined) {
        const Rva g = vm_add_segment(l->c, ".globals", "wasm globals", defined * 8, SEG_READ | SEG_WRITE | SEG_IDATA);
        if (g != RVA_NONE) {
            w->globals_rva = g;
            u8* mem = l->c->img->mem;
            Rva at = g;
            for (u32 i = w->global_imports; i < w->global_count; ++i) {
                WasmGlobal& x = w->globals[i];
                x.slot = at;
                if (x.init_kind == WINIT_CONST) {
                    const u8 code = wv_code(x.type);
                    const u32 sz = code == 0x7F || code == 0x7D ? 4 : 8;
                    memcpy(mem + at, &x.init, sz);
                    if (code == 0x7B) memcpy(mem + at + 8, &x.init_hi, 8);
                }
                at += wv_code(x.type) == 0x7B ? 16 : 8;
            }
        }
    }
}

void add_symbols(Ld* l, WasmInfo* w) {
    Image* img = l->c->img;
    u32 n = 0;
    for (u32 i = w->global_imports; i < w->global_count; ++i) n += w->globals[i].slot != RVA_NONE;
    for (u32 i = 0; i < w->data_count; ++i) n += w->datas[i].rva != RVA_NONE && w->datas[i].name;
    n += l->data_syms.count;
    if (!n) return;
    ImgSym* s = arena_push_array<ImgSym>(l->arena, (u64)img->sym_count + n);
    if (!s) return;
    if (img->sym_count) memcpy(s, img->syms, (size_t)img->sym_count * sizeof(ImgSym));
    u32 k = img->sym_count;
    char buf[64];
    u8* covered = l->data_syms.count && w->data_count ? (u8*)calloc(w->data_count, 1) : nullptr;
    for (u32 i = 0; covered && i < l->data_syms.count; ++i)
        if (l->data_syms.data[i].segment < w->data_count && !l->data_syms.data[i].offset) covered[l->data_syms.data[i].segment] = 1;
    for (u32 i = w->global_imports; i < w->global_count; ++i) {
        WasmGlobal& g = w->globals[i];
        if (g.slot == RVA_NONE) continue;
        const char* name = g.name ? vm_str(l->m, g.name) : nullptr;
        if (!name || !name[0]) {
            snprintf(buf, sizeof(buf), "global_%u", i);
            name = arena_strdup(l->arena, buf, strlen(buf));
        } else {
            name = arena_strdup(l->arena, name, strlen(name));      // the pool moves until finish
        }
        if (name) s[k++] = ImgSym{ g.slot, wv_code(g.type) == 0x7B ? 16u : 8u, name, ISYM_DATA, 1, nullptr };
    }
    for (u32 i = 0; i < w->data_count; ++i) {
        const WasmData& d = w->datas[i];
        if (d.rva == RVA_NONE || !d.name) continue;
        if (covered && covered[i]) continue;        // a linking data symbol names its start: prefer that
        const char* nm = vm_str(l->m, d.name);
        if (const char* name = arena_strdup(l->arena, nm, strlen(nm))) s[k++] = ImgSym{ d.rva, d.size, name, ISYM_DATA, 0, nullptr };
    }
    for (u32 i = 0; i < l->data_syms.count; ++i) {
        const DataSym& x = l->data_syms.data[i];
        if (x.segment >= w->data_count || w->datas[x.segment].rva == RVA_NONE || x.offset > w->datas[x.segment].size) continue;
        const char* nm = vm_str(l->m, x.name);
        if (const char* name = arena_strdup(l->arena, nm, strlen(nm)))
            s[k++] = ImgSym{ w->datas[x.segment].rva + x.offset, x.size, name, ISYM_DATA, (u8)!x.local, nullptr };
    }
    free(covered);
    img->syms = s;
    img->sym_count = k;
}

void add_exports(Ld* l, WasmInfo* w) {
    Image* img = l->c->img;
    if (!w->export_count) return;
    Export* e = arena_push_array<Export>(l->arena, w->export_count);
    if (!e) return;
    u32 k = 0;
    for (u32 i = 0; i < w->export_count; ++i) {
        const WasmExport& x = w->exports[i];
        const char* nm = vm_str(l->m, x.name);
        Export& o = e[k];
        o = {};
        o.rva = RVA_NONE;
        o.name = arena_strdup(l->arena, nm, strlen(nm));
        o.ordinal = (u16)k;
        u32 ref = VM_NONE;
        if (x.kind == WEXT_FUNC && x.index < w->func_count) {
            const WasmFunc& f = w->funcs[x.index];
            if (f.method != VM_NONE && f.blk_count) o.rva = w->blks[f.first_blk].start;    // = the method's code
            ref = f.ref;
        } else if (x.kind == WEXT_GLOBAL && x.index < w->global_count) {
            o.rva = w->globals[x.index].slot;
            ref = w->globals[x.index].ref;
        } else if (x.kind == WEXT_MEMORY && x.index == 0) {
            o.rva = w->mem_base;
            if (x.index < w->mem_count) ref = w->mems[x.index].ref;
        }
        if (ref != VM_NONE) {                       // re-export of an import: a forwarder "module.field"
            char buf[256];
            wasm_display(l->m, 2, ref, buf, sizeof(buf));
            o.forward = arena_strdup(l->arena, buf, strlen(buf));
            o.rva = RVA_NONE;
        }
        if (o.name) ++k;
    }
    img->exports = e;
    img->export_count = k;
}

// Code section: bodies -> blocks (structured control), EH clauses, methods.
void sec_code(Ld* l, VmReader* r, WasmInfo* w) {
    w->code_off = (u32)r->pos;                      // DWARF code addresses are relative to the payload start
    const u32 n = vec_count(r);
    const u32 defined = l->funcs.count - w->func_imports;
    if (n != defined) vm_warn(l->c, "wasm: code section has %u bodies for %u functions", n, defined);
    for (u32 i = 0; i < n && i < defined && !r->bad; ++i) {
        WasmFunc& f = l->funcs.data[w->func_imports + i];
        f.body = (u32)r->pos;
        const u32 size = vr_uleb32(r);
        if (r->bad || size > vr_left(r)) { vr_fail(r); break; }
        const u32 body_start = (u32)r->pos;
        f.body_size = size;
        VmReader b = vr_make(r->p, body_start + size, body_start);
        r->pos += size;
        f.local_decl = body_start;
        const u32 groups = vec_count(&b, 2);
        u64 locals = 0;
        for (u32 g = 0; g < groups && !b.bad; ++g) {
            locals += vr_uleb32(&b);
            WasmVal v;
            if (!wasm_read_val(&b, &v)) vr_fail(&b);
        }
        if (b.bad || locals > 0xFFFFFFFFull) { vm_warn(l->c, "wasm: function %u: bad locals", w->func_imports + i); ++w->bad_funcs; continue; }
        f.local_count = (u32)locals;
        const Rva code = (Rva)b.pos, end = body_start + size;
        f.first_blk = l->blks.count;
        if (code < end) wasm_scan_blocks(l->d(), code, end, &l->blks, &w->bad_funcs);
        f.blk_count = l->blks.count - f.first_blk;
    }
    if (r->bad) vm_warn(l->c, "wasm: code section malformed");
}

// EH clauses of one function from its blocks (legacy try / catch, try_table catch labels).
void add_ehs(Ld* l, const WasmInfo* w, const WasmFunc& f, VmMethod* x) {
    x->first_eh = l->m->eh_count;
    u32 count = 0;
    for (u32 k = f.first_blk + 1; k < f.first_blk + f.blk_count && count < 0xFFFF; ++k) {
        const WasmBlk& b = w->blks[k];
        if (b.end == RVA_NONE) continue;
        WasmOp op;
        const u8* mem = l->d();
        if (!wasm_decode_op(mem + b.start, b.end - b.start, &op)) continue;
        if (b.op == 0x06 && b.mid != RVA_NONE) {
            u32 nest = 0;
            for (Rva r = b.mid; r < b.end && count < 0xFFFF;) {
                WasmOp c;
                if (!wasm_decode_op(mem + r, b.end - r + 1, &c)) break;
                if (!nest && (c.op == 0x07 || c.op == 0x19)) {
                    VmEh e = { b.start + op.len, b.mid, r + c.len, RVA_NONE, 0, c.op == 0x19 ? (u8)VEH_FAULT : (u8)VEH_CATCH };
                    if (c.op == 0x07) {
                        char tag[32];
                        snprintf(tag, sizeof(tag), "tag %llu", (unsigned long long)c.a);
                        e.catch_type = vm_intern(l->m, tag);
                    }
                    vm_add_eh(l->m, e);
                    ++count;
                } else if (c.op == 0x02 || c.op == 0x03 || c.op == 0x04 || c.op == 0x06 || c.op == 0x1F) {
                    ++nest;
                } else if ((c.op == 0x0B || c.op == 0x18) && nest) {
                    --nest;
                }
                r += c.len;
            }
        } else if (b.op == 0x1F) {
            VmReader r = vr_make(mem + b.start, op.len, op.vec_off);
            for (u32 i = 0; i < op.vec_count && count < 0xFFFF; ++i) {
                const u8 kind = vr_u8(&r);
                const u32 tag = kind < 2 ? vr_uleb32(&r) : 0;
                const u32 label = vr_uleb32(&r);
                if (r.bad) break;
                const Rva h = wasm_branch_target(w, &f, b.start, label);
                VmEh e = { b.start + op.len, b.end, h, RVA_NONE, 0, kind >= 2 ? (u8)VEH_FAULT : (u8)VEH_CATCH };
                if (kind < 2) {
                    char t[32];
                    snprintf(t, sizeof(t), "tag %u", tag);
                    e.catch_type = vm_intern(l->m, t);
                }
                vm_add_eh(l->m, e);
                ++count;
            }
        }
    }
    x->eh_count = (u16)count;
}

bool wasm_detect(const u8* d, u64 n) {
    if (n < 8 || memcmp(d, "\0asm", 4)) return false;
    const u32 v = (u32)d[4] | (u32)d[5] << 8 | (u32)d[6] << 16 | (u32)d[7] << 24;
    return v == 1 || v == 0x0001000Du;          // core module 1, component layer 1 (version 0x0d)
}

// Component-model binary: sections listed, nothing else.
bool load_component(Ld* l, const u8* d, u32 n) {
    WasmInfo* w = l->w;
    w->version = 0x0001000D;
    VmReader r = vr_make(d, n, 8);
    while (vr_left(&r) && !r.bad) {
        WasmSection s = {};
        s.hdr = (u32)r.pos;
        s.id = vr_u8(&r);
        const u32 size = vr_uleb32(&r);
        if (r.bad || size > vr_left(&r)) { vm_warn(l->c, "wasm component: section past the end"); break; }
        s.off = (u32)r.pos;
        s.size = size;
        if (s.id == 0) {
            VmReader c = vr_make(d, s.off + size, s.off);
            s.name = intern_name(l, &c);
            if (!c.bad) { s.off = (u32)c.pos; s.size = (u32)(c.size - c.pos); }
        }
        vec_push(&l->secs, s);
        r.pos += size;
    }
    w->secs = freeze(l, &l->secs, &w->sec_count);
    l->m->producer = "component model (layer 1)";
    return true;
}

bool wasm_load(VmLoadCtx* c, Rva base, u32 size) {
    if (base != 0) return false;                    // flat files only (wasm is not a bundle format)
    Ld l = {};
    l.c = c;
    l.m = c->mod;
    l.arena = c->arena;
    l.n = size;
    for (i32& s : l.sec_at) s = -1;
    WasmInfo* w = arena_push_array<WasmInfo>(c->arena, 1);
    if (!w || size < 8) return false;
    l.w = w;
    c->mod->user = w;
    c->mod->display = wasm_display;
    w->start = VM_NONE;
    w->datacount = VM_NONE;
    w->mem_base = RVA_NONE;
    w->globals_rva = RVA_NONE;
    c->mod->entry_method = VM_NONE;
    const u8* d = c->img->mem;
    w->version = (u32)d[4] | (u32)d[5] << 8 | (u32)d[6] << 16 | (u32)d[7] << 24;
    if (w->version != 1) {
        const bool ok = load_component(&l, d, size);
        free_ld(&l);
        return ok;
    }

    // Pass 1: section table.
    VmReader r = vr_make(d, size, 8);
    u8 last = 0;
    while (vr_left(&r) && !r.bad) {
        WasmSection s = {};
        s.hdr = (u32)r.pos;
        s.id = vr_u8(&r);
        const u32 sz = vr_uleb32(&r);
        if (r.bad || sz > vr_left(&r)) { vm_warn(c, "wasm: section at 0x%X runs past the end", s.hdr); break; }
        s.off = (u32)r.pos;
        s.size = sz;
        r.pos += sz;
        if (s.id >= WSEC_COUNT) { vm_warn(c, "wasm: unknown section id %u at 0x%X", s.id, s.hdr); continue; }
        if (s.id == WSEC_CUSTOM) {
            VmReader cr = vr_make(d, s.off + sz, s.off);
            s.name = intern_name(&l, &cr);
            if (cr.bad) { vm_warn(c, "wasm: custom section at 0x%X has a bad name", s.hdr); continue; }
            s.size -= (u32)cr.pos - s.off;
            s.off = (u32)cr.pos;
        } else {
            static const u8 ORDER[WSEC_COUNT] = { 0, 1, 2, 3, 4, 5, 7, 8, 9, 10, 12, 13, 11, 6 };
            if (l.sec_at[s.id] >= 0) { vm_warn(c, "wasm: duplicate %s section ignored", SEC_NAMES[s.id]); continue; }
            if (ORDER[s.id] < last) vm_warn(c, "wasm: %s section out of order", SEC_NAMES[s.id]);
            last = ORDER[s.id];
            VmReader cr = vr_make(d, s.off + sz, s.off);
            if (s.id != WSEC_START && s.id != WSEC_DATACOUNT) s.count = vr_uleb32(&cr);
            l.sec_at[s.id] = (i32)l.secs.count;
        }
        vec_push(&l.secs, s);
    }
    auto sec_reader = [&](u8 id, VmReader* out) {
        if (l.sec_at[id] < 0) return false;
        const WasmSection& s = l.secs.data[l.sec_at[id]];
        *out = vr_make(d, (u64)s.off + s.size, s.off);
        return true;
    };

    // Pass 2: known sections in dependency order.
    VmReader s;
    if (sec_reader(WSEC_TYPE, &s)) sec_type(&l, &s);
    if (sec_reader(WSEC_IMPORT, &s)) sec_import(&l, &s);
    else w->func_imports = 0;
    if (sec_reader(WSEC_FUNCTION, &s)) sec_function(&l, &s);
    if (sec_reader(WSEC_TABLE, &s)) sec_table(&l, &s);
    if (sec_reader(WSEC_MEMORY, &s)) sec_memory(&l, &s);
    if (sec_reader(WSEC_TAG, &s)) sec_tag(&l, &s);
    if (sec_reader(WSEC_GLOBAL, &s)) sec_global(&l, &s);
    Vec<WasmExport> exports = {};
    if (sec_reader(WSEC_EXPORT, &s)) sec_export(&l, &s, &exports);
    if (sec_reader(WSEC_START, &s)) {
        w->start = vr_uleb32(&s);
        if (s.bad || w->start >= l.funcs.count) { vm_warn(c, "wasm: bad start function"); w->start = VM_NONE; }
    }
    Vec<WasmElem> elems = {};
    if (sec_reader(WSEC_ELEMENT, &s)) sec_element(&l, &s, &elems);
    if (sec_reader(WSEC_DATACOUNT, &s)) w->datacount = vr_uleb32(&s);
    Vec<WasmData> datas = {};
    if (sec_reader(WSEC_DATA, &s)) sec_data(&l, &s, &datas);
    if (w->datacount != VM_NONE && w->datacount != datas.count) vm_warn(c, "wasm: datacount %u != %u data segments", w->datacount, datas.count);
    if (sec_reader(WSEC_CODE, &s)) sec_code(&l, &s, w);
    w->func_count = l.funcs.count;
    w->elems = freeze(&l, &elems, &w->elem_count);
    w->datas = freeze(&l, &datas, &w->data_count);
    vec_free(&elems);
    vec_free(&datas);

    // Custom sections.
    l.fname = (u32*)calloc(l.funcs.count ? l.funcs.count : 1, sizeof(u32));
    for (u32 i = 0; i < l.secs.count; ++i) {
        const WasmSection& sc = l.secs.data[i];
        if (sc.id != WSEC_CUSTOM) continue;
        const char* name = vm_str(l.m, sc.name);
        VmReader cr = vr_make(d, (u64)sc.off + sc.size, sc.off);
        if (!strcmp(name, "name") && l.fname) sec_names(&l, &cr, w->elems, w->elem_count, w->datas, w->data_count, w->types, w->type_count);
        else if (!strcmp(name, "producers")) sec_producers(&l, &cr);
        else if (!strcmp(name, "target_features")) sec_features(&l, &cr);
        else if (!strcmp(name, "sourceMappingURL")) w->source_map_url = intern_name(&l, &cr);
        else if (!strcmp(name, "external_debug_info")) w->external_debug_info = intern_name(&l, &cr);
        else if (!strcmp(name, "linking") && l.fname) { sec_linking(&l, &cr); w->relocatable = 1; }
        else if (!strcmp(name, "reloc.CODE")) sec_reloc_code(&l, &cr);
        else if (!strncmp(name, ".debug_", 7)) ++w->dwarf_sections;
    }

    // Freeze what the decoder needs, then methods (in function order: method id = function index - imports).
    w->secs = freeze(&l, &l.secs, &w->sec_count);
    w->vals = freeze(&l, &l.vals, &w->val_count);
    w->imports = freeze(&l, &l.imports, &w->import_count);
    w->tables = freeze(&l, &l.tables, &w->table_count);
    w->mems = freeze(&l, &l.mems, &w->mem_count);
    w->globals = freeze(&l, &l.globals, &w->global_count);
    w->tags = freeze(&l, &l.tags, &w->tag_count);
    w->exports = freeze(&l, &exports, &w->export_count);
    vec_free(&exports);
    w->elem_funcs = freeze(&l, &l.elem_funcs, &w->elem_func_count);
    w->blks = freeze(&l, &l.blks, &w->blk_count);
    if (l.lnames.count) qsort(l.lnames.data, l.lnames.count, sizeof(WasmName), cmp_name);
    if (l.labels.count) qsort(l.labels.data, l.labels.count, sizeof(WasmName), cmp_name);
    w->local_names = freeze(&l, &l.lnames, &w->local_name_count);
    w->label_names = freeze(&l, &l.labels, &w->label_name_count);
    w->producers = freeze(&l, &l.prods, &w->producer_count);
    w->features = freeze(&l, &l.feats, &w->feature_count);

    char buf[64];
    for (u32 i = 0; i < l.funcs.count; ++i) {
        WasmFunc& f = l.funcs.data[i];
        if (l.fname && l.fname[i]) f.name = l.fname[i];
        else if (!f.name && f.export_name) f.name = f.export_name;
        // local / label names of this function
        auto range = [&](const WasmName* names, u32 count, u32* first, u32* cnt) {
            u32 lo = 0, hi = count;
            while (lo < hi) { const u32 mid = (lo + hi) / 2; if (names[mid].func < i) lo = mid + 1; else hi = mid; }
            *first = lo;
            while (lo < count && names[lo].func == i) ++lo;
            *cnt = lo - *first;
        };
        range(w->local_names, w->local_name_count, &f.first_lname, &f.lname_count);
        range(w->label_names, w->label_name_count, &f.first_label, &f.label_count);
        if (i < w->func_imports) continue;
        VmMethod x = vm_method_init();
        if (f.name) x.name = f.name;
        else { snprintf(buf, sizeof(buf), "func_%u", i); x.name = vm_intern(l.m, buf); }
        x.sig = func_type_sig(&l, f.type);
        x.isa = ISA_WASM;
        x.flags = f.export_name ? 1 : 0;
        const u32 params = f.type < w->type_count ? w->types[f.type].params : 0;
        const u64 nloc = (u64)f.local_count + params;
        x.locals = (u16)(nloc > 0xFFFF ? 0xFFFF : nloc);
        if (f.blk_count && w->blks[f.first_blk].end != RVA_NONE) {
            x.code = w->blks[f.first_blk].start;
            x.code_size = w->blks[f.first_blk].end + 1 - x.code;
            add_ehs(&l, w, f, &x);
        } else if (f.blk_count) {
            x.code = w->blks[f.first_blk].start;    // unbalanced body: decoded up to where it breaks
            x.code_size = f.local_decl + f.body_size - x.code;
        }
        f.method = vm_add_method(l.m, x);
        if (f.method == VM_NONE) { vm_warn(c, "wasm: too many functions"); break; }
    }
    if (w->bad_funcs) vm_warn(c, "wasm: %u function bodies don't decode / nest", w->bad_funcs);
    w->funcs = freeze(&l, &l.funcs, &w->func_count);

    // Entry: start function, else the WASI / reactor / C entry exports.
    if (w->start != VM_NONE && w->start < w->func_count) l.m->entry_method = w->funcs[w->start].method;
    static const char* const ENTRIES[] = { "_start", "_initialize", "main", "__main_argc_argv" };
    for (u32 e = 0; e < ARRAY_COUNT(ENTRIES) && l.m->entry_method == VM_NONE; ++e)
        for (u32 i = 0; i < w->export_count; ++i)
            if (w->exports[i].kind == WEXT_FUNC && w->exports[i].index < w->func_count &&
                !strcmp(vm_str(l.m, w->exports[i].name), ENTRIES[e])) {
                l.m->entry_method = w->funcs[w->exports[i].index].method;
                break;
            }

    // Producer note.
    for (u32 i = 0; i < w->producer_count; ++i) {
        const WasmProducer& p = w->producers[i];
        if (strcmp(vm_str(l.m, p.field), "processed-by") && strcmp(vm_str(l.m, p.field), "language")) continue;
        char note[160];
        snprintf(note, sizeof(note), "%s %s", vm_str(l.m, p.name), vm_str(l.m, p.version));
        l.m->producer = arena_strdup(c->arena, note, strlen(note));
        if (!strcmp(vm_str(l.m, p.field), "processed-by")) break;
    }

    map_memory(&l, w);
    add_strings(&l, w);
    add_symbols(&l, w);
    add_exports(&l, w);
    free_ld(&l);
    return true;
}

const VmFormatDesc s_wasm_format = { "WebAssembly", FMT_WASM, ISA_WASM, VNS_PLAIN, 0, wasm_detect, nullptr, wasm_load };
VM_FORMAT_REGISTER(s_wasm_format);

}  // namespace

const char* wasm_section_name(u8 id) { return id < WSEC_COUNT ? SEC_NAMES[id] : "?"; }
const char* wasm_ext_kind_name(u8 kind) { return kind < WEXT_COUNT ? EXT_NAMES[kind] : "?"; }

const WasmInfo* wasm_info_of(const Image* img) { return img ? wasm_info(img->vm) : nullptr; }

static u32 name_in(const WasmName* n, u32 count, u32 index) {
    u32 lo = 0, hi = count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (n[mid].index < index) lo = mid + 1;
        else hi = mid;
    }
    return lo < count && n[lo].index == index ? n[lo].name : 0;
}

u32 wasm_label_name(const WasmInfo* w, u32 func, u32 index) {
    if (!w || func >= w->func_count) return 0;
    const WasmFunc& f = w->funcs[func];
    if (!f.label_count || f.first_label + f.label_count > w->label_name_count) return 0;
    return name_in(w->label_names + f.first_label, f.label_count, index);
}

u32 wasm_local_name(const WasmInfo* w, u32 func, u32 index) {
    if (!w || func >= w->func_count) return 0;
    const WasmFunc& f = w->funcs[func];
    if (!f.lname_count || f.first_lname + f.lname_count > w->local_name_count) return 0;
    return name_in(w->local_names + f.first_lname, f.lname_count, index);
}

const char* wasm_func_name(const VmModule* m, u32 func, char* buf, u32 cap) {
    const WasmInfo* w = wasm_info(m);
    if (!cap) return buf;
    buf[0] = 0;
    if (!w || func >= w->func_count) { snprintf(buf, cap, "func[%u]", func); return buf; }
    const WasmFunc& f = w->funcs[func];
    if (f.ref != VM_NONE) vm_ref_display(m, f.ref, buf, cap);
    else if (f.method != VM_NONE) vm_method_display(m, f.method, buf, cap);
    if (!buf[0]) snprintf(buf, cap, "func[%u]", func);
    return buf;
}

bool wasm_dwarf_sections(const Image* img, DwarfSections* out) {
    *out = {};
    const WasmInfo* w = wasm_info_of(img);
    if (!w || !w->dwarf_sections) return false;
    out->container = DWC_NONE;
    out->addr_size = w->addr64 ? 8 : 4;
    bool any = false;
    for (u32 i = 0; i < w->sec_count; ++i) {
        const WasmSection& s = w->secs[i];
        if (s.id != WSEC_CUSTOM) continue;
        const char* name = vm_str(img->vm, s.name);
        for (u32 k = 0; k < DWS_COUNT; ++k) {
            if (strcmp(name, dwarf_section_name(k))) continue;
            if ((u64)s.off + s.size > img->mem_size) break;
            DwSection& d = out->sec[k];
            d.data = img->mem + s.off;
            d.size = s.size;
            d.file_off = s.off;
            any = true;
            break;
        }
    }
    return any;
}

u64 wasm_dwarf_bias(const Image* img) {
    const WasmInfo* w = wasm_info_of(img);
    return w ? w->code_off : 0;
}

Rva wasm_dwarf_rva(const Image* img, u64 addr) {
    const WasmInfo* w = wasm_info_of(img);
    if (!w || addr > 0xFFFFFFFFull - w->code_off) return RVA_NONE;
    const Rva rva = (Rva)(addr + w->code_off);
    u32 lo = w->func_imports, hi = w->func_count;      // last defined function whose body starts at or before rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (w->funcs[mid].body <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (lo > w->func_imports) {
        const WasmFunc& f = w->funcs[lo - 1];
        if (f.blk_count && f.first_blk < w->blk_count && rva < w->blks[f.first_blk].start) return w->blks[f.first_blk].start;
    }
    return rva < img->mem_size ? rva : RVA_NONE;
}
