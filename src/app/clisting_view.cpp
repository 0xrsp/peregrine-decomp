// Listing decompiler mode (Ctrl+F5 / the toolbar toggle):
//   - Native (x86/x64): the disassembly listing cut into function and data/padding blocks, each function showing C once
//     decompiled in the shared pool (app/decomp_pool.h).
//   - Managed OOP (Java, Dalvik, .NET C#): first-class class-structured view — each type shows its package/namespace,
//     annotations/attributes, declaration, fields, properties/events, abstract/native/extern members, indented methods
//     with language-native signatures, and closing brace; any unowned native functions (mixed-mode C++/CLI) follow.
//   - WebAssembly: module header (memories, tables, imports, globals) followed by functions with export annotations.
// Positions are (block, line in it); when a block switches between bytecode/assembly and decompiled code, or the
// listing is recounted (edits), positions are remapped through their addresses.
#include "app/crecompile_ui.h"
#include "app/decomp_pool.h"
#include "app/listing.h"
#include "app/theme.h"
#include "app/ui.h"
#include "core/json.h"
#include "core/timer.h"
#include "decomp/class_fmt.h"
#include "decomp/decomp.h"
#include "fmt/vm/module.h"
#include "imgui.h"
#include "imgui_internal.h"
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
constexpr u32 CL_HEAD = 2;              // lines before a top-level function's C text: a blank line, "// ---- name ----"
constexpr u32 CL_DOCS = 4;              // sessions with a C document
constexpr u32 NEAR_SCREENS = 3;         // scroll screens above and below to pre-decompile at max speed
constexpr u32 CF_CACHE_CAP = 64;        // LRU cache of formatted class headers, footers, method signatures, wasm headers

enum ClBlockKind : u8 {
    CBK_ASM,                            // raw listing lines between functions (native)
    CBK_FUNC,                           // a function (top-level or indented inside a class)
    CBK_CLASS_HEAD,                     // formatted class header (decl, fields, properties, abstract/native methods)
    CBK_CLASS_FOOT,                     // formatted class closing brace
    CBK_WASM_HEAD,                      // WebAssembly module header (memories, tables, imports, globals)
};

enum ClBlockFlags : u8 {
    CBF_IN_CLASS       = 1 << 0,        // method rendered indented inside a class body
    CBF_FIRST_IN_CLASS = 1 << 1,        // first code method right after a class header (no extra blank line above)
    CBF_HAS_CODE       = 1 << 2,        // CBK_CLASS_HEAD: code-bearing methods follow inside this class
    CBF_WASM_PREFIX    = 1 << 3,        // CBK_FUNC: Wasm function has export prefix lines from cf_wasm_func_prefix
};

enum CfCacheKind : u8 {
    CFC_NONE,
    CFC_CLASS_HEAD,
    CFC_CLASS_FOOT,
    CFC_WASM_HEAD,
    CFC_METHOD_SIG,
    CFC_WASM_PREFIX,
};

struct CfCacheEntry {
    const Analysis* an;
    const void* out_ptr;                // DecompOut* for CFC_METHOD_SIG
    u32 id;                             // VmType id or func id
    u32 extra;                          // has_code or decomp_ui_key
    u8 kind;
    u32 stamp;
    CfDoc doc;
};

struct ClFunc {
    u32 body;                           // DecompOut line count when shown_c != 0
    u32 block;                          // its block, NONE when it has no listing lines of its own
    u8 shown_c;                         // 1 when this function's block currently displays decompiled code
    u8 sig_lines;                       // lines from cf_method_signature (in_class) or cf_wasm_func_prefix (wasm)
};

struct ClBlock {
    u32 first, count;                   // listing lines (CBK_ASM / CBK_FUNC)
    u32 func;                           // function id for CBK_FUNC, NONE otherwise
    u32 type;                           // VmType id for CBK_CLASS_HEAD / CBK_CLASS_FOOT / in-class CBK_FUNC, VM_NONE
    u32 cf_lines;                       // pre-computed line count for CBK_CLASS_HEAD / CBK_CLASS_FOOT / CBK_WASM_HEAD
    u8 kind;                            // ClBlockKind
    u8 flags;                           // ClBlockFlags
};

struct CDoc {
    const Session* ses;
    const Analysis* an;
    ListingIndex* ix;                   // the listing the blocks were cut from ...
    const void* ix_chunks;              // ... and its line count generation (recounts replace `chunks`)
    u32 ix_lines;
    ClFunc* funcs;
    u32 count;
    ClBlock* blocks;
    u32* start;                         // first document line of block i (block_count + 1 entries)
    u32 block_count;
    u32* type_head_block;               // VmType id -> CBK_CLASS_HEAD block index (or NONE)
    u32 type_count;
    bool has_classes;
    bool has_module_header;
    u32 gen;                            // changes whenever the blocks are re-cut (positions must be remapped)
    u32 pool_gen;                       // decomp_pool_out_gen last synced
    u32 pool_seq;                       // decomp_pool_out_events index last synced
    u32 decomp_key;                     // decomp_ui_key last synced (signature param renames invalidate sig_lines)
    bool dirty;                         // `start` is out of date
};

struct ClView {                         // per listing instance: what its positions were last drawn against
    char hl[64];                        // highlighted token text
    const CDoc* doc;
    u32 gen;
    bool cur_c, top_c;                  // the cursor's / top line's block showed decompiled code
    Rva top_rva;                        // address of the top line
    u32 cur_row;                        // cursor row on screen, NONE when off screen
    bool sel_c[2];                      // selection anchor / caret: their blocks showed C, and their addresses
    Rva sel_rva[2];
};

struct GotoLine {                       // clisting_goto: waits until the function's C is shown
    const Analysis* an;
    u32 func, line;
    Rva rva;
    char text[256];
    u32 len;
};

struct ClDetached {
    ClFunc* funcs;
    ClBlock* blocks;
    u32* start;
    u32* type_head_block;
};
}  // namespace

static CDoc s_docs[CL_DOCS];
static u32 s_doc_stamp[CL_DOCS], s_doc_clock, s_gen;
static u32 s_last_want;                 // dev: un-decompiled visible/near functions hinted in the last frame
static GotoLine s_goto;
static ClView s_views[MAX_LISTINGS] = {};
static CfCacheEntry s_cf_cache[CF_CACHE_CAP];
static u32 s_cf_clock;

// ---- CfDoc LRU cache --------------------------------------------------------------------------------------

static void cf_cache_drop(const Analysis* a) {
    for (u32 i = 0; i < CF_CACHE_CAP; ++i)
        if (!a || s_cf_cache[i].an == a) {
            s_cf_cache[i].kind = CFC_NONE;
            s_cf_cache[i].an = nullptr;
            s_cf_cache[i].out_ptr = nullptr;
            cf_doc_reset(&s_cf_cache[i].doc);
        }
}

static void cf_cache_free_all() {
    for (u32 i = 0; i < CF_CACHE_CAP; ++i) {
        cf_doc_free(&s_cf_cache[i].doc);
        s_cf_cache[i] = {};
    }
    s_cf_clock = 0;
}

static const CfDoc* cf_get(const Analysis* an, u8 kind, u32 id, u32 extra, const DecompOut* o) {
    if (!an || kind == CFC_NONE) return nullptr;
    u32 victim = 0;
    for (u32 i = 0; i < CF_CACHE_CAP; ++i) {
        CfCacheEntry& e = s_cf_cache[i];
        if (e.kind == kind && e.an == an && e.id == id && e.extra == extra && e.out_ptr == o) {
            e.stamp = ++s_cf_clock;
            return &e.doc;
        }
        if (e.kind == CFC_NONE) victim = i;
        else if (s_cf_cache[victim].kind != CFC_NONE && e.stamp < s_cf_cache[victim].stamp) victim = i;
    }
    CfCacheEntry& e = s_cf_cache[victim];
    e.an = an;
    e.out_ptr = o;
    e.id = id;
    e.extra = extra;
    e.kind = kind;
    e.stamp = ++s_cf_clock;
    cf_doc_reset(&e.doc);
    switch (kind) {
        case CFC_CLASS_HEAD:  cf_class_header(an, id, extra != 0, &e.doc); break;
        case CFC_CLASS_FOOT:  cf_class_footer(an, id, &e.doc); break;
        case CFC_WASM_HEAD:   cf_wasm_module_header(an, &e.doc); break;
        case CFC_METHOD_SIG:  cf_method_signature(an, id, o, &e.doc); break;
        case CFC_WASM_PREFIX: cf_wasm_func_prefix(an, id, &e.doc); break;
        default: break;
    }
    return &e.doc;
}

static const char* cf_tok_text(const Session* s, const CfDoc* cf, const DcTok& tk) {
    if (s && decomp_ui_token_names_address(tk))
        if (const char* n = db_user_name(&s->db, tk.ref)) return n;
    return tk.text < cf->pool.count ? cf->pool.data + tk.text : "";
}

// ---- block predicates & layout helpers --------------------------------------------------------------------

static bool is_cf(const CDoc* d, u32 b) {
    const u8 k = d->blocks[b].kind;
    return k == CBK_CLASS_HEAD || k == CBK_CLASS_FOOT || k == CBK_WASM_HEAD;
}

static bool is_c_func(const CDoc* d, u32 b) {
    const ClBlock& k = d->blocks[b];
    return k.kind == CBK_FUNC && k.func != NONE && d->funcs[k.func].shown_c != 0;
}

static bool is_asm(const CDoc* d, u32 b) {
    return !is_cf(d, b) && !is_c_func(d, b);
}

// Rendered in decompiler style (with address gutter, not raw assembly).
static bool is_c(const CDoc* d, u32 b) { return !is_asm(d, b); }

// Leading blank / banner lines before the signature/body of a decompiled CBK_FUNC block.
static u32 func_lead(const ClBlock& blk) {
    if (blk.flags & CBF_IN_CLASS) return (blk.flags & CBF_FIRST_IN_CLASS) ? 0u : 1u;
    return CL_HEAD;
}

// Number of lines in a decompiled CBK_FUNC block.
static u32 func_c_lines(const CDoc* d, u32 b) {
    const ClBlock& blk = d->blocks[b];
    const ClFunc& cf = d->funcs[blk.func];
    const u32 lead = func_lead(blk);
    if (blk.flags & CBF_IN_CLASS) {
        if (cf.sig_lines) {
            const u32 rest = cf.body > 1 ? cf.body - 1 : 0;
            return lead + cf.sig_lines + rest;
        }
        return lead + cf.body;
    }
    return lead + cf.sig_lines + cf.body;
}

static u32 block_lines(const CDoc* d, u32 b) {
    if (is_cf(d, b)) return d->blocks[b].cf_lines;
    if (is_c_func(d, b)) return func_c_lines(d, b);
    return d->blocks[b].count;
}

static const DecompOut* out_of(const CDoc* d, u32 f) {
    return f < d->count && d->funcs[f].shown_c ? decomp_pool_peek_out(d->ses, f) : nullptr;
}

// Maps block line `l` of a decompiled CBK_FUNC block to:
//   - a CfDoc line (method signature / wasm export prefix): returns true and sets *cf_out, *cfl_out
//   - or a DecompOut line index via *oi_out (NONE when blank or "// ---- name ----" banner).
static bool func_line_kind(const CDoc* d, u32 b, u32 l, const CfDoc** cf_out, u32* cf_line_out, u32* oi_out) {
    const ClBlock& blk = d->blocks[b];
    const ClFunc& cf = d->funcs[blk.func];
    const u32 lead = func_lead(blk);
    *cf_out = nullptr;
    *cf_line_out = 0;
    *oi_out = NONE;
    if (l < lead) return false;
    if (blk.flags & CBF_IN_CLASS) {
        if (cf.sig_lines) {
            if (l < lead + cf.sig_lines) {
                const DecompOut* o = out_of(d, blk.func);
                const CfDoc* sig = cf_get(d->an, CFC_METHOD_SIG, blk.func, d->decomp_key, o);
                if (sig && l - lead < sig->lines.count) {
                    *cf_out = sig;
                    *cf_line_out = l - lead;
                    *oi_out = 0;
                    return true;
                }
                return false;
            }
            *oi_out = 1 + (l - lead - cf.sig_lines);
            return false;
        }
        *oi_out = l - lead;
        return false;
    }
    if ((blk.flags & CBF_WASM_PREFIX) && cf.sig_lines && l < lead + cf.sig_lines) {
        const CfDoc* pfx = cf_get(d->an, CFC_WASM_PREFIX, blk.func, 0, nullptr);
        if (pfx && l - lead < pfx->lines.count) {
            *cf_out = pfx;
            *cf_line_out = l - lead;
            return true;
        }
        return false;
    }
    *oi_out = l - (lead + cf.sig_lines);
    return false;
}

// Formats/fetches the CfDoc for a CBK_CLASS_HEAD / CBK_CLASS_FOOT / CBK_WASM_HEAD block.
static const CfDoc* cf_block_doc(const CDoc* d, u32 b) {
    const ClBlock& blk = d->blocks[b];
    if (blk.kind == CBK_CLASS_HEAD) return cf_get(d->an, CFC_CLASS_HEAD, blk.type, (blk.flags & CBF_HAS_CODE) ? 1u : 0u, nullptr);
    if (blk.kind == CBK_CLASS_FOOT) return cf_get(d->an, CFC_CLASS_FOOT, blk.type, 0, nullptr);
    if (blk.kind == CBK_WASM_HEAD)  return cf_get(d->an, CFC_WASM_HEAD, 0, 0, nullptr);
    return nullptr;
}

// Resolves (b, l) if it renders from a CfDoc (CBK_CLASS_* / CBK_WASM_HEAD / method signature / wasm export prefix).
static bool line_as_cf(const CDoc* d, u32 b, u32 l, const CfDoc** cf_out, u32* cf_line_out) {
    if (is_cf(d, b)) {
        const CfDoc* cf = cf_block_doc(d, b);
        if (cf && l < cf->lines.count) {
            *cf_out = cf;
            *cf_line_out = l;
            return true;
        }
        return false;
    }
    if (is_c_func(d, b)) {
        u32 oi = NONE;
        return func_line_kind(d, b, l, cf_out, cf_line_out, &oi);
    }
    return false;
}

// Block line corresponding to DecompOut line index `oi` inside a decompiled CBK_FUNC block.
static u32 block_line_of_oi(const CDoc* d, u32 b, u32 oi) {
    const ClBlock& blk = d->blocks[b];
    const ClFunc& cf = d->funcs[blk.func];
    const u32 lead = func_lead(blk);
    if (blk.flags & CBF_IN_CLASS) {
        if (cf.sig_lines) return oi == 0 ? lead + cf.sig_lines - 1 : lead + cf.sig_lines + (oi - 1);
        return lead + oi;
    }
    return lead + cf.sig_lines + oi;
}

// ---- document ---------------------------------------------------------------------------------------------

static void doc_free(CDoc* d) {
    free(d->funcs);
    free(d->blocks);
    free(d->start);
    free(d->type_head_block);
    memset(d, 0, sizeof(*d));
}

void* clisting_detach(const Analysis* a) {
    if (!a) return nullptr;
    cf_cache_drop(a);
    ClDetached* out = nullptr;
    for (u32 i = 0; i < CL_DOCS; ++i) {
        if (s_docs[i].an != a) continue;
        if (!out && (s_docs[i].funcs || s_docs[i].blocks || s_docs[i].start || s_docs[i].type_head_block)) {
            out = (ClDetached*)malloc(sizeof(ClDetached));
            if (out) {
                out->funcs = s_docs[i].funcs;
                out->blocks = s_docs[i].blocks;
                out->start = s_docs[i].start;
                out->type_head_block = s_docs[i].type_head_block;
                memset(&s_docs[i], 0, sizeof(s_docs[i]));
                continue;
            }
        }
        doc_free(&s_docs[i]);
    }
    if (s_goto.an == a) s_goto.an = nullptr;
    return out;
}

void clisting_free_detached(void* detached) {
    ClDetached* d = (ClDetached*)detached;
    if (!d) return;
    free(d->funcs);
    free(d->blocks);
    free(d->start);
    free(d->type_head_block);
    free(d);
}

void clisting_before_free(const Analysis* a) {
    clisting_free_detached(clisting_detach(a));
}

// Native block cutting: per function from its header lines to the next function (or its end), and the runs between.
static bool cut_blocks_native(CDoc* d, ListingIndex* ix) {
    const Analysis* a = d->an;
    d->has_classes = false;
    d->has_module_header = false;
    d->blocks = (ClBlock*)calloc((size_t)a->func_count * 2 + 1, sizeof(ClBlock));
    d->start = (u32*)calloc((size_t)a->func_count * 2 + 2, sizeof(u32));
    if (!d->blocks || !d->start) return false;
    u32 n = 0, pos = 0;
    for (u32 f = 0; f < a->func_count; ++f) {
        d->funcs[f].block = NONE;
        LsFuncLines fl;
        if (!listing_func_lines(ix, f, &fl) || fl.item < pos) continue;     // not an item start (inside data / another item)
        const u32 hs = fl.head < pos ? pos : fl.head, el = fl.end;
        if (hs > pos) d->blocks[n++] = { pos, hs - pos, NONE, VM_NONE, 0, CBK_ASM, 0 };
        d->blocks[n++] = { hs, el - hs, f, VM_NONE, 0, CBK_FUNC, 0 };
        d->funcs[f].block = n - 1;
        pos = el;
    }
    if (pos < ix->line_count) d->blocks[n++] = { pos, ix->line_count - pos, NONE, VM_NONE, 0, CBK_ASM, 0 };
    d->block_count = n;
    return n != 0;
}

// Class-structured block cutting for Java, Dalvik, and .NET C#:
//   CBK_CLASS_HEAD -> indented CBK_FUNC (code methods of the type) -> CBK_CLASS_FOOT,
//   followed by any unowned native functions (mixed-mode C++/CLI).
static bool cut_blocks_classes(CDoc* d, ListingIndex* ix) {
    const Analysis* a = d->an;
    const VmModule* m = a->prog->img.vm;
    if (!m || !m->type_count) return cut_blocks_native(d, ix);

    // Group analysis functions by owning VmType (keeping address order within each type).
    Vec<u32> counts = {}, offsets = {}, grouped = {}, unowned = {};
    if (!vec_reserve(&counts, m->type_count + 1) || !vec_reserve(&offsets, m->type_count + 1)) {
        vec_free(&counts); vec_free(&offsets);
        return cut_blocks_native(d, ix);
    }
    counts.count = m->type_count;
    offsets.count = m->type_count;
    memset(counts.data, 0, m->type_count * sizeof(u32));

    for (u32 f = 0; f < a->func_count; ++f) {
        d->funcs[f].block = NONE;
        const u32 mid = vm_method_at(m, a->funcs[f].start);
        if (mid != VM_NONE && m->methods[mid].type < m->type_count)
            ++counts.data[m->methods[mid].type];
        else
            vec_push(&unowned, f);
    }
    u32 total_grouped = 0;
    for (u32 t = 0; t < m->type_count; ++t) {
        offsets.data[t] = total_grouped;
        total_grouped += counts.data[t];
        counts.data[t] = 0;
    }
    if (total_grouped && vec_reserve(&grouped, total_grouped + 1)) {
        grouped.count = total_grouped;
        for (u32 f = 0; f < a->func_count; ++f) {
            const u32 mid = vm_method_at(m, a->funcs[f].start);
            if (mid != VM_NONE && m->methods[mid].type < m->type_count) {
                const u32 t = m->methods[mid].type;
                grouped.data[offsets.data[t] + counts.data[t]++] = f;
            }
        }
    }

    d->type_head_block = (u32*)malloc(m->type_count * sizeof(u32));
    if (!d->type_head_block) {
        vec_free(&counts); vec_free(&offsets); vec_free(&grouped); vec_free(&unowned);
        return cut_blocks_native(d, ix);
    }
    d->type_count = m->type_count;
    for (u32 t = 0; t < m->type_count; ++t) d->type_head_block[t] = NONE;

    Vec<ClBlock> blks = {};
    CfDoc scratch = {};
    for (u32 t = 0; t < m->type_count; ++t) {
        if (cf_skip_type(a, t)) continue;
        // Count how many methods of this type have valid listing lines.
        const u32 fc = counts.data[t];
        const u32 fo = offsets.data[t];
        u32 valid_methods = 0;
        for (u32 k = 0; k < fc; ++k) {
            LsFuncLines fl;
            if (listing_func_lines(ix, grouped.data[fo + k], &fl)) ++valid_methods;
        }
        const bool has_code = valid_methods > 0;
        cf_doc_reset(&scratch);
        if (!cf_class_header(a, t, has_code, &scratch) || !scratch.lines.count) continue;
        d->type_head_block[t] = blks.count;
        vec_push(&blks, ClBlock{ 0, 0, NONE, t, scratch.lines.count, CBK_CLASS_HEAD, has_code ? (u8)CBF_HAS_CODE : (u8)0 });
        u32 emitted = 0;
        for (u32 k = 0; k < fc; ++k) {
            const u32 f = grouped.data[fo + k];
            LsFuncLines fl;
            if (!listing_func_lines(ix, f, &fl)) continue;
            const u8 flags = (u8)(CBF_IN_CLASS | (emitted == 0 ? CBF_FIRST_IN_CLASS : 0));
            d->funcs[f].block = blks.count;
            vec_push(&blks, ClBlock{ fl.head, fl.end - fl.head, f, t, 0, CBK_FUNC, flags });
            ++emitted;
        }
        cf_doc_reset(&scratch);
        if (cf_class_footer(a, t, &scratch) && scratch.lines.count)
            vec_push(&blks, ClBlock{ 0, 0, NONE, t, scratch.lines.count, CBK_CLASS_FOOT, 0 });
    }
    // Mixed-mode .NET (C++/CLI) or helper native functions not belonging to any VmType.
    for (u32 i = 0; i < unowned.count; ++i) {
        const u32 f = unowned.data[i];
        LsFuncLines fl;
        if (!listing_func_lines(ix, f, &fl)) continue;
        d->funcs[f].block = blks.count;
        vec_push(&blks, ClBlock{ fl.head, fl.end - fl.head, f, VM_NONE, 0, CBK_FUNC, 0 });
    }
    cf_doc_free(&scratch);
    vec_free(&counts); vec_free(&offsets); vec_free(&grouped); vec_free(&unowned);

    if (!blks.count) {
        vec_free(&blks);
        free(d->type_head_block);
        d->type_head_block = nullptr;
        d->type_count = 0;
        return cut_blocks_native(d, ix);
    }
    d->blocks = (ClBlock*)malloc(blks.count * sizeof(ClBlock));
    d->start = (u32*)calloc((size_t)blks.count + 1, sizeof(u32));
    if (!d->blocks || !d->start) { vec_free(&blks); return false; }
    memcpy(d->blocks, blks.data, blks.count * sizeof(ClBlock));
    d->block_count = blks.count;
    d->has_classes = true;
    d->has_module_header = false;
    vec_free(&blks);
    return true;
}

// WebAssembly block cutting: module header (memories, tables, imports, globals) + functions with export comments.
static bool cut_blocks_wasm(CDoc* d, ListingIndex* ix) {
    const Analysis* a = d->an;
    Vec<ClBlock> blks = {};
    CfDoc scratch = {};
    if (cf_wasm_module_header(a, &scratch) && scratch.lines.count)
        vec_push(&blks, ClBlock{ 0, 0, NONE, VM_NONE, scratch.lines.count, CBK_WASM_HEAD, 0 });
    for (u32 f = 0; f < a->func_count; ++f) {
        d->funcs[f].block = NONE;
        LsFuncLines fl;
        if (!listing_func_lines(ix, f, &fl)) continue;
        cf_doc_reset(&scratch);
        const bool has_pfx = cf_wasm_func_prefix(a, f, &scratch) && scratch.lines.count > 0;
        d->funcs[f].block = blks.count;
        vec_push(&blks, ClBlock{ fl.head, fl.end - fl.head, f, VM_NONE, 0, CBK_FUNC, has_pfx ? (u8)CBF_WASM_PREFIX : (u8)0 });
    }
    cf_doc_free(&scratch);
    if (!blks.count) { vec_free(&blks); return cut_blocks_native(d, ix); }
    d->blocks = (ClBlock*)malloc(blks.count * sizeof(ClBlock));
    d->start = (u32*)calloc((size_t)blks.count + 1, sizeof(u32));
    if (!d->blocks || !d->start) { vec_free(&blks); return false; }
    memcpy(d->blocks, blks.data, blks.count * sizeof(ClBlock));
    d->block_count = blks.count;
    d->has_classes = false;
    d->has_module_header = true;
    vec_free(&blks);
    return true;
}

static bool cut_blocks(CDoc* d, ListingIndex* ix) {
    free(d->blocks);
    free(d->start);
    free(d->type_head_block);
    d->blocks = nullptr;
    d->start = nullptr;
    d->type_head_block = nullptr;
    d->type_count = 0;
    d->block_count = 0;
    const ViewLangInfo* li = view_lang_info(view_lang_program(d->an->prog));
    if (li->has_classes) return cut_blocks_classes(d, ix);
    if (li->has_module_header) return cut_blocks_wasm(d, ix);
    return cut_blocks_native(d, ix);
}

static void sync_func(CDoc* d, u32 f) {
    const DecompOut* o = decomp_pool_peek_out(d->ses, f);
    ClFunc& cf = d->funcs[f];
    const u8 shown = o != nullptr ? 1u : 0u;
    const u32 body = o ? (o->lines.count ? o->lines.count : 1u) : 0u;
    u8 sig_lines = 0;
    if (shown && cf.block != NONE && cf.block < d->block_count) {
        const ClBlock& blk = d->blocks[cf.block];
        if (blk.flags & CBF_IN_CLASS) {
            const CfDoc* sig = cf_get(d->an, CFC_METHOD_SIG, f, d->decomp_key, o);
            if (sig && sig->lines.count) sig_lines = (u8)(sig->lines.count < 255 ? sig->lines.count : 255);
        } else if (blk.flags & CBF_WASM_PREFIX) {
            const CfDoc* pfx = cf_get(d->an, CFC_WASM_PREFIX, f, 0, nullptr);
            if (pfx && pfx->lines.count) sig_lines = (u8)(pfx->lines.count < 255 ? pfx->lines.count : 255);
        }
    }
    if (cf.shown_c != shown || cf.body != body || cf.sig_lines != sig_lines) {
        cf.shown_c = shown;
        cf.body = body;
        cf.sig_lines = sig_lines;
        d->dirty = true;
    }
}

static void sync_doc(CDoc* d) {
    const u32 gen = decomp_pool_out_gen(d->ses);
    const u32 key = decomp_ui_key(d->ses);
    u32 nev = 0;
    const u32* ev = decomp_pool_out_events(d->ses, &nev);
    if (d->pool_gen != gen || d->pool_seq > nev || d->decomp_key != key) {
        d->decomp_key = key;
        for (u32 f = 0; f < d->count; ++f) sync_func(d, f);
        d->pool_gen = gen;
        d->pool_seq = nev;
    } else if (d->pool_seq < nev) {
        for (u32 i = d->pool_seq; i < nev; ++i)
            if (ev[i] < d->count) sync_func(d, ev[i]);
        d->pool_seq = nev;
    }
}

// The session's document for its current analysis and listing.
static CDoc* doc_for(Session* s) {
    if (!s || !s->an || !s->lix || !s->lix->line_count) return nullptr;
    CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].ses == s) d = &s_docs[i];
    if (d && d->an != s->an) doc_free(d);
    if (!d || !d->an) {
        if (!d) {
            u32 victim = 0;
            for (u32 i = 0; i < CL_DOCS; ++i) {
                if (!s_docs[i].ses) { victim = i; break; }
                if (s_doc_stamp[i] < s_doc_stamp[victim]) victim = i;
            }
            d = &s_docs[victim];
            doc_free(d);
        }
        const Analysis* a = s->an;
        d->funcs = (ClFunc*)calloc(a->func_count ? a->func_count : 1, sizeof(ClFunc));
        if (!d->funcs) { doc_free(d); return nullptr; }
        d->ses = s;
        d->an = a;
        d->count = a->func_count;
    }
    ListingIndex* ix = s->lix;
    if (d->ix != ix || d->ix_chunks != ix->chunks || d->ix_lines != ix->line_count) {
        if (!cut_blocks(d, ix)) { doc_free(d); return nullptr; }
        d->ix = ix;
        d->ix_chunks = ix->chunks;
        d->ix_lines = ix->line_count;
        d->gen = ++s_gen;
        d->pool_gen = ~0u;              // force sync_doc to recompute sig_lines against new blocks
        d->dirty = true;
    }
    sync_doc(d);
    s_doc_stamp[d - s_docs] = ++s_doc_clock;
    if (d->dirty) {
        u32 line = 0;
        for (u32 b = 0; b < d->block_count; ++b) {
            d->start[b] = line;
            line += block_lines(d, b);
        }
        d->start[d->block_count] = line;
        d->dirty = false;
    }
    return d;
}

static u32 doc_lines(const CDoc* d) { return d->start[d->block_count]; }

// Block holding document line `line` (binary search over `start`).
static u32 block_of_line(const CDoc* d, u32 line) {
    u32 lo = 0, hi = d->block_count;
    while (lo + 1 < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->start[mid] <= line) lo = mid;
        else hi = mid;
    }
    return lo;
}

// Block holding listing line `line` (native mode only, where blocks are monotonic in listing line).
static u32 block_of_listing_line(const CDoc* d, u32 line) {
    u32 lo = 0, hi = d->block_count;
    while (lo + 1 < hi) {
        const u32 mid = (lo + hi) / 2;
        if (d->blocks[mid].first <= line) lo = mid;
        else hi = mid;
    }
    return lo;
}

// ---- positions ------------------------------------------------------------------------------------------------

// The address a line stands for: CfLine.rva for class/module blocks, listing item for assembly, or statement's lo for C.
static Rva line_rva(const CDoc* d, u32 b, u32 l) {
    const ClBlock& k = d->blocks[b];
    if (is_cf(d, b)) {
        const CfDoc* cf = cf_block_doc(d, b);
        if (cf && l < cf->lines.count && cf->lines.data[l].rva != RVA_NONE) return cf->lines.data[l].rva;
        if (k.type != VM_NONE) {
            const Rva tr = cf_type_rva(d->an, k.type);
            if (tr != RVA_NONE) return tr;
        }
        return d->an->prog->img.seg_count ? d->an->prog->img.segs[0].rva : 0;
    }
    if (is_asm(d, b)) {
        const LsLine* ln = listing_line(d->ix, k.first + (l < k.count ? l : (k.count ? k.count - 1 : 0)));
        return ln ? ln->rva : RVA_NONE;
    }
    const Rva start = d->an->funcs[k.func].start;
    const CfDoc* cf = nullptr;
    u32 cfl = 0, oi = NONE;
    if (func_line_kind(d, b, l, &cf, &cfl, &oi)) {
        if (cf && cfl < cf->lines.count && cf->lines.data[cfl].rva != RVA_NONE) return cf->lines.data[cfl].rva;
        return start;
    }
    const DecompOut* o = out_of(d, k.func);
    if (o && oi != NONE && oi < o->lines.count && o->lines.data[oi].lo != RVA_NONE) return o->lines.data[oi].lo;
    return start;
}

// The line of decompiled CBK_FUNC block b holding `rva`, else its signature line.
static u32 line_in_c(const CDoc* d, u32 b, Rva rva) {
    const u32 f = d->blocks[b].func;
    const DecompOut* o = out_of(d, f);
    if (!o || rva == d->an->funcs[f].start) return block_line_of_oi(d, b, 0);
    const u32 i = decomp_line_for_rva(d->an, f, o, rva);
    return block_line_of_oi(d, b, i != NONE ? i : 0);
}

// The line of block b holding `rva`.
static u32 line_for_rva(const CDoc* d, u32 b, Rva rva) {
    if (is_cf(d, b)) {
        const CfDoc* cf = cf_block_doc(d, b);
        if (cf) {
            for (u32 i = 0; i < cf->lines.count; ++i)
                if (cf->lines.data[i].rva == rva) return i;
        }
        return 0;
    }
    if (is_c_func(d, b)) return line_in_c(d, b, rva);
    const ClBlock& k = d->blocks[b];
    const u32 line = listing_line_of(d->ix, rva);
    if (line == NONE || line < k.first) return 0;
    return line - k.first < k.count ? line - k.first : (k.count ? k.count - 1 : 0);
}

// Block and line showing `rva`.
static void place(const CDoc* d, Rva rva, u32* b, u32* l) {
    const u32 f = an_func_containing(d->an, rva);
    if (f != NONE && d->funcs[f].block != NONE) {
        *b = d->funcs[f].block;
        *l = line_for_rva(d, *b, rva);
        return;
    }
    if (d->has_classes) {
        const u32 tid = cf_type_of_rva(d->an, rva);
        if (tid != VM_NONE && tid < d->type_count && d->type_head_block[tid] != NONE) {
            *b = d->type_head_block[tid];
            *l = line_for_rva(d, *b, rva);
            return;
        }
        *b = 0;
        *l = 0;
        return;
    }
    if (d->has_module_header) {
        *b = 0;
        *l = line_for_rva(d, 0, rva);
        return;
    }
    u32 line = listing_line_of(d->ix, rva);
    if (line == NONE) line = d->ix->line_count - 1;
    *b = block_of_listing_line(d, line);
    *l = line_for_rva(d, *b, rva);
}

static u32 abs_line(const CDoc* d, u32 b, u32 l) {
    if (b >= d->block_count) return 0;
    const u32 n = block_lines(d, b);
    return d->start[b] + (l < n ? l : (n ? n - 1 : 0));
}

static void set_from_abs(const CDoc* d, u32 line, u32* b, u32* l) {
    const u32 total = doc_lines(d);
    if (line >= total) line = total ? total - 1 : 0;
    *b = block_of_line(d, line);
    *l = line - d->start[*b];
}

// The listing line behind an assembly line, NONE for decompiled / class / module blocks.
static u32 asm_line(const CDoc* d, u32 b, u32 l) { return is_asm(d, b) ? d->blocks[b].first + l : NONE; }

// The C cursor moved: the listing cursor follows (no history), the view keeps it visible.
static void cursor_moved(Nav* nv, const CDoc* d, u32 visible) {
    const Rva r = line_rva(d, nv->c_block, nv->c_line);
    if (r != RVA_NONE) nv->cursor = r;
    nv->c_synced = nv->cursor;
    nv->sel.cursor = nv->cursor;        // clicks keep the selection; keys drop it (go_abs)
    nv->c_tok = -1;
    nv->token = -1;
    const u32 cur = abs_line(d, nv->c_block, nv->c_line), top = abs_line(d, nv->c_top_block, nv->c_top_line);
    u32 nt = top;
    if (cur < top) nt = cur;
    else if (visible && cur >= top + visible) nt = cur - visible + 1;
    if (nt != top) set_from_abs(d, nt, &nv->c_top_block, &nv->c_top_line);
}

// Nav.cursor changed outside (go to, back, xrefs, the other panels): put the C cursor on that line, about a quarter
// from the top like the disassembly's SCROLL_CENTER.
static void follow_cursor(Nav* nv, const CDoc* d, u32 visible) {
    nv->c_synced = nv->cursor;
    if (d->has_classes && an_func_containing(d->an, nv->cursor) == NONE &&
        cf_type_of_rva(d->an, nv->cursor) == VM_NONE)
        return;
    place(d, nv->cursor, &nv->c_block, &nv->c_line);
    nv->c_tok = -1;
    const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
    const u32 cur = abs_line(d, nv->c_block, nv->c_line);
    if (d->has_classes && (d->blocks[nv->c_block].flags & CBF_FIRST_IN_CLASS) && nv->c_block > 0 &&
        d->blocks[nv->c_block - 1].kind == CBK_CLASS_HEAD && nv->c_line <= lead) {
        // Show the enclosing class header above its first method when jumping into it.
        const u32 head = d->start[nv->c_block - 1];
        const u32 want = cur > lead ? cur - lead : 0;
        set_from_abs(d, want < head ? head : want, &nv->c_top_block, &nv->c_top_line);
        return;
    }
    nv->c_top_block = nv->c_block;
    nv->c_top_line = nv->c_line > lead ? nv->c_line - lead : 0;
    if (is_c_func(d, nv->c_block) && nv->c_line <= block_line_of_oi(d, nv->c_block, 0) + lead) nv->c_top_line = 0;
}

// Positions drawn against an older layout: remapped through addresses, the cursor keeping its screen row.
static void remap(Nav* nv, ClView* v, const CDoc* d, u32 visible) {
    if (v->doc != d || v->gen != d->gen) {
        if (v->doc != d) { follow_cursor(nv, d, visible); return; }
        place(d, nv->cursor, &nv->c_block, &nv->c_line);
        place(d, v->top_rva, &nv->c_top_block, &nv->c_top_line);
        return;
    }
    const bool cur_flip = is_c_func(d, nv->c_block) != v->cur_c, top_flip = is_c_func(d, nv->c_top_block) != v->top_c;
    if (cur_flip) nv->c_line = line_for_rva(d, nv->c_block, nv->cursor);
    if (cur_flip && v->cur_row != NONE) {
        const u32 ca = abs_line(d, nv->c_block, nv->c_line);
        u32 row = v->cur_row;
        const u32 sig_l = is_c_func(d, nv->c_block) ? block_line_of_oi(d, nv->c_block, 0) : 0;
        if (is_c_func(d, nv->c_block) && nv->c_line == sig_l && row < sig_l) row = sig_l;
        set_from_abs(d, ca > row ? ca - row : 0, &nv->c_top_block, &nv->c_top_line);
    } else if (top_flip) {
        nv->c_top_line = line_for_rva(d, nv->c_top_block, v->top_rva);
        if (is_c_func(d, nv->c_top_block) && nv->c_top_line <= block_line_of_oi(d, nv->c_top_block, 0)) nv->c_top_line = 0;
    }
}

// ---- line text and selection ----------------------------------------------------------------------------------

// Is `l` the first line of C block b whose comment address is `rva` (a comment shows once)?
static bool first_with_rva(const CDoc* d, u32 b, u32 l, Rva rva) {
    const u32 first = func_lead(d->blocks[b]);
    const u32 start = l > 256 + first ? l - 256 : first;
    for (u32 k = start; k < l; ++k)
        if (line_rva(d, b, k) == rva) return false;
    return true;
}

// The comment shown at the end of a C line, or null.
static const char* line_comment(const Session* s, const CDoc* d, u32 b, u32 l) {
    if (!is_c_func(d, b)) return nullptr;
    const ClBlock& blk = d->blocks[b];
    const Rva start = d->an->funcs[blk.func].start;
    if (!(blk.flags & CBF_IN_CLASS) && l == 1) return db_comment_at(&s->db, start, CMT_DECOMP);
    if ((blk.flags & CBF_IN_CLASS) && l == block_line_of_oi(d, b, 0)) return db_comment_at(&s->db, start, CMT_DECOMP);
    const CfDoc* cf = nullptr;
    u32 cfl = 0, oi = NONE;
    if (func_line_kind(d, b, l, &cf, &cfl, &oi)) return nullptr;
    const DecompOut* o = out_of(d, blk.func);
    if (!o || oi == NONE || oi >= o->lines.count) return nullptr;
    const Rva lo = o->lines.data[oi].lo;
    return lo != RVA_NONE && lo != start && first_with_rva(d, b, l, lo) ? db_comment_at(&s->db, lo, CMT_DECOMP) : nullptr;
}

// A line as shown (decompiled / class lines without the address gutter); valid until the next call.
static Vec<char> s_line;
static const char* line_text(const Session* s, const CDoc* d, u32 b, u32 l, u32* len) {
    s_line.count = 0;
    const u32 al = asm_line(d, b, l);
    if (al != NONE) {
        if (const LsLineText* t = listing_format_line(d->ix, al)) buf_append(&s_line, t->text, t->len);
    } else {
        const CfDoc* cf = nullptr;
        u32 cfl = 0;
        if (line_as_cf(d, b, l, &cf, &cfl)) {
            const CfLine& ln = cf->lines.data[cfl];
            for (u32 i = 0; i < ln.indent; ++i) vec_push(&s_line, ' ');
            for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < cf->toks.count; ++k) {
                const DcTok& tk = cf->toks.data[k];
                const char* text = cf_tok_text(s, cf, tk);
                buf_append(&s_line, text, (u32)strlen(text));
            }
        } else if (is_c_func(d, b)) {
            const ClBlock& blk = d->blocks[b];
            const u32 f = blk.func;
            if (!(blk.flags & CBF_IN_CLASS) && l == 1) {
                char name[256];
                buf_printf(&s_line, "// ---- %s  %llX ----", db_func_name(&s->db, d->an, f, name, sizeof(name)),
                           (unsigned long long)ui_va(d->an->funcs[f].start));
            } else {
                const CfDoc* dummy = nullptr;
                u32 cfl2 = 0, oi = NONE;
                func_line_kind(d, b, l, &dummy, &cfl2, &oi);
                const DecompOut* o = out_of(d, f);
                if (o && oi != NONE && oi < o->lines.count) {
                    if (blk.flags & CBF_IN_CLASS) buf_append(&s_line, "    ", 4);
                    const DecompLine& ln = o->lines.data[oi];
                    for (u32 k = ln.first_tok; k < ln.first_tok + ln.tok_count && k < o->toks.count; ++k) {
                        const DcTok& tk = o->toks.data[k];
                        if (tk.kind == DTK_NEWLINE) break;
                        const char* text = decomp_ui_token_text(s, o, tk);
                        buf_append(&s_line, text, (u32)strlen(text));
                    }
                }
            }
        }
        if (const char* c = line_comment(s, d, b, l)) {
            buf_append(&s_line, "  // ", 5);
            buf_append(&s_line, c, (u32)strlen(c));
        }
    }
    *len = s_line.count;
    return vec_push(&s_line, '\0') ? s_line.data : "";
}

// Text x of a line: decompiled / class lines have the address gutter in front.
static f32 text_x(const CDoc* d, u32 b, f32 x, f32 cw) { return is_c(d, b) ? x + (d->ix->addr_digits + 2) * cw : x; }

// A selection end whose block switched between assembly and C since it was drawn: whole lines from its address on.
static void remap_selection(Nav* nv, const ClView* v, const CDoc* d) {
    sel_check(&nv->sel, nv->cursor, d->gen);
    if (v->doc != d) nv->sel = {};
    if (!nv->sel.set) return;
    SelPos* ends[2] = { &nv->sel.anchor, &nv->sel.caret };
    bool flipped[2];
    for (u32 i = 0; i < 2; ++i) {
        flipped[i] = ends[i]->block < d->block_count && is_c_func(d, ends[i]->block) != v->sel_c[i];
        if (flipped[i]) ends[i]->line = line_for_rva(d, ends[i]->block, v->sel_rva[i]);
    }
    if (!flipped[0] && !flipped[1]) return;
    const bool down = ends[0]->block != ends[1]->block ? ends[0]->block < ends[1]->block : ends[0]->line <= ends[1]->line;
    if (flipped[0]) ends[0]->col = down ? 0 : NONE;
    if (flipped[1]) ends[1]->col = down ? NONE : 0;
}

static void copy_selection(const Session* s, const CDoc* d, const TextSel* sel) {
    SelPos first, last;
    sel_ends(sel, &first, &last);
    Vec<char> out = {};
    bool fits = true;
    for (u32 b = first.block; b <= last.block && b < d->block_count && fits; ++b) {
        const u32 n = block_lines(d, b);
        for (u32 l = b == first.block ? first.line : 0; l < n && (b < last.block || l <= last.line) && fits; ++l) {
            u32 len;
            const char* text = line_text(s, d, b, l, &len);
            fits = sel_append(sel, b, l, text, len, &out);
        }
    }
    sel_copy(&out);
}

// ---- hover preview ------------------------------------------------------------------------------------------

// The decompiled code of the function holding `rva` as a tooltip.
bool clisting_preview(Rva rva) {
    Session* s = ui_ses();
    if (!s || !s->an) return false;
    const u32 f = an_func_containing(s->an, rva);
    if (f == NONE || f >= s->an->func_count) return false;
    decomp_pool_hint(s, f, DCPRIO_IMMEDIATE);
    const DecompOut* o = decomp_pool_get_out(s, f);
    if (!o && decomp_pool_func_state(s, f) == DPS_FAILED) return false;
    const Rva start = s->an->funcs[f].start;
    char name[256];
    const char* nm = db_func_name(&s->db, s->an, f, name, sizeof(name));
    const ViewLangInfo* li = view_lang_info(view_lang_func(s->an, f));
    snprintf(g_ui.hover, sizeof(g_ui.hover), "%.100s @ %llX (%s%s)", nm, (unsigned long long)ui_va(rva),
             li->decomp_name ? li->decomp_name : "C", o ? "" : " pending");
    ImGui::BeginTooltip();
    ImGui::PushFont(ui_mono(), 0.0f);
    if (!o) {
        ImGui::TextDisabled("%s: decompiling...", nm);
        ImGui::PopFont();
        ImGui::EndTooltip();
        return true;
    }
    constexpr u32 PREVIEW_LINES = 20, PREVIEW_COLS = 110, LEAD = 4;
    const u32 total = o->lines.count;
    const u32 at = rva != start ? decomp_line_for_rva(s->an, f, o, rva) : NONE;
    const u32 first = at != NONE && at > LEAD ? at - LEAD : 0;
    const CfDoc* sig = (first == 0 && li->has_classes) ? cf_get(s->an, CFC_METHOD_SIG, f, decomp_ui_key(s), o) : nullptr;
    const u32 sig_n = sig && sig->lines.count ? sig->lines.count : 0;
    const u32 o_start = sig_n ? 1u : first;
    const u32 o_avail = total > o_start ? total - o_start : 0;
    const u32 total_rows = sig_n + o_avail;
    const u32 rows = total_rows < PREVIEW_LINES ? total_rows : PREVIEW_LINES;
    const bool more = rows < total_rows;
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    u32 cols = 20;
    auto each_o_tok = [&](u32 line, auto fn) {
        const DecompLine& ln = o->lines.data[line];
        for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < o->toks.count; ++i) {
            const DcTok& tk = o->toks.data[i];
            if (tk.kind == DTK_NEWLINE) break;
            fn(tk, decomp_ui_token_text(s, o, tk));
        }
    };
    for (u32 r = 0; r < rows; ++r) {
        u32 len = 0;
        if (r < sig_n) {
            const CfLine& ln = sig->lines.data[r];
            for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < sig->toks.count; ++i)
                len += (u32)strlen(cf_tok_text(s, sig, sig->toks.data[i]));
        } else {
            each_o_tok(o_start + (r - sig_n), [&](const DcTok&, const char* text) { len += (u32)strlen(text); });
        }
        if (len > cols) cols = len;
    }
    if (cols > PREVIEW_COLS) cols = PREVIEW_COLS;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const ImVec2 size(cols * cw, (rows + (more ? 1 : 0)) * lh);
    ImGui::Dummy(size);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p, ImVec2(p.x + size.x, p.y + size.y), true);
    for (u32 r = 0; r < rows; ++r) {
        f32 x = p.x;
        const f32 y = p.y + r * lh;
        if (r < sig_n) {
            const CfLine& ln = sig->lines.data[r];
            for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < sig->toks.count; ++i) {
                const DcTok& tk = sig->toks.data[i];
                const char* text = cf_tok_text(s, sig, tk);
                dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
                x += (f32)strlen(text) * cw;
            }
        } else {
            const u32 oi = o_start + (r - sig_n);
            if (oi == at) dl->AddRectFilled(ImVec2(p.x, y), ImVec2(p.x + size.x, y + lh), g_syn.cursor_bg);
            each_o_tok(oi, [&](const DcTok& tk, const char* text) {
                dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
                x += (f32)strlen(text) * cw;
            });
        }
    }
    if (more) dl->AddText(ImVec2(p.x, p.y + rows * lh + 1), g_syn.dim, "...");
    dl->PopClipRect();
    ImGui::PopFont();
    ImGui::EndTooltip();
    return true;
}

// ---- going to a line of C -----------------------------------------------------------------------------------

void clisting_goto(u32 func, u32 line, Rva rva, const char* text, u32 len) {
    const Session* s = ui_ses();
    s_goto = { s ? s->an : nullptr, func, line, rva, {}, len < sizeof(s_goto.text) ? len : (u32)sizeof(s_goto.text) };
    memcpy(s_goto.text, text, s_goto.len);
}

static void apply_goto(const Session* s, Nav* nv, const CDoc* d, u32 visible) {
    if (!s_goto.an) return;
    if (s_goto.an != d->an || s_goto.func >= d->count || nv->cursor != s_goto.rva) { s_goto.an = nullptr; return; }    // moved on
    const u32 b = d->funcs[s_goto.func].block;
    if (b == NONE || decomp_pool_func_state(s, s_goto.func) == DPS_FAILED) { s_goto.an = nullptr; return; }
    if (!is_c_func(d, b)) return;                       // still being decompiled
    const u32 n = block_lines(d, b), want = block_line_of_oi(d, b, s_goto.line);
    const u32 first_l = func_lead(d->blocks[b]);
    const u32 indent_skip = (d->blocks[b].flags & CBF_IN_CLASS) ? 4u : 0u;
    u32 best = NONE, best_off = NONE;
    for (u32 l = first_l; l < n; ++l) {
        u32 len;
        const char* t = line_text(s, d, b, l, &len);
        const char* cmp = t;
        u32 clen = len;
        if (indent_skip && clen >= indent_skip && !memcmp(cmp, "    ", indent_skip)) {
            cmp += indent_skip;
            clen -= indent_skip;
        }
        const u32 off = l > want ? l - want : want - l;
        if (off < best_off && clen >= s_goto.len && !memcmp(cmp, s_goto.text, s_goto.len)) { best = l; best_off = off; }
    }
    s_goto.an = nullptr;
    if (best == NONE) best = want < n ? want : (n ? n - 1 : 0);
    nv->c_block = b;
    nv->c_line = best;
    cursor_moved(nv, d, visible);
    const u32 lead = visible / 4 > 1 ? visible / 4 : 1;
    set_from_abs(d, abs_line(d, b, best) > lead ? abs_line(d, b, best) - lead : 0, &nv->c_top_block, &nv->c_top_line);
}

// ---- drawing ------------------------------------------------------------------------------------------------

static void draw_cf_line(const Session* s, ImDrawList* dl, const CfDoc* cf, u32 cfl, f32 x, f32 y, f32 cw, f32 lh,
                         bool at_cursor, i32 cur_tok, const char* hl, bool row_hovered, f32 mouse_x,
                         i32* hit_tok, Rva* hit_ref, char* hit_text, u32 hit_cap, f32* end_x) {
    const CfLine& ln = cf->lines.data[cfl];
    x += (f32)ln.indent * cw;
    i32 k = 0;
    for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < cf->toks.count; ++i, ++k) {
        const DcTok& tk = cf->toks.data[i];
        if (tk.kind == DTK_NEWLINE) break;
        if (decomp_ui_token_names_address(tk)) decomp_pool_hint_rva(s, tk.ref, DCPRIO_CLICKABLE);
        const char* text = cf_tok_text(s, cf, tk);
        const f32 tw = (f32)strlen(text) * cw;
        const bool sel = tk.kind != DTK_SPACE && tk.kind != DTK_PUNCT;
        if (row_hovered && sel && mouse_x >= x && mouse_x < x + tw) {
            *hit_tok = k;
            if (decomp_ui_token_names_address(tk)) *hit_ref = tk.ref;
            snprintf(hit_text, hit_cap, "%s", text);
        }
        if (at_cursor && k == cur_tok) dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.token_bg, 2.0f);
        else if (sel && hl[0] && !strcmp(text, hl))
            dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.highlight_bg, 2.0f);
        dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
        x += tw;
    }
    if (end_x) *end_x = x;
}

void clisting_view_draw(Nav* nv, u32 inst) {
    Session* s = ui_ses();
    CDoc* d = doc_for(s);
    if (!d) { ui_waiting_text(); return; }
    ClView* v = &s_views[inst < MAX_LISTINGS ? inst : 0];
    ListingIndex* ix = d->ix;

    ImGui::SameLine();                      // on the toolbar row: the decompiler's output options
    decomp_options_button();
    const u32 cur_func = nv->c_block < d->block_count && is_c_func(d, nv->c_block)
                             ? d->blocks[nv->c_block].func
                             : an_func_containing(d->an, nv->cursor);
    if (cur_func != NONE && isa_is_x86(d->an->funcs[cur_func].isa)) {
        ImGui::SameLine();
        if (theme_tool_button("Edit function")) crecompile_ui_open(cur_func);
    }
    find_ui_draw(nv, inst);
    if (!nv->c_mode) return;                // it went to a match in the disassembly
    ImGui::PushFont(ui_mono(), 0.0f);
    const f32 sc = theme_scale();
    const f32 cw = ImGui::CalcTextSize("0").x, lh = floorf(ImGui::GetFontSize() * 1.25f + 0.5f);
    const f32 ov_w = floorf(18.0f * sc), gap = floorf(4.0f * sc);
    const ImVec2 p0 = ImGui::GetCursorScreenPos();
    const ImVec2 avail = ImGui::GetContentRegionAvail();
    const f32 text_w = avail.x - ov_w - gap;        // the overview bar is the scrollbar, as in the disassembly
    if (text_w < 20.0f || avail.y < lh) { ImGui::PopFont(); return; }
    const f32 sb_h = ImGui::GetStyle().ScrollbarSize;
    const f32 sb_total = sb_h + gap;
    const bool fits_hbar = avail.y >= lh + sb_total;
    const u32 full_visible = (u32)(avail.y / lh) ? (u32)(avail.y / lh) : 1;
    const u32 hbar_visible = fits_hbar && (u32)((avail.y - sb_total) / lh) ? (u32)((avail.y - sb_total) / lh) : 1;
    if (nv->c_block >= d->block_count) nv->c_block = 0;
    if (nv->c_top_block >= d->block_count) nv->c_top_block = 0;

    // Follow the listing cursor when something else moved it; else keep positions valid across layout changes.
    const bool want_scroll = nv->scroll != SCROLL_NONE;
    if (nv->cursor != nv->c_synced) follow_cursor(nv, d, full_visible);
    else remap(nv, v, d, full_visible);
    remap_selection(nv, v, d);
    apply_goto(s, nv, d, full_visible);
    if (want_scroll) {       // the disassembly asked for its cursor to be visible: same here
        const u32 cur = abs_line(d, nv->c_block, nv->c_line), top = abs_line(d, nv->c_top_block, nv->c_top_line);
        if (cur < top || cur >= top + full_visible) {
            const u32 lead = full_visible / 4 > 1 ? full_visible / 4 : 1;
            set_from_abs(d, cur > lead ? cur - lead : 0, &nv->c_top_block, &nv->c_top_line);
        }
        nv->scroll = SCROLL_NONE;
    }

    // Wheel (whole lines); the overview bar scrolls after the lines are drawn.
    ImGuiIO& io = ImGui::GetIO();
    const u32 total = doc_lines(d);
    const u32 max_top_lo = total > hbar_visible ? total - hbar_visible + 1 : 0;
    u32 top = abs_line(d, nv->c_top_block, nv->c_top_line);
    if (ImGui::IsWindowHovered() && !io.KeyCtrl) {
        if (!io.KeyShift && io.MouseWheel != 0.0f) {
            const i64 t = (i64)top - (i64)(io.MouseWheel * 3.0f);
            top = t < 0 ? 0 : (u32)t;
        }
        const f32 wx = io.KeyShift ? io.MouseWheel : io.MouseWheelH;
        if (wx != 0.0f) nv->c_scroll_x -= wx * cw * 8.0f;
    }
    if (const i32 by = sel_autoscroll(&nv->sel, p0.y, p0.y + avail.y, lh)) {
        const i64 t = (i64)top + by;
        top = t < 0 ? 0 : (u32)t;
    }
    if (top > max_top_lo) top = max_top_lo;
    set_from_abs(d, top, &nv->c_top_block, &nv->c_top_line);

    // Widest line across the full viewport span so horizontal overflow is known before drawing (no bottom-line flicker).
    auto measure_max_cols = [&]() -> u32 {
        u32 max_cols = 0;
        u32 mb = nv->c_top_block, ml = nv->c_top_line;
        const u32 addr_w = ix->addr_digits + 2;
        for (u32 r = 0; r <= full_visible && mb < d->block_count; ++r) {
            const ClBlock& blk = d->blocks[mb];
            u32 cols = 0;
            if (is_asm(d, mb)) {
                const u32 al = blk.first + ml;
                const LsLine* ln = listing_line(ix, al);
                if (ln && ln->kind != LK_RULE)
                    if (const LsLineText* t = listing_format_line(ix, al)) cols = t->len;
            } else {
                u32 len;
                line_text(s, d, mb, ml, &len);
                if (len) cols = addr_w + len;
            }
            if (cols > max_cols) max_cols = cols;
            if (++ml >= block_lines(d, mb)) { ++mb; ml = 0; }
        }
        return max_cols;
    };
    u32 max_cols = measure_max_cols();
    f32 content_w = max_cols ? (f32)(max_cols + 2) * cw : 0.0f;
    const bool has_hbar = fits_hbar && (ImS64)ceilf(content_w) > (ImS64)floorf(text_w);
    const f32 text_h = has_hbar ? avail.y - sb_total : avail.y;
    const u32 visible = (u32)(text_h / lh) ? (u32)(text_h / lh) : 1;
    nv->page = visible > 2 ? visible - 2 : 1;
    const u32 max_top = total > visible ? total - visible + 1 : 0;
    u32 adj_top = top;
    if (want_scroll) {
        const u32 cur = abs_line(d, nv->c_block, nv->c_line);
        if (cur >= adj_top + visible) adj_top = cur - visible + 1;
    }
    if (adj_top > max_top) adj_top = max_top;
    if (adj_top != top) {
        top = adj_top;
        set_from_abs(d, top, &nv->c_top_block, &nv->c_top_line);
        max_cols = measure_max_cols();
        content_w = max_cols ? (f32)(max_cols + 2) * cw : 0.0f;
    }
    listing_hscrollbar(p0.x, p0.y + text_h + gap, p0.x + text_w, p0.y + avail.y, text_w, content_w, &nv->c_scroll_x, has_hbar);

    // Lines.
    ImGui::SetCursorScreenPos(p0);
    ImGui::InvisibleButton("##clines", ImVec2(text_w, text_h), ImGuiButtonFlags_MouseButtonLeft | ImGuiButtonFlags_MouseButtonRight);
    const bool hovered = ImGui::IsItemHovered(), held = ImGui::IsItemActive() && ImGui::IsMouseDown(ImGuiMouseButton_Left);
    const bool rclicked = ImGui::IsItemClicked(ImGuiMouseButton_Right);
    const bool clicked = ImGui::IsItemClicked(ImGuiMouseButton_Left) || rclicked;
    const bool dclicked = hovered && ImGui::IsMouseDoubleClicked(ImGuiMouseButton_Left);
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->PushClipRect(p0, ImVec2(p0.x + text_w, p0.y + text_h), true);
    const ImVec2 mouse = io.MousePos;
    const u32 rows = visible + 1;
    // Text selection: the gap between characters nearest to the mouse.
    const bool extend = clicked && !rclicked && io.KeyShift;
    {
        const f32 row = (mouse.y - p0.y) / lh;
        SelPos at = {};
        set_from_abs(d, top + (row <= 0.0f ? 0 : row >= (f32)(visible - 1) ? visible - 1 : (u32)row), &at.block, &at.line);
        if (clicked || held) {
            u32 len;
            line_text(s, d, at.block, at.line, &len);
            const f32 col = (mouse.x - text_x(d, at.block, p0.x + cw - nv->c_scroll_x, cw)) / cw;
            at.col = col <= 0.0f ? 0 : col >= (f32)len ? len : (u32)(col + 0.5f);
        }
        sel_mouse(&nv->sel, clicked && !rclicked, held, at, { nv->c_block, nv->c_line, 0 });
        if (rclicked && !sel_has_line(&nv->sel, at.block, at.line)) nv->sel = {};
    }
    u32 nwant = 0;
    u32 b = nv->c_top_block, l = nv->c_top_line;
    const u32 top_b = b;
    u32 hit_b = NONE, hit_l = 0;
    i32 hit_tok = -1;
    Rva hit_ref = RVA_NONE;
    char hit_text[64] = "";
    char buf[512];
    const u32 key = decomp_ui_key(s);
    const u32 addr_digits = ix->addr_digits;
    Highlight asm_hl = {};
    snprintf(asm_hl.text, sizeof(asm_hl.text), "%s", v->hl);
    Rva view_lo = RVA_NONE, view_hi = 0;           // addresses on screen: the overview's thumb
    auto widen = [&](Rva lo, Rva hi) {
        if (lo == RVA_NONE) return;
        if (lo < view_lo) view_lo = lo;
        if (hi > view_hi) view_hi = hi;
    };
    auto hint_func = [&](u32 fn, u8 prio) {
        decomp_pool_hint(s, fn, prio);
        u32 okey = 0;
        const DecompOut* o = decomp_pool_peek_out(s, fn, &okey);
        if ((!o || okey != key) && decomp_pool_func_state(s, fn) != DPS_FAILED) ++nwant;
    };
    u32 last_vis_fn = NONE;
    for (u32 r = 0; r < rows && b < d->block_count; ++r) {
        const f32 y = p0.y + r * lh;
        const bool at_cursor = b == nv->c_block && l == nv->c_line;
        const ClBlock& blk = d->blocks[b];
        if (g_ui.region_colors && !at_cursor) {
            u8 reg = LR_NONE;
            if (is_asm(d, b)) reg = listing_region(ix, blk.first + l);
            else if (is_c_func(d, b)) reg = (l >= func_lead(blk) || (!(blk.flags & CBF_IN_CLASS) && l == 1)) ? listing_func_region(blk.func) : LR_NONE;
            if (const ImU32 bg = g_syn.region_bg[reg]) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + lh), bg);
        }
        if (at_cursor) dl->AddRectFilled(ImVec2(p0.x, y), ImVec2(p0.x + text_w, y + lh), g_syn.cursor_bg);
        const bool row_hovered = hovered && mouse.y >= y && mouse.y < y + lh;
        if (row_hovered) { hit_b = b; hit_l = l; }
        f32 x = p0.x + cw - nv->c_scroll_x;
        if (sel_has_line(&nv->sel, b, l)) {
            u32 len;
            line_text(s, d, b, l, &len);
            sel_draw_line(dl, &nv->sel, b, l, len, text_x(d, b, x, cw), y, cw, lh);
        }
        if (blk.func != NONE && blk.func != last_vis_fn) {
            hint_func(blk.func, DCPRIO_VISIBLE);
            last_vis_fn = blk.func;
        }
        if (is_asm(d, b)) {
            const u32 al = blk.first + l;
            const LsLine* ln = listing_line(ix, al);
            if (ln) widen(ln->rva, ln->rva + (ln->size ? ln->size : 1));
            if (ln && ln->kind != LK_RULE)
                if (const LsLineText* mt = listing_format_line(ix, al))
                    find_ui_mark(dl, inst, mt->text, mt->len, x, y, cw, lh, find_ui_is_current(inst, NONE, al, ln->rva, ln->kind));
            const LsLineText* t = ln ? listing_draw_asm_line(ix, al, x, y, p0.x + text_w, &asm_hl, at_cursor ? nv->c_tok : -1) : nullptr;
            if (t) {
                const f32 col = (mouse.x - x) / cw;
                for (u32 k = 0; k < t->tok_count; ++k) {
                    const LsTok& tk = t->toks[k];
                    if (tk.ref != RVA_NONE && !(ln->kind == LK_LABEL && tk.ref == ln->rva))
                        decomp_pool_hint_rva(s, tk.ref, DCPRIO_CLICKABLE);
                    if (!row_hovered || col < tk.start || col >= tk.start + tk.len || !listing_tok_selectable(&tk)) continue;
                    hit_tok = (i32)k;
                    hit_ref = ln->kind == LK_LABEL && tk.ref == ln->rva ? RVA_NONE : tk.ref;
                    snprintf(hit_text, sizeof(hit_text), "%.*s", (int)tk.len, t->text + tk.start);
                }
            }
        } else if (is_cf(d, b)) {
            const CfDoc* cf = cf_block_doc(d, b);
            if (cf && l < cf->lines.count) {
                const Rva ar = cf->lines.data[l].rva;
                if (ar != RVA_NONE && cf->lines.data[l].tok_count > 0) {
                    snprintf(buf, sizeof(buf), "%0*llX", (int)addr_digits, (unsigned long long)ui_va(ar));
                    dl->AddText(ImVec2(x, y + 1), g_syn.dim, buf);
                    widen(ar, ar + 1);
                }
                x += (addr_digits + 2) * cw;
                if (find_ui_marks(inst)) {
                    u32 len;
                    const char* lt = line_text(s, d, b, l, &len);
                    find_ui_mark(dl, inst, lt, len, x, y, cw, lh, false);
                }
                draw_cf_line(s, dl, cf, l, x, y, cw, lh, at_cursor, nv->c_tok, v->hl, row_hovered, mouse.x,
                             &hit_tok, &hit_ref, hit_text, sizeof(hit_text), nullptr);
            }
        } else {
            const u32 fn = blk.func;
            const Rva fstart = d->an->funcs[fn].start;
            const DecompOut* o = decomp_pool_get_out(s, fn);
            if (o) {
                const CfDoc* cf = nullptr;
                u32 cfl = 0, oi = NONE;
                const bool is_cf_sub = func_line_kind(d, b, l, &cf, &cfl, &oi);
                Rva ar = RVA_NONE;
                if (!(blk.flags & CBF_IN_CLASS) && l == 1) ar = fstart;
                else if (is_cf_sub && cf && cfl < cf->lines.count) ar = cf->lines.data[cfl].rva != RVA_NONE ? cf->lines.data[cfl].rva : fstart;
                else if (oi != NONE && oi < o->lines.count) ar = o->lines.data[oi].lo;
                if (ar != RVA_NONE) {
                    snprintf(buf, sizeof(buf), "%0*llX", (int)addr_digits, (unsigned long long)ui_va(ar));
                    dl->AddText(ImVec2(x, y + 1), g_syn.dim, buf);
                }
                x += (addr_digits + 2) * cw;
                if (oi != NONE && oi < o->lines.count && ar != RVA_NONE) widen(ar, o->lines.data[oi].hi);
                else widen(fstart, fstart + 1);

                if (!(blk.flags & CBF_IN_CLASS) && l == 1) {
                    u32 len;
                    dl->AddText(ImVec2(x, y + 1), g_syn.comment, line_text(s, d, b, 1, &len));
                } else if (is_cf_sub && cf) {
                    if (find_ui_marks(inst)) {
                        u32 len;
                        const char* lt = line_text(s, d, b, l, &len);
                        find_ui_mark(dl, inst, lt, len, x, y, cw, lh, at_cursor && find_ui_is_current(inst, fn, 0, ar, 0));
                    }
                    f32 end_x = x;
                    draw_cf_line(s, dl, cf, cfl, x, y, cw, lh, at_cursor, nv->c_tok, v->hl, row_hovered, mouse.x,
                                 &hit_tok, &hit_ref, hit_text, sizeof(hit_text), &end_x);
                    if (const char* c = line_comment(s, d, b, l)) {
                        snprintf(buf, sizeof(buf), "  // %s", c);
                        dl->AddText(ImVec2(end_x, y + 1), g_syn.comment, buf);
                    }
                } else if (oi != NONE && oi < o->lines.count) {
                    const DecompLine& ln = o->lines.data[oi];
                    if (find_ui_marks(inst)) {
                        u32 len;
                        const char* lt = line_text(s, d, b, l, &len);
                        find_ui_mark(dl, inst, lt, len, x, y, cw, lh, at_cursor && find_ui_is_current(inst, fn, oi, ar, 0));
                    }
                    if (blk.flags & CBF_IN_CLASS) x += 4.0f * cw;
                    i32 k = 0;
                    for (u32 i = ln.first_tok; i < ln.first_tok + ln.tok_count && i < o->toks.count; ++i, ++k) {
                        const DcTok& tk = o->toks.data[i];
                        if (tk.kind == DTK_NEWLINE) break;
                        if (decomp_ui_token_names_address(tk)) decomp_pool_hint_rva(s, tk.ref, DCPRIO_CLICKABLE);
                        const char* text = decomp_ui_token_text(s, o, tk);
                        const f32 tw = (f32)strlen(text) * cw;
                        const bool sel = tk.kind != DTK_SPACE && tk.kind != DTK_PUNCT;
                        if (row_hovered && sel && mouse.x >= x && mouse.x < x + tw) {
                            hit_tok = k;
                            if (decomp_ui_token_names_address(tk)) hit_ref = tk.ref;
                            snprintf(hit_text, sizeof(hit_text), "%s", text);
                        }
                        if (at_cursor && k == nv->c_tok) dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.token_bg, 2.0f);
                        else if (sel && v->hl[0] && !strcmp(text, v->hl))
                            dl->AddRectFilled(ImVec2(x - 1, y), ImVec2(x + tw + 1, y + lh), g_syn.highlight_bg, 2.0f);
                        dl->AddText(ImVec2(x, y + 1), decomp_ui_token_color(tk.kind), text);
                        x += tw;
                    }
                    if (const char* c = line_comment(s, d, b, l)) {
                        snprintf(buf, sizeof(buf), "  // %s", c);
                        dl->AddText(ImVec2(x, y + 1), g_syn.comment, buf);
                    }
                }
            }
        }
        if (++l >= block_lines(d, b)) { ++b; l = 0; }
    }
    // Pre-decompile functions within +/- NEAR_SCREENS scroll screens (alternating down and up from the viewport).
    const u32 margin = visible * NEAR_SCREENS;
    u32 dn = b, up = top_b, dn_lines = 0, up_lines = 0, dn_funcs = 0, up_funcs = 0, near_total = 0;
    while (near_total < 128 && ((dn < d->block_count && (dn_lines < margin || dn_funcs < 2)) ||
                                (up > 0 && (up_lines < margin || up_funcs < 2)))) {
        if (dn < d->block_count && (dn_lines < margin || dn_funcs < 2)) {
            if (d->blocks[dn].func != NONE) {
                hint_func(d->blocks[dn].func, DCPRIO_NEAR);
                ++dn_funcs;
                ++near_total;
            }
            dn_lines += block_lines(d, dn);
            ++dn;
        }
        if (up > 0 && (up_lines < margin || up_funcs < 2) && near_total < 128) {
            --up;
            if (d->blocks[up].func != NONE) {
                hint_func(d->blocks[up].func, DCPRIO_NEAR);
                ++up_funcs;
                ++near_total;
            }
            up_lines += block_lines(d, up);
        }
    }
    dl->PopClipRect();
    s_last_want = nwant;

    if (clicked && !extend && hit_b != NONE) {
        nv->c_block = hit_b;
        nv->c_line = hit_l;
        cursor_moved(nv, d, visible);
        nv->c_tok = hit_tok;
        snprintf(v->hl, sizeof(v->hl), "%s", hit_tok >= 0 ? hit_text : "");
        const u32 al = asm_line(d, hit_b, hit_l);
        const LsLine* ln = al != NONE ? listing_line(ix, al) : nullptr;
        if (ln && lk_is_item(ln->kind)) nv->token = hit_tok;
        if (rclicked) ImGui::OpenPopup("##clisting_menu");
    }
    if (clicked) { nv->sel.cursor = nv->cursor; nv->sel.key = d->gen; }
    if (dclicked && hit_b != NONE) {
        Rva target = hit_ref;
        const u32 al = asm_line(d, hit_b, hit_l);
        const LsLine* ln = al != NONE ? listing_line(ix, al) : nullptr;
        if (target == RVA_NONE && ln && ln->kind == LK_INSN) {
            const u32 in = an_insn_at(d->an, ln->rva);
            if (in != NONE) target = d->an->insns[in].target;
        }
        if (target != RVA_NONE) ui_navigate(target);
    } else if (hovered && !held && hit_ref != RVA_NONE && ImGui::IsItemHovered(ImGuiHoveredFlags_DelayNormal)) {
        listing_preview_tooltip(hit_ref, nv);
    }
    if (ImGui::BeginPopup("##clisting_menu")) {     // right-click: edits and patches for the line's item
        listing_context_menu(nv->cursor, nv->c_block < d->block_count && is_c_func(d, nv->c_block));
        ImGui::EndPopup();
    }

    // Overview bar: clicks and drags move the listing cursor; the thumb scrolls to the line at its top edge.
    if (view_lo == RVA_NONE) view_hi = RVA_NONE;
    Rva trva = RVA_NONE;
    if (listing_overview(nv, ix, p0.x + avail.x - ov_w, p0.y, p0.x + avail.x, p0.y + avail.y, view_lo, view_hi, &trva)) {
        u32 tb, tl;
        place(d, trva, &tb, &tl);
        if (is_c_func(d, tb) && tl <= block_line_of_oi(d, tb, 0)) tl = 0;
        const u32 nt = abs_line(d, tb, tl);
        set_from_abs(d, nt < max_top ? nt : max_top, &nv->c_top_block, &nv->c_top_line);
    }
    ImGui::PopFont();

    // What the positions were drawn against (remap() next frame).
    v->doc = d;
    v->gen = d->gen;
    v->cur_c = is_c_func(d, nv->c_block);
    v->top_c = is_c_func(d, nv->c_top_block);
    v->top_rva = line_rva(d, nv->c_top_block, nv->c_top_line);
    const u32 ca = abs_line(d, nv->c_block, nv->c_line), ta = abs_line(d, nv->c_top_block, nv->c_top_line);
    v->cur_row = ca >= ta && ca < ta + visible ? ca - ta : NONE;
    const SelPos ends[2] = { nv->sel.anchor, nv->sel.caret };
    for (u32 i = 0; i < 2 && nv->sel.set; ++i) {
        v->sel_c[i] = ends[i].block < d->block_count && is_c_func(d, ends[i].block);
        v->sel_rva[i] = ends[i].block < d->block_count ? line_rva(d, ends[i].block, ends[i].line) : RVA_NONE;
    }
}

// ---- commands ---------------------------------------------------------------------------------------------------

// The token under the C cursor (from either CfDoc or DecompOut), or null on assembly lines.
static const DcTok* cursor_token(const CDoc* d, const Nav* nv, const DecompOut** out, const CfDoc** cf_out) {
    *out = nullptr;
    if (cf_out) *cf_out = nullptr;
    if (nv->c_tok < 0 || is_asm(d, nv->c_block)) return nullptr;
    const CfDoc* cf = nullptr;
    u32 cfl = 0;
    if (line_as_cf(d, nv->c_block, nv->c_line, &cf, &cfl)) {
        const CfLine& ln = cf->lines.data[cfl];
        if ((u32)nv->c_tok >= ln.tok_count || ln.first_tok + (u32)nv->c_tok >= cf->toks.count) return nullptr;
        if (cf_out) *cf_out = cf;
        if (is_c_func(d, nv->c_block)) *out = out_of(d, d->blocks[nv->c_block].func);
        return &cf->toks.data[ln.first_tok + (u32)nv->c_tok];
    }
    if (!is_c_func(d, nv->c_block)) return nullptr;
    const CfDoc* dummy = nullptr;
    u32 dummy_l = 0, oi = NONE;
    func_line_kind(d, nv->c_block, nv->c_line, &dummy, &dummy_l, &oi);
    const DecompOut* o = out_of(d, d->blocks[nv->c_block].func);
    if (!o || oi == NONE || oi >= o->lines.count) return nullptr;
    const DecompLine& ln = o->lines.data[oi];
    if ((u32)nv->c_tok >= ln.tok_count) return nullptr;
    *out = o;
    return &o->toks.data[ln.first_tok + (u32)nv->c_tok];
}

static const char* var_key_of(const DecompOut* o, u32 var) {
    if (!o || (u64)var * 2 + 1 >= o->var_keys.count) return nullptr;
    const u32 k = o->var_keys.data[var * 2];
    return k != NONE && k < o->pool.count ? o->pool.data + k : nullptr;
}

// First line of function block b: its signature/header, else the item line of its start.
static u32 entry_line(const CDoc* d, u32 b) {
    if (!is_c_func(d, b)) return line_for_rva(d, b, d->an->funcs[d->blocks[b].func].start);
    return (d->blocks[b].flags & CBF_IN_CLASS) ? func_lead(d->blocks[b]) : 1u;
}

bool clisting_command(Nav* nv, u8 cmd) {
    if (!nv || !nv->c_mode) return false;
    Session* s = ui_ses();
    CDoc* d = doc_for(s);
    if (!d) return cmd != CMD_LISTING_C;
    if (nv->c_block >= d->block_count) nv->c_block = 0;
    const Doc* doc = ui_doc();
    ClView* v = &s_views[doc && doc->active < MAX_LISTINGS ? doc->active : 0];
    const u32 page = nv->page ? nv->page : 20;
    const u32 cur = abs_line(d, nv->c_block, nv->c_line);
    const u32 al = asm_line(d, nv->c_block, nv->c_line);
    auto go_abs = [&](i64 line) {
        const u32 total = doc_lines(d);
        set_from_abs(d, line < 0 ? 0 : line >= total ? total - 1 : (u32)line, &nv->c_block, &nv->c_line);
        cursor_moved(nv, d, page + 2);
        nv->sel = {};
    };
    switch (cmd) {
        case CMD_UP: go_abs((i64)cur - 1); return true;
        case CMD_DOWN: go_abs((i64)cur + 1); return true;
        case CMD_PAGE_UP: go_abs((i64)cur - page); return true;
        case CMD_PAGE_DOWN: go_abs((i64)cur + page); return true;
        case CMD_HOME: go_abs(d->start[nv->c_block]); return true;
        case CMD_END: go_abs((i64)d->start[nv->c_block + 1] - 1); return true;
        case CMD_FIRST: go_abs(0); return true;
        case CMD_LAST: go_abs((i64)doc_lines(d) - 1); return true;
        case CMD_PREV_FUNC: {
            for (u32 b = nv->c_block + 1; b-- > 0;) {
                if (d->blocks[b].func == NONE) continue;
                const u32 at = d->start[b] + entry_line(d, b);
                if (at < cur) { go_abs(at); break; }
            }
            return true;
        }
        case CMD_NEXT_FUNC:
            for (u32 b = nv->c_block + 1; b < d->block_count; ++b)
                if (d->blocks[b].func != NONE) { go_abs(d->start[b] + entry_line(d, b)); break; }
            return true;
        case CMD_LEFT: case CMD_RIGHT: {
            const i32 dir = cmd == CMD_RIGHT ? 1 : -1;
            if (al != NONE) {
                const LsLineText* t = listing_format_line(d->ix, al);
                if (!t) return true;
                for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)t->tok_count; k += dir) {
                    if (!listing_tok_selectable(&t->toks[k])) continue;
                    nv->c_tok = k;
                    snprintf(v->hl, sizeof(v->hl), "%.*s", (int)t->toks[k].len, t->text + t->toks[k].start);
                    const LsLine* ln = listing_line(d->ix, al);
                    nv->token = ln && lk_is_item(ln->kind) ? k : -1;
                    break;
                }
                return true;
            }
            const CfDoc* cf = nullptr;
            u32 cfl = 0;
            if (line_as_cf(d, nv->c_block, nv->c_line, &cf, &cfl)) {
                const CfLine& ln = cf->lines.data[cfl];
                for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                    const DcTok& tk = cf->toks.data[ln.first_tok + k];
                    if (tk.kind == DTK_SPACE || tk.kind == DTK_PUNCT || tk.kind == DTK_NEWLINE) continue;
                    nv->c_tok = k;
                    snprintf(v->hl, sizeof(v->hl), "%s", cf_tok_text(s, cf, tk));
                    break;
                }
                return true;
            }
            if (!is_c_func(d, nv->c_block)) return true;
            const CfDoc* dummy = nullptr;
            u32 dummy_l = 0, oi = NONE;
            func_line_kind(d, nv->c_block, nv->c_line, &dummy, &dummy_l, &oi);
            const DecompOut* o = out_of(d, d->blocks[nv->c_block].func);
            if (!o || oi == NONE || oi >= o->lines.count) return true;
            const DecompLine& ln = o->lines.data[oi];
            for (i32 k = nv->c_tok + dir; k >= 0 && k < (i32)ln.tok_count; k += dir) {
                const DcTok& tk = o->toks.data[ln.first_tok + k];
                if (tk.kind == DTK_SPACE || tk.kind == DTK_PUNCT || tk.kind == DTK_NEWLINE) continue;
                nv->c_tok = k;
                snprintf(v->hl, sizeof(v->hl), "%s", decomp_ui_token_text(s, o, tk));
                break;
            }
            return true;
        }
        case CMD_SELECT_FUNC: {
            const ClBlock& blk = d->blocks[nv->c_block];
            if (blk.kind == CBK_CLASS_HEAD || blk.kind == CBK_CLASS_FOOT) {
                u32 b0 = nv->c_block, b1 = nv->c_block;
                while (b0 > 0 && d->blocks[b0].kind != CBK_CLASS_HEAD && d->blocks[b0 - 1].type == blk.type) --b0;
                while (b1 + 1 < d->block_count && d->blocks[b1].kind != CBK_CLASS_FOOT && d->blocks[b1 + 1].type == blk.type) ++b1;
                const u32 last_l = block_lines(d, b1) ? block_lines(d, b1) - 1 : 0;
                nv->sel = { { b0, 0, 0 }, { b1, last_l, NONE }, true, false, nv->cursor, d->gen };
                v->sel_c[0] = is_c_func(d, b0); v->sel_rva[0] = line_rva(d, b0, 0);
                v->sel_c[1] = is_c_func(d, b1); v->sel_rva[1] = line_rva(d, b1, last_l);
                return true;
            }
            if (blk.func == NONE) { ui_status("The cursor is not in a function."); return true; }
            const u32 first = is_c_func(d, nv->c_block) ? entry_line(d, nv->c_block) : 0;
            const u32 last_l = block_lines(d, nv->c_block) ? block_lines(d, nv->c_block) - 1 : 0;
            nv->sel = { { nv->c_block, first, 0 }, { nv->c_block, last_l, NONE }, true, false, nv->cursor, d->gen };
            for (u32 i = 0; i < 2; ++i) {
                v->sel_c[i] = is_c_func(d, nv->c_block);
                v->sel_rva[i] = line_rva(d, nv->c_block, i ? last_l : first);
            }
            return true;
        }
        case CMD_COPY: {
            sel_check(&nv->sel, nv->cursor, d->gen);
            if (!sel_empty(&nv->sel)) { copy_selection(s, d, &nv->sel); return true; }
            u32 len;
            ui_copy_text(line_text(s, d, nv->c_block, nv->c_line, &len));
            return true;
        }
        default: break;
    }
    if (al != NONE) {
        if (cmd == CMD_FOLLOW && nv->c_tok >= 0) {
            const LsLineText* t = listing_format_line(d->ix, al);
            const LsLine* ln = listing_line(d->ix, al);
            if (t && ln && (u32)nv->c_tok < t->tok_count) {
                const Rva ref = t->toks[nv->c_tok].ref;
                if (ref != RVA_NONE && !(ln->kind == LK_LABEL && ref == ln->rva)) { ui_navigate(ref); return true; }
            }
        }
        return false;
    }
    switch (cmd) {
        case CMD_FOLLOW: {
            const DecompOut* o = nullptr;
            const CfDoc* cf = nullptr;
            const DcTok* tk = cursor_token(d, nv, &o, &cf);
            if (tk && decomp_ui_token_names_address(*tk)) ui_navigate(tk->ref);
            return true;
        }
        case CMD_RENAME: {
            const DecompOut* o = nullptr;
            const CfDoc* cf = nullptr;
            const DcTok* tk = cursor_token(d, nv, &o, &cf);
            const ClBlock& blk = d->blocks[nv->c_block];
            const Rva fallback = blk.func != NONE ? d->an->funcs[blk.func].start : line_rva(d, nv->c_block, nv->c_line);
            if (tk && decomp_ui_token_names_address(*tk)) edit_ui_open_popup(EP_RENAME, tk->ref);
            else if (tk && (tk->kind == DTK_VAR || tk->kind == DTK_PARAM) && o && blk.func != NONE) {
                const char* key = var_key_of(o, tk->ref);
                const char* ttext = cf ? cf_tok_text(s, cf, *tk) : decomp_ui_token_text(s, o, *tk);
                if (key) edit_ui_open_popup(EP_VAR, d->an->funcs[blk.func].start, ttext, key);
                else ui_status("This variable has no key (temporary): it can't be renamed.");
            } else if (fallback != RVA_NONE) edit_ui_open_popup(EP_RENAME, fallback);
            return true;
        }
        case CMD_COMMENT: case CMD_COMMENT_PRE: {
            const Rva r = line_rva(d, nv->c_block, nv->c_line);
            if (r != RVA_NONE) edit_ui_open_popup(EP_COMMENT_DECOMP, r);
            return true;
        }
        case CMD_INLINE_CALL: case CMD_INLINE_FUNC: {
            const DecompOut* o = nullptr;
            const CfDoc* cf = nullptr;
            return decomp_inline_token(s, cursor_token(d, nv, &o, &cf), cmd == CMD_INLINE_FUNC);
        }
        default: return false;
    }
}

const char* clisting_state(const Nav* nv) {
    static char buf[240];
    Session* s = ui_ses();
    if (!nv || !nv->c_mode) return "cmode=0";
    const CDoc* d = nullptr;
    for (u32 i = 0; i < CL_DOCS && !d; ++i)
        if (s_docs[i].ses == s && s_docs[i].an == (s ? s->an : nullptr) && s_docs[i].block_count) d = &s_docs[i];
    if (!d) return "cmode=1 doc=-";
    if (nv->c_block >= d->block_count) return "cmode=1 block=-";
    u32 held = 0;
    for (u32 f = 0; f < d->count; ++f) held += d->funcs[f].shown_c != 0;
    const u32 failed = decomp_pool_status(s).failed;
    u32 len;
    const char* text = line_text(s, d, nv->c_block, nv->c_line, &len);
    snprintf(buf, sizeof(buf), "cmode=1 block=%u line=%u asm=%d tok=%d hl=\"%s\" blocks=%u lines=%u held=%u failed=%u want=%u text=\"%s\"",
             nv->c_block, nv->c_line, is_asm(d, nv->c_block) ? 1 : 0, nv->c_tok, s_views[0].hl, d->block_count, doc_lines(d), held, failed,
             s_last_want, text);
    return buf;
}

void clisting_shutdown() {
    for (u32 i = 0; i < CL_DOCS; ++i) doc_free(&s_docs[i]);
    cf_cache_free_all();
    vec_free(&s_line);
}
