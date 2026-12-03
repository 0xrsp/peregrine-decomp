// Analysis-depth commands (analysis/depth.h): jump tables, RTTI classes and vftables, EH metadata and stack frames
// of a function.
#include "api/api.h"
#include "arch/x86_ops.h"
#include "db/db_types.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char* const SWITCH_KINDS[] = { "abs", "image-rel", "table-rel", "rel" };
static const char* const EH_KINDS[] = { "seh3", "seh4", "c-specific", "cxx-fh3", "cxx-fh4", "gs", "itanium-lsda" };
static const char* const FUNCLET_KINDS[] = { "filter", "except", "finally", "catch", "unwind" };
static const char* const SLOT_KINDS[] = { "local", "arg", "saved", "retaddr", "cookie", "home" };
static const char* const GPR_NAMES[] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
                                         "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };

static const char* pick(const char* const* names, u32 count, u32 i) { return i < count ? names[i] : "?"; }

// Function owning the instruction / start at `rva`.
static u32 func_of(const Analysis* a, Rva rva) {
    const u32 f = an_func_at(a, rva);
    return f != NONE ? f : an_func_containing(a, rva);
}

static void write_addr_name(CmdCtx* ctx, CmdOut* o, const char* key, Rva rva) {
    char buf[256], kname[64];
    out_hex(o, key, ctx_va(ctx, rva));
    const char* n = rva != RVA_NONE ? db_name_at(ctx->db, ctx->an, rva, buf, sizeof(buf)) : nullptr;
    if (n) {
        out_text(o, " ");
        snprintf(kname, sizeof(kname), "%s_name", key);
        out_str(o, kname, n);
    }
}

// RTTI class of a TypeDescriptor (classes sorted by type_desc), or null.
static const RttiClass* class_at(const Analysis* a, Rva td) {
    u32 lo = 0, hi = a->rtti.class_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (a->rtti.classes[mid].type_desc < td) lo = mid + 1;
        else hi = mid;
    }
    return lo < a->rtti.class_count && a->rtti.classes[lo].type_desc == td ? &a->rtti.classes[lo] : nullptr;
}

// ---- list_switches ----

static const ArgDesc s_switch_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only tables in functions whose name contains this text" },
    PAGING_ARGS,
};

static bool cmd_switches(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const char* filter = arg_str(args, "filter");
    char fname[256];
    Pager pg;
    pager_init(&pg, ctx, args);
    out_text(o, "%-16s  %-10s  %7s  %-16s  %s\n", "jump", "kind", "entries", "table", "function");
    out_list_begin(o, "switches");
    for (u32 i = 0; i < a->switch_count; ++i) {
        const SwitchTable& t = a->switches[i];
        const u32 f = func_of(a, t.jmp);
        const char* fn = f != NONE ? db_func_name(ctx->db, a, f, fname, sizeof(fname)) : "";
        if (!text_matches(fn, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_hex(o, "jump", ctx_va(ctx, t.jmp));
        out_text(o, "  ");
        out_str(o, "kind", pick(SWITCH_KINDS, ARRAY_COUNT(SWITCH_KINDS), t.kind), -10);
        out_text(o, "  ");
        out_u64(o, "entries", t.count, 7);
        out_text(o, "  ");
        out_hex(o, "table", ctx_va(ctx, t.table));
        out_text(o, "  ");
        out_str(o, "function", fn);
        if (t.index_table != RVA_NONE) {
            out_text(o, "  index ");
            out_hex(o, "index_table", ctx_va(ctx, t.index_table));
            out_text(o, " x%u", t.index_count);
            out_json_u64(o, "index_entries", t.index_count);
            out_json_u64(o, "index_size", t.index_size);
        }
        if (!t.bounded) out_text(o, "  (no guard)");
        out_bool(o, "bounded", t.bounded != 0);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    char extra[96];
    snprintf(extra, sizeof(extra), "(%u indirect jumps unresolved, %u computed)", a->stats.indirect_jumps, a->stats.computed_jumps);
    pager_end(&pg, o, "jump tables", extra);
    return true;
}

static const CmdDesc s_switches = { "list_switches", "switches", "Recovered jump tables (switch statements)", CG_LISTS,
                                    CMD_ARGS(s_switch_args), CMD_PAGED, cmd_switches };
CMD_REGISTER(s_switches);

// ---- list_classes ----

static const ArgDesc s_class_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only classes whose name contains this text" },
    PAGING_ARGS,
};

bool cmd_vm_classes(CmdCtx* ctx, const CmdArgs* args, CmdOut* o);     // cmds_managed.cpp: bytecode module types

static bool cmd_classes(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    if (ctx->prog->img.vm) return cmd_vm_classes(ctx, args, o);
    const Analysis* a = ctx->an;
    const RttiTables& r = a->rtti;
    const char* filter = arg_str(args, "filter");
    Pager pg;
    pager_init(&pg, ctx, args);
    out_list_begin(o, "classes");
    for (u32 i = 0; i < r.class_count; ++i) {
        const RttiClass& k = r.classes[i];
        const char* name = k.display ? k.display : k.name;
        if (!text_matches(name, filter) && !text_matches(k.name, filter)) continue;
        if (!pager_take(&pg, o)) continue;
        u32 vtables = 0;
        for (u32 v = 0; v < r.vtable_count; ++v) vtables += r.vtables[v].cls == i;
        out_obj_begin(o, nullptr);
        out_hex(o, "type_descriptor", ctx_va(ctx, k.type_desc));
        out_text(o, "  ");
        out_str(o, "name", name);
        out_json_str(o, "decorated", k.name);
        out_text(o, "  (%u vftable%s)\n", vtables, vtables == 1 ? "" : "s");
        out_json_u64(o, "vftables", vtables);
        out_list_begin(o, "bases");
        for (u32 j = 1; j < k.base_count; ++j) {      // entry 0 is the class itself
            const RttiBase& rb = r.bases[k.first_base + j];
            const RttiClass& bk = r.classes[rb.cls];
            out_obj_begin(o, nullptr);
            out_text(o, "    : ");
            out_str(o, "name", bk.display ? bk.display : bk.name);
            out_text(o, "  at +%d", rb.mdisp);
            out_json_u64(o, "offset", (u64)(i64)rb.mdisp);
            if (rb.pdisp != -1) out_text(o, " (virtual, vbtable +%d [%d])", rb.pdisp, rb.vdisp);
            out_bool(o, "virtual", rb.pdisp != -1);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "classes");
    return true;
}

static const CmdDesc s_classes = { "list_classes", "classes", "C++ classes from RTTI (MSVC / Itanium) with their base classes (bytecode modules: their types)", CG_LISTS,
                                   CMD_ARGS(s_class_args), CMD_PAGED, cmd_classes };
CMD_REGISTER(s_classes);

// Sanitizes a C++ class or method name into a valid C identifier (e.g. "geo::Rect" -> "geo__Rect").
static void sanitize_c_ident(const char* in, char* out, u32 cap, const char* fallback) {
    if (!cap) return;
    u32 n = 0;
    if (in) {
        for (const char* p = in; *p && n + 1 < cap; ++p) {
            const char c = *p;
            const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
            if (ok) {
                if (n == 0 && c >= '0' && c <= '9' && n + 2 < cap) out[n++] = '_';
                out[n++] = c;
            } else if (c == '~' && n == 0 && n + 4 < cap) {
                memcpy(out + n, "dtor", 4);
                n += 4;
                break;
            } else if (c == ':') {
                out[n++] = '_';
            } else if (n > 0 && out[n - 1] != '_') {
                out[n++] = '_';
            }
        }
    }
    while (n > 1 && out[n - 1] == '_') --n;
    out[n] = 0;
    if (!n) snprintf(out, cap, "%s", fallback ? fallback : "_unnamed");
}

// ---- class_info ----

static const ArgDesc s_class_info_args[] = {
    { "name", ARG_STRING, ARGF_REQUIRED | ARGF_POSITIONAL, "Class name (exact or substring match)" },
};

static bool cmd_class_info(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const Image* img = &ctx->prog->img;
    const RttiTables& r = a->rtti;
    const char* q = arg_str(args, "name");
    if (!q || !q[0]) return out_error(o, "class name required");
    u32 cls = an_rtti_class_by_name(a, q);
    if (cls == NONE) {
        for (u32 i = 0; i < r.class_count; ++i) {
            const char* dn = r.classes[i].display ? r.classes[i].display : r.classes[i].name;
            if (text_matches(dn, q) || text_matches(r.classes[i].name, q)) { cls = i; break; }
        }
    }
    if (cls == NONE) return out_error(o, "no RTTI class matching '%s'", q);
    const RttiClass& k = r.classes[cls];
    const char* name = k.display ? k.display : k.name;
    const u32 ptr = img->arch == ARCH_X64 ? 8u : 4u;

    out_str(o, "name", name);
    out_text(o, "\n");
    out_json_str(o, "decorated", k.name ? k.name : "");
    out_text(o, "  type_descriptor  ");
    out_hex(o, "type_descriptor", ctx_va(ctx, k.type_desc));
    out_text(o, "\n");
    if (k.hierarchy != RVA_NONE) {
        out_text(o, "  hierarchy        ");
        out_hex(o, "hierarchy", ctx_va(ctx, k.hierarchy));
        out_text(o, "\n");
    }

    out_list_begin(o, "bases");
    if (k.base_count > 1) out_text(o, "  bases:\n");
    for (u32 j = 1; j < k.base_count && k.first_base + j < r.base_count; ++j) {
        const RttiBase& rb = r.bases[k.first_base + j];
        const RttiClass& bk = r.classes[rb.cls];
        out_obj_begin(o, nullptr);
        out_text(o, "    : ");
        out_str(o, "name", bk.display ? bk.display : bk.name);
        out_text(o, "  at +%d", rb.mdisp);
        out_json_u64(o, "offset", (u64)(i64)rb.mdisp);
        if (rb.pdisp != -1) out_text(o, " (virtual, vbtable +%d [%d])", rb.pdisp, rb.vdisp);
        out_bool(o, "virtual", rb.pdisp != -1);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);

    out_list_begin(o, "derived");
    bool any_derived = false;
    for (u32 i = 0; i < r.class_count; ++i) {
        if (i == cls || !an_rtti_is_base(a, i, cls)) continue;
        if (!any_derived) { out_text(o, "  derived:\n"); any_derived = true; }
        const RttiClass& dk = r.classes[i];
        out_obj_begin(o, nullptr);
        out_text(o, "    ");
        out_str(o, "name", dk.display ? dk.display : dk.name);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);

    out_list_begin(o, "vtables");
    for (u32 vi = 0; vi < r.vtable_count; ++vi) {
        const Vtable& v = r.vtables[vi];
        if (v.cls != cls) continue;
        out_obj_begin(o, nullptr);
        out_text(o, "  vtable  ");
        out_hex(o, "address", ctx_va(ctx, v.rva));
        out_text(o, "  offset +%u  (%u slots)  ", v.offset, v.slot_count);
        out_json_u64(o, "offset", v.offset);
        out_json_u64(o, "slots", v.slot_count);
        out_str(o, "name", v.display ? v.display : v.name ? v.name : "");
        out_text(o, "\n");
        out_list_begin(o, "functions");
        for (u32 s = 0; s < v.slot_count; ++s) {
            u64 va = 0;
            if (!image_read_ptr(img, v.rva + s * ptr, &va)) break;
            out_obj_begin(o, nullptr);
            out_text(o, "    [%2u] ", s);
            write_addr_name(ctx, o, "function", image_rva(img, va));
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        // Code xrefs to this vtable (constructors, destructors, factories storing the vptr).
        u32 xfirst = 0;
        const u32 xcnt = an_xrefs_to(a, v.rva, &xfirst);
        const Xref* xrs = a->xrefs + xfirst;
        out_list_begin(o, "refs");
        u32 shown_funcs[32];
        u32 nshown = 0;
        for (u32 xi = 0; xi < xcnt && nshown < ARRAY_COUNT(shown_funcs); ++xi) {
            const u32 fn = func_of(a, xrs[xi].from);
            if (fn == NONE) continue;
            bool dup = false;
            for (u32 m = 0; m < nshown; ++m) dup |= shown_funcs[m] == fn;
            if (dup) continue;
            shown_funcs[nshown++] = fn;
            if (nshown == 1) out_text(o, "    referenced by:\n");
            out_obj_begin(o, nullptr);
            out_text(o, "      ");
            write_addr_name(ctx, o, "func", a->funcs[fn].start);
            out_text(o, "\n");
            out_obj_end(o);
        }
        out_list_end(o);
        out_obj_end(o);
    }
    out_list_end(o);

    // Show the database's struct layout if defined (PDB / DWARF / user / rtti_types).
    const TypeTable* t = ctx->db ? db_types(ctx->db) : nullptr;
    u32 tid = t ? types_find_tag(t, name) : 0;
    if (!tid && t) {
        char san[256];
        sanitize_c_ident(name, san, sizeof(san), "");
        if (san[0]) tid = types_find_tag(t, san);
    }
    if (tid && !(type_get(t, tid)->flags & TF_FORWARD)) {
        Vec<char> def = {};
        types_print_def(t, tid, &def);
        vec_push(&def, '\0');
        out_text(o, "  type (size %u):\n%s", type_size(t, tid), def.data ? def.data : "");
        out_json_u64(o, "type_size", type_size(t, tid));
        out_json_str(o, "type_def", def.data ? def.data : "");
        vec_free(&def);
    }
    return true;
}

static const CmdDesc s_class_info = { "class_info", "class", "Detailed view of one C++ class: hierarchy, derived classes, vtables, refs and struct layout", CG_LISTS,
                                      CMD_ARGS(s_class_info_args), 0, cmd_class_info };
CMD_REGISTER(s_class_info);

// ---- rtti_types ----

static const ArgDesc s_rtti_types_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only synthesize classes whose name contains this text (and their bases)" },
};

static void append_str(Vec<char>* out, const char* s) {
    const u32 n = (u32)strlen(s);
    if (!n || !vec_reserve(out, out->count + n + 1)) return;
    memcpy(out->data + out->count, s, n);
    out->count += n;
    out->data[out->count] = 0;
}

static void append_fmt(Vec<char>* out, const char* fmt, ...) {
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    const int n = vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (n > 0) append_str(out, buf);
}

static bool cmd_rtti_types(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const RttiTables& r = a->rtti;
    if (!r.class_count) return out_error(o, "no RTTI classes found in this binary");
    const char* filter = arg_str(args, "filter");
    const u32 ptr = ctx->prog->img.arch == ARCH_X64 ? 8u : 4u;

    // Select matching classes and pull in their transitive non-virtual bases so layouts stay complete.
    u8* sel = (u8*)calloc(r.class_count, 1);
    u8* emitted = (u8*)calloc(r.class_count, 1);
    u32* est_size = (u32*)calloc(r.class_count, sizeof(u32));
    if (!sel || !emitted || !est_size) { free(sel); free(emitted); free(est_size); return out_error(o, "out of memory"); }

    for (u32 i = 0; i < r.class_count; ++i) {
        const char* dn = r.classes[i].display ? r.classes[i].display : r.classes[i].name;
        if (!filter || !filter[0] || text_matches(dn, filter) || text_matches(r.classes[i].name, filter)) sel[i] = 1;
    }
    bool grew = true;
    while (grew) {
        grew = false;
        for (u32 i = 0; i < r.class_count; ++i) {
            if (!sel[i]) continue;
            const RttiClass& k = r.classes[i];
            for (u32 j = 1; j < k.base_count && k.first_base + j < r.base_count; ++j) {
                const u32 bc = r.bases[k.first_base + j].cls;
                if (bc < r.class_count && !sel[bc]) { sel[bc] = 1; grew = true; }
            }
        }
    }

    // Build sanitized C identifiers for every selected class (deduplicating collisions with _<idx>).
    char (*idents)[160] = (char (*)[160])calloc(r.class_count, 160);
    if (!idents) { free(sel); free(emitted); free(est_size); return out_error(o, "out of memory"); }
    for (u32 i = 0; i < r.class_count; ++i) {
        if (!sel[i]) continue;
        const char* dn = r.classes[i].display ? r.classes[i].display : r.classes[i].name;
        char base_id[140];
        sanitize_c_ident(dn, base_id, sizeof(base_id), "RttiClass");
        snprintf(idents[i], 160, "%s", base_id);
        for (u32 p = 0; p < i; ++p) {
            if (sel[p] && !strcmp(idents[p], idents[i])) {
                snprintf(idents[i], 160, "%s_%u", base_id, i);
                break;
            }
        }
    }

    const TypeTable* existing_t = db_types(ctx->db);
    Vec<char> hdr = {};
    u32 nclasses = 0, nvtables = 0;

    // 1. Forward declarations so self/mutual pointers in vtable slots always parse.
    for (u32 i = 0; i < r.class_count; ++i) {
        if (!sel[i]) continue;
        append_fmt(&hdr, "struct %s;\n", idents[i]);
    }
    // 2. Vtable structs.
    for (u32 vi = 0; vi < r.vtable_count; ++vi) {
        const Vtable& v = r.vtables[vi];
        if (v.cls == NONE || v.cls >= r.class_count || !sel[v.cls] || !v.slot_count) continue;
        char vt_name[200];
        if (v.offset == 0) snprintf(vt_name, sizeof(vt_name), "%s_vftable", idents[v.cls]);
        else snprintf(vt_name, sizeof(vt_name), "%s_vftable_%X", idents[v.cls], v.offset);
        if (u32 ex = types_find_tag(existing_t, vt_name); ex && !(type_get(existing_t, ex)->flags & TF_FORWARD)) continue;
        append_fmt(&hdr, "struct %s {\n", vt_name);
        // Track used member names within this vtable to avoid duplicate fields (e.g., Itanium complete + deleting dtor).
        Vec<char> used_names = {};
        for (u32 s = 0; s < v.slot_count; ++s) {
            const Rva t = an_vtable_slot(a, &v, s);
            char mraw[128] = {};
            char mname[144] = {};
            if (t != RVA_NONE && an_rtti_method_name(a, t, mraw, sizeof(mraw))) {
                sanitize_c_ident(mraw, mname, sizeof(mname), "vfunc");
            } else {
                snprintf(mname, sizeof(mname), "vfunc_%u", s);
            }
            char needle[160];
            snprintf(needle, sizeof(needle), "\n%s\n", mname);
            if (used_names.count && strstr(used_names.data, needle)) {
                char uniq[160];
                snprintf(uniq, sizeof(uniq), "%s_%u", mname, s);
                snprintf(mname, sizeof(mname), "%s", uniq);
                snprintf(needle, sizeof(needle), "\n%s\n", mname);
            }
            if (!used_names.count) append_str(&used_names, "\n");
            append_str(&used_names, mname);
            append_str(&used_names, "\n");
            append_fmt(&hdr, "    void (*%s)(struct %s *self);\n", mname, idents[v.cls]);
        }
        vec_free(&used_names);
        append_str(&hdr, "};\n");
        ++nvtables;
    }

    // Helper: direct non-virtual bases of class `ci` (works for both MSVC BaseClassArray via `contained` and Itanium).
    auto direct_bases = [&](u32 ci, u32* bcls, u32* boff, u32 max) {
        u32 n = 0;
        const RttiClass& k = r.classes[ci];
        for (u32 j = 1; j < k.base_count && k.first_base + j < r.base_count;) {
            const RttiBase& rb = r.bases[k.first_base + j];
            if (rb.pdisp == -1 && rb.cls < r.class_count && rb.cls != ci && n < max) {
                bcls[n] = rb.cls;
                boff[n] = (u32)(rb.mdisp >= 0 ? rb.mdisp : 0);
                ++n;
            }
            j += 1u + rb.contained;
        }
        // Sort by offset ascending.
        for (u32 a1 = 0; a1 < n; ++a1)
            for (u32 b1 = a1 + 1; b1 < n; ++b1)
                if (boff[b1] < boff[a1]) {
                    const u32 tc = bcls[a1]; bcls[a1] = bcls[b1]; bcls[b1] = tc;
                    const u32 to = boff[a1]; boff[a1] = boff[b1]; boff[b1] = to;
                }
        return n;
    };

    // Pre-mark already-defined classes from PDB / DWARF / user types so derived classes know their real sizes.
    for (u32 i = 0; i < r.class_count; ++i) {
        if (!sel[i]) continue;
        const u32 ex = types_find_tag(existing_t, idents[i]);
        if (ex && !(type_get(existing_t, ex)->flags & TF_FORWARD)) {
            emitted[i] = 1;
            est_size[i] = type_size(existing_t, ex);
        }
    }

    // Helper: true when `ci` is polymorphic (has its own primary vtable, or is a base of a class with a vtable).
    auto is_polymorphic = [&](u32 ci) {
        if (an_rtti_vtable_of(a, ci, 0)) return true;
        for (u32 vi = 0; vi < r.vtable_count; ++vi) {
            const Vtable& v = r.vtables[vi];
            if (v.cls != NONE && v.cls < r.class_count && an_rtti_is_base(a, v.cls, ci)) return true;
        }
        return false;
    };

    // 3. Emit class structs in base-before-derived topological order.
    Vec<u32> synth_ids = {};
    for (u32 pass = 0; pass < r.class_count + 1; ++pass) {
        bool progress = false;
        for (u32 i = 0; i < r.class_count; ++i) {
            if (!sel[i] || emitted[i]) continue;
            u32 bcls[32], boff[32];
            const u32 nb = direct_bases(i, bcls, boff, 32);
            bool ready = true;
            for (u32 b = 0; b < nb; ++b)
                if (!emitted[bcls[b]]) { ready = false; break; }
            if (!ready && pass < r.class_count) continue;

            append_fmt(&hdr, "struct %s {\n", idents[i]);
            u32 cur_off = 0;
            u32 align = 1;
            bool any_member = false;
            const bool base_at_zero = nb > 0 && boff[0] == 0;
            const Vtable* prim = an_rtti_vtable_of(a, i, 0);
            if (!base_at_zero && prim) {
                append_fmt(&hdr, "    struct %s_vftable *__vfptr;\n", idents[i]);
                cur_off = ptr;
                align = ptr;
                any_member = true;
            } else if (!base_at_zero && is_polymorphic(i)) {
                append_str(&hdr, "    void **__vfptr;\n");
                cur_off = ptr;
                align = ptr;
                any_member = true;
            }
            for (u32 b = 0; b < nb; ++b) {
                if (!emitted[bcls[b]] || est_size[bcls[b]] == 0) continue;
                if (boff[b] > cur_off) {
                    append_fmt(&hdr, "    unsigned char __pad_%X[%u];\n", cur_off, boff[b] - cur_off);
                    cur_off = boff[b];
                }
                if (boff[b] == cur_off) {
                    append_fmt(&hdr, "    struct %s __base_%s;\n", idents[bcls[b]], idents[bcls[b]]);
                    cur_off += est_size[bcls[b]];
                    if (est_size[bcls[b]] >= ptr && align < ptr) align = ptr;
                    any_member = true;
                }
            }
            // Secondary vtables not already covered by a base at the same offset.
            for (u32 vi = 0; vi < r.vtable_count; ++vi) {
                const Vtable& v = r.vtables[vi];
                if (v.cls != i || v.offset == 0 || v.offset < cur_off) continue;
                if (v.offset > cur_off) {
                    append_fmt(&hdr, "    unsigned char __pad_%X[%u];\n", cur_off, v.offset - cur_off);
                    cur_off = v.offset;
                }
                append_fmt(&hdr, "    struct %s_vftable_%X *__vfptr_%X;\n", idents[i], v.offset, v.offset);
                cur_off += ptr;
                align = ptr;
                any_member = true;
            }
            if (!any_member) {
                append_str(&hdr, "    unsigned char __opaque;\n");
                cur_off = 1;
            }
            append_str(&hdr, "};\n");
            emitted[i] = 1;
            est_size[i] = (cur_off + align - 1) / align * align;
            vec_push(&synth_ids, i);
            ++nclasses;
            progress = true;
        }
        if (!progress) break;
    }

    bool ok = true;
    if (hdr.count && (nclasses || nvtables)) {
        char err[512] = {};
        ok = db_define_type(ctx->db, hdr.data, nullptr, ctx->source, err, sizeof(err));
        if (!ok) {
            out_error(o, "failed to define synthesized RTTI types: %s", err[0] ? err : "parse error");
        }
    }
    if (ok) {
        out_u64(o, "classes", nclasses);
        out_text(o, " classes, ");
        out_u64(o, "vtables", nvtables);
        out_text(o, " vtable structs synthesized\n");
        out_list_begin(o, "defined");
        for (u32 k = 0; k < synth_ids.count; ++k) {
            out_obj_begin(o, nullptr);
            out_text(o, "  struct ");
            out_str(o, "name", idents[synth_ids.data[k]]);
            out_text(o, "  (size %u)\n", est_size[synth_ids.data[k]]);
            out_json_u64(o, "size", est_size[synth_ids.data[k]]);
            out_obj_end(o);
        }
        out_list_end(o);
    }

    vec_free(&synth_ids);
    vec_free(&hdr);
    free(idents);
    free(est_size);
    free(emitted);
    free(sel);
    return ok;
}

static const CmdDesc s_rtti_types = { "rtti_types", "synth-classes", "Synthesize C struct and vtable definitions in the type table from RTTI", CG_EDIT,
                                      CMD_ARGS(s_rtti_types_args), CMD_MUTATES, cmd_rtti_types };
CMD_REGISTER(s_rtti_types);

// ---- list_vtables ----

static const ArgDesc s_vtable_args[] = {
    { "filter", ARG_STRING, ARGF_POSITIONAL, "Only vftables whose class name contains this text" },
    { "slots", ARG_BOOL, 0, "List the virtual functions of each vftable" },
    PAGING_ARGS,
};

static bool cmd_vtables(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    const Analysis* a = ctx->an;
    const Image* img = &ctx->prog->img;
    const RttiTables& r = a->rtti;
    const char* filter = arg_str(args, "filter");
    const bool slots = arg_bool(args, "slots");
    const u32 ptr = img->arch == ARCH_X64 ? 8 : 4;
    Pager pg;
    pager_init(&pg, ctx, args);
    out_text(o, "%-16s  %5s  %6s  %s\n", "address", "slots", "offset", "name");
    out_list_begin(o, "vftables");
    for (u32 i = 0; i < r.vtable_count; ++i) {
        const Vtable& v = r.vtables[i];
        const RttiClass* k = v.cls < r.class_count ? &r.classes[v.cls] : nullptr;
        const char* name = v.display ? v.display : v.name ? v.name : "";
        if (!text_matches(name, filter) && (!k || !text_matches(k->display, filter))) continue;
        if (!pager_take(&pg, o)) continue;
        out_obj_begin(o, nullptr);
        out_hex(o, "address", ctx_va(ctx, v.rva));
        out_text(o, "  ");
        out_u64(o, "slots", v.slot_count, 5);
        out_text(o, "  ");
        out_u64(o, "offset", v.offset, 6);
        out_text(o, "  ");
        out_str(o, "name", name);
        out_json_str(o, "decorated", v.name ? v.name : "");
        out_json_str(o, "class", k ? (k->display ? k->display : k->name) : "");
        out_text(o, "\n");
        if (slots) {
            out_list_begin(o, "functions");
            for (u32 s = 0; s < v.slot_count; ++s) {
                u64 va = 0;
                if (!image_read_ptr(img, v.rva + s * ptr, &va)) break;
                out_obj_begin(o, nullptr);
                out_text(o, "    [%2u] ", s);
                write_addr_name(ctx, o, "function", image_rva(img, va));
                out_text(o, "\n");
                out_obj_end(o);
            }
            out_list_end(o);
        }
        out_obj_end(o);
    }
    out_list_end(o);
    pager_end(&pg, o, "vftables");
    return true;
}

static const CmdDesc s_vtables = { "list_vtables", "vtables", "Virtual function tables found through RTTI", CG_LISTS,
                                   CMD_ARGS(s_vtable_args), CMD_PAGED, cmd_vtables };
CMD_REGISTER(s_vtables);

// ---- get_eh ----

static const ArgDesc s_func_args[] = {
    { "address", ARG_ADDR, ARGF_REQUIRED | ARGF_POSITIONAL, "Function (address or name; any address inside it)" },
};

static bool cmd_eh(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const Analysis* a = ctx->an;
    u32 f = func_of(a, rva);
    if (f == NONE) return out_error(o, "no function at that address");
    // A funclet: show its parent's metadata.
    Rva start = a->funcs[f].start;
    if (const EhFunclet* fl = an_funclet_at(a, start)) {
        out_text(o, "%s funclet of ", pick(FUNCLET_KINDS, ARRAY_COUNT(FUNCLET_KINDS), fl->kind));
        write_addr_name(ctx, o, "funclet_of", fl->parent);
        out_text(o, "\n");
        start = fl->parent;
    }
    const EhFunc* e = an_eh_of(a, start);
    out_text(o, "function ");
    write_addr_name(ctx, o, "function", start);
    out_text(o, "\n");
    if (!e) {
        out_text(o, "no exception-handling metadata\n");
        out_bool(o, "has_eh", false);
        return true;
    }
    const EhTables& t = a->eh;
    out_bool(o, "has_eh", true);
    out_text(o, "kind     ");
    out_str(o, "kind", pick(EH_KINDS, ARRAY_COUNT(EH_KINDS), e->kind));
    out_text(o, "\nhandler  ");
    if (e->handler != RVA_NONE) write_addr_name(ctx, o, "handler", e->handler);
    out_text(o, "\ndata     ");
    out_hex(o, "data", ctx_va(ctx, e->data));
    out_text(o, "\n");
    out_list_begin(o, "scopes");
    for (u32 i = 0; i < e->scope_count; ++i) {
        const EhScope& s = t.scopes[e->first_scope + i];
        out_obj_begin(o, nullptr);
        out_text(o, "scope %u: %s", i, s.kind == EHS_FINALLY ? "__finally" : "__except");
        out_str(o, "kind", s.kind == EHS_FINALLY ? "finally" : "except", 0);
        if (s.begin != RVA_NONE) {
            out_text(o, "  try ");
            out_hex(o, "begin", ctx_va(ctx, s.begin));
            out_text(o, "..");
            out_hex(o, "end", ctx_va(ctx, s.end));
        } else {
            out_text(o, "  level %u enclosing %d", i, (i32)s.enclosing);
            out_json_u64(o, "enclosing", s.enclosing);
        }
        if (s.filter != RVA_NONE) { out_text(o, "  filter "); write_addr_name(ctx, o, "filter", s.filter); }
        else if (s.kind == EHS_EXCEPT && s.begin != RVA_NONE) { out_text(o, "  filter = %d", s.filter_const); out_json_u64(o, "filter_const", (u64)(i64)s.filter_const); }
        out_text(o, "  handler ");
        write_addr_name(ctx, o, "handler", s.handler);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    if (e->kind == EHK_ITANIUM) {
        out_list_begin(o, "call_sites");
        for (u32 i = 0; i < e->site_count; ++i) {
            const EhCallSite& cs = t.sites[e->first_site + i];
            out_obj_begin(o, nullptr);
            out_text(o, "site %u: ", i);
            out_hex(o, "begin", ctx_va(ctx, cs.begin));
            out_text(o, "..");
            out_hex(o, "end", ctx_va(ctx, cs.end));
            if (cs.landing_pad == RVA_NONE) {
                out_text(o, "  no landing pad\n");
                out_obj_end(o);
                continue;
            }
            out_text(o, "  landing pad ");
            write_addr_name(ctx, o, "landing_pad", cs.landing_pad);
            if (cs.cleanup) out_text(o, "  cleanup");
            out_bool(o, "cleanup", cs.cleanup != 0);
            out_text(o, "\n");
            out_list_begin(o, "catches");
            for (u32 c = 0; c < cs.catch_count; ++c) {
                const EhCatch& ca = t.catches[cs.first_catch + c];
                char tbuf[256];
                const char* type = "...";
                if (ca.type_desc != RVA_NONE) {
                    const RttiClass* k = class_at(a, ca.type_desc);
                    type = k && k->display ? k->display : db_name_at(ctx->db, a, ca.type_desc, tbuf, sizeof(tbuf));
                }
                out_obj_begin(o, nullptr);
                out_text(o, "  catch (");
                out_str(o, "type", type ? type : "?");
                out_text(o, ")\n");
                out_obj_end(o);
            }
            out_list_end(o);
            out_obj_end(o);
        }
        out_list_end(o);
    }
    if (e->kind == EHK_CXX3 || e->kind == EHK_CXX4) {
        out_text(o, "states   %u, %u unwind actions, %u ip-to-state entries\n", e->max_state, e->unwind_count, e->ip_count);
        out_json_u64(o, "max_state", e->max_state);
        out_json_u64(o, "ip_to_state", e->ip_count);
        out_list_begin(o, "tries");
        for (u32 i = 0; i < e->try_count; ++i) {
            const EhTry& tr = t.tries[e->first_try + i];
            out_obj_begin(o, nullptr);
            out_text(o, "try %u: states %d..%d, catch high %d\n", i, tr.try_low, tr.try_high, tr.catch_high);
            out_json_u64(o, "try_low", (u64)(i64)tr.try_low);
            out_json_u64(o, "try_high", (u64)(i64)tr.try_high);
            out_list_begin(o, "catches");
            for (u32 c = 0; c < tr.catch_count; ++c) {
                const EhCatch& ca = t.catches[tr.first_catch + c];
                char tbuf[256];
                const char* type = "...";
                if (ca.type_desc != RVA_NONE) {
                    const RttiClass* k = class_at(a, ca.type_desc);
                    type = k && k->display ? k->display : db_name_at(ctx->db, a, ca.type_desc, tbuf, sizeof(tbuf));
                }
                out_obj_begin(o, nullptr);
                out_text(o, "  catch (");
                out_str(o, "type", type ? type : "?");
                out_text(o, ") ");
                write_addr_name(ctx, o, "handler", ca.handler);
                out_text(o, "\n");
                out_obj_end(o);
            }
            out_list_end(o);
            out_obj_end(o);
        }
        out_list_end(o);
    }
    out_list_begin(o, "funclets");
    for (u32 i = 0; i < t.funclet_count; ++i) {
        const EhFunclet& fl = t.funclets[i];
        if (fl.parent != start) continue;
        out_obj_begin(o, nullptr);
        out_text(o, "funclet  ");
        out_str(o, "kind", pick(FUNCLET_KINDS, ARRAY_COUNT(FUNCLET_KINDS), fl.kind), -8);
        out_text(o, " ");
        write_addr_name(ctx, o, "address", fl.start);
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    return true;
}

static const CmdDesc s_eh = { "get_eh", "eh", "Exception-handling metadata of a function (SEH scopes, C++ try / catch, funclets)",
                              CG_CODE, CMD_ARGS(s_func_args), 0, cmd_eh };
CMD_REGISTER(s_eh);

// ---- get_frame ----

static bool cmd_frame(CmdCtx* ctx, const CmdArgs* args, CmdOut* o) {
    Rva rva;
    if (!arg_addr(ctx, args, "address", &rva, o)) return false;
    const Analysis* a = ctx->an;
    const u32 f = func_of(a, rva);
    if (f == NONE) return out_error(o, "no function at that address");
    const Frame* fr = an_frame_of(a, f);
    if (!fr) return out_error(o, "no frame information");
    const bool x64 = ctx->prog->img.arch == ARCH_X64;
    out_text(o, "function ");
    write_addr_name(ctx, o, "function", a->funcs[f].start);
    out_text(o, "\nframe    ");
    out_u64(o, "size", (u64)(i64)-fr->min_offset);
    out_text(o, " bytes, alloc ");
    out_u64(o, "alloc", fr->alloc);
    out_text(o, ", saved registers ");
    out_u64(o, "saved_size", fr->saved_size);
    out_text(o, " bytes:");
    out_list_begin(o, "saved_registers");
    for (u32 r = 0; r < 16; ++r)
        if (fr->saved_regs & (1u << r)) {
            const char* name = GPR_NAMES[r];
            char n32[8];
            if (!x64 && r < 8) { snprintf(n32, sizeof(n32), "e%s", name + 1); name = n32; }
            out_text(o, " ");
            out_str(o, nullptr, name);
        }
    out_list_end(o);
    out_text(o, "\n");
    if (fr->frame_reg != GPR_NONE && fr->frame_reg < 16) {
        const char* name = GPR_NAMES[fr->frame_reg];
        char n32[8];
        if (!x64 && fr->frame_reg < 8) { snprintf(n32, sizeof(n32), "e%s", name + 1); name = n32; }
        out_text(o, "fp       ");
        out_str(o, "frame_register", name);
        out_text(o, " = entry sp %+d\n", fr->frame_reg_offset);
        out_json_u64(o, "frame_register_offset", (u64)(i64)fr->frame_reg_offset);
    }
    out_text(o, "flags   ");
    static const char* const FLAG_NAMES[] = { "unwind", "frame-pointer", "dynamic", "cookie", "seh" };
    out_list_begin(o, "flags");
    for (u32 i = 0; i < ARRAY_COUNT(FLAG_NAMES); ++i)
        if (fr->flags & (1u << i)) { out_text(o, " "); out_str(o, nullptr, FLAG_NAMES[i]); }
    out_list_end(o);
    out_text(o, "\n");
    out_text(o, "%8s  %4s  %-6s  %-7s\n", "offset", "size", "access", "kind");
    out_list_begin(o, "slots");
    for (u32 i = 0; i < fr->slot_count; ++i) {
        const FrameSlot& s = a->frames.slots[fr->first_slot + i];
        char acc[4] = { (s.access & SLA_READ) ? 'r' : '-', (s.access & SLA_WRITE) ? 'w' : '-', (s.access & SLA_ADDR) ? '&' : '-', 0 };
        out_obj_begin(o, nullptr);
        out_text(o, "%+8d  ", s.offset);
        out_json_u64(o, "offset", (u64)(i64)s.offset);
        out_u64(o, "size", s.size, 4);
        out_text(o, "  ");
        out_str(o, "access", acc, -6);
        out_text(o, "  ");
        out_str(o, "kind", pick(SLOT_KINDS, ARRAY_COUNT(SLOT_KINDS), s.kind));
        out_text(o, "\n");
        out_obj_end(o);
    }
    out_list_end(o);
    out_text(o, "(offsets from the stack pointer at entry: return address at 0, arguments above)\n");
    return true;
}

static const CmdDesc s_frame = { "get_frame", "frame", "Stack frame of a function: allocation, saved registers, stack slots",
                                 CG_CODE, CMD_ARGS(s_func_args), 0, cmd_frame };
CMD_REGISTER(s_frame);
