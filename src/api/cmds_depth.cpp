// Analysis-depth commands (analysis/depth.h): jump tables, RTTI classes and vftables, EH metadata and stack frames
// of a function.
#include "api/api.h"
#include "arch/x86_ops.h"
#include <stdio.h>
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

static const CmdDesc s_classes = { "list_classes", "classes", "C++ classes from MSVC RTTI with their base classes (bytecode modules: their types)", CG_LISTS,
                                   CMD_ARGS(s_class_args), CMD_PAGED, cmd_classes };
CMD_REGISTER(s_classes);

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
