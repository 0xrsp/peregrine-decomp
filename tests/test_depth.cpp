// Analysis depth (DESIGN.md §8 M4): jump tables, gap analysis, EH metadata, RTTI, stack frames on the fixtures.
#include "test.h"
#include "api/api.h"
#include "arch/x86_ops.h"
#include <stdio.h>
#include <string.h>

namespace {
struct DepthFx {
    Program p;
    Analysis a;
    MapFile map;
    bool ok;
};
}  // namespace

static bool depth_open(DepthFx* fx, const char* file) {
    *fx = {};
    char path[1024], map_path[1024];
    fixture_path(file, path, sizeof(path));
    snprintf(map_path, sizeof(map_path), "%s", path);
    char* dot = strrchr(map_path, '.');
    if (dot) strcpy(dot, ".map");
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, path);
    char err[256];
    if (!program_open(&fx->p, wpath, err, sizeof(err))) {
        CHECKF(false, "%s: %s", file, err);
        return false;
    }
    CHECKF(map_load(&fx->map, map_path), "%s: map missing", file);
    fx->ok = analysis_run(&fx->p, &fx->a, nullptr);
    CHECKF(fx->ok, "%s: analysis failed", file);
    return fx->ok;
}

static void depth_close(DepthFx* fx) {
    analysis_free(&fx->a);
    map_free(&fx->map);
    program_close(&fx->p);
}

// The jump table whose jump lies in the function starting at `func`, or null (asserts at most one).
static const SwitchTable* switch_in(const DepthFx* fx, Rva func) {
    const SwitchTable* found = nullptr;
    for (u32 i = 0; i < fx->a.switch_count; ++i) {
        const u32 f = an_func_containing(&fx->a, fx->a.switches[i].jmp);
        if (f != NONE && fx->a.funcs[f].start == func) found = &fx->a.switches[i];
    }
    return found;
}

// Distinct successors of the block ending with the jump.
static u32 case_edges(const DepthFx* fx, Rva jmp) {
    const u32 i = an_insn_at(&fx->a, jmp);
    if (i == NONE) return 0;
    const Block& blk = fx->a.blocks[fx->a.insns[i].block];
    return (blk.flags & BLK_SWITCH) ? blk.edge_count : 0;
}

static void check_switch_fixture(const char* file, bool x64) {
    DepthFx fx;
    if (!depth_open(&fx, file)) { depth_close(&fx); return; }
    const Analysis* a = &fx.a;
    CHECKF(a->stats.indirect_jumps == 0, "%s: %u unresolved indirect jumps", file, a->stats.indirect_jumps);

    const Rva dense = map_find(&fx.map, "fx_sw_dense");
    const SwitchTable* t = dense != RVA_NONE ? switch_in(&fx, dense) : nullptr;
    CHECKF(t && t->count == 12 && t->bounded, "%s: fx_sw_dense table %u entries", file, t ? t->count : 0);
    if (t) {
        CHECKF(case_edges(&fx, t->jmp) >= 12, "%s: fx_sw_dense has %u case edges", file, case_edges(&fx, t->jmp));
        CHECKF((a->bytes[t->table] & BF_DATA) && !(a->bytes[t->table] & BF_CODE), "%s: dense table not marked as data", file);
        CHECKF(x64 ? t->kind != SWK_ABS : t->kind == SWK_ABS, "%s: dense table kind %u", file, t->kind);
        CHECK(an_switch_at(a, t->jmp) == t);
    }
    const Rva offset = map_find(&fx.map, "fx_sw_offset");
    t = offset != RVA_NONE ? switch_in(&fx, offset) : nullptr;
    CHECKF(t && t->count == 13 && t->bounded, "%s: fx_sw_offset table %u entries", file, t ? t->count : 0);
    if (t) CHECKF(case_edges(&fx, t->jmp) == 11, "%s: fx_sw_offset has %u case edges (10 cases + default)", file, case_edges(&fx, t->jmp));
    const Rva sparse = map_find(&fx.map, "fx_sw_sparse");
    CHECKF(sparse != RVA_NONE && !switch_in(&fx, sparse), "%s: fx_sw_sparse should have no table", file);
    const Rva two = map_find(&fx.map, "fx_sw_two_level");
    t = two != RVA_NONE ? switch_in(&fx, two) : nullptr;
    CHECKF(t && t->count == 4 && t->index_table != RVA_NONE && t->index_count == 20 && t->index_size == 1,
           "%s: two-level table %u entries, index %u", file, t ? t->count : 0, t ? t->index_count : 0);
    if (t) {
        CHECKF(x64 ? t->kind == SWK_IMAGE_REL : t->kind == SWK_ABS, "%s: two-level kind %u", file, t->kind);
        CHECKF(a->bytes[t->index_table + 19] & BF_DATA, "%s: index table not marked as data", file);
        CHECKF(case_edges(&fx, t->jmp) == 4, "%s: two-level has %u case edges", file, case_edges(&fx, t->jmp));
    }
    depth_close(&fx);
}

TEST(test_switch_tables, "switch tables") {
    check_switch_fixture("switch_x64_o2.exe", true);
    check_switch_fixture("switch_x64_od.exe", true);
    check_switch_fixture("switch_x86_o2.exe", false);
    check_switch_fixture("switch_x86_od.exe", false);
}

// ---- RTTI ----

static u32 class_named(const Analysis* a, const char* name) {
    for (u32 i = 0; i < a->rtti.class_count; ++i)
        if (!strcmp(a->rtti.classes[i].name, name)) return i;
    return NONE;
}

static void check_rtti_fixture(const char* file, bool x64) {
    DepthFx fx;
    if (!depth_open(&fx, file)) { depth_close(&fx); return; }
    const Analysis* a = &fx.a;
    const u32 circle = class_named(a, ".?AUFxCircle@@");
    const u32 shape = class_named(a, ".?AUFxShape@@");
    CHECKF(circle != NONE && shape != NONE, "%s: FxCircle / FxShape classes missing", file);
    if (circle != NONE && shape != NONE) {
        const RttiClass& k = a->rtti.classes[circle];
        CHECKF(k.hierarchy != RVA_NONE && k.base_count == 2 && a->rtti.bases[k.first_base].cls == circle &&
               a->rtti.bases[k.first_base + 1].cls == shape, "%s: FxCircle hierarchy (%u bases)", file, k.base_count);
    }
    const u32 rt = class_named(a, ".?AVruntime_error@std@@");
    const u32 ex = class_named(a, ".?AVexception@std@@");
    CHECKF(rt != NONE && ex != NONE, "%s: std::runtime_error / std::exception missing", file);
    if (rt != NONE && ex != NONE) {
        const RttiClass& k = a->rtti.classes[rt];
        bool derives = false;
        for (u32 i = 0; i < k.base_count; ++i) derives |= a->rtti.bases[k.first_base + i].cls == ex;
        CHECKF(derives, "%s: runtime_error should derive from exception", file);
    }
    // FxCircle's vftable: { dtor, area, name } and its name / labels.
    const Vtable* vt = nullptr;
    for (u32 i = 0; i < a->rtti.vtable_count; ++i)
        if (a->rtti.vtables[i].cls == circle) vt = &a->rtti.vtables[i];
    CHECKF(vt && vt->slot_count == 3 && vt->offset == 0, "%s: FxCircle vftable (%u slots)", file, vt ? vt->slot_count : 0);
    if (vt) {
        CHECKF(vt->name && !strcmp(vt->name, "??_7FxCircle@@6B@"), "%s: vftable name %s", file, vt->name ? vt->name : "(null)");
        CHECK(an_vtable_at(a, vt->rva) == vt);
        const char* label = an_label_at(a, vt->rva);
        CHECKF(label && vt->display && !strcmp(label, vt->display) && !strcmp(label, "FxCircle::`vftable'"), "%s: vftable label %s", file,
               label ? label : "(null)");
        const char* n = an_label_at(a, vt->col);
        CHECKF(n && !strncmp(n, "FxCircle::`RTTI Complete Object Locator", 39), "%s: COL label %s", file, n ? n : "(null)");
        const char* disp = a->rtti.classes[circle].display;
        CHECKF(disp && disp[0] != '.' && strstr(disp, "FxCircle"), "%s: class display name %s", file, disp ? disp : "(null)");
        u64 slot = 0;
        image_read_ptr(&fx.p.img, vt->rva + (x64 ? 8 : 4), &slot);
        const Rva area = map_find(&fx.map, "area@FxCircle");
        CHECKF(area != RVA_NONE && image_rva(&fx.p.img, slot) == area, "%s: slot 1 should be FxCircle::area", file);
        const u32 f = area != RVA_NONE ? an_func_at(a, area) : NONE;
        CHECKF(f != NONE && (a->funcs[f].flags & FN_VTABLE), "%s: FxCircle::area should be a vtable-seeded function", file);
    }
    depth_close(&fx);
}

TEST(test_rtti, "rtti") {
    check_rtti_fixture("cpp_x64_o2.exe", true);
    check_rtti_fixture("cpp_x64_od.exe", true);
    check_rtti_fixture("cpp_x86_o2.exe", false);
}

// ---- stack frames ----

static const Frame* frame_named(DepthFx* fx, const char* name, u32* func) {
    const Rva rva = map_find(&fx->map, name);
    *func = rva != RVA_NONE ? an_func_at(&fx->a, rva) : NONE;
    return *func != NONE ? an_frame_of(&fx->a, *func) : nullptr;
}

static void dump_frame(const DepthFx* fx, const char* what, const Frame* fr) {
    if (!g_verbose || !fr) return;
    printf("    %s: alloc %u saved %u regs %04X fp %u@%d flags %02X cookie %d min %d slots %u:", what, fr->alloc, fr->saved_size,
           fr->saved_regs, fr->frame_reg, fr->frame_reg_offset, fr->flags, fr->cookie_offset, fr->min_offset, fr->slot_count);
    for (u32 i = 0; i < fr->slot_count; ++i) {
        const FrameSlot& s = fx->a.frames.slots[fr->first_slot + i];
        printf(" %d/%u/%u/%u", s.offset, s.size, s.access, s.kind);
    }
    printf("\n");
}

static bool has_slot(const DepthFx* fx, const Frame* fr, u8 kind, i32 offset = 0x7FFFFFFF) {
    for (u32 i = 0; i < fr->slot_count; ++i) {
        const FrameSlot& s = fx->a.frames.slots[fr->first_slot + i];
        if (s.kind == kind && (offset == 0x7FFFFFFF || s.offset == offset)) return true;
    }
    return false;
}

static void check_frames_fixture(const char* file, bool x64, bool od) {
    DepthFx fx;
    if (!depth_open(&fx, file)) { depth_close(&fx); return; }
    CHECKF(fx.a.frames.frames != nullptr, "%s: no frame table", file);
    u32 f;
    const Frame* buf = frame_named(&fx, "fx_frame_buf", &f);
    dump_frame(&fx, "fx_frame_buf", buf);
    CHECKF(buf && (buf->flags & FRF_COOKIE) && has_slot(&fx, buf, SLK_COOKIE, buf->cookie_offset) && buf->cookie_offset < 0,
           "%s: fx_frame_buf security cookie slot", file);
    CHECKF(buf && -buf->min_offset >= 64, "%s: fx_frame_buf frame size %d", file, buf ? -buf->min_offset : 0);
    if (x64) CHECKF(buf && (buf->flags & FRF_UNWIND) && buf->alloc >= 64, "%s: fx_frame_buf unwind allocation", file);
    const Frame* args = frame_named(&fx, "fx_frame_args", &f);
    dump_frame(&fx, "fx_frame_args", args);
    if (args) {
        // Two volatile locals; the fifth and sixth arguments are read from the caller's frame (x64: above the
        // 32-byte home space).
        u32 locals = 0;
        for (u32 i = 0; i < args->slot_count; ++i) locals += fx.a.frames.slots[args->first_slot + i].kind == SLK_LOCAL;
        CHECKF(locals >= 2, "%s: fx_frame_args has %u locals", file, locals);
        CHECKF(has_slot(&fx, args, SLK_ARG, x64 ? 40 : 20), "%s: fx_frame_args fifth argument slot", file);
        if (!x64 && od) CHECKF(args->frame_reg == GPR_BP && args->frame_reg_offset == -4 && (args->flags & FRF_FRAME_PTR),
                               "%s: ebp frame", file);
    } else {
        CHECKF(false, "%s: fx_frame_args frame missing", file);
    }
    const Frame* big = frame_named(&fx, "fx_frame_big", &f);
    dump_frame(&fx, "fx_frame_big", big);
    CHECKF(big && big->alloc >= 20000, "%s: fx_frame_big allocation %u", file, big ? big->alloc : 0);
    const Frame* al = frame_named(&fx, "fx_frame_alloca", &f);
    dump_frame(&fx, "fx_frame_alloca", al);
    CHECKF(al && (al->flags & FRF_DYNAMIC), "%s: fx_frame_alloca should be dynamic", file);
    depth_close(&fx);
}

TEST(test_frames, "stack frames") {
    check_frames_fixture("frames_x64_o2.exe", true, false);
    check_frames_fixture("frames_x64_od.exe", true, true);
    check_frames_fixture("frames_x86_o2.exe", false, false);
    check_frames_fixture("frames_x86_od.exe", false, true);
}

// ---- exception handling ----

static void check_cxx_eh(const char* file) {
    DepthFx fx;
    if (!depth_open(&fx, file)) { depth_close(&fx); return; }
    const Analysis* a = &fx.a;
    const Rva catches = map_find(&fx.map, "?fx_catches@@");
    const EhFunc* eh = catches != RVA_NONE ? an_eh_of(a, catches) : nullptr;
    CHECKF(eh && eh->kind == EHK_CXX3 && eh->try_count == 1 && eh->max_state >= 1, "%s: fx_catches FuncInfo (kind %u, %u tries)",
           file, eh ? eh->kind : 0, eh ? eh->try_count : 0);
    if (eh && eh->try_count == 1) {
        const EhTry& t = a->eh.tries[eh->first_try];
        CHECKF(t.catch_count == 1, "%s: %u catch handlers", file, t.catch_count);
        const EhCatch& c = a->eh.catches[t.first_catch];
        const u32 ex = class_named(a, ".?AVexception@std@@");
        CHECKF(ex != NONE && c.type_desc == a->rtti.classes[ex].type_desc, "%s: catch type should be std::exception", file);
        const EhFunclet* fl = an_funclet_at(a, c.handler);
        CHECKF(fl && fl->parent == catches && fl->kind == EHF_CATCH, "%s: catch funclet parent", file);
        const u32 f = an_func_at(a, c.handler);
        if (fx.p.img.arch == ARCH_X64) {
            char buf[64];
            CHECKF(f != NONE && (a->funcs[f].flags & FN_EH) && strstr(an_func_name(a, f, buf, sizeof(buf)), "$catch$0"),
                   "%s: x64 catch funclet should be a named FN_EH function", file);
        } else {
            const u32 owner = an_func_containing(a, c.handler);
            CHECKF(f == NONE && owner != NONE && a->funcs[owner].start == catches, "%s: x86 catch block should be code of its parent", file);
        }
    }
    depth_close(&fx);
}

TEST(test_eh, "exception handling") {
    check_cxx_eh("cpp_x64_o2.exe");
    check_cxx_eh("cpp_x64_od.exe");
    check_cxx_eh("cpp_x86_o2.exe");

    // x64 SEH: __C_specific_handler scope table with a filter funclet.
    DepthFx fx;
    if (depth_open(&fx, "tls_seh_x64_o2.exe")) {
        const Rva seh = map_find(&fx.map, "fx_seh");
        const EhFunc* eh = seh != RVA_NONE ? an_eh_of(&fx.a, seh) : nullptr;
        CHECKF(eh && eh->kind == EHK_CSPECIFIC && eh->scope_count == 1, "tls_seh_x64: fx_seh scope table");
        if (eh && eh->scope_count == 1) {
            const EhScope& s = fx.a.eh.scopes[eh->first_scope];
            CHECK(s.kind == EHS_EXCEPT && s.begin < s.end && s.filter != RVA_NONE && s.handler != RVA_NONE);
            const u32 f = an_func_at(&fx.a, s.filter);
            CHECKF(f != NONE && (fx.a.funcs[f].flags & FN_EH), "tls_seh_x64: filter funclet");
            const u32 body = an_func_containing(&fx.a, s.handler);
            CHECKF(body != NONE && fx.a.funcs[body].start == seh, "tls_seh_x64: __except body belongs to fx_seh");
        }
    }
    depth_close(&fx);

    // x86 SEH: __SEH_prolog4 scope table of the CRT's __scrt_common_main_seh.
    if (depth_open(&fx, "tls_seh_x86_o2.exe")) {
        const Rva main_seh = map_find(&fx.map, "?__scrt_common_main_seh@@");
        const EhFunc* eh = main_seh != RVA_NONE ? an_eh_of(&fx.a, main_seh) : nullptr;
        CHECKF(eh && (eh->kind == EHK_SEH4 || eh->kind == EHK_SEH3) && eh->scope_count >= 1, "tls_seh_x86: __scrt_common_main_seh scope table");
        if (eh && eh->scope_count >= 1) {
            const EhScope& s = fx.a.eh.scopes[eh->first_scope];
            CHECK(s.filter != RVA_NONE && s.enclosing == 0xFFFFFFFFu);
            const u32 f = an_func_containing(&fx.a, s.filter);
            CHECKF(f != NONE && fx.a.funcs[f].start == main_seh, "tls_seh_x86: filter is code of its parent");
            const u32 h = an_func_containing(&fx.a, s.handler);
            CHECKF(h != NONE && fx.a.funcs[h].start == main_seh, "tls_seh_x86: __except body is code of its parent");
        }
    }
    depth_close(&fx);
}

// ---- commands (src/api/cmds_depth.cpp) ----

static bool depth_cmd(CmdCtx* ctx, const char* line, const char* want, bool json = false) {
    CmdOut o;
    out_init(&o, json, 0);
    const bool ok = cmd_run_line(ctx, line, &o);
    const bool found = ok && o.buf.data && strstr(o.buf.data, want);
    CHECKF(found, "`%s` should print \"%s\"%s%s", line, want, ok ? "" : ": ", ok ? "" : o.err);
    out_free(&o);
    return found;
}

TEST(test_depth_commands, "depth commands") {
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    char path[512], err[512];
    if (ctx_open(&ctx, fixture_path("cpp_x64_o2.exe", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        ctx.db_path[0] = 0;
        depth_cmd(&ctx, "classes Fx", "FxCircle");
        depth_cmd(&ctx, "classes Circle", ": FxShape  at +0");
        depth_cmd(&ctx, "vtables FxCircle --slots", "FxCircle::area");
        depth_cmd(&ctx, "vtables --json", "\"decorated\":\"??_7FxCircle@@6B@\"", true);
        depth_cmd(&ctx, "eh fx_catches", "catch (std::exception)");
        depth_cmd(&ctx, "frame fx_catches", "return address at 0");
        depth_cmd(&ctx, "info", "computed");
    } else {
        CHECKF(false, "open cpp_x64_o2.exe: %s", err);
    }
    ctx_free(&ctx);
    ctx_init(&ctx, SRC_CLI);
    ctx.deterministic = true;
    if (ctx_open(&ctx, fixture_path("switch_x64_o2.exe", path, sizeof(path)), nullptr, false, err, sizeof(err))) {
        ctx.db_path[0] = 0;
        depth_cmd(&ctx, "switches fx_sw", "fx_sw_two_level  index ");
        depth_cmd(&ctx, "switches --json", "\"kind\":\"table-rel\"", true);
    } else {
        CHECKF(false, "open switch_x64_o2.exe: %s", err);
    }
    ctx_free(&ctx);
}
