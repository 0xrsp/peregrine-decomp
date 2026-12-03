// C++ class support: typed member access (PDB & DWARF), vptr-store class inference, virtual call resolution
// (concrete & abstract bases, MSVC & Itanium RTTI), stripped vtable-slot naming, class_info and rtti_types.
#include "test.h"
#include "api/api.h"
#include "db/db_types.h"
#include <stdio.h>
#include <string.h>

namespace {

bool run_cmd_text(CmdCtx* ctx, const char* line, Vec<char>* out) {
    out->count = 0;
    CmdOut o = {};
    const bool ok = cmd_run_line(ctx, line, &o);
    if (ok && o.buf.count) {
        vec_reserve(out, o.buf.count + 1);
        memcpy(out->data, o.buf.data, o.buf.count);
        out->data[o.buf.count] = 0;
        out->count = o.buf.count;
    }
    out_free(&o);
    return ok;
}

bool has_str(const Vec<char>& buf, const char* needle) {
    return buf.count && buf.data && strstr(buf.data, needle) != nullptr;
}

}  // namespace

TEST(test_cpp_pdb_decomp, "c++ pdb typed fields & virtual calls") {
    char path[512], err[512];
    fixture_path("cpp_x64_o2.exe", path, sizeof(path));
    CmdCtx ctx;
    ctx_init(&ctx, SRC_CLI);
    if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s", err); return; }

    Vec<char> out = {};
    {
        CHECK(run_cmd_text(&ctx, "decompile FxCircle::area", &out));
        CHECKF(has_str(out, "struct FxCircle *"), "FxCircle::area missing typed this:\n%s", out.data ? out.data : "");
        CHECKF(has_str(out, "this->r"), "FxCircle::area missing this->r:\n%s", out.data ? out.data : "");
    }
    {
        CHECK(run_cmd_text(&ctx, "decompile FxRect::area", &out));
        CHECKF(has_str(out, "struct FxRect *"), "FxRect::area missing typed this:\n%s", out.data ? out.data : "");
        CHECKF(has_str(out, "this->w") && has_str(out, "this->h"), "FxRect::area missing w/h:\n%s", out.data ? out.data : "");
    }
    {
        CHECK(run_cmd_text(&ctx, "decompile fx_make", &out));
        CHECKF(has_str(out, "struct FxShape * fx_make"), "fx_make missing FxShape return:\n%s", out.data ? out.data : "");
        CHECKF(has_str(out, "struct FxCircle *") && has_str(out, "struct FxRect *"), "fx_make missing inferred derived types:\n%s",
               out.data ? out.data : "");
        CHECKF(has_str(out, "->__base_FxShape.__vfptr = &FxCircle::`vftable'") && has_str(out, "->r = "),
               "fx_make missing typed vptr / field store:\n%s", out.data ? out.data : "");
    }
    {
        CHECK(run_cmd_text(&ctx, "decompile fx_total", &out));
        CHECKF(has_str(out, "struct FxShape *"), "fx_total missing FxShape *:\n%s", out.data ? out.data : "");
        CHECKF(has_str(out, "->__vftable->area("), "fx_total missing resolved area() vcall:\n%s", out.data ? out.data : "");
        CHECKF(has_str(out, "->__vftable->~FxShape("), "fx_total missing resolved destructor vcall:\n%s", out.data ? out.data : "");
    }
    {
        CHECK(run_cmd_text(&ctx, "class_info FxCircle", &out));
        CHECKF(has_str(out, "FxShape  at +0") && has_str(out, "FxCircle::area") && has_str(out, "fx_make") &&
                   has_str(out, "double r;"),
               "class_info FxCircle incomplete:\n%s", out.data ? out.data : "");
        CHECK(run_cmd_text(&ctx, "class_info FxCircle --json", &out));
        CHECKF(has_str(out, "\"name\":\"FxCircle\"") && has_str(out, "\"vtables\":") && has_str(out, "\"type_def\":"),
               "class_info FxCircle JSON incomplete:\n%s", out.data ? out.data : "");
    }

    vec_free(&out);
    ctx_free(&ctx);
}

TEST(test_cpp_dwarf_and_itanium, "c++ dwarf fields & itanium rtti vcalls") {
    char path[512], err[512];
    Vec<char> out = {};

    // DWARF C++ qualified / const-reference parameters resolve struct member fields.
    fixture_path("dwarf_cpp_x64_o0_d4_tu.elf", path, sizeof(path));
    {
        CmdCtx ctx;
        ctx_init(&ctx, SRC_CLI);
        if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s", err); return; }
        CHECK(run_cmd_text(&ctx, "decompile use_refs", &out));
        CHECKF(has_str(out, "struct Point * p") && has_str(out, "const struct Point * q") && has_str(out, "q->x"),
               "dwarf use_refs missing typed fields:\n%s", out.data ? out.data : "");
        ctx_free(&ctx);
    }

    // Itanium RTTI without DWARF: factory common-base inference + virtual call naming on abstract FxShape.
    fixture_path("elf_cpp_x64.elf", path, sizeof(path));
    {
        CmdCtx ctx;
        ctx_init(&ctx, SRC_CLI);
        if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s", err); return; }
        CHECK(run_cmd_text(&ctx, "decompile fx_make", &out));
        CHECKF(has_str(out, "struct FxShape * fx_make"), "elf fx_make should infer common base FxShape:\n%s",
               out.data ? out.data : "");
        CHECK(run_cmd_text(&ctx, "decompile fx_total", &out));
        CHECKF(has_str(out, "struct FxShape *") && has_str(out, "->__vftable->area(") &&
                   has_str(out, "->__vftable->name(") && has_str(out, "->__vftable->~FxShape("),
               "elf fx_total missing RTTI-resolved vcalls:\n%s", out.data ? out.data : "");
        ctx_free(&ctx);
    }

    vec_free(&out);
}

TEST(test_cpp_stripped_rtti_and_synth, "c++ stripped rtti naming, class_info & rtti_types") {
    char path[512], err[512];
    Vec<char> out = {};

    // Stripped MSVC PE (no PDB): vtable slots auto-named + class_info derived classes + rtti_types synthesis.
    fixture_path("cpp_x64_o2.exe", path, sizeof(path));
    {
        CmdCtx ctx;
        ctx_init(&ctx, SRC_CLI);
        ctx.load.no_debug_info = true;
        if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s", err); return; }
        bool found_circle_vfunc = false, found_rect_vfunc = false;
        for (u32 i = 0; i < ctx.an->func_count; ++i) {
            const char* n = ctx.an->funcs[i].name;
            if (!n) continue;
            if (!strcmp(n, "FxCircle::vfunc_1")) found_circle_vfunc = true;
            if (!strcmp(n, "FxRect::vfunc_1")) found_rect_vfunc = true;
        }
        CHECKF(found_circle_vfunc && found_rect_vfunc, "stripped MSVC RTTI vfunc names missing");

        CHECK(run_cmd_text(&ctx, "class_info FxShape", &out));
        CHECKF(has_str(out, "derived:") && has_str(out, "FxCircle") && has_str(out, "FxRect"),
               "class_info FxShape missing derived classes:\n%s", out.data ? out.data : "");

        CHECK(run_cmd_text(&ctx, "rtti_types Fx", &out));
        const TypeTable* t = db_types(ctx.db);
        const u32 cid = types_find_tag(t, "FxCircle");
        const u32 vid = types_find_tag(t, "FxCircle_vftable");
        CHECKF(cid && vid && !(type_get(t, cid)->flags & TF_FORWARD) && !(type_get(t, vid)->flags & TF_FORWARD),
               "rtti_types failed to synthesize FxCircle / FxCircle_vftable");
        CHECKF(type_size(t, cid) == 8 && type_size(t, vid) == 24, "unexpected synthesized sizes: cls %u vt %u",
               cid ? type_size(t, cid) : 0, vid ? type_size(t, vid) : 0);
        ctx_free(&ctx);
    }

    // Stripped Itanium ELF with multiple inheritance (FxBoth : FxCircle, FxMixin at +16 on x64 / +12 on x86).
    static const struct { const char* file; u32 mixin_off; u32 ptr; } k_elfs[] = {
        { "elf_cpp_x64_strip.elf", 16, 8 },
        { "elf_cpp_x86_strip.elf", 12, 4 },
    };
    for (u32 i = 0; i < ARRAY_COUNT(k_elfs); ++i) {
        fixture_path(k_elfs[i].file, path, sizeof(path));
        CmdCtx ctx;
        ctx_init(&ctx, SRC_CLI);
        if (!ctx_open(&ctx, path, nullptr, false, err, sizeof(err))) { CHECKF(false, "%s", err); continue; }
        // Inherited slot FxCircle::name (slot 3 of FxBoth and FxCircle) must be attributed to base FxCircle.
        bool has_circle_v3 = false, has_both_sec = false;
        for (u32 f = 0; f < ctx.an->func_count; ++f) {
            const char* n = ctx.an->funcs[f].name;
            if (!n) continue;
            if (!strcmp(n, "FxCircle::vfunc_3")) has_circle_v3 = true;
            if (strstr(n, "FxBoth::vfunc_") && strstr(n, "_2")) has_both_sec = true;
        }
        CHECKF(has_circle_v3 && has_both_sec, "%s: stripped Itanium vfunc names missing", k_elfs[i].file);

        CHECK(run_cmd_text(&ctx, "rtti_types", &out));
        const TypeTable* t = db_types(ctx.db);
        const u32 bid = types_find_tag(t, "FxBoth");
        CHECKF(bid && !(type_get(t, bid)->flags & TF_FORWARD), "%s: FxBoth not synthesized", k_elfs[i].file);
        if (bid) {
            const Type* bt = type_get(t, bid);
            bool found_mixin = false;
            for (u32 m = 0; m < bt->count; ++m) {
                const Member& mm = type_members(t, bt)[m];
                if (!strcmp(types_str(t, mm.name), "__base_FxMixin")) {
                    CHECKF(mm.offset == k_elfs[i].mixin_off, "%s: FxBoth.__base_FxMixin at +%u, want +%u",
                           k_elfs[i].file, mm.offset, k_elfs[i].mixin_off);
                    found_mixin = true;
                }
            }
            CHECKF(found_mixin, "%s: FxBoth missing __base_FxMixin", k_elfs[i].file);
        }
        ctx_free(&ctx);
    }

    vec_free(&out);
}
