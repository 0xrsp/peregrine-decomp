// Analysis depth (PLAN.md §8 M4): jump tables, gap analysis, EH metadata, RTTI, stack frames on the fixtures.
#include "test.h"
#include <stdio.h>
#include <string.h>

struct DepthFx {
    Program p;
    Analysis a;
    MapFile map;
    bool ok;
};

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
