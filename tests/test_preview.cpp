// Analysis preview snapshots (APV_ROUND1 / APV_CORE): listing + decompilation work on partial previews,
// preview arenas own all of their strings independently of the worker's Analysis, cancelling during a preview
// leaves the preview valid, and enabling previews never changes the final analysis output.
#include "test.h"
#include "analysis/analysis.h"
#include "analysis/lowlevel.h"
#include "app/listing.h"
#include "core/file.h"
#include "db/an_cache.h"
#include "decomp/decomp.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct PreviewCapture {
    Analysis stages[4];
    u32 stage_id[4];
    u32 count;
    bool cancel_on_first;
    AnalysisProgress* progress;
};

void capture_preview(void* user, Analysis* pv, u32 stage) {
    PreviewCapture* c = (PreviewCapture*)user;
    if (c->count < ARRAY_COUNT(c->stages)) {
        c->stages[c->count] = *pv;
        c->stage_id[c->count] = stage;
        ++c->count;
        *pv = {};
    } else {
        analysis_free(pv);
    }
    if (c->cancel_on_first && c->progress) c->progress->cancel.store(true, std::memory_order_relaxed);
}

bool open_pv_fixture(Program* p, const char* name) {
    char path8[512];
    wchar_t path[512];
    fixture_path(name, path8, sizeof(path8));
    wide_from_utf8(path, 512, path8);
    char err[256];
    return program_open(p, path, err, sizeof(err));
}

void verify_preview_usable(const Analysis* a, const char* label) {
    CHECKF(a->func_count > 0 && a->insn_count > 0 && a->block_count > 0, "%s: empty tables", label);
    // Switches, overlaps and labels must be sorted for binary search queries.
    for (u32 i = 1; i < a->switch_count; ++i) CHECKF(a->switches[i - 1].jmp <= a->switches[i].jmp, "%s: unsorted switches", label);
    for (u32 i = 1; i < a->overlap_count; ++i) CHECKF(a->overlaps[i - 1].rva <= a->overlaps[i].rva, "%s: unsorted overlaps", label);
    for (u32 i = 1; i < a->label_count; ++i) CHECKF(a->labels[i - 1].rva < a->labels[i].rva, "%s: unsorted labels", label);

    // Every string in funcs / RTTI / labels must be readable.
    u64 str_bytes = 0;
    for (u32 f = 0; f < a->func_count; ++f)
        if (a->funcs[f].name) str_bytes += strlen(a->funcs[f].name);
    for (u32 i = 0; i < a->rtti.class_count; ++i) {
        if (a->rtti.classes[i].name) str_bytes += strlen(a->rtti.classes[i].name);
        if (a->rtti.classes[i].display) str_bytes += strlen(a->rtti.classes[i].display);
    }
    for (u32 i = 0; i < a->rtti.vtable_count; ++i) {
        if (a->rtti.vtables[i].name) str_bytes += strlen(a->rtti.vtables[i].name);
        if (a->rtti.vtables[i].display) str_bytes += strlen(a->rtti.vtables[i].display);
    }
    for (u32 i = 0; i < a->label_count; ++i)
        if (a->labels[i].name) str_bytes += strlen(a->labels[i].name);
    (void)str_bytes;

    // Listing index builds and formats cleanly.
    ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
    CHECK(ix != nullptr);
    if (!ix) return;
    CHECKF(listing_build(ix, a, nullptr), "%s: listing_build", label);
    CHECKF(ix->line_count > a->insn_count, "%s: %u lines for %u insns", label, ix->line_count, a->insn_count);
    const ListingFormat fmt = { true };
    LsLineText t;
    const u32 step = ix->line_count > 64 ? ix->line_count / 64 : 1;
    for (u32 l = 0; l < ix->line_count; l += step) {
        const LsLine* ln = listing_line(ix, l);
        CHECK(ln != nullptr);
        if (ln) listing_format(ix, ln, &fmt, &t);
    }
    for (u32 f = 0; f < a->func_count && f < 32; ++f) {
        LsFuncLines fa, fb;
        CHECK(listing_func_lines(ix, f, &fa) == listing_func_lines(ix, f, &fb, true));
    }
    listing_free(ix);
    free(ix);

    // Decompiler works on the preview analysis (even without xrefs / strings / frames / EH).
    Decompiler* dc = (Decompiler*)calloc(1, sizeof(Decompiler));
    CHECK(dc && decomp_init(dc, a, nullptr));
    if (dc) {
        DecompOut out = {};
        u32 decompiled = 0;
        for (u32 f = 0; f < a->func_count && decompiled < 8; ++f) {
            if (a->funcs[f].insn_count < 3) continue;
            CHECKF(decomp_function(dc, f, 0, &out), "%s: decomp func %u", label, f);
            CHECKF(out.toks.count > 0 && out.lines.count > 0, "%s: empty C for func %u", label, f);
            ++decompiled;
        }
        CHECKF(decompiled > 0, "%s: no functions decompiled", label);
        decomp_out_free(&out);
        decomp_free(dc);
        free(dc);
    }
}
}  // namespace

TEST(test_preview_stages, "analysis preview round 1 and core stages") {
    static const char* const fixtures[] = { "basic_x64_o2.exe", "cpp_x64_o2.exe", "dll_x86_o2.dll" };
    for (const char* fx : fixtures) {
        Program p;
        if (!open_pv_fixture(&p, fx)) { CHECKF(false, "open %s", fx); continue; }

        // Baseline without previews.
        Analysis* base = (Analysis*)calloc(1, sizeof(Analysis));
        CHECK(base && analysis_run(&p, base, nullptr));
        AnDigest base_dig[48];
        const u32 base_n = an_cache_digest(base, base_dig, ARRAY_COUNT(base_dig));

        // Run with previews forced (threshold 0).
        PreviewCapture cap = {};
        AnalysisProgress pr = {};
        pr.on_preview = capture_preview;
        pr.preview_user = &cap;
        pr.preview_after_s = 0.0;
        Analysis* fin = (Analysis*)calloc(1, sizeof(Analysis));
        CHECK(fin && analysis_run(&p, fin, &pr));

        // Final analysis tables must be bit-for-bit identical with previews enabled.
        AnDigest fin_dig[48];
        const u32 fin_n = an_cache_digest(fin, fin_dig, ARRAY_COUNT(fin_dig));
        CHECKF(fin_n == base_n, "%s: digest count %u vs %u", fx, fin_n, base_n);
        for (u32 i = 0; i < fin_n && i < base_n; ++i)
            CHECKF(fin_dig[i].id == base_dig[i].id && fin_dig[i].count == base_dig[i].count &&
                   fin_dig[i].hash == base_dig[i].hash,
                   "%s: table %u changed with preview enabled", fx, fin_dig[i].id);

        // Both APV_ROUND1 and APV_CORE should have been emitted in order.
        CHECKF(cap.count == 2, "%s: expected 2 previews, got %u", fx, cap.count);
        if (cap.count == 2) {
            CHECK(cap.stage_id[0] == APV_ROUND1);
            CHECK(cap.stage_id[1] == APV_CORE);
            CHECK(cap.stages[0].xref_count == 0 && cap.stages[0].string_count == 0 && cap.stages[0].frames.frames == nullptr);
            CHECK(cap.stages[1].xref_count == fin->xref_count && cap.stages[1].string_count == fin->string_count &&
                  cap.stages[1].frames.frames != nullptr);
        }

        // Free the final analysis BEFORE inspecting the previews: proves previews own all their memory/strings.
        analysis_free(fin);
        free(fin);
        analysis_free(base);
        free(base);

        for (u32 i = 0; i < cap.count; ++i) {
            char lbl[128];
            snprintf(lbl, sizeof(lbl), "%s stage %u", fx, cap.stage_id[i]);
            verify_preview_usable(&cap.stages[i], lbl);
            analysis_free(&cap.stages[i]);
        }
        program_close(&p);
    }
}

TEST(test_preview_threshold_and_cancel, "analysis preview threshold and cancellation") {
    Program p;
    if (!open_pv_fixture(&p, "cpp_x64_o2.exe")) { CHECK(false); return; }

    // High threshold: fast binary emits no preview.
    {
        PreviewCapture cap = {};
        AnalysisProgress pr = {};
        pr.on_preview = capture_preview;
        pr.preview_user = &cap;
        pr.preview_after_s = 1e9;
        Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
        CHECK(a && analysis_run(&p, a, &pr));
        CHECK(cap.count == 0);
        analysis_free(a);
        free(a);
    }

    // Cancel during round-1 preview: analysis_run aborts cleanly and the captured preview stays usable.
    {
        PreviewCapture cap = {};
        AnalysisProgress pr = {};
        pr.on_preview = capture_preview;
        pr.preview_user = &cap;
        pr.preview_after_s = 0.0;
        cap.cancel_on_first = true;
        cap.progress = &pr;
        Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
        CHECK(a && !analysis_run(&p, a, &pr));
        CHECK(cap.count == 1 && cap.stage_id[0] == APV_ROUND1);
        free(a);
        if (cap.count == 1) {
            verify_preview_usable(&cap.stages[0], "cancelled round1");
            analysis_free(&cap.stages[0]);
        }
    }

    program_close(&p);
}
