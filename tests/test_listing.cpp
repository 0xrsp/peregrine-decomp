// GUI listing line model (src/app/listing.cpp): every segment byte is covered by exactly one item, lookups agree
// with a sequential walk, labels sit on function starts, and malformed images don't break it.
#include "test.h"
#include "app/listing.h"
#include "core/file.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool open_fixture(Program* p, const char* name) {
    char path8[512];
    wchar_t path[512];
    fixture_path(name, path8, sizeof(path8));
    wide_from_utf8(path, 512, path8);
    char err[256];
    return program_open(p, path, err, sizeof(err));
}

// Function spans carried from the build agree with looking them up; returns how many functions have one.
static u32 check_func_lines(ListingIndex* ix) {
    u32 n = 0, bad = 0;
    for (u32 f = 0; f < ix->an->func_count; ++f) {
        LsFuncLines a, b;
        const bool fa = listing_func_lines(ix, f, &a), fb = listing_func_lines(ix, f, &b, true);
        if (fa != fb || (fa && (a.head != b.head || a.item != b.item || a.end != b.end))) {
            if (!bad++) CHECKF(false, "function %u: %u %u/%u/%u vs %u %u/%u/%u", f, fa, a.head, a.item, a.end, fb, b.head, b.item, b.end);
        }
        n += fb;
    }
    CHECKF(bad == 0, "%u functions differ", bad);
    return n;
}

// Walks every line once and checks the item coverage invariants; returns the number of item lines.
static u32 check_coverage(ListingIndex* ix) {
    u32 items = 0, range = 0;
    Rva expect = ix->range_count ? ix->ranges[0].start : 0;
    bool ok_cover = true, ok_sizes = true, ok_label = true;
    u32 last_label_rva = RVA_NONE;
    for (u32 i = 0; i < ix->line_count; ++i) {
        const LsLine* l = listing_line(ix, i);
        if (!l) { CHECKF(false, "line %u missing", i); return items; }
        if (l->kind == LK_LABEL) last_label_rva = l->rva;
        if (!lk_is_item(l->kind)) continue;
        ++items;
        if (l->size == 0) ok_sizes = false;
        // Next range?
        while (range < ix->range_count && expect >= ix->ranges[range].end) {
            ++range;
            if (range < ix->range_count) expect = ix->ranges[range].start;
        }
        if (l->rva != expect) {
            if (ok_cover) printf("  coverage gap: item at %X, expected %X\n", l->rva, expect);
            ok_cover = false;
        }
        if ((ix->an->bytes[l->rva] & BF_FUNC_START) && l->kind == LK_INSN && last_label_rva != l->rva) ok_label = false;
        expect = l->rva + l->size;
    }
    CHECK(ok_cover);
    CHECK(ok_sizes);
    CHECK(ok_label);
    return items;
}

static void check_fixture(const char* name) {
    Program p;
    if (!open_fixture(&p, name)) { CHECKF(false, "open %s", name); return; }
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    CHECK(analysis_run(&p, a, nullptr));
    ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
    CHECK(listing_build(ix, a, nullptr));
    CHECKF(ix->line_count > a->insn_count, "%s: %u lines for %u insns", name, ix->line_count, a->insn_count);
    CHECK(ix->chunk_count > 0);

    // Chunks tile the lines.
    bool tiled = true;
    for (u32 c = 0; c < ix->chunk_count; ++c) {
        const ListingChunk& ch = ix->chunks[c];
        if (ch.line_count == 0 || ch.line_count > LISTING_CHUNK_MAX) tiled = false;
        const u32 next = c + 1 < ix->chunk_count ? ix->chunks[c + 1].first_line : ix->line_count;
        if (ch.first_line + ch.line_count != next) tiled = false;
    }
    CHECK(tiled);
    const u32 items = check_coverage(ix);
    CHECK(items == ix->item_count);
    CHECKF(check_func_lines(ix) * 2 >= a->func_count, "%s: function spans", name);

    // Every instruction start maps to its own line; a byte inside an item maps to that item.
    u32 bad = 0;
    for (u32 i = 0; i < a->insn_count; i += 7) {
        const Insn& in = a->insns[i];
        const u32 line = listing_line_of(ix, in.rva);
        const LsLine* l = line != NONE ? listing_line(ix, line) : nullptr;
        if (!l || l->kind != LK_INSN || l->rva != in.rva) {
            // Overlapping decodes: the instruction lies inside an earlier one.
            if (!(l && l->rva < in.rva && in.rva < l->rva + l->size)) ++bad;
            continue;
        }
        if (in.len > 1) {
            Rva start;
            u32 size;
            if (!listing_item_at(ix, in.rva + 1, &start, &size) || start != in.rva) ++bad;
        }
    }
    CHECKF(bad == 0, "%s: %u instructions not found by address", name, bad);

    // Random access through the cache agrees with the sequential walk.
    u64 seed = 0x9E3779B97F4A7C15ull;
    bool same = true;
    for (u32 k = 0; k < 2000 && ix->line_count; ++k) {
        seed = seed * 6364136223846793005ull + 1442695040888963407ull;
        const u32 line = (u32)((seed >> 33) % ix->line_count);
        const LsLine copy = *listing_line(ix, line);
        listing_line(ix, (line * 7919u) % ix->line_count);      // churn the cache
        const LsLine* again = listing_line(ix, line);
        if (memcmp(&copy, again, sizeof(LsLine)) != 0) same = false;
    }
    CHECK(same);

    // Text: the entry instruction formats with a mnemonic token; tokens stay inside the text.
    ListingFormat fmt = { true };
    LsLineText t;
    bool toks_ok = true, saw_string = false, saw_func_label = false;
    for (u32 i = 0; i < ix->line_count; ++i) {
        const LsLine* l = listing_line(ix, i);
        listing_format(ix, l, &fmt, &t);
        for (u32 k = 0; k < t.tok_count; ++k)
            if (t.toks[k].start + t.toks[k].len > t.len) toks_ok = false;
        if (l->kind == LK_STRING && strstr(t.text, "db \"")) saw_string = true;
        if (l->kind == LK_LABEL && (a->bytes[l->rva] & BF_FUNC_START) && t.len > 1) saw_func_label = true;   // PDB names or sub_
    }
    CHECK(toks_ok);
    CHECK(saw_string);
    CHECK(saw_func_label);
    if (p.img.entry != RVA_NONE) {
        const u32 line = listing_line_of(ix, p.img.entry);
        listing_format(ix, listing_line(ix, line), &fmt, &t);
        bool mnem = false;
        for (u32 k = 0; k < t.tok_count; ++k) mnem |= t.toks[k].kind == LT_MNEMONIC || t.toks[k].kind == LT_CALL || t.toks[k].kind == LT_JUMP;
        CHECKF(mnem, "%s: entry line '%s'", name, t.text);
    }

    // Regions: functions alternate, padding / data / imports show up, a label line takes its item's region.
    u32 seen[LR_COUNT] = {};
    bool label_ok = true, alternate = true;
    u32 prev_func = NONE;
    u8 prev_reg = LR_NONE;
    for (u32 i = 0; i < ix->line_count; ++i) {
        const u8 r = listing_region(ix, i);
        if (r >= LR_COUNT) { CHECKF(false, "%s: region %u", name, r); break; }
        ++seen[r];
        const LsLine* l = listing_line(ix, i);
        if (l->kind == LK_LABEL) {
            const u32 item = listing_item_line(ix, i, 1);
            if (item != NONE && listing_region(ix, item) != r) label_ok = false;
        }
        if (l->kind == LK_INSN && (a->bytes[l->rva] & BF_FUNC_START)) {
            const u32 f = an_func_at(a, l->rva);
            // Back-to-back functions (no padding between): different tints.
            if (f != NONE && prev_func != NONE && f == prev_func + 1 && prev_reg != LR_NONE && prev_reg == r) alternate = false;
            prev_func = f;
        }
        if (lk_is_item(l->kind)) prev_reg = r;
    }
    CHECK(label_ok);
    CHECK(alternate);
    CHECKF(seen[LR_FUNC_A] && seen[LR_FUNC_B], "%s: function regions %u / %u", name, seen[LR_FUNC_A], seen[LR_FUNC_B]);
    CHECKF(seen[LR_PAD] > 0, "%s: no padding lines", name);
    CHECKF(seen[LR_DATA] > 0, "%s: no data lines", name);
    CHECKF(seen[LR_IMPORT] > 0, "%s: no import slots", name);
    CHECK(seen[LR_NONE] > 0);

    // Overview axis and classes.
    u64 classed = 0;
    for (u32 c = 0; c < BC_COUNT; ++c) classed += ix->class_bytes[c];
    CHECK(classed == ix->byte_count);
    CHECK(ix->bin_count > 0 && ix->bin_count <= OV_BINS_MAX);
    CHECK(ix->class_bytes[BC_CODE] > 0);
    bool round = true;
    for (u32 r = 0; r < ix->range_count; ++r) {
        const Rva mid = ix->ranges[r].start + (ix->ranges[r].end - ix->ranges[r].start) / 2;
        if (listing_rva_of_offset(ix, listing_offset_of(ix, mid)) != mid) round = false;
    }
    CHECK(round);
    bool entropy = false;
    for (u32 s = 0; s < p.img.seg_count; ++s) entropy |= ix->seg_entropy[s] > 1.0f;
    CHECK(entropy);

    listing_free(ix);
    free(ix);
    analysis_free(a);
    free(a);
    program_close(&p);
}

TEST(test_listing_fixtures, "listing line index") {
    check_fixture("basic_x64_o2.exe");
    check_fixture("basic_x86_o2.exe");
    check_fixture("dll_x64_o2.dll");
    check_fixture("cpp_x86_o2.exe");
}

// User edits: names add labels, comments add lines, data defines become dd items; recount keeps coverage.
TEST(test_listing_user_edits, "listing with database edits") {
    Program p;
    if (!open_fixture(&p, "basic_x64_o2.exe")) { CHECK(false); return; }
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
    Database db;
    CHECK(db_init(&db));
    CHECK(analysis_run(&p, a, nullptr) && listing_build(ix, a, nullptr));
    const u32 before = ix->line_count;
    // An instruction in the middle of the entry function (no label there), a data address in .rdata.
    const Rva code = p.img.entry + 4;
    const Segment* rdata = nullptr;
    for (u32 i = 0; i < p.img.seg_count; ++i)
        if (!strcmp(p.img.segs[i].name, ".rdata")) rdata = &p.img.segs[i];
    CHECK(rdata != nullptr);
    const Rva data = rdata ? rdata->rva + 0x40 : 0;
    CHECK(db_set_name(&db, code, "my_label", SRC_GUI));
    CHECK(db_set_comment(&db, code, CMT_PRE, "first line\nsecond line", SRC_GUI));
    CHECK(db_set_comment(&db, code, CMT_EOL, "end of line", SRC_GUI));
    CHECK(db_define(&db, data, 16, DEF_DATA, 4, SRC_GUI));
    CHECK(check_func_lines(ix) > 10);
    ix->db = &db;
    CHECK(listing_recount(ix));
    CHECK(ix->db_version == db.version);
    CHECK(check_func_lines(ix) > 10);
    {   // The partial recount matches walking every chunk again.
        const u32 n = ix->chunk_count, lines = ix->line_count;
        ListingChunk* part = (ListingChunk*)malloc((n ? n : 1) * sizeof(ListingChunk));
        if (part) memcpy(part, ix->chunks, n * sizeof(ListingChunk));
        CHECK(part && listing_recount(ix, true));
        CHECKF(ix->line_count == lines && ix->chunk_count == n, "%u/%u lines, %u/%u chunks", lines, ix->line_count,
               n, ix->chunk_count);
        CHECK(part && ix->chunk_count == n && !memcmp(part, ix->chunks, n * sizeof(ListingChunk)));
        free(part);
    }
    CHECKF(ix->line_count >= before + 4, "%u lines before, %u after", before, ix->line_count);  // label + 2 comments + data row
    check_coverage(ix);
    const ListingFormat fmt = { false };
    LsLineText t;
    const u32 line = listing_line_of(ix, code);
    listing_format(ix, listing_line(ix, line), &fmt, &t);
    CHECKF(strstr(t.text, "; end of line") != nullptr, "'%s'", t.text);
    listing_format(ix, listing_line(ix, line - 1), &fmt, &t);
    CHECKF(strstr(t.text, "; second line") != nullptr, "'%s'", t.text);
    listing_format(ix, listing_line(ix, line - 3), &fmt, &t);
    CHECKF(strstr(t.text, "my_label:") != nullptr, "'%s'", t.text);
    const LsLine* dl = listing_line(ix, listing_line_of(ix, data));
    CHECK(dl && dl->kind == LK_DATA && dl->rva == data && dl->size == 16 && dl->sub == 4);
    listing_format(ix, dl, &fmt, &t);
    CHECKF(strstr(t.text, "dd ") != nullptr, "'%s'", t.text);
    // Undo everything: back to the original count.
    while (db_undo(&db)) {}
    CHECK(listing_recount(ix));
    CHECK(ix->line_count == before);
    check_func_lines(ix);
    db_free(&db);
    listing_free(ix);
    free(ix);
    analysis_free(a);
    free(a);
    program_close(&p);
}

TEST(test_listing_registers, "listing register families") {
    CHECK(listing_reg_family("rax", 3) == listing_reg_family("al", 2));
    CHECK(listing_reg_family("EAX", 3) == listing_reg_family("ax", 2));
    CHECK(listing_reg_family("r8d", 3) == listing_reg_family("r8", 2));
    CHECK(listing_reg_family("r8", 2) != listing_reg_family("r9", 2));
    CHECK(listing_reg_family("xmm1", 4) == listing_reg_family("ymm1", 4));
    CHECK(listing_reg_family("xmm1", 4) != listing_reg_family("xmm2", 4));
    CHECK(listing_reg_family("rsp", 3) != 0 && listing_reg_family("spl", 3) == listing_reg_family("rsp", 3));
    CHECK(listing_reg_family("qword", 5) == 0);
    CHECK(listing_reg_family("sub_140001000", 13) == 0);
    CHECK(listing_reg_family("r16", 3) == 0);
}

// Mutated images: the index builds (or fails cleanly) and every line formats.
static bool listing_one(const u8* d, u64 size) {
    Program p;
    char err[256];
    if (!program_open_buffer(&p, d, size, "fuzz", err, sizeof(err))) return true;
    Analysis* a = (Analysis*)calloc(1, sizeof(Analysis));
    ListingIndex* ix = (ListingIndex*)calloc(1, sizeof(ListingIndex));
    if (a && analysis_run(&p, a, nullptr)) {
        if (listing_build(ix, a, nullptr)) {
            ListingFormat fmt = { true };
            LsLineText t;
            for (u32 i = 0; i < ix->line_count; ++i) listing_format(ix, listing_line(ix, i), &fmt, &t);
            listing_line_of(ix, 0);
            listing_line_of(ix, RVA_NONE - 1);
            listing_free(ix);
        }
        analysis_free(a);
    }
    free(ix);
    free(a);
    program_close(&p);
    return true;
}

TEST(test_listing_fuzz, "listing on mutated images") {
    char path[512];
    FILE* f = fopen(fixture_path("basic_x86_o2.exe", path, sizeof(path)), "rb");
    if (!f) { CHECK(false); return; }
    fseek(f, 0, SEEK_END);
    const long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    u8* orig = (u8*)malloc((size_t)size);
    u8* d = (u8*)malloc((size_t)size);
    const bool read = orig && d && fread(orig, 1, (size_t)size, f) == (size_t)size;
    fclose(f);
    CHECK(read);
    u64 s = 12345;
    for (u32 it = 0; read && it < 12; ++it) {
        memcpy(d, orig, (size_t)size);
        for (u32 k = 0; k < 24; ++k) {
            s ^= s << 13; s ^= s >> 7; s ^= s << 17;
            const u64 at = (s >> 8) % (u64)(it & 1 ? 1024 : size);
            d[at] = (u8)s;
        }
        CHECK(listing_one(d, (u64)size));
    }
    free(orig);
    free(d);
}
