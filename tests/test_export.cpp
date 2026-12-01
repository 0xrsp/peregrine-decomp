// Exports: listing, C header / pseudo-C hooks, project JSON (syntax-checked), BinExport2 (re-parsed with a minimal
// protobuf reader and checked against the analysis), symbol-map import.
#include "export/export.h"
#include "export/symmap.h"
#include "core/timer.h"
#include "test.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static bool open_fx(Program* p, Analysis* a, const char* file) {
    char path[1024], err[256];
    wchar_t wpath[1024];
    wide_from_utf8(wpath, 1024, fixture_path(file, path, sizeof(path)));
    if (!program_open(p, wpath, err, sizeof(err))) { CHECKF(false, "%s: %s", file, err); return false; }
    if (!analysis_run(p, a, nullptr)) { CHECKF(false, "%s: analysis failed", file); program_close(p); return false; }
    return true;
}

static const char* test_comment(void* user, Rva rva, u8 kind) {
    const Rva want = *(const Rva*)user;
    if (rva != want) return nullptr;
    return kind == EC_EOL ? "eol note" : kind == EC_FUNC ? "func note" : nullptr;
}

TEST(test_export_listing, "export: listing") {
    Program p = {};
    Analysis a = {};
    if (!open_fx(&p, &a, "basic_x64_o2.exe")) return;
    OutBuf out = {};
    ListingOpts o;
    Rva entry = p.img.entry;
    o.comment = test_comment;
    o.user = &entry;
    CHECK(export_listing(&a, &o, &out) && out.v.count > 100000);
    const char* t = out.v.data;
    CHECK(strstr(t, "; ---- segment .text") != nullptr);
    CHECK(strstr(t, "db \"peregrine fixture string\", 0") != nullptr);
    CHECK(strstr(t, "du \"peregrine wide string\", 0") != nullptr);
    CHECK(strstr(t, "; func note") != nullptr && strstr(t, "; eol note") != nullptr);
    CHECK(strstr(t, "dup(0x") != nullptr);
    char line[64];
    snprintf(line, sizeof(line), "%016llX  ", (unsigned long long)(p.img.base + entry));
    CHECK(strstr(t, line) != nullptr);
    // Every instruction appears once in a full listing.
    u32 lines = 0;
    for (const char* s = t; (s = strchr(s, '\n')); ++s) ++lines;
    CHECK(lines > a.insn_count);
    // A range: only the entry function.
    const u32 f = an_func_at(&a, entry);
    CHECK(f != NONE);
    if (f != NONE) {
        OutBuf small = {};
        ListingOpts r;
        r.from = a.funcs[f].start;
        r.to = a.funcs[f].end;
        r.bytes = false;
        CHECK(export_listing(&a, &r, &small) && small.v.count < 20000 && strstr(small.v.data, "==== function") != nullptr);
        CHECK(!strstr(small.v.data, "peregrine fixture string"));
        out_free(&small);
    }
    out_free(&out);
    analysis_free(&a);
    program_close(&p);
}

static bool fake_header(void*, OutBuf* out, char*, u32) {
    out_str(out, "typedef int fx_t;\n");
    return true;
}

static bool fake_decomp(void*, const Analysis* a, u32 func, OutBuf* out, char* err, u32 err_cap) {
    if (func % 2) { snprintf(err, err_cap, "odd"); return false; }
    out_printf(out, "void f%u(void) { /* %u blocks */ }\n", func, a->funcs[func].block_count);
    return true;
}

TEST(test_export_hooks, "export: C header / pseudo-C hooks") {
    Program p = {};
    Analysis a = {};
    if (!open_fx(&p, &a, "basic_x86_o2.exe")) return;
    OutBuf out = {};
    char err[256];
    CHECK(!export_c_header(&a, nullptr, nullptr, &out, err, sizeof(err)) && strstr(err, "types"));
    CHECK(export_c_header(&a, fake_header, nullptr, &out, err, sizeof(err)) && strstr(out.v.data, "#pragma once") && strstr(out.v.data, "fx_t"));
    out_free(&out);
    const u32 funcs[3] = { 0, 1, 2 };
    CHECK(!export_pseudo_c(&a, funcs, 3, nullptr, nullptr, &out, err, sizeof(err)));
    CHECK(export_pseudo_c(&a, funcs, 3, fake_decomp, nullptr, &out, err, sizeof(err)));
    CHECK(strstr(out.v.data, "void f0(void)") && strstr(out.v.data, "decompilation failed: odd") && strstr(out.v.data, "void f2(void)"));
    out_free(&out);
    analysis_free(&a);
    program_close(&p);
}

// ---- minimal JSON syntax checker ----

namespace {
struct JsonChk {
    const char* s;
    const char* end;
    bool bad;
};
}  // namespace

static void js_ws(JsonChk* j) { while (j->s < j->end && strchr(" \t\r\n", *j->s)) ++j->s; }

static bool js_value(JsonChk* j, u32 depth);

static bool js_string(JsonChk* j) {
    if (*j->s != '"') return false;
    ++j->s;
    while (j->s < j->end && *j->s != '"') {
        const u8 c = (u8)*j->s;
        if (c < 0x20) return false;
        if (c == '\\') {
            ++j->s;
            if (j->s >= j->end || !strchr("\"\\/bfnrtu", *j->s)) return false;
            if (*j->s == 'u') {
                for (u32 k = 1; k <= 4; ++k)
                    if (j->s + k >= j->end || !strchr("0123456789abcdefABCDEF", j->s[k])) return false;
                j->s += 4;
            }
        }
        ++j->s;
    }
    if (j->s >= j->end) return false;
    ++j->s;
    return true;
}

static bool js_value(JsonChk* j, u32 depth) {
    if (depth > 64) return false;
    js_ws(j);
    if (j->s >= j->end) return false;
    const char c = *j->s;
    if (c == '{' || c == '[') {
        ++j->s;
        js_ws(j);
        if (*j->s == (c == '{' ? '}' : ']')) { ++j->s; return true; }
        for (;;) {
            js_ws(j);
            if (c == '{') {
                if (!js_string(j)) return false;
                js_ws(j);
                if (*j->s != ':') return false;
                ++j->s;
            }
            if (!js_value(j, depth + 1)) return false;
            js_ws(j);
            if (*j->s == ',') { ++j->s; continue; }
            if (*j->s == (c == '{' ? '}' : ']')) { ++j->s; return true; }
            return false;
        }
    }
    if (c == '"') return js_string(j);
    if (!strncmp(j->s, "true", 4)) { j->s += 4; return true; }
    if (!strncmp(j->s, "false", 5)) { j->s += 5; return true; }
    if (!strncmp(j->s, "null", 4)) { j->s += 4; return true; }
    const char* b = j->s;
    if (*j->s == '-') ++j->s;
    while (j->s < j->end && *j->s >= '0' && *j->s <= '9') ++j->s;
    return j->s > b;
}

static u32 count_of(const char* s, const char* needle) {
    u32 n = 0;
    for (const char* p = s; (p = strstr(p, needle)); p += strlen(needle)) ++n;
    return n;
}

TEST(test_export_json, "export: project JSON") {
    Program p = {};
    Analysis a = {};
    if (!open_fx(&p, &a, "dll_x64_o2.dll")) return;
    OutBuf out = {};
    JsonExportOpts o;
    Rva entry = p.img.entry;
    o.comment = test_comment;
    o.user = &entry;
    CHECK(export_json(&a, &o, &out));
    JsonChk j = { out.v.data, out.v.data + out.v.count, false };
    const bool valid = js_value(&j, 0);
    js_ws(&j);
    CHECKF(valid && j.s == j.end, "JSON syntax error at offset %llu", (unsigned long long)(j.s - out.v.data));
    CHECK(count_of(out.v.data, "\"instructions\":") == a.func_count);
    CHECK(count_of(out.v.data, "\"ordinal\":") >= p.img.export_count);
    CHECK(strstr(out.v.data, "\"most_referenced\"") && strstr(out.v.data, "\"comments\"") && strstr(out.v.data, "eol note"));
    CHECK(strstr(out.v.data, "\"arch\":\"x64\"") || strstr(out.v.data, "\"arch\": \"x64\"") || strstr(out.v.data, "\"arch\":\"x86-64\""));
    out_free(&out);
    analysis_free(&a);
    program_close(&p);
}

// ---- minimal protobuf reader ----

namespace {
struct PbReader {
    const u8* p;
    const u8* end;
    bool bad;
};

struct PbField {
    u32 num, wire;
    u64 v;              // varint / fixed value
    const u8* data;     // length-delimited payload
    u64 len;
};
}  // namespace

static bool pb_varint_read(PbReader* r, u64* v) {
    u64 x = 0;
    for (u32 shift = 0; shift < 64; shift += 7) {
        if (r->p >= r->end) { r->bad = true; return false; }
        const u8 b = *r->p++;
        x |= (u64)(b & 0x7F) << shift;
        if (!(b & 0x80)) { *v = x; return true; }
    }
    r->bad = true;
    return false;
}

static bool pb_next(PbReader* r, PbField* f) {
    if (r->p >= r->end || r->bad) return false;
    u64 key;
    if (!pb_varint_read(r, &key)) return false;
    f->num = (u32)(key >> 3);
    f->wire = (u32)(key & 7);
    f->data = nullptr;
    f->len = 0;
    switch (f->wire) {
        case 0: return pb_varint_read(r, &f->v);
        case 1: if (r->end - r->p < 8) { r->bad = true; return false; } memcpy(&f->v, r->p, 8); r->p += 8; return true;
        case 5: if (r->end - r->p < 4) { r->bad = true; return false; } f->v = 0; memcpy(&f->v, r->p, 4); r->p += 4; return true;
        case 2:
            if (!pb_varint_read(r, &f->len) || f->len > (u64)(r->end - r->p)) { r->bad = true; return false; }
            f->data = r->p;
            r->p += f->len;
            return true;
        default: r->bad = true; return false;
    }
}

static PbReader sub_reader(const PbField& f) { return { f.data, f.data + f.len, false }; }

TEST(test_export_binexport, "export: BinExport2") {
    static const char* const files[] = { "basic_x64_o2.exe", "cpp_x86_o2.exe" };
    for (u32 fi = 0; fi < ARRAY_COUNT(files); ++fi) {
        Program p = {};
        Analysis a = {};
        if (!open_fx(&p, &a, files[fi])) continue;
        OutBuf out = {};
        char err[256];
        CHECKF(export_binexport(&a, &out, err, sizeof(err)), "%s", err);
        PbReader r = { (const u8*)out.v.data, (const u8*)out.v.data + out.v.count, false };
        u32 n_expr = 0, n_opnd = 0, n_mn = 0, n_insn = 0, n_bb = 0, n_fg = 0, n_vtx = 0, n_cedge = 0, n_sec = 0;
        bool meta = false, sorted = true, parents_ok = true, ranges_ok = true, addr_ok = true, idx_ok = true;
        u64 prev_vtx = 0, next_va = 0;
        PbField f;
        // Pass 1: table sizes.
        while (pb_next(&r, &f)) {
            switch (f.num) {
                case 2: ++n_expr; break;
                case 3: ++n_opnd; break;
                case 4: ++n_mn; break;
                case 5: ++n_insn; break;
                case 6: ++n_bb; break;
                default: break;
            }
        }
        CHECK(!r.bad);
        // Pass 2: contents.
        r = { (const u8*)out.v.data, (const u8*)out.v.data + out.v.count, false };
        u32 expr_i = 0, insn_i = 0;
        while (pb_next(&r, &f)) {
            PbReader s = sub_reader(f);
            PbField g;
            if (f.num == 1) {
                while (pb_next(&s, &g)) meta |= g.num == 3 && g.len >= 6 && !memcmp(g.data, "x86-", 4);
            } else if (f.num == 2) {
                while (pb_next(&s, &g))
                    if (g.num == 4 && (i64)g.v >= (i64)expr_i) parents_ok = false;
                ++expr_i;
            } else if (f.num == 3) {
                while (pb_next(&s, &g)) idx_ok &= g.num != 1 || g.v < n_expr;
            } else if (f.num == 5) {
                u64 va = next_va;
                u64 len = 0;
                while (pb_next(&s, &g)) {
                    if (g.num == 1) va = g.v;
                    if (g.num == 3) idx_ok &= g.v < n_mn;
                    if (g.num == 4) idx_ok &= g.v < n_opnd;
                    if (g.num == 5) len = g.len;
                }
                if (insn_i < a.insn_count) addr_ok &= va == p.img.base + a.insns[insn_i].rva && len == a.insns[insn_i].len;
                next_va = va + len;
                ++insn_i;
            } else if (f.num == 6) {
                while (pb_next(&s, &g)) {
                    PbReader q = sub_reader(g);
                    PbField h;
                    u64 b = 0, e = 0;
                    bool has_e = false;
                    while (pb_next(&q, &h)) {
                        if (h.num == 1) b = h.v;
                        if (h.num == 2) { e = h.v; has_e = true; }
                    }
                    if (!has_e) e = b + 1;
                    ranges_ok &= b < e && e <= n_insn;
                }
            } else if (f.num == 7) {
                ++n_fg;
                while (pb_next(&s, &g)) {
                    if (g.num == 1 || g.num == 3) idx_ok &= g.v < n_bb;
                    if (g.num == 2) {
                        PbReader q = sub_reader(g);
                        PbField h;
                        while (pb_next(&q, &h)) if (h.num <= 2) idx_ok &= h.v < n_bb;
                    }
                }
            } else if (f.num == 8) {
                while (pb_next(&s, &g)) {
                    PbReader q = sub_reader(g);
                    PbField h;
                    if (g.num == 1) {
                        ++n_vtx;
                        u64 addr = 0;
                        while (pb_next(&q, &h)) if (h.num == 1) addr = h.v;
                        sorted &= n_vtx == 1 || addr > prev_vtx;
                        prev_vtx = addr;
                    } else if (g.num == 2) {
                        ++n_cedge;
                    }
                }
            } else if (f.num == 13) {
                ++n_sec;
            }
            CHECK(!s.bad);
        }
        u32 fg_want = 0;
        for (u32 k = 0; k < a.func_count; ++k) fg_want += a.funcs[k].block_count != 0;
        CHECK(!r.bad && meta);
        CHECKF(n_insn == a.insn_count && n_bb == a.block_count && n_fg == fg_want, "%s: %u/%u insns %u/%u blocks %u/%u flow graphs",
               files[fi], n_insn, a.insn_count, n_bb, a.block_count, n_fg, fg_want);
        CHECK(n_vtx >= a.func_count && sorted && n_cedge > 100 && n_sec == p.img.seg_count);
        CHECK(parents_ok && ranges_ok && addr_ok && idx_ok);
        CHECK(n_mn > 50 && n_expr > 100 && n_opnd > 100);
        if (g_verbose)
            printf("  %s: %u bytes, %u insns, %u exprs, %u operands, %u mnemonics, %u vertices, %u call edges\n", files[fi],
                   out.v.count, n_insn, n_expr, n_opnd, n_mn, n_vtx, n_cedge);
        out_free(&out);
        analysis_free(&a);
        program_close(&p);
    }
}

TEST(test_export_bench_ntdll, "export: ntdll benchmark") {
    Program p = {};
    Analysis a = {};
    char err[256];
    if (!program_open(&p, L"C:\\Windows\\System32\\ntdll.dll", err, sizeof(err))) {
        printf("  (ntdll.dll not available, skipped)\n");
        return;
    }
    if (!analysis_run(&p, &a, nullptr)) { CHECK(false); program_close(&p); return; }
    OutBuf out = {};
    f64 t0 = timer_now();
    CHECK(export_binexport(&a, &out, err, sizeof(err)));
    const f64 bx = (timer_now() - t0) * 1000.0;
    const u32 bx_size = out.v.count;
    out_free(&out);
    t0 = timer_now();
    ListingOpts lo;
    CHECK(export_listing(&a, &lo, &out));
    const f64 li = (timer_now() - t0) * 1000.0;
    const u32 li_size = out.v.count;
    out_free(&out);
    t0 = timer_now();
    JsonExportOpts jo;
    CHECK(export_json(&a, &jo, &out));
    const f64 js = (timer_now() - t0) * 1000.0;
    printf("  ntdll: BinExport2 %.1f MB in %.0f ms, listing %.1f MB in %.0f ms, JSON %.1f MB in %.0f ms\n", bx_size / 1048576.0, bx,
           li_size / 1048576.0, li, out.v.count / 1048576.0, js);
    out_free(&out);
    analysis_free(&a);
    program_close(&p);
}

TEST(test_export_symmap, "export: symbol-map import") {
    // MSVC-style map from the fixture build, cross-checked with the test harness' own map reader.
    char path[1024], err[256];
    fixture_path("basic_x64_o2.map", path, sizeof(path));
    FILE* f = fopen(path, "rb");
    CHECK(f != nullptr);
    if (f) {
        fseek(f, 0, SEEK_END);
        const long size = ftell(f);
        fseek(f, 0, SEEK_SET);
        char* text = (char*)malloc((size_t)size + 1);
        const size_t got = fread(text, 1, (size_t)size, f);
        fclose(f);
        SymMap m;
        CHECK(symmap_parse(&m, text, got, SMF_AUTO, err, sizeof(err)) && m.format == SMF_MSVC_MAP);
        CHECK(m.map_base == 0x140000000ull && m.entries.count > 500);
        MapFile ref = {};
        CHECK(map_load(&ref, path));
        const Rva main_rva = map_find(&ref, "main");
        bool found = false;
        for (u32 i = 0; i < m.entries.count; ++i)
            if (!strcmp(symmap_name(&m, i), "main")) found = m.entries.data[i].va == ref.base + main_rva && m.entries.data[i].global;
        CHECK(main_rva != RVA_NONE && found);
        map_free(&ref);
        symmap_rebase(&m, 0x180000000ull);
        CHECK(m.map_base == 0x180000000ull);
        symmap_free(&m);
        free(text);
    }

    const char* nm =
        "0000000000401000 T _start\n"
        "0000000000401020 t helper function(int)\n"
        "                 U puts\n"
        "0000000000403000 D global_data\n"
        "0000000000404000 b local_bss\n";
    SymMap m;
    CHECK(symmap_parse(&m, nm, strlen(nm), SMF_AUTO, err, sizeof(err)) && m.format == SMF_NM && m.entries.count == 4);
    CHECK(m.entries.count == 4 && m.entries.data[0].va == 0x401000 && m.entries.data[0].kind == 'f' && m.entries.data[0].global);
    CHECK(m.entries.count == 4 && !strcmp(symmap_name(&m, 1), "helper function(int)") && !m.entries.data[1].global);
    CHECK(m.entries.count == 4 && m.entries.data[2].kind == 'd' && m.skipped == 0);
    symmap_free(&m);

    const char* list =
        "# comment\n"
        "0x140001000 main\n"
        "140001100:helper\n"
        "0x140001200 = with spaces name\n"
        "start 0x140001300\n"
        "garbage line here\n";
    CHECK(symmap_parse(&m, list, strlen(list), SMF_AUTO, err, sizeof(err)) && m.format == SMF_LIST);
    CHECK(m.entries.count == 4 && m.skipped == 1);
    if (m.entries.count == 4) {
        CHECK(m.entries.data[1].va == 0x140001100 && !strcmp(symmap_name(&m, 1), "helper"));
        CHECK(!strcmp(symmap_name(&m, 2), "with spaces name"));
        CHECK(m.entries.data[3].va == 0x140001300 && !strcmp(symmap_name(&m, 3), "start"));
    }
    symmap_free(&m);
    CHECK(!symmap_parse(&m, "nothing\nuseful\n", 15, SMF_AUTO, err, sizeof(err)));
    symmap_free(&m);
}
