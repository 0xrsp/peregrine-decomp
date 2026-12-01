// Diffing (src/diff/): function matching against PDB names, version fixtures with known changes, block diff,
// annotation porting, a patched system DLL, the similarity corpus and the op-log merge.
#include "test.h"
#include "core/file.h"
#include "core/timer.h"
#include "diff/corpus.h"
#include "diff/diff.h"
#include "diff/oplog.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Loaded {
    Program p;
    Analysis a;
    ProcFile procs;
    bool ok;
};
}  // namespace

static bool load_fixture(Loaded* l, const char* exe) {
    *l = {};
    char path[1024], syms[1024], err[256];
    wchar_t wpath[1024];
    fixture_path(exe, path, sizeof(path));
    wide_from_utf8(wpath, 1024, path);
    CHECKF(program_open(&l->p, wpath, err, sizeof(err)), "%s: %s", exe, err);
    if (!l->p.img.mem) return false;
    if (!analysis_run(&l->p, &l->a, nullptr)) { program_close(&l->p); return false; }
    snprintf(syms, sizeof(syms), "%s", path);
    char* dot = strrchr(syms, '.');
    if (dot) strcpy(dot, ".syms.txt");
    procs_load(&l->procs, syms, &l->p.img);
    l->ok = true;
    return true;
}

static void unload(Loaded* l) {
    if (!l->ok) return;
    procs_free(&l->procs);
    analysis_free(&l->a);
    program_close(&l->p);
    *l = {};
}

static const char* pdb_name(const Loaded* l, u32 func) {
    const Proc* p = procs_at(&l->procs, l->a.funcs[func].start);
    return p ? l->procs.names + p->name : nullptr;
}

static u32 pdb_name_count(const Loaded* l, const char* name) {
    u32 n = 0;
    for (u32 i = 0; i < l->procs.count; ++i) n += !strcmp(l->procs.names + l->procs.procs[i].name, name);
    return n;
}

static u32 func_named(const Loaded* l, const char* name) {
    for (u32 i = 0; i < l->procs.count; ++i)
        if (!strcmp(l->procs.names + l->procs.procs[i].name, name)) return an_func_at(&l->a, l->procs.procs[i].rva);
    return NONE;
}

// Precision / recall of the function matches against PDB names (names unique in both PDBs only).
struct MatchScore { u32 truth, judged, correct, matches; f32 precision, recall; };

static MatchScore score_matches(const DiffResult* r, const Loaded* la, const Loaded* lb, bool user_only) {
    MatchScore s = {};
    s.matches = r->matches.count;
    for (u32 fa = 0; fa < la->a.func_count; ++fa) {
        const char* na = pdb_name(la, fa);
        if (!na || (user_only && strncmp(na, "fx_", 3) && strcmp(na, "main"))) continue;
        if (pdb_name_count(la, na) != 1 || pdb_name_count(lb, na) != 1 || func_named(lb, na) == NONE) continue;
        ++s.truth;
        const u32 fb = diff_partner_of_a(r, fa);
        if (fb == NONE) continue;
        const char* nb = pdb_name(lb, fb);
        if (!nb) continue;
        ++s.judged;
        s.correct += !strcmp(na, nb);
    }
    // Matches whose A side has a unique name but whose B side is a different named function also count as judged.
    for (u32 i = 0; i < r->matches.count; ++i) {
        const char* na = pdb_name(la, r->matches.data[i].a);
        const char* nb = pdb_name(lb, r->matches.data[i].b);
        if (!na || !nb || (user_only && strncmp(na, "fx_", 3) && strcmp(na, "main"))) continue;
        if (pdb_name_count(la, na) == 1 && pdb_name_count(lb, na) == 1 && func_named(lb, na) != NONE) continue;   // counted
        if (pdb_name_count(la, na) == 1 && pdb_name_count(lb, nb) == 1) { ++s.judged; }
    }
    s.precision = s.judged ? (f32)s.correct / s.judged : 1.0f;
    s.recall = s.truth ? (f32)s.correct / s.truth : 1.0f;
    return s;
}

static void print_rounds(const DiffResult* r) {
    printf("      rounds:");
    for (u32 i = 0; i < MR_COUNT; ++i)
        if (r->per_round[i]) printf(" %s %u", match_round_name((u8)i), r->per_round[i]);
    printf("\n");
}

TEST(test_diff_self, "diff self") {
    Loaded l;
    if (!load_fixture(&l, "basic_x64_o2.exe")) return;
    DiffResult r;
    CHECK(diff_run(&r, &l.a, &l.a, nullptr));
    CHECKF(r.matches.count == l.a.func_count, "matched %u of %u", r.matches.count, l.a.func_count);
    CHECK(r.unmatched_a.count == 0 && r.unmatched_b.count == 0 && r.changed == 0);
    u32 same_func = 0, exact = 0;
    for (u32 i = 0; i < r.matches.count; ++i) {
        same_func += r.matches.data[i].a == r.matches.data[i].b;
        exact += r.matches.data[i].score == 1.0f;
    }
    CHECKF(same_func == r.matches.count && exact == r.matches.count, "self diff: %u same, %u exact of %u", same_func, exact,
           r.matches.count);
    printf("  basic_x64_o2 self   %u functions, features %.1f ms, match %.1f ms\n", l.a.func_count, r.ms_features, r.ms_match);
    diff_free(&r);
    unload(&l);
}

static void opt_pair(const char* fa, const char* fb, f32 min_precision, f32 min_recall) {
    Loaded la, lb;
    if (!load_fixture(&la, fa)) return;
    if (!load_fixture(&lb, fb)) { unload(&la); return; }
    DiffResult r;
    DiffOptions opt = {};
    opt.ignore_names = true;      // PDB names would make this trivial: measure the structural matching
    CHECK(diff_run(&r, &la.a, &lb.a, &opt));
    const MatchScore all = score_matches(&r, &la, &lb, false);
    const MatchScore user = score_matches(&r, &la, &lb, true);
    printf("  %-14s vs %-14s funcs %u / %u  matched %u (changed %u)  precision %5.1f%%  recall %5.1f%% (%u names)  "
           "user fx_: precision %5.1f%% recall %5.1f%% (%u)  %.1f ms\n",
           fa, fb, la.a.func_count, lb.a.func_count, r.matches.count, r.changed, all.precision * 100, all.recall * 100, all.truth,
           user.precision * 100, user.recall * 100, user.truth, r.ms_features + r.ms_match);
    print_rounds(&r);
    if (g_verbose)
        for (u32 i = 0; i < r.matches.count; ++i) {
            const DiffMatch& m = r.matches.data[i];
            const char* na = pdb_name(&la, m.a);
            const char* nb = pdb_name(&lb, m.b);
            if (na && nb && strcmp(na, nb)) printf("      wrong %-30s -> %-30s %s %.2f\n", na, nb, match_round_name(m.round), m.score);
        }
    CHECKF(all.precision >= min_precision, "%s: precision %.3f < %.3f", fa, all.precision, min_precision);
    CHECKF(all.recall >= min_recall, "%s: recall %.3f < %.3f", fa, all.recall, min_recall);
    diff_free(&r);
    unload(&la);
    unload(&lb);
}

TEST(test_diff_opt_levels, "diff opt levels") {
    opt_pair("basic_x64_o2.exe", "basic_x64_od.exe", 0.99f, 0.97f);
    opt_pair("cpp_x64_o2.exe", "cpp_x64_od.exe", 0.99f, 0.98f);
}

// diff_a vs diff_b: exactly the edited functions are changed / removed / added; everything else is identical.
static void version_pair(const char* fa, const char* fb) {
    Loaded la, lb;
    if (!load_fixture(&la, fa)) return;
    if (!load_fixture(&lb, fb)) { unload(&la); return; }
    DiffResult r;
    DiffOptions opt = {};
    opt.ignore_names = true;
    CHECK(diff_run(&r, &la.a, &lb.a, &opt));
    const char* changed[] = { "fx_change_const", "fx_change_branch", "fx_change_loop", "main" };
    const char* removed[] = { "fx_old_crc", "fx_old_print" };
    const char* added[] = { "fx_new_sort", "fx_new_mean" };
    auto in = [](const char* n, const char* const* list, u32 count) {
        for (u32 i = 0; i < count; ++i) if (n && !strcmp(n, list[i])) return true;
        return false;
    };
    u32 seen_changed = 0, wrong = 0;
    for (u32 i = 0; i < r.matches.count; ++i) {
        const DiffMatch& m = r.matches.data[i];
        const char* na = pdb_name(&la, m.a);
        const char* nb = pdb_name(&lb, m.b);
        if ((na || nb) && (!na || !nb || strcmp(na, nb))) {
            ++wrong;
            CHECKF(false, "%s: %s matched to %s (%s)", fa, na ? na : "?", nb ? nb : "?", match_round_name(m.round));
        }
        const bool expect_changed = in(na, changed, ARRAY_COUNT(changed));
        if (expect_changed) ++seen_changed;
        CHECKF(expect_changed == !m.identical, "%s: %s should be %s (round %s, score %.2f)", fa, na ? na : "?",
               expect_changed ? "changed" : "identical", match_round_name(m.round), m.score);
    }
    CHECKF(seen_changed == ARRAY_COUNT(changed), "%s: %u of %u changed functions matched", fa, seen_changed,
           (u32)ARRAY_COUNT(changed));
    u32 seen_removed = 0, seen_added = 0;
    for (u32 i = 0; i < r.unmatched_a.count; ++i) {
        const char* n = pdb_name(&la, r.unmatched_a.data[i]);
        CHECKF(in(n, removed, ARRAY_COUNT(removed)), "%s: %s unmatched in A", fa, n ? n : "?");
        seen_removed += in(n, removed, ARRAY_COUNT(removed));
    }
    for (u32 i = 0; i < r.unmatched_b.count; ++i) {
        const char* n = pdb_name(&lb, r.unmatched_b.data[i]);
        CHECKF(in(n, added, ARRAY_COUNT(added)), "%s: %s unmatched in B", fb, n ? n : "?");
        seen_added += in(n, added, ARRAY_COUNT(added));
    }
    CHECK(seen_removed == ARRAY_COUNT(removed) && seen_added == ARRAY_COUNT(added));
    printf("  %-16s vs %-16s matched %u, changed %u, removed %u, added %u, wrong %u\n", fa, fb, r.matches.count, r.changed,
           r.unmatched_a.count, r.unmatched_b.count, wrong);
    print_rounds(&r);
    for (u32 i = 0; i < r.matches.count; ++i)
        if (!r.matches.data[i].identical)
            printf("      changed %-20s %-10s score %.2f\n", pdb_name(&la, r.matches.data[i].a), match_round_name(r.matches.data[i].round),
                   r.matches.data[i].score);

    // Block / instruction diff: identical functions have only SAME lines; fx_change_branch gained instructions.
    const u32 ga = func_named(&la, "fx_gcd"), gb = func_named(&lb, "fx_gcd");
    FuncDiff d;
    if (ga != NONE && gb != NONE && func_diff(&d, &la.a, ga, &lb.a, gb)) {
        CHECKF(d.changed == 0 && d.removed == 0 && d.added == 0 && d.same == la.a.funcs[ga].insn_count,
               "%s: fx_gcd lines same %u changed %u removed %u added %u", fa, d.same, d.changed, d.removed, d.added);
        func_diff_free(&d);
    }
    const u32 ba = func_named(&la, "fx_change_branch"), bb = func_named(&lb, "fx_change_branch");
    if (ba != NONE && bb != NONE && func_diff(&d, &la.a, ba, &lb.a, bb)) {
        CHECKF(d.added > 0 && d.same > 0, "%s: fx_change_branch lines same %u changed %u removed %u added %u", fa, d.same, d.changed,
               d.removed, d.added);
        u32 lines_a = 0, lines_b = 0;
        for (u32 i = 0; i < d.lines.count; ++i) { lines_a += d.lines.data[i].a != RVA_NONE; lines_b += d.lines.data[i].b != RVA_NONE; }
        CHECK(lines_a == la.a.funcs[ba].insn_count && lines_b == lb.a.funcs[bb].insn_count);
        printf("      fx_change_branch: %u blocks, lines same %u changed %u removed %u added %u\n", d.blocks.count, d.same,
               d.changed, d.removed, d.added);
        func_diff_free(&d);
    }

    // Annotation porting: function names by PDB, a comment inside a changed function, a data name on a string.
    Vec<Annotation> anns = {};
    for (u32 f = 0; f < la.a.func_count; ++f)
        if (const char* n = pdb_name(&la, f)) vec_push(&anns, Annotation{ la.a.funcs[f].start, ANN_FUNC_NAME, n });
    if (ba != NONE) {
        const Func& f = la.a.funcs[ba];
        const Block& b0 = la.a.blocks[f.entry_block];
        vec_push(&anns, Annotation{ la.a.insns[b0.first_insn].rva, ANN_COMMENT, "entry comment" });
    }
    u32 report_str = NONE;
    char text[256];
    for (u32 s = 0; s < la.a.string_count; ++s) {
        an_string_text(&la.a, s, text, sizeof(text));
        if (!strcmp(text, "report for %s: %d\\n")) report_str = s;
    }
    CHECK(report_str != NONE);
    if (report_str != NONE) vec_push(&anns, Annotation{ la.a.strings[report_str].rva, ANN_DATA_NAME, "g_report_fmt" });
    PortedAnnotation* out = (PortedAnnotation*)malloc((anns.count + 1) * sizeof(PortedAnnotation));
    const u32 ported = diff_port_annotations(&r, anns.data, anns.count, out);
    u32 right = 0, named = 0;
    for (u32 i = 0; i < anns.count; ++i) {
        const PortedAnnotation& o = out[i];
        if (o.kind == ANN_FUNC_NAME) {
            ++named;
            const u32 fb2 = o.dst == RVA_NONE ? NONE : an_func_at(&lb.a, o.dst);
            const char* nb = fb2 == NONE ? nullptr : pdb_name(&lb, fb2);
            if (in(o.text, removed, ARRAY_COUNT(removed))) CHECKF(o.status == PORT_UNMAPPED, "%s: %s ported", fa, o.text);
            else if (nb && !strcmp(nb, o.text)) ++right;
        } else if (o.kind == ANN_COMMENT) {
            CHECKF(o.status == PORT_CHANGED && o.dst != RVA_NONE && an_func_containing(&lb.a, o.dst) == bb, "%s: comment not ported",
                   fa);
        } else if (o.kind == ANN_DATA_NAME) {
            const u32 sb = o.dst == RVA_NONE ? NONE : an_string_at(&lb.a, o.dst);
            char tb[256] = "";
            if (sb != NONE) an_string_text(&lb.a, sb, tb, sizeof(tb));
            CHECKF(o.status == PORT_EXACT && !strcmp(tb, "report for %s: %d\\n"), "%s: data name ported to '%s' (%s)", fa, tb,
                   port_status_name(o.status));
        }
    }
    CHECKF(right + ARRAY_COUNT(removed) == named && ported > 0, "%s: %u of %u function names ported correctly", fa, right, named);
    printf("      ported %u of %u annotations (%u function names correct)\n", ported, anns.count, right);
    free(out);
    vec_free(&anns);
    diff_free(&r);
    unload(&la);
    unload(&lb);
}

TEST(test_diff_versions, "diff versions") {
    version_pair("diff_a_x64_o2.exe", "diff_b_x64_o2.exe");
    version_pair("diff_a_x86_o2.exe", "diff_b_x86_o2.exe");
}

// kernel32 x64 against a copy with one function's frame size and one immediate patched.
TEST(test_diff_patched_dll, "diff patched dll") {
    const wchar_t* path = L"C:\\Windows\\System32\\kernel32.dll";
    MappedFile f = {};
    if (!file_map(&f, path)) { printf("  (kernel32.dll not available, skipped)\n"); return; }
    u8* copy = (u8*)malloc(f.size);
    memcpy(copy, f.data, f.size);
    Program pa, pb;
    Analysis aa, ab;
    char err[256];
    CHECK(program_open(&pa, path, err, sizeof(err)));
    if (!analysis_run(&pa, &aa, nullptr)) { free(copy); file_unmap(&f); program_close(&pa); return; }
    // Patch the 4th function from the middle whose first instruction is `sub rsp, imm8` (48 83 EC xx).
    Rva patched = RVA_NONE;
    for (u32 i = aa.func_count / 2, seen = 0; i < aa.func_count; ++i) {
        const Rva s = aa.funcs[i].start;
        const u8* m = pa.img.mem + s;
        if (aa.funcs[i].insn_count < 20 || m[0] != 0x48 || m[1] != 0x83 || m[2] != 0xEC || m[3] > 0x70) continue;
        if (++seen < 4) continue;
        // file offset of the byte: find its segment
        for (u32 sgi = 0; sgi < pa.img.seg_count; ++sgi) {
            const Segment& sg = pa.img.segs[sgi];
            if (s + 3 >= sg.rva && s + 3 < sg.rva + sg.file_size) { copy[sg.file_off + (s + 3 - sg.rva)] += 8; patched = s; break; }
        }
        break;
    }
    CHECK(patched != RVA_NONE);
    // A second patch inside another function: flip a cmp immediate (83 F8 / 83 F9 imm8 -> imm8 ^ 1).
    Rva patched2 = RVA_NONE;
    for (u32 i = aa.func_count / 3; i < aa.func_count && patched2 == RVA_NONE; ++i) {
        if (aa.funcs[i].start == patched || aa.funcs[i].insn_count < 20) continue;
        const Func& fn = aa.funcs[i];
        for (u32 bi = 0; bi < fn.block_count && patched2 == RVA_NONE; ++bi) {
            const Block& b = aa.blocks[fn.first_block + bi];
            for (u32 k = 0; k < b.insn_count; ++k) {
                const Insn& in = aa.insns[b.first_insn + k];
                const u8* m = pa.img.mem + in.rva;
                if (in.len != 3 || m[0] != 0x83 || (m[1] != 0xF8 && m[1] != 0xF9)) continue;
                for (u32 sgi = 0; sgi < pa.img.seg_count; ++sgi) {
                    const Segment& sg = pa.img.segs[sgi];
                    if (in.rva + 2 >= sg.rva && in.rva + 2 < sg.rva + sg.file_size) {
                        copy[sg.file_off + (in.rva + 2 - sg.rva)] ^= 1;
                        patched2 = fn.start;
                        break;
                    }
                }
                break;
            }
        }
    }
    CHECK(patched2 != RVA_NONE);
    CHECK(program_open_buffer(&pb, copy, f.size, "kernel32-patched", err, sizeof(err)));
    if (analysis_run(&pb, &ab, nullptr)) {
        DiffResult r;
        CHECK(diff_run(&r, &aa, &ab, nullptr));
        u32 wrong = 0, changed_ok = 0;
        for (u32 i = 0; i < r.matches.count; ++i) {
            const DiffMatch& m = r.matches.data[i];
            wrong += aa.funcs[m.a].start != ab.funcs[m.b].start;
            const bool expect = aa.funcs[m.a].start == patched || aa.funcs[m.a].start == patched2;
            if (expect) changed_ok += !m.identical;
            else CHECKF(m.identical, "kernel32: %X changed", aa.funcs[m.a].start);
        }
        CHECKF(wrong == 0 && changed_ok == 2 && r.unmatched_a.count == 0 && r.unmatched_b.count == 0,
               "kernel32: wrong %u, changed found %u of 2, unmatched %u / %u", wrong, changed_ok, r.unmatched_a.count,
               r.unmatched_b.count);
        printf("  kernel32 patched    %u functions, %u matched, changed %u, features %.1f ms, match %.1f ms\n", aa.func_count,
               r.matches.count, r.changed, r.ms_features, r.ms_match);
        print_rounds(&r);
        diff_free(&r);
        analysis_free(&ab);
    }
    program_close(&pb);
    analysis_free(&aa);
    program_close(&pa);
    free(copy);
    file_unmap(&f);
}

struct ShortStr { char s[64]; };

// "amd64_..._31bf3856ad364e35_10.0.26100.1591_none_..." -> "10.0.26100.1591"
static ShortStr sxs_version(const wchar_t* dir_name) {
    ShortStr v = {};
    const wchar_t* p = wcsstr(dir_name, L"35_");
    if (!p) return v;
    p += 3;
    for (u32 i = 0; p[i] && p[i] != L'_' && i < 63; ++i) v.s[i] = (char)p[i];
    return v;
}

// Two real kernel32.dll versions from the component store (oldest and newest x64 copy), matched without names:
// exported functions with the same name in both are the ground truth.
TEST(test_diff_real_versions, "diff real versions") {
    const wchar_t* dir = L"C:\\Windows\\WinSxS\\";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(L"C:\\Windows\\WinSxS\\amd64_microsoft-windows-kernel32_31bf3856ad364e35_*", &fd);
    wchar_t first[MAX_PATH] = L"", last[MAX_PATH] = L"";
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
            if (!first[0] || wcscmp(fd.cFileName, first) < 0) wcscpy(first, fd.cFileName);
            if (!last[0] || wcscmp(fd.cFileName, last) > 0) wcscpy(last, fd.cFileName);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    if (!first[0] || !wcscmp(first, last)) { printf("  (fewer than two kernel32 versions in WinSxS, skipped)\n"); return; }
    wchar_t pa_path[MAX_PATH * 2], pb_path[MAX_PATH * 2];
    swprintf(pa_path, MAX_PATH * 2, L"%s%s\\kernel32.dll", dir, first);
    swprintf(pb_path, MAX_PATH * 2, L"%s%s\\kernel32.dll", dir, last);
    Program pa, pb;
    Analysis aa, ab;
    char err[256];
    if (!program_open(&pa, pa_path, err, sizeof(err))) return;
    if (!program_open(&pb, pb_path, err, sizeof(err))) { program_close(&pa); return; }
    if (analysis_run(&pa, &aa, nullptr)) {
        if (analysis_run(&pb, &ab, nullptr)) {
            DiffOptions opt = {};
            opt.ignore_names = true;
            DiffResult r;
            CHECK(diff_run(&r, &aa, &ab, &opt));
            u32 truth = 0, correct = 0;
            for (u32 i = 0; i < pa.img.export_count; ++i) {
                const Export& ea = pa.img.exports[i];
                const u32 fa = ea.name && ea.rva != RVA_NONE ? an_func_at(&aa, ea.rva) : NONE;
                if (fa == NONE) continue;
                u32 fb = NONE;
                for (u32 k = 0; k < pb.img.export_count && fb == NONE; ++k)
                    if (pb.img.exports[k].name && pb.img.exports[k].rva != RVA_NONE && !strcmp(pb.img.exports[k].name, ea.name))
                        fb = an_func_at(&ab, pb.img.exports[k].rva);
                if (fb == NONE) continue;
                ++truth;
                correct += diff_partner_of_a(&r, fa) == fb;
            }
            const f32 acc = truth ? (f32)correct / truth : 0.0f;
            printf("  kernel32 %s vs %s: %u / %u functions, matched %u (changed %u), exports by name %u / %u correct (%.1f%%), %.1f ms\n",
                   sxs_version(first).s, sxs_version(last).s, aa.func_count, ab.func_count, r.matches.count, r.changed, correct, truth,
                   acc * 100.0f, r.ms_features + r.ms_match);
            CHECKF(acc >= 0.99f, "kernel32 versions: export accuracy %.3f", acc);
            diff_free(&r);
            analysis_free(&ab);
        }
        analysis_free(&aa);
    }
    program_close(&pa);
    program_close(&pb);
}

TEST(test_diff_corpus, "diff corpus") {
    const char* files[] = { "basic_x64_o2.exe", "basic_x64_od.exe", "cpp_x64_o2.exe", "tls_seh_x64_o2.exe", "dll_x64_o2.dll" };
    Corpus c;
    corpus_init(&c);
    // files[0] is also the query program (kept loaded: analyses point at their Program, so it can't be moved).
    Loaded query;
    FeatSet qf = {};
    if (load_fixture(&query, files[0])) {
        CHECK(feat_build(&qf, &query.a));
        CHECK(corpus_add(&c, &qf, files[0], 3));
    }
    for (u32 i = 1; i < ARRAY_COUNT(files); ++i) {
        Loaded l;
        if (!load_fixture(&l, files[i])) continue;
        FeatSet fs;
        CHECK(feat_build(&fs, &l.a));
        CHECK(corpus_add(&c, &fs, files[i], 3));
        feat_free(&fs);
        unload(&l);
    }
    // Round trip through the file.
    wchar_t path[MAX_PATH], dir[MAX_PATH];
    GetTempPathW(MAX_PATH, dir);
    swprintf(path, MAX_PATH, L"%spg_corpus_test_%u.pgsim", dir, GetCurrentProcessId());
    CHECK(corpus_save(&c, path));
    Corpus c2;
    char err[128];
    CHECK(corpus_load(&c2, path, err, sizeof(err)));
    DeleteFileW(path);
    CHECK(c2.entries.count == c.entries.count && c2.progs.count == c.progs.count && c2.names.count == c.names.count);
    CHECK(corpus_index(&c2));
    if (query.ok) {
        u32 queried = 0, self_top = 0, exact_top = 0;
        const f64 t0 = timer_now();
        for (u32 f = 0; f < qf.count; ++f) {
            if (qf.f[f].insn_count < 3) continue;
            CorpusEntry q;
            corpus_entry_from(&q, &qf, f);
            CorpusHit hits[5];
            const u32 n = corpus_query(&c2, &q, hits, 5, 0.3f);
            ++queried;
            if (!n) continue;
            const CorpusEntry& top = c2.entries.data[hits[0].entry];
            self_top += top.prog == 0 && top.va == q.va;
            exact_top += hits[0].score == 1.0f;
        }
        const f64 ms = (timer_now() - t0) * 1000.0;
        printf("  corpus %u entries / %u programs; %u queries: top-1 identical %u (itself %u), %.3f ms per query\n",
               c2.entries.count, c2.progs.count, queried, exact_top, self_top, queried ? ms / queried : 0.0);
        CHECKF(exact_top == queried, "corpus: %u of %u queries found an identical function first", exact_top, queried);
    }
    // Corrupt input must be rejected, not crash.
    swprintf(path, MAX_PATH, L"%spg_corpus_bad_%u.pgsim", dir, GetCurrentProcessId());
    CHECK(corpus_save(&c, path));
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (h != INVALID_HANDLE_VALUE) {
        SetFilePointer(h, 20, nullptr, FILE_BEGIN);       // entry_count field
        const u32 huge = 0x7FFFFFFF;
        DWORD done;
        WriteFile(h, &huge, 4, &done, nullptr);
        CloseHandle(h);
        Corpus bad;
        CHECK(!corpus_load(&bad, path, err, sizeof(err)));
    }
    DeleteFileW(path);
    corpus_free(&c2);
    corpus_free(&c);
    feat_free(&qf);
    unload(&query);
}

// Cross-optimization-level corpus query: /O2 user functions against a corpus holding only the /Od build.
TEST(test_diff_corpus_cross, "diff corpus cross-opt") {
    Loaded od, o2;
    if (!load_fixture(&od, "basic_x64_od.exe")) return;
    if (!load_fixture(&o2, "basic_x64_o2.exe")) { unload(&od); return; }
    FeatSet fod, fo2;
    CHECK(feat_build(&fod, &od.a) && feat_build(&fo2, &o2.a));
    Corpus c;
    corpus_init(&c);
    corpus_add(&c, &fod, "basic_x64_od", 1);
    corpus_index(&c);
    u32 queried = 0, top1 = 0, top5 = 0;
    for (u32 f = 0; f < fo2.count; ++f) {
        const char* n = pdb_name(&o2, f);
        if (!n || strncmp(n, "fx_", 3) || func_named(&od, n) == NONE) continue;
        CorpusEntry q;
        corpus_entry_from(&q, &fo2, f);
        CorpusHit hits[5];
        const u32 k = corpus_query(&c, &q, hits, 5, 0.0f);
        ++queried;
        for (u32 i = 0; i < k; ++i) {
            const u32 fb = an_func_at(&od.a, (Rva)(c.entries.data[hits[i].entry].va - od.p.img.base));
            const char* nb = fb == NONE ? nullptr : pdb_name(&od, fb);
            if (nb && !strcmp(nb, n)) { top1 += i == 0; ++top5; break; }
        }
    }
    printf("  corpus cross-opt: %u fx_ functions of /O2 against /Od: top-1 %u, top-5 %u\n", queried, top1, top5);
    corpus_free(&c);
    feat_free(&fod);
    feat_free(&fo2);
    unload(&od);
    unload(&o2);
}

TEST(test_oplog_merge, "diff oplog merge") {
    const AnnOp base[] = {
        { 10, 0x1000, ANN_FUNC_NAME, "ann", "parse_header" },
        { 11, 0x2000, ANN_COMMENT, "ann", "checks the magic" },
    };
    const AnnOp a[] = {
        base[0], base[1],
        { 20, 0x1000, ANN_FUNC_NAME, "ann", "parse_hdr" },          // both rename 0x1000 differently: conflict
        { 21, 0x3000, ANN_LABEL, "ann", "retry" },                  // only a
        { 22, 0x4000, ANN_FUNC_NAME, "ann", "same_name" },          // both set the same value: no conflict
    };
    const AnnOp b[] = {
        base[0], base[1],
        { 25, 0x1000, ANN_FUNC_NAME, "bob", "read_header" },
        { 26, 0x2000, ANN_COMMENT, "bob", nullptr },                // only b removes the comment
        { 27, 0x4000, ANN_FUNC_NAME, "bob", "same_name" },
    };
    OpMerge m;
    CHECK(oplog_merge(a, ARRAY_COUNT(a), b, ARRAY_COUNT(b), &m));
    CHECK(m.shared == 2);
    CHECK(m.ops.count == 8);
    CHECKF(m.conflicts.count == 1, "conflicts %u", m.conflicts.count);
    if (m.conflicts.count == 1) {
        const OpConflict& c = m.conflicts.data[0];
        CHECK(c.rva == 0x1000 && c.kind == ANN_FUNC_NAME && c.winner == 1 && !strcmp(c.a.value, "parse_hdr") &&
              !strcmp(c.b.value, "read_header"));
    }
    bool ordered = true;
    for (u32 i = 1; i < m.ops.count; ++i) ordered &= m.ops.data[i - 1].time <= m.ops.data[i].time;
    CHECK(ordered);
    AnnOp state[8];
    const u32 n = oplog_final_state(m.ops.data, m.ops.count, state);
    CHECKF(n == 3, "final state %u", n);         // 0x1000 read_header, 0x3000 retry, 0x4000 same_name (0x2000 removed)
    if (n == 3) CHECK(!strcmp(state[0].value, "read_header") && state[1].rva == 0x3000 && state[2].rva == 0x4000);
    // Merging a log with itself: no conflicts, nothing new.
    OpMerge self;
    CHECK(oplog_merge(a, ARRAY_COUNT(a), a, ARRAY_COUNT(a), &self));
    CHECK(self.conflicts.count == 0 && self.ops.count == ARRAY_COUNT(a) && self.shared == ARRAY_COUNT(a));
    oplog_merge_free(&self);
    oplog_merge_free(&m);
}
