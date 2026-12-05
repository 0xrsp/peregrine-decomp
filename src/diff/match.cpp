// Function matching between two analyses in rounds (DESIGN.md §6.17): unique hashes and names first, then
// call-graph propagation from matched pairs, then a fuzzy remainder over MinHash LSH candidates.
// Every round only looks at functions that are still unmatched; ties are broken by function id (deterministic).
#include "diff/internal.h"
#include "zc/sort.h"
#include "zc/timer.h"
#include <stdlib.h>
#include <string.h>

namespace {
struct KeyEnt {
    u64 key;
    u32 id;
    u32 side;                     // 0 = A, 1 = B
};

struct Cand {
    f32 score;
    u32 a, b;
};

struct Matcher {
    DiffResult* r;
    DiffOptions opt;
    u32* fa2b;                    // function maps (NONE = unmatched)
    u32* fb2a;
    Vec<KeyEnt> keys, keys_tmp;
    Vec<Cand> cands, cands_tmp;
    Vec<u8> bad_a, bad_b;         // per function scratch flags (unique_ref_round)
};
}   // namespace

static const char* s_round_names[MR_COUNT] = {
    "exact", "exact-order", "name", "strings", "imports", "masked", "masked-order", "mnemonic", "cfg", "callgraph", "fuzzy",
};

const char* match_round_name(u8 round) { return round < MR_COUNT ? s_round_names[round] : "?"; }

static void add_match(Matcher* m, u32 a, u32 b, u8 round, f32 score) {
    DiffResult* r = m->r;
    const FuncFeat& x = r->fa.f[a];
    const FuncFeat& y = r->fb.f[b];
    DiffMatch dm = {};
    dm.a = a;
    dm.b = b;
    dm.round = round;
    dm.identical = x.h_masked == y.h_masked && x.h_cfg == y.h_cfg && x.insn_count == y.insn_count;
    dm.score = dm.identical ? 1.0f : score;
    if (!vec_push(&r->matches, dm)) return;
    r->a_to_b[a] = r->matches.count - 1;
    r->b_to_a[b] = r->matches.count - 1;
    m->fa2b[a] = b;
    m->fb2a[b] = a;
    ++r->per_round[round];
}

static f32 score_of(const Matcher* m, u32 a, u32 b) { return feat_similarity(&m->r->fa, a, &m->r->fb, b, m->fa2b); }

static void sort_keys(Matcher* m) {
    if (!vec_reserve(&m->keys_tmp, m->keys.count)) return;
    radix_sort(m->keys.data, m->keys_tmp.data, m->keys.count, [](const KeyEnt& k) { return k.key; });
}

// Groups the unmatched functions of both sides by key(); a group with one function per side is a match when the score
// reaches min_score; with `order_round` < MR_COUNT, equal-size groups (duplicates) are paired in address order.
template <class KeyFn> static u32 unique_round(Matcher* m, KeyFn key, u8 round, u8 order_round, f32 min_score) {
    DiffResult* r = m->r;
    m->keys.count = 0;
    for (u32 i = 0; i < r->fa.count; ++i)
        if (m->fa2b[i] == NONE) { const u64 k = key(r->fa.f[i]); if (k) vec_push(&m->keys, KeyEnt{ k, i, 0 }); }
    for (u32 i = 0; i < r->fb.count; ++i)
        if (m->fb2a[i] == NONE) { const u64 k = key(r->fb.f[i]); if (k) vec_push(&m->keys, KeyEnt{ k, i, 1 }); }
    sort_keys(m);
    u32 found = 0;
    const KeyEnt* k = m->keys.data;
    for (u32 i = 0; i < m->keys.count;) {
        u32 j = i, na = 0;
        while (j < m->keys.count && k[j].key == k[i].key) na += k[j++].side == 0;
        const u32 nb = j - i - na;          // A entries come first within a group (stable sort, A appended first)
        if (na == 1 && nb == 1) {
            const f32 s = score_of(m, k[i].id, k[i + 1].id);
            if (s >= min_score) { add_match(m, k[i].id, k[i + 1].id, round, s); ++found; }
        } else if (order_round < MR_COUNT && na == nb && na > 1 && na <= 256) {
            for (u32 q = 0; q < na; ++q) {
                add_match(m, k[i + q].id, k[i + na + q].id, order_round, score_of(m, k[i + q].id, k[i + na + q].id));
                ++found;
            }
        }
        i = j;
    }
    return found;
}

// One element of a function's reference list (a string / import) used by exactly one unmatched function per side.
static u32 unique_ref_round(Matcher* m, u8 kind, u8 round, f32 min_score) {
    DiffResult* r = m->r;
    m->keys.count = 0;
    for (u32 side = 0; side < 2; ++side) {
        const FeatSet* fs = side ? &r->fb : &r->fa;
        const u32* map = side ? m->fb2a : m->fa2b;
        for (u32 i = 0; i < fs->count; ++i) {
            if (map[i] != NONE) continue;
            const FuncFeat& f = fs->f[i];
            for (u32 q = 0; q < f.ref_count; ++q)
                if (ref_kind(fs->refs[f.first_ref + q]) == kind) vec_push(&m->keys, KeyEnt{ fs->refs[f.first_ref + q], i, side });
        }
    }
    sort_keys(m);
    m->cands.count = 0;
    const KeyEnt* k = m->keys.data;
    for (u32 i = 0; i < m->keys.count;) {
        u32 j = i, na = 0;
        while (j < m->keys.count && k[j].key == k[i].key) na += k[j++].side == 0;
        if (na == 1 && j - i == 2) vec_push(&m->cands, Cand{ 0, k[i].id, k[i + 1].id });
        i = j;
    }
    // Unique pairs; drop functions that would pair with different partners through different refs.
    if (!vec_reserve(&m->cands_tmp, m->cands.count)) return 0;
    radix_sort(m->cands.data, m->cands_tmp.data, m->cands.count, [](const Cand& c) { return ((u64)c.a << 32) | c.b; });
    u32 n = 0;
    for (u32 i = 0; i < m->cands.count; ++i) {
        const Cand& c = m->cands.data[i];
        if (!n || m->cands.data[n - 1].a != c.a || m->cands.data[n - 1].b != c.b) m->cands.data[n++] = c;
    }
    m->cands.count = n;
    u8* bad_a = m->bad_a.data;
    u8* bad_b = m->bad_b.data;
    for (u32 i = 0; i < n; ++i) bad_a[m->cands.data[i].a] = bad_b[m->cands.data[i].b] = 0;
    for (u32 i = 1; i < n; ++i)
        if (m->cands.data[i].a == m->cands.data[i - 1].a) bad_a[m->cands.data[i].a] = 1;
    for (u32 i = 0; i < n; ++i) bad_b[m->cands.data[i].b] += bad_b[m->cands.data[i].b] < 2;
    u32 found = 0;
    for (u32 i = 0; i < n; ++i) {
        const Cand& c = m->cands.data[i];
        if (bad_a[c.a] || bad_b[c.b] > 1 || m->fa2b[c.a] != NONE || m->fb2a[c.b] != NONE) continue;
        const f32 s = score_of(m, c.a, c.b);
        if (s >= min_score) { add_match(m, c.a, c.b, round, s); ++found; }
    }
    return found;
}

// For every matched pair, match its unmatched callees (and callers) to each other: mutual best scores.
static u32 propagate(Matcher* m) {
    DiffResult* r = m->r;
    u32 found = 0;
    u32 ca[32], cb[32];
    f32 sc[32 * 32];
    for (u32 mi = 0; mi < r->matches.count; ++mi) {
        const u32 a = r->matches.data[mi].a, b = r->matches.data[mi].b;
        for (u32 dir = 0; dir < 2; ++dir) {
            const FuncFeat& x = r->fa.f[a];
            const FuncFeat& y = r->fb.f[b];
            const u32* la = dir ? r->fa.callers + x.first_caller : r->fa.callees + x.first_callee;
            const u32* lb = dir ? r->fb.callers + y.first_caller : r->fb.callees + y.first_callee;
            const u32 nla = dir ? x.caller_count : x.callee_count, nlb = dir ? y.caller_count : y.callee_count;
            u32 na = 0, nb = 0;
            for (u32 i = 0; i < nla && na <= 32; ++i) if (m->fa2b[la[i]] == NONE) { if (na < 32) ca[na] = la[i]; ++na; }
            for (u32 i = 0; i < nlb && nb <= 32; ++i) if (m->fb2a[lb[i]] == NONE) { if (nb < 32) cb[nb] = lb[i]; ++nb; }
            if (!na || !nb || na > 32 || nb > 32) continue;
            for (u32 i = 0; i < na; ++i)
                for (u32 j = 0; j < nb; ++j) sc[i * 32 + j] = score_of(m, ca[i], cb[j]);
            for (u32 i = 0; i < na; ++i) {
                u32 bj = 0;
                for (u32 j = 1; j < nb; ++j) if (sc[i * 32 + j] > sc[i * 32 + bj]) bj = j;
                const f32 best = sc[i * 32 + bj];
                if (best < m->opt.callgraph_threshold) continue;
                bool mutual = true;
                for (u32 q = 0; q < na && mutual; ++q) mutual = q == i || sc[q * 32 + bj] < best;
                if (!mutual || m->fa2b[ca[i]] != NONE || m->fb2a[cb[bj]] != NONE) continue;
                add_match(m, ca[i], cb[bj], MR_CALLGRAPH, best);
                ++found;
            }
        }
    }
    return found;
}

// Call sequences of matched pairs: between two consecutive call sites whose targets are already matched to each other,
// a single unmatched target on each side is a match (BinDiff's call-sequence idea). Needs only a low score.
// Distinct unmatched targets of seq[from..to) in first-call order (at most 8; false when there are more).
static bool gap_targets(const u32* seq, u32 from, u32 to, const u32* map, u32* out, u32* n) {
    *n = 0;
    for (u32 q = from; q < to; ++q) {
        if (map[seq[q]] != NONE) continue;
        bool seen = false;
        for (u32 k = 0; k < *n && !seen; ++k) seen = out[k] == seq[q];
        if (seen) continue;
        if (*n == 8) return false;
        out[(*n)++] = seq[q];
    }
    return true;
}

static u32 call_sequence_round(Matcher* m) {
    DiffResult* r = m->r;
    u32 found = 0;
    for (u32 mi = 0; mi < r->matches.count; ++mi) {
        const FuncFeat& x = r->fa.f[r->matches.data[mi].a];
        const FuncFeat& y = r->fb.f[r->matches.data[mi].b];
        const u32* sa = r->fa.calls + x.first_call;
        const u32* sb = r->fb.calls + y.first_call;
        u32 i0 = 0, j0 = 0;
        for (u32 i = 0; i <= x.call_count; ++i) {
            u32 j = y.call_count;                           // anchor position in B (end of sequence at the end)
            if (i < x.call_count) {
                const u32 p = m->fa2b[sa[i]];
                if (p == NONE) continue;
                j = j0;
                while (j < y.call_count && sb[j] != p) ++j;
                if (j == y.call_count) continue;            // partner not called later in B: not an anchor
            }
            // Gap A = sa[i0..i), gap B = sb[j0..j): the same number of distinct unmatched functions on both sides are
            // paired in call order when every pair scores above a low threshold.
            u32 ga[8], gb[8], na = 0, nb = 0;
            const bool fit_a = gap_targets(sa, i0, i, m->fa2b, ga, &na);
            const bool fit_b = gap_targets(sb, j0, j, m->fb2a, gb, &nb);
            if (fit_a && fit_b && na && na == nb) {
                f32 s[8];
                bool all = true;
                for (u32 q = 0; q < na && all; ++q) all = (s[q] = score_of(m, ga[q], gb[q])) >= m->opt.callgraph_threshold * 0.75f;
                for (u32 q = 0; q < na && all; ++q) { add_match(m, ga[q], gb[q], MR_CALLGRAPH, s[q]); ++found; }
            }
            i0 = i + 1;
            j0 = j + 1;
        }
    }
    return found;
}

// Remainder: candidates share a MinHash band (16 bands of 4 slots); greedy by score above the threshold.
static u32 fuzzy_round(Matcher* m) {
    DiffResult* r = m->r;
    m->cands.count = 0;
    constexpr u32 BANDS = 16, ROWS = DIFF_MINHASH / BANDS;
    for (u32 band = 0; band < BANDS; ++band) {
        m->keys.count = 0;
        for (u32 side = 0; side < 2; ++side) {
            const FeatSet* fs = side ? &r->fb : &r->fa;
            const u32* map = side ? m->fb2a : m->fa2b;
            for (u32 i = 0; i < fs->count; ++i) {
                if (map[i] != NONE || !fs->f[i].insn_count) continue;
                const u32* mh = feat_minhash(fs, i) + band * ROWS;
                u64 h = band + 1;
                for (u32 q = 0; q < ROWS; ++q) h = hash_combine64(h, mh[q]);
                vec_push(&m->keys, KeyEnt{ h | 1, i, side });
            }
        }
        sort_keys(m);
        const KeyEnt* k = m->keys.data;
        for (u32 i = 0; i < m->keys.count;) {
            u32 j = i, na = 0;
            while (j < m->keys.count && k[j].key == k[i].key) na += k[j++].side == 0;
            const u32 nb = j - i - na;
            if (na && nb && na * nb <= 256)
                for (u32 p = 0; p < na; ++p)
                    for (u32 q = 0; q < nb; ++q) vec_push(&m->cands, Cand{ 0, k[i + p].id, k[i + na + q].id });
            i = j;
        }
    }
    if (!vec_reserve(&m->cands_tmp, m->cands.count)) return 0;
    radix_sort(m->cands.data, m->cands_tmp.data, m->cands.count, [](const Cand& c) { return ((u64)c.a << 32) | c.b; });
    u32 n = 0;
    for (u32 i = 0; i < m->cands.count; ++i) {
        Cand c = m->cands.data[i];
        if (n && m->cands.data[n - 1].a == c.a && m->cands.data[n - 1].b == c.b) continue;
        c.score = score_of(m, c.a, c.b);
        if (c.score >= m->opt.fuzzy_threshold) m->cands.data[n++] = c;
    }
    m->cands.count = n;
    radix_sort(m->cands.data, m->cands_tmp.data, n, [](const Cand& c) { return 0xFFFFFFFFu - (u32)(c.score * 1e6f); });
    u32 found = 0;
    for (u32 i = 0; i < n; ++i) {
        const Cand& c = m->cands.data[i];
        if (m->fa2b[c.a] != NONE || m->fb2a[c.b] != NONE) continue;
        add_match(m, c.a, c.b, MR_FUZZY, c.score);
        ++found;
    }
    return found;
}

static u32 propagate_all(Matcher* m) {
    u32 found = 0;
    for (;;) {
        u32 n = propagate(m);
        if (!n) n = call_sequence_round(m);
        if (!n) return found;
        found += n;
    }
}

static u64 name_key(const FuncFeat& f) { return f.name ? hash_bytes(f.name, strlen(f.name), 0x1A) | 1 : 0; }

static u64 cfg_key(const FuncFeat& f) {
    if (f.block_count < 3) return 0;                   // too little structure to be unique by shape
    u64 h = hash_combine64(f.h_cfg, f.loop_count);
    for (u32 i = 0; i < DIFF_CLASSES; ++i) h = hash_combine64(h, f.cls[i] / 4);      // coarse histogram
    return h | 1;
}

// Identical bytes only mean "same function" when they don't encode addresses: x86 `mov eax, offset X; ret` in A can
// equal another such function in B whose data moved to X. Those go through the masked rounds (+ address order).
static u64 exact_key(const FuncFeat& f) { return f.ext_addr ? 0 : f.h_exact | 1; }

static u32 hash_rounds(Matcher* m) {
    u32 found = 0;
    found += unique_round(m, exact_key, MR_EXACT, MR_COUNT, 0.0f);
    if (!m->opt.ignore_names) found += unique_round(m, name_key, MR_NAME, MR_COUNT, 0.0f);
    found += unique_round(m, [](const FuncFeat& f) { return f.h_thunk; }, MR_IMPORTS, MR_COUNT, 0.0f);
    found += unique_round(m, [](const FuncFeat& f) { return f.h_strings; }, MR_STRINGS, MR_COUNT, 0.3f);
    found += unique_ref_round(m, REF_STRING, MR_STRINGS, 0.3f);
    found += unique_round(m, [](const FuncFeat& f) { return f.h_imports; }, MR_IMPORTS, MR_COUNT, 0.35f);
    found += unique_ref_round(m, REF_IMPORT, MR_IMPORTS, 0.35f);
    found += unique_round(m, [](const FuncFeat& f) { return hash_combine64(f.h_masked, f.h_cfg) | 1; }, MR_MASKED, MR_COUNT, 0.0f);
    found += unique_round(m, [](const FuncFeat& f) { return f.insn_count >= 4 ? f.h_mnem | 1 : 0; }, MR_MNEMONIC, MR_COUNT, 0.5f);
    found += unique_round(m, cfg_key, MR_CFG, MR_COUNT, 0.6f);
    return found;
}

static u32 order_rounds(Matcher* m) {
    u32 found = unique_round(m, exact_key, MR_EXACT, MR_EXACT_ORDER, 0.0f);
    found += unique_round(m, [](const FuncFeat& f) { return hash_combine64(f.h_masked, f.h_cfg) | 1; }, MR_MASKED,
                          MR_MASKED_ORDER, 0.0f);
    return found;
}

bool diff_run(DiffResult* r, const Analysis* a, const Analysis* b, const DiffOptions* opt) {
    *r = {};
    r->a = a;
    r->b = b;
    const f64 t0 = timer_now();
    if (!feat_build(&r->fa, a) || !feat_build(&r->fb, b)) { diff_free(r); return false; }
    const f64 t1 = timer_now();
    r->ms_features = (t1 - t0) * 1000.0;

    Matcher m = {};
    m.r = r;
    m.opt.fuzzy_threshold = opt && opt->fuzzy_threshold > 0 ? opt->fuzzy_threshold : 0.55f;
    m.opt.callgraph_threshold = opt && opt->callgraph_threshold > 0 ? opt->callgraph_threshold : 0.40f;
    m.opt.ignore_names = opt && opt->ignore_names;
    if (m.opt.ignore_names) {
        for (u32 i = 0; i < r->fa.count; ++i) r->fa.f[i].name = nullptr;
        for (u32 i = 0; i < r->fb.count; ++i) r->fb.f[i].name = nullptr;
    }
    const u32 na = r->fa.count, nb = r->fb.count;
    r->a_to_b = arena_push_array<u32>(&r->fa.arena, na + 1);
    r->b_to_a = arena_push_array<u32>(&r->fb.arena, nb + 1);
    m.fa2b = arena_push_array<u32>(&r->fa.arena, na + 1);
    m.fb2a = arena_push_array<u32>(&r->fb.arena, nb + 1);
    if (!r->a_to_b || !r->b_to_a || !m.fa2b || !m.fb2a) { diff_free(r); return false; }
    memset(r->a_to_b, 0xFF, (na + 1) * sizeof(u32));
    memset(r->b_to_a, 0xFF, (nb + 1) * sizeof(u32));
    memset(m.fa2b, 0xFF, (na + 1) * sizeof(u32));
    memset(m.fb2a, 0xFF, (nb + 1) * sizeof(u32));
    if (!vec_reserve(&m.bad_a, na + 1) || !vec_reserve(&m.bad_b, nb + 1)) { diff_free(r); return false; }

    for (u32 pass = 0; pass < 8; ++pass) {
        u32 found = hash_rounds(&m);
        found += propagate_all(&m);
        if (!found) found += order_rounds(&m);
        if (!found) break;
    }
    if (fuzzy_round(&m)) {
        for (u32 pass = 0; pass < 4; ++pass) {
            u32 found = 0;
            found += propagate_all(&m);
            found += hash_rounds(&m) + fuzzy_round(&m);
            if (!found) break;
        }
    }

    for (u32 i = 0; i < na; ++i) if (m.fa2b[i] == NONE) vec_push(&r->unmatched_a, i);
    for (u32 i = 0; i < nb; ++i) if (m.fb2a[i] == NONE) vec_push(&r->unmatched_b, i);
    for (u32 i = 0; i < r->matches.count; ++i) r->changed += !r->matches.data[i].identical;
    vec_free(&m.keys);
    vec_free(&m.keys_tmp);
    vec_free(&m.cands);
    vec_free(&m.cands_tmp);
    vec_free(&m.bad_a);
    vec_free(&m.bad_b);
    r->ms_match = (timer_now() - t1) * 1000.0;
    return true;
}

void diff_free(DiffResult* r) {
    feat_free(&r->fa);
    feat_free(&r->fb);
    vec_free(&r->matches);
    vec_free(&r->unmatched_a);
    vec_free(&r->unmatched_b);
    *r = {};
}
