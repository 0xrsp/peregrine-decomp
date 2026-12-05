// Per-function features for matching and the similarity corpus: hashes (exact, masked, mnemonics, CFG shape),
// instruction-class histogram, referenced strings / imports / constants, call graph, MinHash over masked n-grams.
#include "diff/internal.h"
#include "zc/sort.h"
#include "zc/timer.h"
#include <stdlib.h>
#include <string.h>

namespace {
struct IatSlot { Rva iat; u32 import; };

struct FeatScratch {
    Vec<u64> refs;                // per function, before sort / unique
    Vec<u64> shingles;
    Vec<u64> masked;              // per instruction masked hashes of the current function
    Vec<u16> mnem;
    Vec<u32> callees;
    Vec<u64> wl, wl_next;         // CFG labels
    Vec<u32> indeg;
    Vec<u32> dfs_stack;
    Vec<u8> dfs_state;            // 0 new, 1 on stack, 2 done
    Vec<u32> dfs_edge;            // next edge to visit per block
};
}   // namespace

static u32 find_iat(const IatSlot* s, u32 n, Rva rva) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (s[mid].iat < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && s[lo].iat == rva ? s[lo].import : NONE;
}

static u64 tag_ref(u8 kind, u64 h) { return ((u64)kind << 62) | (h & 0x3FFFFFFFFFFFFFFFull); }

static u64 string_hash(const Analysis* a, u32 s) {
    const StrLit& sl = a->strings[s];
    const Image* img = &a->prog->img;
    u64 bytes = (u64)sl.len * (sl.enc == STR_UTF16 ? 2 : 1);
    if (sl.rva >= img->mem_size) return 0;
    if (bytes > img->mem_size - sl.rva) bytes = img->mem_size - sl.rva;
    return hash_bytes(img->mem + sl.rva, bytes, 0x57 + sl.enc);
}

static u64 name_hash(const char* s) { return hash_bytes(s, strlen(s), 0x1A); }

template <class T> static bool vec_resize(Vec<T>* v, u32 n) {
    if (!vec_reserve(v, n)) return false;
    v->count = n;
    return true;
}

// Back edges by iterative DFS from the entry block + Weisfeiler-Lehman labels over the block graph.
static void cfg_features(const Analysis* a, const Func& f, FuncFeat* ff, FeatScratch* s) {
    const u32 nb = f.block_count;
    if (!nb) return;
    vec_resize(&s->indeg, nb);
    memset(s->indeg.data, 0, nb * sizeof(u32));
    u32 edges = 0;
    for (u32 i = 0; i < nb; ++i) {
        const Block& b = a->blocks[f.first_block + i];
        edges += b.edge_count;
        for (u32 e = 0; e < b.edge_count; ++e) {
            const u32 to = a->edges[b.first_edge + e].to - f.first_block;
            if (to < nb) ++s->indeg.data[to];
        }
    }
    ff->edge_count = edges;
    for (u32 i = 0; i < nb; ++i) {
        const Block& b = a->blocks[f.first_block + i];
        const u32 out = b.edge_count < 3 ? b.edge_count : 3, in = s->indeg.data[i] < 3 ? s->indeg.data[i] : 3;
        if (ff->deg[out] < 255) ++ff->deg[out];
        if (ff->deg[4 + in] < 255) ++ff->deg[4 + in];
    }

    // Loops = back edges (target on the DFS stack).
    vec_resize(&s->dfs_state, nb);
    vec_resize(&s->dfs_edge, nb);
    memset(s->dfs_state.data, 0, nb);
    memset(s->dfs_edge.data, 0, nb * sizeof(u32));
    s->dfs_stack.count = 0;
    const u32 entry = f.entry_block - f.first_block < nb ? f.entry_block - f.first_block : 0;
    vec_push(&s->dfs_stack, entry);
    s->dfs_state.data[entry] = 1;
    u32 loops = 0;
    while (s->dfs_stack.count) {
        const u32 cur = s->dfs_stack.data[s->dfs_stack.count - 1];
        const Block& b = a->blocks[f.first_block + cur];
        if (s->dfs_edge.data[cur] < b.edge_count) {
            const u32 to = a->edges[b.first_edge + s->dfs_edge.data[cur]++].to - f.first_block;
            if (to >= nb) continue;
            if (s->dfs_state.data[to] == 1) ++loops;
            else if (s->dfs_state.data[to] == 0) { s->dfs_state.data[to] = 1; vec_push(&s->dfs_stack, to); }
        } else {
            s->dfs_state.data[cur] = 2;
            --s->dfs_stack.count;
        }
    }
    ff->loop_count = loops;

    // WL: label = (out, in, kind of end); 3 refinement rounds with commutative sums over successors / predecessors.
    vec_resize(&s->wl, nb);
    vec_resize(&s->wl_next, nb);
    const u16 end_flags = BLK_RET | BLK_TAILCALL | BLK_NORETURN_CALL | BLK_SWITCH | BLK_TRAP | BLK_INDIRECT;
    for (u32 i = 0; i < nb; ++i) {
        const Block& b = a->blocks[f.first_block + i];
        s->wl.data[i] = hash_mix64(((u64)b.edge_count << 32) | ((u64)(s->indeg.data[i] < 15 ? s->indeg.data[i] : 15) << 16) |
                              (b.flags & end_flags) | (i == entry ? 0x8000u : 0));
    }
    for (u32 round = 0; round < 3; ++round) {
        for (u32 i = 0; i < nb; ++i) s->wl_next.data[i] = s->wl.data[i] * 31;
        for (u32 i = 0; i < nb; ++i) {
            const Block& b = a->blocks[f.first_block + i];
            for (u32 e = 0; e < b.edge_count; ++e) {
                const u32 to = a->edges[b.first_edge + e].to - f.first_block;
                if (to >= nb) continue;
                s->wl_next.data[i] += hash_mix64(s->wl.data[to] ^ 0x51);
                s->wl_next.data[to] += hash_mix64(s->wl.data[i] ^ 0x9D);
            }
        }
        for (u32 i = 0; i < nb; ++i) s->wl.data[i] = hash_mix64(s->wl_next.data[i]);
    }
    u64 sum = 0;
    for (u32 i = 0; i < nb; ++i) sum += hash_mix64(s->wl.data[i]);
    ff->h_cfg = hash_combine64(hash_combine64(sum, nb), edges);
}

static void free_scratch(FeatScratch* s) {
    vec_free(&s->refs); vec_free(&s->shingles); vec_free(&s->masked); vec_free(&s->mnem); vec_free(&s->callees);
    vec_free(&s->wl); vec_free(&s->wl_next); vec_free(&s->indeg); vec_free(&s->dfs_stack); vec_free(&s->dfs_state);
    vec_free(&s->dfs_edge);
}

bool feat_build(FeatSet* fs, const Analysis* a) {
    const f64 t0 = timer_now();
    *fs = {};
    fs->a = a;
    const Image* img = &a->prog->img;
    if (!arena_init(&fs->arena, 64 * GiB)) return false;
    fs->count = a->func_count;
    fs->f = arena_push_array<FuncFeat>(&fs->arena, a->func_count + 1);
    fs->minhash = arena_push_array<u32>(&fs->arena, (u64)a->func_count * DIFF_MINHASH + 1);
    if (!fs->f || !fs->minhash) { feat_free(fs); return false; }

    // IAT slot -> import, sorted.
    IatSlot* iat = (IatSlot*)malloc(((size_t)img->import_count + 1) * sizeof(IatSlot));
    IatSlot* iat_tmp = (IatSlot*)malloc(((size_t)img->import_count + 1) * sizeof(IatSlot));
    u32 iat_n = 0;
    for (u32 i = 0; iat && i < img->import_count; ++i) iat[iat_n++] = { img->imports[i].iat, i };
    if (iat && iat_tmp) radix_sort(iat, iat_tmp, iat_n, [](const IatSlot& s) { return s.iat; });
    free(iat_tmp);

    FeatScratch s = {};
    Vec<u64> refs = {};
    Vec<u32> callees = {};
    Vec<u32> calls = {};
    bool ok = iat != nullptr;
    for (u32 fi = 0; ok && fi < a->func_count; ++fi) {
        const Func& f = a->funcs[fi];
        FuncFeat* ff = &fs->f[fi];
        ff->start = f.start;
        ff->block_count = f.block_count;
        if (f.name) ff->name = f.name;
        else if (const Symbol* sym = program_symbol_at(a->prog, f.start)) ff->name = sym->name;
        s.refs.count = s.shingles.count = s.masked.count = s.mnem.count = s.callees.count = 0;
        if ((f.flags & FN_THUNK) && f.name) vec_push(&s.refs, tag_ref(REF_IMPORT, name_hash(f.name)));

        u64 h_exact = 0x45, h_masked = 0x4D, h_mnem = 0x4E;
        for (u32 bi = 0; bi < f.block_count; ++bi) {
            const Block& b = a->blocks[f.first_block + bi];
            ff->bytes += b.size;
            for (u32 ii = 0; ii < b.insn_count; ++ii) {
                const Insn& in = a->insns[b.first_insn + ii];
                InsnInfo info;
                insn_info(img, in.rva, &info);
                h_exact = hash_combine64(h_exact, info.h_exact);
                h_masked = hash_combine64(h_masked, info.h_masked);
                h_mnem = hash_combine64(h_mnem, info.mnemonic);
                if (ff->cls[info.cls] < 0xFFFF) ++ff->cls[info.cls];
                ++ff->insn_count;
                for (u32 k = 0; k < info.addr_count; ++k) ff->ext_addr |= info.addrs[k] < f.start || info.addrs[k] >= f.end;
                vec_push(&s.masked, info.h_fuzzy);
                vec_push(&s.mnem, info.mnemonic);
                for (u32 c = 0; c < info.const_count; ++c) vec_push(&s.refs, tag_ref(REF_CONST, hash_mix64(info.consts[c] ^ 0xC0)));

                if (in.target == RVA_NONE) continue;
                const u32 str = an_string_at(a, in.target);
                const u32 imp = str == NONE ? find_iat(iat, iat_n, in.target) : NONE;
                if (str != NONE) {
                    vec_push(&s.refs, tag_ref(REF_STRING, string_hash(a, str)));
                } else if (imp != NONE) {
                    const Import& im = img->imports[imp];
                    const u64 ref = tag_ref(REF_IMPORT, im.name ? name_hash(im.name) : hash_mix64(0x0D00u + im.ordinal));
                    vec_push(&s.refs, ref);
                    if (f.flags & FN_THUNK) ff->h_thunk = hash_combine64(ref, im.dll ? name_hash(im.dll) : 0) | 1;
                } else {
                    const u32 callee = an_func_at(a, in.target);
                    if (callee != NONE && callee != fi) {
                        vec_push(&s.callees, callee);
                        const Func& cf = a->funcs[callee];
                        if ((cf.flags & FN_THUNK) && cf.name) vec_push(&s.refs, tag_ref(REF_IMPORT, name_hash(cf.name)));
                    }
                }
            }
        }
        ff->h_exact = h_exact;
        ff->h_masked = h_masked;
        ff->h_mnem = h_mnem;
        cfg_features(a, f, ff, &s);

        // refs: sort + unique; set hashes for strings and imports
        if (s.refs.count > 1) {
            u64* tmp = (u64*)malloc(s.refs.count * sizeof(u64));
            if (tmp) radix_sort(s.refs.data, tmp, s.refs.count, [](u64 v) { return v; });
            free(tmp);
            vec_unique(&s.refs);
        }
        ff->first_ref = refs.count;
        u64 hs = 0, hi = 0;
        for (u32 i = 0; i < s.refs.count; ++i) {
            const u64 r = s.refs.data[i];
            ok &= vec_push(&refs, r);
            if (ref_kind(r) == REF_STRING) hs = hash_combine64(hs ? hs : 0x53, r);
            else if (ref_kind(r) == REF_IMPORT) hi = hash_combine64(hi ? hi : 0x49, r);
        }
        ff->ref_count = s.refs.count;
        ff->h_strings = hs;
        ff->h_imports = hi;

        ff->first_call = calls.count;
        ff->call_count = s.callees.count;
        for (u32 i = 0; i < s.callees.count; ++i) ok &= vec_push(&calls, s.callees.data[i]);
        if (s.callees.count > 1) {
            u32* tmp = (u32*)malloc(s.callees.count * sizeof(u32));
            if (tmp) radix_sort_u32(s.callees.data, tmp, s.callees.count);
            free(tmp);
            vec_unique(&s.callees);
        }
        ff->first_callee = callees.count;
        ff->callee_count = s.callees.count;
        for (u32 i = 0; i < s.callees.count; ++i) ok &= vec_push(&callees, s.callees.data[i]);

        // Shingles: masked instruction tokens + mnemonic trigrams.
        for (u32 i = 0; i < s.masked.count; ++i) vec_push(&s.shingles, s.masked.data[i] ^ 0x1111);
        for (u32 i = 0; i + 2 < s.mnem.count; ++i)
            vec_push(&s.shingles, hash_mix64(((u64)s.mnem.data[i] << 32) | ((u64)s.mnem.data[i + 1] << 16) | s.mnem.data[i + 2]));
        if (s.mnem.count < 3)
            for (u32 i = 0; i < s.mnem.count; ++i) vec_push(&s.shingles, hash_mix64(0x7700000000ull + s.mnem.data[i]));
        // Referenced strings / imports / constants survive optimization levels better than instruction sequences.
        for (u32 i = 0; i < s.refs.count; ++i) vec_push(&s.shingles, hash_mix64(s.refs.data[i] ^ 0x2222));
        minhash_build(s.shingles.data, s.shingles.count, fs->minhash + (u64)fi * DIFF_MINHASH);
    }
    free(iat);
    free_scratch(&s);

    // Copy the side tables into the arena; callers = inverted callee lists.
    fs->ref_total = refs.count;
    fs->callee_total = callees.count;
    fs->refs = arena_push_array<u64>(&fs->arena, refs.count + 1);
    fs->callees = arena_push_array<u32>(&fs->arena, callees.count + 1);
    fs->callers = arena_push_array<u32>(&fs->arena, callees.count + 1);
    fs->calls = arena_push_array<u32>(&fs->arena, calls.count + 1);
    fs->call_total = calls.count;
    ok &= fs->refs && fs->callees && fs->callers && fs->calls;
    if (ok) {
        memcpy(fs->refs, refs.data, refs.count * sizeof(u64));
        memcpy(fs->callees, callees.data, callees.count * sizeof(u32));
        memcpy(fs->calls, calls.data, calls.count * sizeof(u32));
        for (u32 fi = 0; fi < fs->count; ++fi)
            for (u32 k = 0; k < fs->f[fi].callee_count; ++k) ++fs->f[fs->callees[fs->f[fi].first_callee + k]].caller_count;
        u32 sum = 0;
        for (u32 fi = 0; fi < fs->count; ++fi) { fs->f[fi].first_caller = sum; sum += fs->f[fi].caller_count; fs->f[fi].caller_count = 0; }
        for (u32 fi = 0; fi < fs->count; ++fi)        // ascending caller ids per callee
            for (u32 k = 0; k < fs->f[fi].callee_count; ++k) {
                FuncFeat& c = fs->f[fs->callees[fs->f[fi].first_callee + k]];
                fs->callers[c.first_caller + c.caller_count++] = fi;
            }
        fs->caller_total = sum;
    }
    vec_free(&refs);
    vec_free(&callees);
    vec_free(&calls);
    if (!ok) { feat_free(fs); return false; }
    fs->ms = (timer_now() - t0) * 1000.0;
    return true;
}

void feat_free(FeatSet* fs) {
    arena_free(&fs->arena);
    *fs = {};
}

f32 feat_similarity(const FeatSet* fa, u32 a, const FeatSet* fb, u32 b, const u32* a_to_b_func) {
    const FuncFeat& x = fa->f[a];
    const FuncFeat& y = fb->f[b];
    if (x.h_masked == y.h_masked && x.h_cfg == y.h_cfg && x.insn_count == y.insn_count) return 1.0f;      // identical but for addresses
    f32 sum = 0, wsum = 0;
    auto add = [&](f32 v, f32 w) { sum += v * w; wsum += w; };
    add(minhash_similarity(feat_minhash(fa, a), feat_minhash(fb, b)), 3.0f);
    add(hist_similarity(x.cls, y.cls, DIFF_CLASSES), 1.5f);
    add(ratio_sim(x.insn_count, y.insn_count), 1.0f);
    const f32 cfg = (ratio_sim(x.block_count, y.block_count) + ratio_sim(x.edge_count, y.edge_count) +
                     ratio_sim(x.loop_count, y.loop_count) + (x.h_cfg == y.h_cfg ? 1.0f : 0.0f)) * 0.25f;
    add(cfg, 1.5f);
    if (x.ref_count || y.ref_count)
        add(sorted_jaccard_u64(fa->refs + x.first_ref, x.ref_count, fb->refs + y.first_ref, y.ref_count), 1.5f);
    if (a_to_b_func && (x.callee_count || y.callee_count)) {
        // Matched callees that agree, out of all callees on the larger side.
        u32 agree = 0, known = 0;
        for (u32 i = 0; i < x.callee_count; ++i) {
            const u32 m = a_to_b_func[fa->callees[x.first_callee + i]];
            if (m == NONE) continue;
            ++known;
            const u32* yc = fb->callees + y.first_callee;
            u32 lo = 0, hi = y.callee_count;
            while (lo < hi) { const u32 mid = (lo + hi) / 2; if (yc[mid] < m) lo = mid + 1; else hi = mid; }
            agree += lo < y.callee_count && yc[lo] == m;
        }
        if (known) add((f32)agree / (f32)(x.callee_count > y.callee_count ? x.callee_count : y.callee_count), 1.0f);
    }
    if (x.name && y.name) add(strcmp(x.name, y.name) == 0 ? 1.0f : 0.0f, 1.0f);
    return wsum > 0 ? sum / wsum : 0.0f;
}
