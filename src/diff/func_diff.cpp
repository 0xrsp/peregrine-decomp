// Block and instruction level diff of one matched function pair: blocks are matched by masked hash, then along CFG
// edges from matched blocks, then by mnemonic similarity near the same position; instructions of matched blocks are
// aligned by an LCS over mnemonics. The result is ordered for a side-by-side view.
#include "diff/internal.h"
#include <stdlib.h>
#include <string.h>

namespace {
struct Side {
    const Analysis* an;
    const Func* f;
    Vec<u64> ih;                  // per instruction: masked hash
    Vec<u16> im;                  // mnemonic
    Vec<Rva> irva;
    Vec<u32> bfirst;              // per block: first local instruction
    Vec<u64> bh;                  // per block: masked hash of its instructions
    Vec<u32> match;               // per block: local block of the other side, or NONE
};
}   // namespace

static bool side_build(Side* s, const Analysis* an, u32 func) {
    s->an = an;
    s->f = &an->funcs[func];
    const Image* img = &an->prog->img;
    bool ok = true;
    for (u32 bi = 0; bi < s->f->block_count; ++bi) {
        const Block& b = an->blocks[s->f->first_block + bi];
        ok &= vec_push(&s->bfirst, s->ih.count);
        u64 h = 0xB10C;
        for (u32 i = 0; i < b.insn_count; ++i) {
            const Insn& in = an->insns[b.first_insn + i];
            InsnInfo info;
            insn_info(img, in.rva, &info);
            ok &= vec_push(&s->ih, info.h_masked) && vec_push(&s->im, info.mnemonic) && vec_push(&s->irva, in.rva);
            h = hash_combine64(h, info.h_masked);
        }
        ok &= vec_push(&s->bh, h) && vec_push(&s->match, NONE);
    }
    ok &= vec_push(&s->bfirst, s->ih.count);        // sentinel
    return ok;
}

static void side_free(Side* s) {
    vec_free(&s->ih); vec_free(&s->im); vec_free(&s->irva); vec_free(&s->bfirst); vec_free(&s->bh); vec_free(&s->match);
}

static u32 block_insns(const Side* s, u32 b) { return s->bfirst.data[b + 1] - s->bfirst.data[b]; }

// LCS length table over mnemonics of block ra (A) and rb (B). Returns the LCS length; `dp` gets (n+1)*(m+1) cells
// when given. Falls back to 0 for blocks too large for the table.
static u32 lcs(const Side* sa, u32 ra, const Side* sb, u32 rb, Vec<u16>* dp) {
    const u32 n = block_insns(sa, ra), m = block_insns(sb, rb);
    if ((u64)(n + 1) * (m + 1) > (1u << 22) || n > 0xFFFE || m > 0xFFFE) return 0;
    if (!vec_reserve(dp, (n + 1) * (m + 1))) return 0;
    u16* t = dp->data;
    const u16* x = sa->im.data + sa->bfirst.data[ra];
    const u16* y = sb->im.data + sb->bfirst.data[rb];
    for (u32 j = 0; j <= m; ++j) t[j] = 0;
    for (u32 i = 1; i <= n; ++i) {
        u16* row = t + i * (m + 1);
        const u16* up = row - (m + 1);
        row[0] = 0;
        for (u32 j = 1; j <= m; ++j)
            row[j] = x[i - 1] == y[j - 1] ? (u16)(up[j - 1] + 1) : (up[j] > row[j - 1] ? up[j] : row[j - 1]);
    }
    return t[n * (m + 1) + m];
}

static f32 block_similarity(const Side* sa, u32 ra, const Side* sb, u32 rb, Vec<u16>* dp) {
    if (sa->bh.data[ra] == sb->bh.data[rb]) return 1.0f;
    const u32 n = block_insns(sa, ra), m = block_insns(sb, rb);
    if (!n || !m) return n == m ? 1.0f : 0.0f;
    return 2.0f * (f32)lcs(sa, ra, sb, rb, dp) / (f32)(n + m);
}

static void pair(Side* sa, u32 ra, Side* sb, u32 rb) {
    sa->match.data[ra] = rb;
    sb->match.data[rb] = ra;
}

// Successors (dir 0) of block x in A and y in B: an unmatched successor kind present once on each side is a match.
static u32 propagate_blocks(Side* sa, Side* sb, Vec<u16>* dp) {
    u32 found = 0;
    for (u32 ra = 0; ra < sa->match.count; ++ra) {
        const u32 rb = sa->match.data[ra];
        if (rb == NONE) continue;
        const Block& ba = sa->an->blocks[sa->f->first_block + ra];
        const Block& bb = sb->an->blocks[sb->f->first_block + rb];
        for (u32 e = 0; e < ba.edge_count; ++e) {
            const Edge& ea = sa->an->edges[ba.first_edge + e];
            const u32 ta = ea.to - sa->f->first_block;
            if (ta >= sa->match.count || sa->match.data[ta] != NONE) continue;
            u32 tb = NONE, same_kind = 0;
            for (u32 q = 0; q < bb.edge_count; ++q) {
                const Edge& eb = sb->an->edges[bb.first_edge + q];
                if (eb.kind != ea.kind) continue;
                ++same_kind;
                tb = eb.to - sb->f->first_block;
            }
            if (same_kind != 1 || tb >= sb->match.count || sb->match.data[tb] != NONE) continue;
            if (block_similarity(sa, ta, sb, tb, dp) < 0.3f) continue;
            pair(sa, ta, sb, tb);
            ++found;
        }
    }
    return found;
}

static void match_blocks(Side* sa, Side* sb, Vec<u16>* dp) {
    const u32 na = sa->bh.count, nb = sb->bh.count;
    // 1. unique identical blocks
    for (u32 ra = 0; ra < na; ++ra) {
        u32 hits_a = 0, hits_b = 0, rb_hit = NONE;
        for (u32 q = 0; q < na && hits_a < 2; ++q) hits_a += sa->bh.data[q] == sa->bh.data[ra];
        for (u32 q = 0; q < nb && hits_b < 2; ++q) if (sb->bh.data[q] == sa->bh.data[ra]) { ++hits_b; rb_hit = q; }
        if (hits_a == 1 && hits_b == 1 && sb->match.data[rb_hit] == NONE) pair(sa, ra, sb, rb_hit);
    }
    // 2. entry blocks correspond
    const u32 ea = sa->f->entry_block - sa->f->first_block, eb = sb->f->entry_block - sb->f->first_block;
    if (ea < na && eb < nb && sa->match.data[ea] == NONE && sb->match.data[eb] == NONE) pair(sa, ea, sb, eb);
    // 3. along edges
    while (propagate_blocks(sa, sb, dp)) {}
    // 4. remaining: best similarity, preferring the same relative position
    for (u32 ra = 0; ra < na; ++ra) {
        if (sa->match.data[ra] != NONE) continue;
        const u32 center = nb ? (u32)((u64)ra * nb / (na ? na : 1)) : 0;
        const u32 lo = na * nb > 4096 && center > 16 ? center - 16 : 0;
        const u32 hi = na * nb > 4096 && center + 17 < nb ? center + 17 : nb;
        u32 best = NONE;
        f32 best_s = 0.5f;
        for (u32 rb = lo; rb < hi; ++rb) {
            if (sb->match.data[rb] != NONE) continue;
            const f32 s = block_similarity(sa, ra, sb, rb, dp) - 0.002f * (f32)(rb > center ? rb - center : center - rb);
            if (s > best_s) { best_s = s; best = rb; }
        }
        if (best != NONE) pair(sa, ra, sb, best);
        while (propagate_blocks(sa, sb, dp)) {}
    }
}

static void emit_line(FuncDiff* d, Rva a, Rva b, u8 kind) {
    LineDiff l = { a, b, d->blocks.count - 1, kind };
    vec_push(&d->lines, l);
    switch (kind) {
        case LINE_SAME: ++d->same; break;
        case LINE_CHANGED: ++d->changed; break;
        case LINE_REMOVED: ++d->removed; break;
        default: ++d->added; break;
    }
}

static void emit_block(FuncDiff* d, const Side* sa, u32 ra, const Side* sb, u32 rb, Vec<u16>* dp, Vec<LineDiff>* tmp) {
    BlockMatch bm = { ra == NONE ? NONE : sa->f->first_block + ra, rb == NONE ? NONE : sb->f->first_block + rb, 0.0f };
    if (ra != NONE && rb != NONE) bm.score = block_similarity(sa, ra, sb, rb, dp);
    vec_push(&d->blocks, bm);
    if (rb == NONE) {
        for (u32 i = sa->bfirst.data[ra]; i < sa->bfirst.data[ra + 1]; ++i) emit_line(d, sa->irva.data[i], RVA_NONE, LINE_REMOVED);
        return;
    }
    if (ra == NONE) {
        for (u32 i = sb->bfirst.data[rb]; i < sb->bfirst.data[rb + 1]; ++i) emit_line(d, RVA_NONE, sb->irva.data[i], LINE_ADDED);
        return;
    }
    const u32 n = block_insns(sa, ra), m = block_insns(sb, rb);
    const u32 xa = sa->bfirst.data[ra], xb = sb->bfirst.data[rb];
    const bool have_table = lcs(sa, ra, sb, rb, dp) > 0 || !n || !m;
    if (!have_table) {          // too large (or nothing in common): pair positionally
        for (u32 i = 0; i < n || i < m; ++i) {
            if (i < n && i < m && sa->im.data[xa + i] == sb->im.data[xb + i]) {
                emit_line(d, sa->irva.data[xa + i], sb->irva.data[xb + i],
                          sa->ih.data[xa + i] == sb->ih.data[xb + i] ? LINE_SAME : LINE_CHANGED);
                continue;
            }
            if (i < n) emit_line(d, sa->irva.data[xa + i], RVA_NONE, LINE_REMOVED);
            if (i < m) emit_line(d, RVA_NONE, sb->irva.data[xb + i], LINE_ADDED);
        }
        return;
    }
    // Backtrack the LCS table into reversed lines, then append them in order.
    tmp->count = 0;
    const u16* t = dp->data;
    u32 i = n, j = m;
    while (i > 0 || j > 0) {
        if (i > 0 && j > 0 && sa->im.data[xa + i - 1] == sb->im.data[xb + j - 1] &&
            t[i * (m + 1) + j] == t[(i - 1) * (m + 1) + j - 1] + 1) {
            const u8 k = sa->ih.data[xa + i - 1] == sb->ih.data[xb + j - 1] ? LINE_SAME : LINE_CHANGED;
            vec_push(tmp, LineDiff{ sa->irva.data[xa + i - 1], sb->irva.data[xb + j - 1], 0, k });
            --i; --j;
        } else if (j > 0 && (i == 0 || t[i * (m + 1) + j - 1] >= t[(i - 1) * (m + 1) + j])) {
            vec_push(tmp, LineDiff{ RVA_NONE, sb->irva.data[xb + j - 1], 0, LINE_ADDED });
            --j;
        } else {
            vec_push(tmp, LineDiff{ sa->irva.data[xa + i - 1], RVA_NONE, 0, LINE_REMOVED });
            --i;
        }
    }
    for (u32 q = tmp->count; q-- > 0;) emit_line(d, tmp->data[q].a, tmp->data[q].b, tmp->data[q].kind);
}

bool func_diff(FuncDiff* d, const Analysis* a, u32 fa, const Analysis* b, u32 fb) {
    *d = {};
    if (fa >= a->func_count || fb >= b->func_count) return false;
    Side sa = {}, sb = {};
    Vec<u16> dp = {};
    Vec<LineDiff> tmp = {};
    bool ok = side_build(&sa, a, fa) && side_build(&sb, b, fb);
    if (ok) {
        match_blocks(&sa, &sb, &dp);
        // Display order: A's blocks by address; B-only blocks go before the next matched B block that follows them.
        u32 next_b = 0;
        for (u32 ra = 0; ra < sa.match.count; ++ra) {
            const u32 rb = sa.match.data[ra];
            if (rb != NONE)
                for (; next_b < rb; ++next_b)
                    if (sb.match.data[next_b] == NONE) emit_block(d, &sa, NONE, &sb, next_b, &dp, &tmp);
            emit_block(d, &sa, ra, &sb, rb, &dp, &tmp);
        }
        for (; next_b < sb.match.count; ++next_b)
            if (sb.match.data[next_b] == NONE) emit_block(d, &sa, NONE, &sb, next_b, &dp, &tmp);
    }
    side_free(&sa);
    side_free(&sb);
    vec_free(&dp);
    vec_free(&tmp);
    if (!ok) func_diff_free(d);
    return ok;
}

void func_diff_free(FuncDiff* d) {
    vec_free(&d->blocks);
    vec_free(&d->lines);
    *d = {};
}

const char* line_kind_name(u8 kind) {
    static const char* names[] = { "same", "changed", "removed", "added" };
    return kind < 4 ? names[kind] : "?";
}
