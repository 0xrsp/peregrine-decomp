// Basic blocks, edges and functions from the discovered instructions (DESIGN.md §6.5 steps 4, 6), plus noreturn
// inference and thunk / export naming.
#include "analysis/internal.h"
#include "core/jobs.h"
#include "core/timer.h"
#include "core/sort.h"
#include <stdio.h>

// Imports that never return. Calls to them end a block; a function whose every path ends in one is noreturn.
static const char* const NORETURN_IMPORTS[] = {
    "ExitProcess", "ExitThread", "FreeLibraryAndExitThread", "FatalExit", "FatalAppExitA", "FatalAppExitW",
    "RaiseFailFastException", "RtlExitUserProcess", "RtlExitUserThread", "RtlRaiseStatus", "RtlFatalListEntryError",
    "exit", "_exit", "_Exit", "abort", "quick_exit", "_invoke_watson", "_invalid_parameter_noinfo_noreturn",
    "_CxxThrowException", "__std_terminate", "terminate", "?terminate@@YAXXZ", "longjmp", "_longjmp",
    "__report_rangecheckfailure", "__report_gsfailure", "__fastfail", "_amsg_exit",
    "KeBugCheck", "KeBugCheckEx", "ExRaiseStatus", "ExRaiseAccessViolation", "ExRaiseDatatypeMisalignment",
    // ELF: libc / libstdc++ / libgcc / kernel
    "__libc_start_main", "__stack_chk_fail", "__stack_chk_fail_local", "__assert_fail", "__assert_perror_fail",
    "__fortify_fail", "__chk_fail", "__longjmp_chk", "siglongjmp", "pthread_exit", "err", "errx", "verr", "verrx",
    "__cxa_throw", "__cxa_rethrow", "__cxa_bad_cast", "__cxa_bad_typeid", "__cxa_pure_virtual", "__cxa_call_unexpected",
    "_Unwind_Resume", "_ZSt9terminatev", "__ubsan_handle_builtin_unreachable", "panic", "do_exit",
    // .NET NativeAOT runtime helpers (named by the nativeaot signature set, analysis/aot_program.cpp)
    "RhpThrowEx", "RhpThrowHwEx", "RhpRethrow", "RhpFallbackFailFast",
};

static bool is_noreturn_import(const char* name) {
    if (!name) return false;
    for (u32 i = 0; i < ARRAY_COUNT(NORETURN_IMPORTS); ++i)
        if (!strcmp(name, NORETURN_IMPORTS[i])) return true;
    return false;
}

bool is_noreturn_name(const char* name) { return is_noreturn_import(name); }

void collect_noreturn(Builder* b, Vec<Rva>* out) {
    out->count = 0;
    const Image* img = b->img;
    for (u32 i = 0; i < img->import_count; ++i)
        if (!img->imports[i].by_ordinal && is_noreturn_import(img->imports[i].name)) vec_push(out, img->imports[i].iat);
    // ELF PLT stubs ("exit@plt"): x86 PIC stubs jump through ebx, so the slot can't be followed.
    for (u32 i = 0; i < img->sym_count; ++i) {
        const ImgSym& s = img->syms[i];
        const size_t len = s.kind == ISYM_FUNC && s.name ? strlen(s.name) : 0;
        if (len <= 4 || len > 255 || strcmp(s.name + len - 4, "@plt")) continue;
        char base[256];
        memcpy(base, s.name, len - 4);
        base[len - 4] = 0;
        if (is_noreturn_import(base)) vec_push(out, s.rva);
    }
    for (u32 i = 0; i < b->funcs.count; ++i)
        if (b->funcs.data[i].flags & FN_NORETURN) vec_push(out, b->funcs.data[i].start);
    for (u32 i = 0; i < b->prog->pdb_noreturn_count; ++i) vec_push(out, b->prog->pdb_noreturn[i]);
    for (u32 i = 0; i < b->prog->dbg_noreturn_count; ++i) vec_push(out, b->prog->dbg_noreturn[i]);
    for (u32 i = 0; i < b->sig_hits.count; ++i)
        if (b->sig_hits.data[i].flags & SF_NORETURN) vec_push(out, b->sig_hits.data[i].rva);
    if (out->count < 2) return;
    Rva* tmp = (Rva*)malloc((size_t)out->count * sizeof(Rva));
    if (tmp) radix_sort_u32(out->data, tmp, out->count);
    free(tmp);
    vec_unique(out);
}

// Instruction starting exactly at `rva` (sorted instructions), or NONE.
u32 insn_index_of(const Builder* b, Rva rva) {
    if (b->pos_sorted && rva >= b->dc_lo && rva < b->dc_hi) {
        const u32 p = b->ins_pos[rva - b->dc_lo];
        return p ? p - 1 : NONE;
    }
    u32 lo = 0, hi = b->insns.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->insns.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->insns.count && b->insns.data[lo].rva == rva ? lo : NONE;
}

// Block starting exactly at `rva`, or NONE: the block of the instruction there, if it starts with it. Valid while
// insns[].block indexes b->blocks.
static u32 block_at(const Builder* b, Rva rva) {
    const u32 i = insn_index_of(b, rva);
    if (i == NONE) return NONE;
    const u32 bi = b->insns.data[i].block;
    return bi < b->blocks.count && b->blocks.data[bi].start == rva ? bi : NONE;
}

static u32 func_at(const Func* funcs, u32 n, Rva rva) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (funcs[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < n && funcs[lo].start == rva ? lo : NONE;
}

// func_at over all functions once blocks are reordered: every function start carries BF_FUNC_START (assign_blocks),
// and the function of the block starting there is almost always the one (else the search decides).
static u32 func_start_at(const Builder* b, Rva rva) {
    if (rva < b->img->mem_size && !(b->bytes[rva] & BF_FUNC_START)) return NONE;
    const u32 i = insn_index_of(b, rva);
    if (i != NONE) {
        const u32 bi = b->insns.data[i].block;
        const u32 f = bi < b->blocks.count ? b->blocks.data[bi].func : NONE;
        if (f < b->funcs.count && b->funcs.data[f].start == rva) return f;
    }
    return func_at(b->funcs.data, b->funcs.count, rva);
}

// First recovered switch case of the jump at `jmp` (cases sorted by jmp).
static u32 case_lower_bound(const Builder* b, Rva jmp) {
    u32 lo = 0, hi = b->cases.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->cases.data[mid].jmp < jmp) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static bool block_starts(const Builder* b, u32 i) {
    const Insn* insns = b->insns.data;
    if (i == 0 || (b->bytes[insns[i].rva] & BF_BLOCK_START)) return true;
    const Insn& prev = insns[i - 1];
    return prev.rva + prev.len != insns[i].rva || flow_ends_block(prev.flow);
}

namespace {
struct SplitJob {
    Builder* b;
    u32 lo, hi;                         // instructions, then blocks
    u32 base;                           // count pass: blocks starting in the range; fill pass: id of the first one
    u32 head;                           // first instruction of the range that starts a block (hi if none)
    u8 pass;                            // 0 count, 1 fill blocks, 2 edges
    Vec<Edge>* edges;                   // edge pass: this range's edges (first_edge relative to them)
};
}  // namespace

// Successor edges and end flags of blocks [lo, hi); every insns[].block is set.
static void block_edges(Builder* b, u32 lo, u32 hi, Vec<Edge>* edges) {
    const Insn* insns = b->insns.data;
    Block* blocks = b->blocks.data;
    const u32 nb = b->blocks.count;
    edges->count = 0;
    for (u32 bi = lo; bi < hi; ++bi) {
        Block* blk = &blocks[bi];
        const Insn& last = insns[blk->first_insn + blk->insn_count - 1];
        const Rva end = blk->start + blk->size;
        const u32 next = bi + 1 < nb && blocks[bi + 1].start == end ? bi + 1 : NONE;
        blk->first_edge = edges->count;
        auto edge = [&](u32 to, u8 kind) {
            if (to != NONE) vec_push(edges, Edge{ bi, to, kind });
        };
        switch (last.flow) {
            case FLOW_NONE: case FLOW_CALL: case FLOW_CALL_IND: edge(next, EDGE_FALL); break;
            case FLOW_JCC:
                if (last.target != RVA_NONE) edge(block_at(b, last.target), EDGE_COND_TAKEN);
                edge(next, EDGE_COND_FALL);
                break;
            case FLOW_JMP:
                if (last.target != RVA_NONE) edge(block_at(b, last.target), EDGE_JUMP);
                break;
            case FLOW_RET: blk->flags |= BLK_RET; break;
            case FLOW_TRAP: blk->flags |= BLK_TRAP; break;
            case FLOW_CALL_NORET: blk->flags |= BLK_NORETURN_CALL; break;
            case FLOW_JMP_IND: blk->flags |= last.target == RVA_NONE ? BLK_INDIRECT : BLK_TAILCALL; break;
            case FLOW_JMP_TABLE: {
                u32 c = case_lower_bound(b, last.rva);
                if (c == b->cases.count || b->cases.data[c].jmp != last.rva) { blk->flags |= BLK_INDIRECT; break; }
                blk->flags |= BLK_SWITCH;
                for (; c < b->cases.count && b->cases.data[c].jmp == last.rva; ++c) {
                    const u32 to = block_at(b, b->cases.data[c].target);
                    bool dup = false;
                    for (u32 e = blk->first_edge; e < edges->count; ++e) dup |= edges->data[e].to == to;
                    if (!dup) edge(to, EDGE_SWITCH);
                }
                break;
            }
            default: break;
        }
        blk->edge_count = (u16)(edges->count - blk->first_edge);
    }
}

static void split_range(void* p) {
    SplitJob* j = (SplitJob*)p;
    Builder* b = j->b;
    Insn* insns = b->insns.data;
    if (j->pass == 0) {
        u32 count = 0;
        j->head = j->hi;
        for (u32 i = j->lo; i < j->hi; ++i)
            if (block_starts(b, i)) {
                if (!count) j->head = i;
                ++count;
            }
        j->base = count;
        return;
    }
    if (j->pass == 2) {
        block_edges(b, j->lo, j->hi, j->edges);
        return;
    }
    // Instructions before `head` continue the block of the range before (split_blocks finishes that block).
    u32 bi = j->base - 1;
    for (u32 i = j->lo; i < j->hi; ++i) {
        const Insn& in = insns[i];
        if (i >= j->head && block_starts(b, i)) b->blocks.data[++bi] = Block{ in.rva, 0, i, 0, 0, 0, 0, NONE };
        if (i >= j->head) {
            Block* blk = &b->blocks.data[bi];
            ++blk->insn_count;
            blk->size = in.rva + in.len - blk->start;
        }
        insns[i].block = bi;
    }
}

// Splits the sorted instructions into blocks and links them (blocks sorted by start at this point). Large programs
// run it on jobs over instruction ranges (count, fill, edges per block range), with the result of one pass.
static bool split_blocks(Builder* b) {
    const u32 n = b->insns.count;
    b->blocks.count = 0;
    b->edges.count = 0;
    const u32 parts = n < 100000 ? 1 : job_threads(8);
    SplitJob jobs[8];
    Job handles[8] = {};
    auto run = [&](u8 pass) {
        for (u32 i = 0; i < parts; ++i) jobs[i].pass = pass;
        for (u32 i = 1; i < parts; ++i) job_start(&handles[i], split_range, &jobs[i]);
        split_range(&jobs[0]);
        for (u32 i = 1; i < parts; ++i) job_wait(&handles[i]);
    };
    for (u32 i = 0; i < parts; ++i)
        jobs[i] = { b, (u32)((u64)n * i / parts), (u32)((u64)n * (i + 1) / parts), 0, 0, 0, &b->edge_parts[i] };
    run(0);
    u32 nb = 0;
    for (u32 i = 0; i < parts; ++i) {
        const u32 c = jobs[i].base;
        jobs[i].base = nb;
        nb += c;
    }
    if (!vec_reserve(&b->blocks, nb + 1)) return false;
    b->blocks.count = nb;
    run(1);
    for (u32 i = 1; i < parts; ++i) {           // instructions continuing the block before the range
        const SplitJob& j = jobs[i];
        if (j.head == j.lo || !j.base) continue;
        Block* blk = &b->blocks.data[j.base - 1];
        const Insn& last = b->insns.data[j.head - 1];
        blk->insn_count += j.head - j.lo;
        blk->size = last.rva + last.len - blk->start;
    }
    // Edges by block ranges, joined in block order.
    for (u32 i = 0; i < parts; ++i) {
        jobs[i].lo = (u32)((u64)nb * i / parts);
        jobs[i].hi = (u32)((u64)nb * (i + 1) / parts);
    }
    run(2);
    u32 ne = 0;
    for (u32 i = 0; i < parts; ++i) ne += b->edge_parts[i].count;
    if (!vec_reserve(&b->edges, ne + 1)) return false;
    for (u32 i = 0; i < parts; ++i) {
        const Vec<Edge>& part = b->edge_parts[i];
        for (u32 bi = jobs[i].lo; bi < jobs[i].hi; ++bi) b->blocks.data[bi].first_edge += b->edges.count;
        if (part.count) memcpy(b->edges.data + b->edges.count, part.data, (size_t)part.count * sizeof(Edge));
        b->edges.count += part.count;
    }
    return true;
}

// Claims every block reachable from `entry` that no function owns yet, without entering other functions' starts.
static void claim(Builder* b, u32* owner, Vec<u32>* stack, u32 func, u32 entry) {
    const Block* blocks = b->blocks.data;
    stack->count = 0;
    vec_push(stack, entry);
    while (stack->count) {
        const u32 bi = stack->data[--stack->count];
        if (owner[bi] != NONE) continue;
        if (bi != entry && (b->bytes[blocks[bi].start] & BF_FUNC_START)) continue;
        owner[bi] = func;
        const Block& blk = blocks[bi];
        for (u32 e = 0; e < blk.edge_count; ++e) vec_push(stack, b->edges.data[blk.first_edge + e].to);
    }
}

// Owner the user asked for of an unclaimed block: the user function whose explicit end covers it, or for the
// start of a deleted function, the function owning the block before it. NONE when the user said nothing.
static u32 user_owner(Builder* b, const u32* owner, u32 bi, u32 nseeded) {
    const AnalysisOptions* o = b->opts;
    const Rva start = b->blocks.data[bi].start;
    for (u32 i = 0; i < o->func_count; ++i) {
        const UserFuncHint& h = o->funcs[i];
        if (h.end != RVA_NONE && start > h.start && start < h.end) {
            const u32 f = func_at(b->funcs.data, nseeded, h.start);
            if (f != NONE) return f;
        }
    }
    if (bi > 0 && is_user_deleted(b, start)) return owner[bi - 1];
    return NONE;
}

namespace {
struct SortKey {
    u64 key;
    u32 index;
};
struct CallRef {
    Rva target;
    u32 insn;
};
}  // namespace

// Every block gets an owner: functions claim in address order, then .pdata chunks go to their root function and
// whatever is left becomes an orphan function. Returns the owner per (start-sorted) block, indices into b->funcs.
static u32* assign_blocks(Builder* b) {
    const u32 nb = b->blocks.count;
    const Block* blocks = b->blocks.data;
    u32* owner = arena_push_array_raw<u32>(&b->scratch, nb ? nb : 1);
    if (!owner) return nullptr;
    memset(owner, 0xFF, (size_t)nb * sizeof(u32));

    // Seeds sorted by address with their reasons merged; only those that decoded become functions. Sorted as a
    // copy: b->seeds keeps the fixed seeds first for the next discovery round.
    const u32 ns = b->seeds.count;
    Seed* seeds = arena_push_array_raw<Seed>(&b->scratch, (u64)(ns ? ns : 1) * 2);
    if (!seeds) return nullptr;
    memcpy(seeds, b->seeds.data, (size_t)ns * sizeof(Seed));
    radix_sort(seeds, seeds + ns, ns, [](const Seed& s) { return s.rva; });
    b->funcs.count = 0;
    for (u32 i = 0; i < ns; ++i) {
        const Seed& s = seeds[i];
        if (b->funcs.count && b->funcs.data[b->funcs.count - 1].start == s.rva) {
            b->funcs.data[b->funcs.count - 1].flags |= s.flags;
            continue;
        }
        const u32 bi = block_at(b, s.rva);
        if (bi == NONE || is_user_deleted(b, s.rva)) continue;
        Func* f = vec_push(&b->funcs);
        if (!f) return nullptr;
        f->start = s.rva;
        f->flags = s.flags;
        f->entry_block = bi;
        b->bytes[s.rva] |= BF_FUNC_START;
    }

    Vec<u32> stack = {};
    const u32 nseeded = b->funcs.count;
    for (u32 fi = 0; fi < nseeded; ++fi) claim(b, owner, &stack, fi, b->funcs.data[fi].entry_block);
    // Code reached only through EH metadata belongs to the function holding the anchor instruction (eh.cpp).
    for (u32 i = 0; i < b->d.links.count * 2; ++i) {      // twice: a link may be anchored in another linked chunk
        const ChunkLink& l = b->d.links.data[i % b->d.links.count];
        const u32 bi = block_at(b, l.chunk);
        const u32 ai = insn_index_of(b, l.anchor);
        if (bi == NONE || ai == NONE || owner[bi] != NONE) continue;
        const u32 parent = owner[b->insns.data[ai].block];
        if (parent != NONE) claim(b, owner, &stack, parent, bi);
    }
    for (u32 bi = 0; bi < nb; ++bi) {
        if (owner[bi] != NONE) continue;
        // Unreached code inside a .pdata range (chained chunk, or an __except body inside its primary range) belongs
        // to the root function.
        const RtFunc* rt = image_rtfunc_at(b->img, blocks[bi].start);
        u32 root = rt ? func_at(b->funcs.data, nseeded, rt->root) : NONE;
        if (root == NONE) root = user_owner(b, owner, bi, nseeded);
        if (root != NONE) {
            claim(b, owner, &stack, root, bi);
            continue;
        }
        Func* f = vec_push(&b->funcs);
        if (!f) break;
        f->start = blocks[bi].start;
        f->flags = FN_ORPHAN;
        f->entry_block = bi;
        b->bytes[f->start] |= BF_FUNC_START;
        claim(b, owner, &stack, b->funcs.count - 1, bi);
    }
    vec_free(&stack);
    return owner;
}

// Reorders functions by start and blocks by (function, start); drops cross-function edges (tail calls).
static bool reorder(Builder* b, const u32* owner) {
    const u32 nf = b->funcs.count, nb = b->blocks.count;
    Arena* sa = &b->scratch;
    SortKey* keys = arena_push_array_raw<SortKey>(sa, (u64)(nf ? nf : 1) * 2);
    u32* fmap = arena_push_array_raw<u32>(sa, nf ? nf : 1);
    u32* bmap = arena_push_array_raw<u32>(sa, nb ? nb : 1);
    u32* order = arena_push_array_raw<u32>(sa, nb ? nb : 1);
    u32* at = arena_push_array<u32>(sa, (u64)nf + 1);
    Func* funcs = arena_push_array_raw<Func>(sa, nf ? nf : 1);
    if (!keys || !fmap || !bmap || !order || !at || !funcs || !vec_reserve(&b->blocks_spare, nb + 1) ||
        !vec_reserve(&b->edges_spare, b->edges.count + 1))
        return false;
    // Functions: orphans were appended out of order.
    for (u32 i = 0; i < nf; ++i) keys[i] = { b->funcs.data[i].start, i };
    radix_sort(keys, keys + nf, nf, [](const SortKey& k) { return (u32)k.key; });
    for (u32 i = 0; i < nf; ++i) {
        fmap[keys[i].index] = i;
        funcs[i] = b->funcs.data[keys[i].index];
    }
    // Blocks are in start order: grouping them by function (stable) gives (function, start).
    for (u32 i = 0; i < nb; ++i) {
        if (owner[i] >= nf) return false;
        ++at[fmap[owner[i]] + 1];
    }
    for (u32 f = 0; f < nf; ++f) at[f + 1] += at[f];
    for (u32 i = 0; i < nb; ++i) {
        bmap[i] = at[fmap[owner[i]]]++;
        order[bmap[i]] = i;
    }

    // On jobs: kept edges per block (cross-function ones become tail calls), their offsets, then blocks, edges and
    // instruction owners in place; functions own consecutive blocks [at[f-1], at[f]).
    Block* blocks = b->blocks_spare.data;
    Vec<Edge>* edges = &b->edges_spare;
    u32* first_edge = arena_push_array_raw<u32>(sa, (u64)nb + 1);
    if (!first_edge) return false;
    constexpr u32 RB = 1u << 14;
    job_for(nb, RB, 8, [&](u32 lo, u32 hi) {
        for (u32 nbi = lo; nbi < hi; ++nbi) {
            const u32 obi = order[nbi];
            const Block& ob = b->blocks.data[obi];
            u32 kept = 0;
            for (u32 e = 0; e < ob.edge_count; ++e) kept += owner[b->edges.data[ob.first_edge + e].to] == owner[obi];
            first_edge[nbi] = kept;
        }
    });
    u32 ne = 0;
    for (u32 nbi = 0; nbi < nb; ++nbi) {
        const u32 k = first_edge[nbi];
        first_edge[nbi] = ne;
        ne += k;
    }
    first_edge[nb] = ne;
    edges->count = ne;
    job_for(nb, RB, 8, [&](u32 lo, u32 hi) {
        // Zeroed first, then set by field: the padding is hashed and cached as bytes too.
        memset(edges->data + first_edge[lo], 0, (size_t)(first_edge[hi] - first_edge[lo]) * sizeof(Edge));
        for (u32 nbi = lo; nbi < hi; ++nbi) {
            const u32 obi = order[nbi];
            Block blk = b->blocks.data[obi];
            blk.func = fmap[owner[obi]];
            const u32 first = blk.first_edge, count = blk.edge_count;
            blk.first_edge = first_edge[nbi];
            u32 n = blk.first_edge;
            for (u32 e = 0; e < count; ++e) {
                const Edge& oe = b->edges.data[first + e];
                if (owner[oe.to] != owner[obi]) {
                    blk.flags |= BLK_TAILCALL;
                    continue;
                }
                Edge& ed = edges->data[n++];
                ed.from = nbi;
                ed.to = bmap[oe.to];
                ed.kind = oe.kind;
            }
            blk.edge_count = (u16)(n - blk.first_edge);
            for (u32 k = 0; k < blk.insn_count; ++k) b->insns.data[blk.first_insn + k].block = nbi;
            blocks[nbi] = blk;
        }
    });
    // `at` now holds each function's end block (the counting sort advanced it).
    job_for(nf, 4096, 8, [&](u32 lo, u32 hi) {
        for (u32 f = lo; f < hi; ++f) {
            Func& fn = funcs[f];
            const u32 bs = f ? at[f - 1] : 0, be = at[f];
            fn.block_count = 0;
            if (be > bs) fn.first_block = bs;
            for (u32 nbi = bs; nbi < be; ++nbi) {
                const Block& blk = blocks[nbi];
                ++fn.block_count;
                fn.insn_count += blk.insn_count;
                if (blk.start + blk.size > fn.end) fn.end = blk.start + blk.size;
            }
        }
    });
    for (u32 f = 0; f < nf; ++f) funcs[f].entry_block = bmap[funcs[f].entry_block];
    memcpy(b->funcs.data, funcs, (size_t)nf * sizeof(Func));
    const Vec<Block> tb = b->blocks_spare;     // the reordered tables become the live ones
    b->blocks_spare = b->blocks;
    b->blocks = tb;
    b->blocks.count = nb;
    b->blocks_spare.count = 0;
    const Vec<Edge> te = b->edges_spare;
    b->edges_spare = b->edges;
    b->edges = te;
    b->edges_spare.count = 0;
    return true;
}

// Caller evidence: a direct call that is the last instruction before int3 padding (`call f; int3; int3`, optionally
// `call f; nop; int3` with the padding reaching the next function). Compilers place nothing after a call to a
// function declared noreturn, so f is noreturn as its callers were compiled, even when its own code has a path that
// returns (MSVC's __scrt_fastfail after UnhandledExceptionFilter). A lone int3 followed by code is __debugbreak().
static bool call_before_padding(const Builder* b, const Insn& in) {
    const Image* img = b->img;
    u64 p = (u64)in.rva + in.len;
    if (p < img->mem_size && img->mem[p] == 0x90) ++p;      // `call f; nop` (x64: the return address stays inside)
    u64 q = p;
    while (q < img->mem_size && q - p < 64 && img->mem[q] == 0xCC) ++q;
    if (q == p) return false;
    if (q - p >= 2) return true;
    return q < img->mem_size && func_start_at(b, (Rva)q) != NONE;
}

// A function returns if some exit returns: ret, an unresolved indirect jump (assumed), a tail call to a
// function that returns or through a slot that isn't a noreturn import, or a path that just stops (bad code).
// Monotone fixpoint over all functions. Functions with caller evidence (call_before_padding) never return.
static void infer_noreturn(Builder* b) {
    const u32 nf = b->funcs.count;
    Func* funcs = b->funcs.data;
    const Block* blocks = b->blocks.data;
    const Insn* insns = b->insns.data;
    u8* returns = (u8*)calloc(nf ? nf : 1, 1);
    if (!returns) return;
    // forced: 1 = some call is followed by padding, 2 = some call is followed by code only its return reaches (the
    // next instruction in the same block, past a `nop` / lone int3 MSVC puts after calls: clang ends a failing
    // `__security_check_cookie` path with int3 too)
    u8* forced = (u8*)calloc(nf ? nf : 1, 1);
    if (!forced) { free(returns); return; }
    auto is_call = [](const Insn& in) { return (in.flow == FLOW_CALL || in.flow == FLOW_CALL_NORET) && in.target != RVA_NONE; };
    auto visit = [&](u32 i, u32 g) {        // the call insns[i] to function g
        const Insn& in = insns[i];
        if (g == NONE || forced[g] == 2) return;
        if (call_before_padding(b, in)) { forced[g] = 1; return; }
        if (in.flow != FLOW_CALL) return;
        u32 j = i + 1;
        while (j < b->insns.count && j < i + 3 && insns[j].rva == insns[j - 1].rva + insns[j - 1].len &&
               insns[j].len == 1 && insns[j].block == in.block &&
               (b->img->mem[insns[j].rva] == 0x90 || b->img->mem[insns[j].rva] == 0xCC))
            ++j;
        if (j < b->insns.count && insns[j].rva == insns[j - 1].rva + insns[j - 1].len && insns[j].block == in.block &&
            insns[j].flow != FLOW_TRAP)
            forced[g] = 2;
    };
    // Only the order of the calls to one callee matters (its first decisive call): grouped by target, in instruction
    // order inside a group, the callees are found by walking the sorted functions alongside.
    u32 nc = 0;
    for (u32 i = 0; i < b->insns.count; ++i) nc += is_call(insns[i]);
    CallRef* calls = arena_push_array_raw<CallRef>(&b->scratch, (u64)nc * 2 + 2);
    if (calls) {
        nc = 0;
        for (u32 i = 0; i < b->insns.count; ++i)
            if (is_call(insns[i])) calls[nc++] = { insns[i].target, i };
        radix_sort(calls, calls + nc, nc, [](const CallRef& c) { return c.target; });
        // On jobs: a callee's calls all go to the job holding its first one (callees are independent).
        job_for(nc, 1u << 14, 8, [&](u32 lo, u32 hi) {
            while (lo < hi && lo && calls[lo].target == calls[lo - 1].target) ++lo;
            while (hi < nc && hi > lo && calls[hi].target == calls[hi - 1].target) ++hi;
            if (lo >= hi) return;
            u32 f = 0, fh = nf;
            while (f < fh) {
                const u32 mid = (f + fh) / 2;
                if (funcs[mid].start < calls[lo].target) f = mid + 1;
                else fh = mid;
            }
            for (u32 k = lo; k < hi; ++k) {
                const Rva t = calls[k].target;
                while (f < nf && funcs[f].start < t) ++f;
                visit(calls[k].insn, f < nf && funcs[f].start == t ? f : NONE);
            }
        });
    } else {
        for (u32 i = 0; i < b->insns.count; ++i)
            if (is_call(insns[i])) visit(i, func_start_at(b, insns[i].target));
    }
    for (u32 f = 0; f < nf; ++f) forced[f] = forced[f] == 1;
    // Is `rva` the start of one of function f's own blocks?
    auto own_block = [&](u32 f, Rva rva) {
        u32 lo = funcs[f].first_block, hi = lo + funcs[f].block_count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (blocks[mid].start < rva) lo = mid + 1;
            else hi = mid;
        }
        return lo < funcs[f].first_block + funcs[f].block_count && blocks[lo].start == rva;
    };
    // Control leaves f for `rva`: returns if that function returns (unknown places count as returning).
    auto leaves_returning = [&](u32 f, Rva rva) {
        if (rva == RVA_NONE || own_block(f, rva)) return false;
        const u32 g = func_start_at(b, rva);
        return g == NONE || returns[g] != 0;
    };
    for (bool changed = true; changed;) {
        changed = false;
        for (u32 f = 0; f < nf; ++f) {
            if (returns[f] || forced[f]) continue;
            bool r = false;
            for (u32 bi = funcs[f].first_block; bi < funcs[f].first_block + funcs[f].block_count && !r; ++bi) {
                const Block& blk = blocks[bi];
                const Insn& last = insns[blk.first_insn + blk.insn_count - 1];
                const Rva end = blk.start + blk.size;
                if (blk.flags & (BLK_RET | BLK_INDIRECT)) {
                    r = true;
                } else if (blk.flags & BLK_TAILCALL) {
                    switch (last.flow) {
                        case FLOW_JMP_IND: r = !is_noreturn_target(b, last.target); break;
                        case FLOW_JMP: r = leaves_returning(f, last.target); break;
                        case FLOW_JCC: r = leaves_returning(f, last.target) || leaves_returning(f, end); break;
                        default: r = leaves_returning(f, end); break;     // falls into another function
                    }
                } else if (blk.edge_count == 0 && !(blk.flags & (BLK_TRAP | BLK_NORETURN_CALL))) {
                    r = true;   // flow stopped on bad code: don't claim noreturn
                }
            }
            if (r) { returns[f] = 1; changed = true; }
        }
    }
    for (u32 f = 0; f < nf; ++f)
        if (!returns[f]) funcs[f].flags |= FN_NORETURN;
    free(forced);
    free(returns);
}

// Export names (display form: demangled), and "j_<import>" for functions that are a single jump through an import
// slot.
static const SigHit* find_sig_hit(const SigHit* hits, u32 count, Rva rva) {
    u32 lo = 0, hi = count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (hits[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < count && hits[lo].rva == rva ? &hits[lo] : nullptr;
}

void name_functions_tables(const Program* prog, Arena* arena, Func* funcs, u32 func_count, const Block* blocks,
                           const Insn* insns, const SigHit* sig_hits, u32 sig_hit_count) {
    const Image* img = &prog->img;
    for (u32 f = 0; f < func_count; ++f) {
        Func* fn = &funcs[f];
        const Symbol* s = program_symbol_at(prog, fn->start);
        if (s && (s->kind == SYM_EXPORT || s->kind == SYM_FILE)) fn->name = s->display;    // file names beat j_ (name@plt)
        for (const Symbol* e = prog->syms + prog->sym_count; !fn->name && s && s < e && s->rva == fn->start; ++s)
            if (s->kind == SYM_PDB || s->kind == SYM_DEBUG) fn->name = s->display;  // debug-info name when there is no other
        if (!fn->name) {                                    // library signature: never over a file / debug name
            const SigHit* h = find_sig_hit(sig_hits, sig_hit_count, fn->start);
            if (h) {
                fn->name = h->display;
                fn->flags |= FN_SIG;
            }
        }
        if (!fn->block_count) continue;
        // One jump through an import slot, optionally behind endbr64 / endbr32 (IBT PLT stubs).
        const u32 first = blocks[fn->first_block].first_insn;
        const u8* code = img->mem + fn->start;
        const bool endbr = fn->insn_count == 2 && blocks[fn->first_block].insn_count == 2 &&
                           img->mem_size - fn->start >= 4 && code[0] == 0xF3 && code[1] == 0x0F && code[2] == 0x1E &&
                           (code[3] == 0xFA || code[3] == 0xFB);
        if (fn->insn_count != 1 && !endbr) continue;
        const Insn& in = insns[first + (endbr ? 1 : 0)];
        if (in.flow != FLOW_JMP_IND || in.target == RVA_NONE) continue;
        const Symbol* imp = program_symbol_at(prog, in.target);
        if (!imp || imp->kind != SYM_IMPORT) continue;
        fn->flags |= FN_THUNK;
        if (fn->name) continue;
        char tmp[300];
        const int len = snprintf(tmp, sizeof(tmp), "j_%s", imp->display);
        fn->name = arena_strdup(arena, tmp, (u64)(len < (int)sizeof(tmp) ? len : (int)sizeof(tmp) - 1));
    }
}

void name_functions(Builder* b) {
    name_functions_tables(b->prog, &b->a->arena, b->funcs.data, b->funcs.count, b->blocks.data, b->insns.data,
                          b->sig_hits.data, b->sig_hits.count);
}

namespace {
struct GatherJob {
    Builder* b;
    Insn* out;
    u32 lo, hi;                         // map slice
    u32 at;                             // count: entries in the slice; gather: their first sorted index
    bool fill, bad;
};
}  // namespace

// Map slice: counts its entries, or gathers their instructions and stores the sorted positions.
static void gather_slice(void* p) {
    GatherJob* j = (GatherJob*)p;
    u32* pos = j->b->ins_pos;
    const Insn* insns = j->b->insns.data;
    const u32 n = j->b->insns.count;
    if (!j->fill) {
        u32 count = 0;
        for (u32 i = j->lo; i < j->hi; ++i) {
            const u32 v = pos[i];
            if (!v) continue;
            j->bad |= v > n;
            ++count;
        }
        j->at = count;
        return;
    }
    u32 k = j->at;
    for (u32 i = j->lo; i < j->hi; ++i) {
        const u32 v = pos[i];
        if (!v) continue;
        j->out[k++] = insns[v - 1];
        pos[i] = k;
    }
}

// Gathers the instructions through the map on jobs (slices of the span: count, then copy). False when the map doesn't
// hold exactly the n instructions.
static bool gather_insns(Builder* b, Insn* out) {
    const u32 span = b->dc_hi - b->dc_lo, n = b->insns.count;
    const u32 parts = n < 100000 ? 1 : job_threads(8);
    GatherJob jobs[8];
    Job handles[8] = {};
    for (u32 i = 0; i < parts; ++i)
        jobs[i] = { b, out, (u32)((u64)span * i / parts), (u32)((u64)span * (i + 1) / parts), 0, false, false };
    for (u32 pass = 0; pass < 2; ++pass) {
        for (u32 i = 1; i < parts; ++i) job_start(&handles[i], gather_slice, &jobs[i]);
        gather_slice(&jobs[0]);
        for (u32 i = 1; i < parts; ++i) job_wait(&handles[i]);
        if (pass) break;
        u64 total = 0;
        for (u32 i = 0; i < parts; ++i) {
            if (jobs[i].bad) return false;
            const u32 c = jobs[i].at;
            jobs[i].at = (u32)total;
            jobs[i].fill = true;
            total += c;
        }
        if (total != n) return false;
    }
    return true;
}

// Instructions in address order. Every decoded address is unique; with the per-round position map (discover.cpp)
// they are gathered by one scan of the map, else radix-sorted. Same order either way. The map then holds the
// sorted positions; the other buffer is kept for the next round.
static bool sort_insns(Builder* b) {
    const u32 n = b->insns.count;
    if (!vec_reserve(&b->insns_spare, n ? n : 1)) return false;
    Insn* tmp = b->insns_spare.data;
    b->pos_sorted = b->ins_pos && gather_insns(b, tmp);
    if (b->pos_sorted) {
        const Vec<Insn> sorted = b->insns_spare;
        b->insns_spare = b->insns;
        b->insns = sorted;
        b->insns.count = n;
        b->insns_spare.count = 0;
    } else {
        radix_sort(b->insns.data, tmp, n, [](const Insn& in) { return in.rva; });
    }
    return true;
}

bool build_cfg(Builder* b) {
    const f64 t_cfg = timer_now();
    if (!b->scratch.base && !arena_init(&b->scratch, 64 * GiB)) return false;
    arena_reset(&b->scratch);           // per-round tables of the passes below
    if (!sort_insns(b)) return false;
    resolve_pic(b);
    SwitchCase* ctmp = (SwitchCase*)malloc((size_t)(b->cases.count ? b->cases.count : 1) * sizeof(SwitchCase));
    if (!ctmp) return false;
    radix_sort(b->cases.data, ctmp, b->cases.count, [](const SwitchCase& c) { return c.jmp; });   // stable: table order
    free(ctmp);
    if (!split_blocks(b)) return false;
    u32* owner = assign_blocks(b);
    if (!owner) return false;
    const bool ok = reorder(b, owner);
    pass_time(b, PASS_CFG, t_cfg);
    if (!ok) return false;
    const f64 t = timer_now();
    infer_noreturn(b);
    pass_time(b, PASS_NORETURN, t);
    return true;
}
