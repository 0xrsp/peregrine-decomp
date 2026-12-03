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
    u32 lo = 0, hi = b->insns.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->insns.data[mid].rva < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->insns.count && b->insns.data[lo].rva == rva ? lo : NONE;
}

// Block starting exactly at `rva`, or NONE. Uses an L2/L3-resident 64-byte page directory over blk_starts[] (~2-3
// u32 comparisons on one cache line instead of random misses into a 68 MB per-byte table).
static u32 block_at(const Builder* b, Rva rva) {
    if (b->blk_page && rva >= b->dc_lo && rva < b->dc_hi) {
        const u32 p = (rva - b->dc_lo) >> 6;
        const Rva* starts = b->blk_starts;
        u32 lo = b->blk_page[p];
        const u32 hi = b->blk_page[p + 1];
        for (; lo < hi; ++lo) {
            const Rva s = starts[lo];
            if (s >= rva) return s == rva ? lo : NONE;
        }
        return NONE;
    }
    u32 lo = 0, hi = b->blocks.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->blocks.data[mid].start < rva) lo = mid + 1;
        else hi = mid;
    }
    return lo < b->blocks.count && b->blocks.data[lo].start == rva ? lo : NONE;
}

// Block containing instruction starting at `rva` (start-sorted blocks, before reorder), or NONE.
static u32 block_containing(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->blocks.count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->blocks.data[mid].start <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return NONE;
    const Block& blk = b->blocks.data[lo - 1];
    return rva < blk.start + blk.size ? lo - 1 : NONE;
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
// and fn_page/fn_starts form an L2-resident 256-byte page directory.
static u32 func_start_at(const Builder* b, Rva rva) {
    if (rva < b->img->mem_size && !(b->bytes[rva] & BF_FUNC_START)) return NONE;
    if (b->fn_page && rva >= b->dc_lo && rva < b->dc_hi) {
        const u32 p = (rva - b->dc_lo) >> 8;
        const Rva* starts = b->fn_starts;
        u32 lo = b->fn_page[p];
        const u32 hi = b->fn_page[p + 1];
        for (; lo < hi; ++lo) {
            const Rva s = starts[lo];
            if (s >= rva) return s == rva ? lo : NONE;
        }
        return NONE;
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

static inline bool block_starts(const Insn* insns, const u8* bytes, u32 i) {
    if (i == 0) return true;
    const Insn& prev = insns[i - 1];
    const Rva rva = insns[i].rva;
    if (prev.rva + prev.len != rva || flow_ends_block(prev.flow)) return true;
    return (bytes[rva] & BF_BLOCK_START) != 0;
}

namespace {
struct SplitJob {
    Builder* b;
    u32 lo, hi;                         // instructions, then blocks
    u32 head;                           // first instruction of the range that starts a block (hi if none)
    u8 pass;                            // 0 build blocks in local vec, 1 edges
    Vec<Block>* blocks;
    Vec<Edge>* edges;                   // edge pass: this range's edges (first_edge relative to them)
};
}  // namespace

// Successor edges and end flags of blocks [lo, hi).
static void block_edges(Builder* b, u32 lo, u32 hi, Vec<Edge>* edges) {
    const Insn* insns = b->insns.data;
    Block* blocks = b->blocks.data;
    const u32 nb = b->blocks.count;
    edges->count = 0;
    vec_reserve(edges, (hi - lo) * 2 + 64);
    for (u32 bi = lo; bi < hi; ++bi) {
        Block* blk = &blocks[bi];
        const Insn& last = insns[blk->first_insn + blk->insn_count - 1];
        const Rva end = blk->start + blk->size;
        const u32 next = bi + 1 < nb && blocks[bi + 1].start == end ? bi + 1 : NONE;
        blk->first_edge = edges->count;
        auto edge = [&](u32 to, u8 kind) {
            if (to != NONE) {
                if (edges->count < edges->cap) edges->data[edges->count++] = Edge{ bi, to, kind };
                else vec_push(edges, Edge{ bi, to, kind });
            }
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
    if (j->pass == 1) {
        block_edges(b, j->lo, j->hi, j->edges);
        return;
    }
    const Insn* insns = b->insns.data;
    const u8* bytes = b->bytes;
    Vec<Block>* out = j->blocks;
    out->count = 0;
    vec_reserve(out, (j->hi - j->lo) / 4 + 64);
    j->head = j->hi;
    u32 i = j->lo;
    while (i < j->hi && !block_starts(insns, bytes, i)) ++i;
    j->head = i;
    while (i < j->hi) {
        const Rva start = insns[i].rva;
        const u32 first = i;
        Rva end = start + insns[i].len;
        ++i;
        while (i < j->hi && !block_starts(insns, bytes, i)) {
            end = insns[i].rva + insns[i].len;
            ++i;
        }
        const Block blk = { start, end - start, first, i - first, 0, 0, 0, NONE };
        if (out->count < out->cap) out->data[out->count++] = blk;
        else vec_push(out, blk);
    }
}

// Splits the sorted instructions into blocks and links them (blocks sorted by start at this point). Single-pass per
// slice into local vectors avoids scanning insns/bytes twice and avoids dirtying insns[].block before reorder().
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
        jobs[i] = { b, (u32)((u64)n * i / parts), (u32)((u64)n * (i + 1) / parts), 0, 0, &b->block_parts[i], &b->edge_parts[i] };
    run(0);
    u32 nb = 0;
    for (u32 i = 0; i < parts; ++i) nb += b->block_parts[i].count;
    if (!vec_reserve(&b->blocks, nb + 1)) return false;
    u32 off = 0;
    for (u32 i = 0; i < parts; ++i) {
        const SplitJob& j = jobs[i];
        if (i && j.head > j.lo && off) {          // instructions continuing the block before the range
            Block* blk = &b->blocks.data[off - 1];
            const Insn& last = b->insns.data[j.head - 1];
            blk->insn_count += j.head - j.lo;
            blk->size = last.rva + last.len - blk->start;
        }
        const Vec<Block>& bp = b->block_parts[i];
        if (bp.count) memcpy(b->blocks.data + off, bp.data, (size_t)bp.count * sizeof(Block));
        off += bp.count;
    }
    b->blocks.count = nb;
    b->blk_page = nullptr;
    b->blk_starts = nullptr;
    b->blk_page_count = 0;
    if (nb && b->dc_hi > b->dc_lo) {
        const u32 span = b->dc_hi - b->dc_lo;
        const u32 np = ((span - 1) >> 6) + 1;
        u32* page = arena_push_array_raw<u32>(&b->scratch, (u64)np + 1);
        Rva* starts = arena_push_array_raw<Rva>(&b->scratch, nb);
        if (page && starts) {
            const Block* blocks = b->blocks.data;
            const Rva lo = b->dc_lo, hi = b->dc_hi;
            u32 cur_p = 0;
            page[0] = 0;
            for (u32 bi = 0; bi < nb; ++bi) {
                const Rva r = blocks[bi].start;
                starts[bi] = r;
                if (r < lo) {
                    page[0] = bi + 1;
                    continue;
                }
                if (r >= hi) {
                    while (cur_p < np) page[++cur_p] = bi;
                    for (u32 k = bi + 1; k < nb; ++k) starts[k] = blocks[k].start;
                    break;
                }
                const u32 p = (r - lo) >> 6;
                while (cur_p < p) page[++cur_p] = bi;
            }
            while (cur_p < np) page[++cur_p] = nb;
            b->blk_page = page;
            b->blk_starts = starts;
            b->blk_page_count = np;
        }
    }
    // Edges by block ranges, joined in block order.
    for (u32 i = 0; i < parts; ++i) {
        jobs[i].lo = (u32)((u64)nb * i / parts);
        jobs[i].hi = (u32)((u64)nb * (i + 1) / parts);
    }
    run(1);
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
    if (owner[entry] != NONE) return;
    const Block* blocks = b->blocks.data;
    const Edge* edges = b->edges.data;
    const u8* bytes = b->bytes;
    owner[entry] = func;
    stack->count = 0;
    vec_push(stack, entry);
    while (stack->count) {
        const u32 bi = stack->data[--stack->count];
        const Block& blk = blocks[bi];
        const u32 fe = blk.first_edge, ec = blk.edge_count;
        for (u32 e = 0; e < ec; ++e) {
            const u32 to = edges[fe + e].to;
            if (owner[to] != NONE || (bytes[blocks[to].start] & BF_FUNC_START)) continue;
            owner[to] = func;
            if (stack->count < stack->cap) stack->data[stack->count++] = to;
            else vec_push(stack, to);
        }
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
        const u32 ab = block_containing(b, l.anchor);
        if (bi == NONE || ab == NONE || owner[bi] != NONE) continue;
        const u32 parent = owner[ab];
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
    b->fn_page = nullptr;
    b->fn_starts = nullptr;
    b->fn_page_count = 0;
    if (nf && b->dc_hi > b->dc_lo) {
        const u32 span = b->dc_hi - b->dc_lo;
        const u32 np = ((span - 1) >> 8) + 1;
        u32* page = arena_push_array_raw<u32>(sa, (u64)np + 1);
        Rva* starts = arena_push_array_raw<Rva>(sa, nf);
        if (page && starts) {
            const Rva lo = b->dc_lo, hi = b->dc_hi;
            u32 cur_p = 0;
            page[0] = 0;
            for (u32 f = 0; f < nf; ++f) {
                const Rva r = funcs[f].start;
                starts[f] = r;
                if (r < lo) {
                    page[0] = f + 1;
                    continue;
                }
                if (r >= hi) {
                    while (cur_p < np) page[++cur_p] = f;
                    for (u32 k = f + 1; k < nf; ++k) starts[k] = funcs[k].start;
                    break;
                }
                const u32 p = (r - lo) >> 8;
                while (cur_p < p) page[++cur_p] = f;
            }
            while (cur_p < np) page[++cur_p] = nf;
            b->fn_page = page;
            b->fn_starts = starts;
            b->fn_page_count = np;
        }
    }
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
    const u32 ni = b->insns.count;
    const u32 cparts = ni < 65536 ? 1 : job_threads(8);
    u32 ccount[8] = {}, coff[8] = {};
    if (cparts > 1) {
        job_for(cparts, 1, cparts, [&](u32 t, u32) {
            const u32 lo = (u32)((u64)ni * t / cparts), hi = (u32)((u64)ni * (t + 1) / cparts);
            u32 c = 0;
            for (u32 i = lo; i < hi; ++i) c += is_call(insns[i]);
            ccount[t] = c;
        });
    } else {
        for (u32 i = 0; i < ni; ++i) ccount[0] += is_call(insns[i]);
    }
    u32 nc = 0;
    for (u32 t = 0; t < cparts; ++t) { coff[t] = nc; nc += ccount[t]; }
    CallRef* calls = arena_push_array_raw<CallRef>(&b->scratch, (u64)nc * 2 + 2);
    if (calls) {
        if (cparts > 1) {
            job_for(cparts, 1, cparts, [&](u32 t, u32) {
                const u32 lo = (u32)((u64)ni * t / cparts), hi = (u32)((u64)ni * (t + 1) / cparts);
                u32 w = coff[t];
                for (u32 i = lo; i < hi; ++i)
                    if (is_call(insns[i])) calls[w++] = { insns[i].target, i };
            });
        } else {
            u32 w = 0;
            for (u32 i = 0; i < ni; ++i)
                if (is_call(insns[i])) calls[w++] = { insns[i].target, i };
        }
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

// Parallel 512-bucket MSD sort of instructions by rva. Each bucket (~50-140 KB) fits in L2 cache, has at most
// 16 bits of variation (at most 2 radix passes for binaries <= 32 MB), and uses the matching slice of the original
// buffer as scratch.
static void sort_bucket_l2(Insn* a, Insn* tmp, u32 n) {
    if (n <= 1) return;
    bool sorted = true;
    u32 diff = 0;
    const Rva first = a[0].rva;
    for (u32 i = 1; i < n; ++i) {
        if (a[i].rva < a[i - 1].rva) sorted = false;
        diff |= a[i].rva ^ first;
    }
    if (sorted) return;
    if (n <= 32) {
        for (u32 i = 1; i < n; ++i) {
            const Insn v = a[i];
            u32 j = i;
            while (j && a[j - 1].rva > v.rva) { a[j] = a[j - 1]; --j; }
            a[j] = v;
        }
        return;
    }
    Insn *src = a, *dst = tmp;
    for (u32 shift = 0; shift < 32; shift += 8) {
        if (!((diff >> shift) & 0xFFu)) continue;
        u32 count[256] = {};
        for (u32 i = 0; i < n; ++i) ++count[(src[i].rva >> shift) & 0xFFu];
        u32 sum = 0;
        for (u32 b = 0; b < 256; ++b) {
            const u32 c = count[b];
            count[b] = sum;
            sum += c;
        }
        for (u32 i = 0; i < n; ++i) dst[count[(src[i].rva >> shift) & 0xFFu]++] = src[i];
        Insn* sw = src; src = dst; dst = sw;
    }
    if (src != a) memcpy(a, src, (size_t)n * sizeof(Insn));
}

static bool sort_insns(Builder* b) {
    const u32 n = b->insns.count;
    if (n < 2) return true;
    const u32 pref = b->insns_sorted_prefix;
    if (pref == n) return true;
    if (!vec_reserve(&b->insns_spare, n)) return false;
    Insn* in = b->insns.data;
    Insn* out = b->insns_spare.data;
    // Fast path: parallel discovery already sorted [0, pref) in L2 cache; sort only the small unsorted tail
    // [pref, n) and merge the two sorted runs in parallel into b->insns_spare (1 streaming pass instead of 3).
    if (pref > 0 && pref < n && n - pref < pref / 2) {
        const u32 tail_n = n - pref;
        sort_bucket_l2(in + pref, out, tail_n);
        const Insn* A = in;
        const Insn* B = in + pref;
        const u32 threads = n < 65536 ? 1 : job_threads(8);
        struct MergeJob { const Insn *A, *B; u32 a0, a1, b0, b1; Insn* dst; };
        MergeJob mj[8];
        Job handles[8] = {};
        auto lb_rva = [](const Insn* arr, u32 len, Rva key) {
            u32 lo = 0, hi = len;
            while (lo < hi) {
                const u32 mid = (lo + hi) / 2;
                if (arr[mid].rva < key) lo = mid + 1;
                else hi = mid;
            }
            return lo;
        };
        for (u32 t = 0; t < threads; ++t) {
            const u32 a0 = (u32)((u64)pref * t / threads);
            const u32 a1 = (u32)((u64)pref * (t + 1) / threads);
            const u32 b0 = t == 0 ? 0 : lb_rva(B, tail_n, A[a0].rva);
            const u32 b1 = t + 1 == threads ? tail_n : lb_rva(B, tail_n, A[a1].rva);
            mj[t] = { A, B, a0, a1, b0, b1, out + a0 + b0 };
        }
        auto merge_fn = [](void* p) {
            const MergeJob* j = (const MergeJob*)p;
            const Insn *a = j->A + j->a0, *ae = j->A + j->a1;
            const Insn *b = j->B + j->b0, *be = j->B + j->b1;
            Insn* d = j->dst;
            while (a < ae && b < be) *d++ = (a->rva <= b->rva) ? *a++ : *b++;
            if (a < ae) { memcpy(d, a, (size_t)(ae - a) * sizeof(Insn)); d += ae - a; }
            if (b < be) memcpy(d, b, (size_t)(be - b) * sizeof(Insn));
        };
        for (u32 t = 1; t < threads; ++t) job_start(&handles[t], merge_fn, &mj[t]);
        merge_fn(&mj[0]);
        for (u32 t = 1; t < threads; ++t) job_wait(&handles[t]);
        const Vec<Insn> sorted = b->insns_spare;
        b->insns_spare = b->insns;
        b->insns = sorted;
        b->insns.count = n;
        b->insns_spare.count = 0;
        return true;
    }
    const u32 threads = n < 65536 ? 1 : job_threads(8);
    if (threads < 2) {
        sort_bucket_l2(in, out, n);
        return true;
    }
    constexpr u32 NB = 512;
    Rva mins[8], maxs[8];
    for (u32 t = 0; t < threads; ++t) { mins[t] = RVA_NONE; maxs[t] = 0; }
    struct RangeJob { const Insn* in; u32 lo, hi; Rva* mn; Rva* mx; };
    RangeJob rj[8];
    Job handles[8] = {};
    for (u32 t = 0; t < threads; ++t)
        rj[t] = { in, (u32)((u64)n * t / threads), (u32)((u64)n * (t + 1) / threads), &mins[t], &maxs[t] };
    auto range_fn = [](void* p) {
        RangeJob* j = (RangeJob*)p;
        Rva mn = RVA_NONE, mx = 0;
        for (u32 i = j->lo; i < j->hi; ++i) {
            const Rva r = j->in[i].rva;
            if (r < mn) mn = r;
            if (r > mx) mx = r;
        }
        *j->mn = mn;
        *j->mx = mx;
    };
    for (u32 t = 1; t < threads; ++t) job_start(&handles[t], range_fn, &rj[t]);
    range_fn(&rj[0]);
    for (u32 t = 1; t < threads; ++t) job_wait(&handles[t]);
    Rva mn = RVA_NONE, mx = 0;
    for (u32 t = 0; t < threads; ++t) {
        if (mins[t] < mn) mn = mins[t];
        if (maxs[t] > mx) mx = maxs[t];
    }
    u32 shift = 0;
    const u32 span = mx - mn;
    while ((span >> shift) >= NB) ++shift;

    // Pass 1: per-thread 512-bucket histogram (2 KB per thread -> L1 resident).
    u32 hist[8][NB] = {};
    struct HistJob { const Insn* in; u32 lo, hi; Rva mn; u32 shift; u32* h; };
    HistJob hj[8];
    for (u32 t = 0; t < threads; ++t) hj[t] = { in, rj[t].lo, rj[t].hi, mn, shift, hist[t] };
    auto hist_fn = [](void* p) {
        HistJob* j = (HistJob*)p;
        u32* h = j->h;
        const Rva base = j->mn;
        const u32 sh = j->shift;
        for (u32 i = j->lo; i < j->hi; ++i) ++h[(j->in[i].rva - base) >> sh];
    };
    for (u32 t = 1; t < threads; ++t) job_start(&handles[t], hist_fn, &hj[t]);
    hist_fn(&hj[0]);
    for (u32 t = 1; t < threads; ++t) job_wait(&handles[t]);

    // Prefix sum into per-thread scatter offsets and bucket boundaries.
    u32 b_off[NB + 1];
    u32 total = 0;
    for (u32 bk = 0; bk < NB; ++bk) {
        b_off[bk] = total;
        for (u32 t = 0; t < threads; ++t) {
            const u32 c = hist[t][bk];
            hist[t][bk] = total;
            total += c;
        }
    }
    b_off[NB] = total;

    // Pass 2: scatter into b->insns_spare by bucket.
    struct ScatterJob { const Insn* in; Insn* out; u32 lo, hi; Rva mn; u32 shift; u32* off; };
    ScatterJob sj[8];
    for (u32 t = 0; t < threads; ++t) sj[t] = { in, out, rj[t].lo, rj[t].hi, mn, shift, hist[t] };
    auto scatter_fn = [](void* p) {
        ScatterJob* j = (ScatterJob*)p;
        u32* off = j->off;
        const Rva base = j->mn;
        const u32 sh = j->shift;
        Insn* dst = j->out;
        const Insn* src = j->in;
        for (u32 i = j->lo; i < j->hi; ++i) dst[off[(src[i].rva - base) >> sh]++] = src[i];
    };
    for (u32 t = 1; t < threads; ++t) job_start(&handles[t], scatter_fn, &sj[t]);
    scatter_fn(&sj[0]);
    for (u32 t = 1; t < threads; ++t) job_wait(&handles[t]);

    // Pass 3: sort each L2-sized bucket using the matching slice of `in` as scratch.
    job_for(NB, 2, threads, [&](u32 lo, u32 hi) {
        for (u32 bk = lo; bk < hi; ++bk) {
            const u32 s = b_off[bk], e = b_off[bk + 1];
            if (e - s > 1) sort_bucket_l2(out + s, in + s, e - s);
        }
    });
    const Vec<Insn> sorted = b->insns_spare;
    b->insns_spare = b->insns;
    b->insns = sorted;
    b->insns.count = n;
    b->insns_spare.count = 0;
    return true;
}

bool build_cfg(Builder* b) {
    const f64 t_cfg = timer_now();
    if (!b->scratch.base && !arena_init(&b->scratch, 64 * GiB)) return false;
    arena_reset(&b->scratch);           // per-round tables of the passes below
    b->blk_page = nullptr;
    b->blk_starts = nullptr;
    b->blk_page_count = 0;
    b->fn_page = nullptr;
    b->fn_starts = nullptr;
    b->fn_page_count = 0;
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
