// Basic blocks, edges and functions from the discovered instructions (DESIGN.md §6.5 steps 4, 6), plus noreturn
// inference and thunk / export naming.
#include "analysis/internal.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/zyd.h"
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
                // Predicated ARM32 PC-switches (`ADDLS`/`LDRLS pc, ...`) fall through to `B default` when out of range.
                if (b->img->arch == ARCH_ARM32 && last.len == 4 && last.rva + 4 <= b->img->mem_size &&
                    builder_isa_at(b, last.rva) == ISA_ARM32) {
                    u32 w = 0;
                    memcpy(&w, b->img->mem + last.rva, 4);
                    if ((w >> 28) != 0xEu) edge(next, EDGE_COND_FALL);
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
    const u32 parts = n < 100000 ? 1 : job_threads(16);
    SplitJob jobs[16];
    Job handles[16] = {};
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

// Claims every block reachable from `entry` that no function owns yet, without entering other functions' starts
// or crossing into a different .pdata function's range.
static void claim(Builder* b, u32* owner, Vec<u32>* stack, u32 func, u32 entry, Rva func_root) {
    if (owner[entry] != NONE) return;
    const Image* img = b->img;
    const bool has_pdata = img->rtfunc_count != 0;
    const Block* blocks = b->blocks.data;
    const Edge* edges = b->edges.data;
    const u8* bytes = b->bytes;
    Rva rt_lo = 0, rt_hi = 0, rt_root = RVA_NONE;
    if (has_pdata) {
        if (const RtFunc* rt = image_rtfunc_at(img, blocks[entry].start)) {
            rt_lo = rt->begin;
            rt_hi = rt->end;
            rt_root = rt->root;
        }
    }
    owner[entry] = func;
    stack->count = 0;
    if (stack->count < stack->cap) stack->data[stack->count++] = entry;
    else vec_push(stack, entry);
    while (stack->count) {
        const u32 bi = stack->data[--stack->count];
        const Block& blk = blocks[bi];
        const u32 fe = blk.first_edge, ec = blk.edge_count;
        for (u32 e = 0; e < ec; ++e) {
            const u32 to = edges[fe + e].to;
            const Rva tstart = blocks[to].start;
            if (owner[to] != NONE || (bytes[tstart] & BF_FUNC_START)) continue;
            if (has_pdata) {
                Rva troot;
                if (tstart >= rt_lo && tstart < rt_hi) {
                    troot = rt_root;
                } else {
                    const RtFunc* trt = image_rtfunc_at(img, tstart);
                    if (trt) {
                        rt_lo = trt->begin;
                        rt_hi = trt->end;
                        rt_root = trt->root;
                        troot = trt->root;
                    } else {
                        troot = RVA_NONE;
                    }
                }
                if (troot != RVA_NONE && troot != func_root) continue;
            }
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
}  // namespace

// Every block gets an owner: functions claim in address order, then .pdata chunks go to their root function and
// whatever is left becomes an orphan function. Returns the owner per (start-sorted) block, indices into b->funcs.
static u32* assign_blocks(Builder* b) {
    const u32 nb = b->blocks.count;
    const Block* blocks = b->blocks.data;
    u32* owner = arena_push_array_raw<u32>(&b->scratch, nb ? nb : 1);
    if (!owner) return nullptr;
    memset(owner, 0xFF, (size_t)nb * sizeof(u32));

    // Clear stale BF_FUNC_START from any prior build_cfg call (e.g., before VSA feedback re-runs build_cfg).
    for (u32 i = 0; i < b->funcs.count; ++i) {
        const Rva s = b->funcs.data[i].start;
        if (s < b->img->mem_size) b->bytes[s] &= (u8)~BF_FUNC_START;
    }

    // Seeds sorted by address with their reasons merged; only those that decoded become functions. Sorted as a
    // copy: b->seeds keeps the fixed seeds first for the next discovery round.
    const u32 ns = b->seeds.count;
    Seed* seeds = arena_push_array_raw<Seed>(&b->scratch, (u64)(ns ? ns : 1) * 2);
    if (!seeds) return nullptr;
    memcpy(seeds, b->seeds.data, (size_t)ns * sizeof(Seed));
    radix_sort(seeds, seeds + ns, ns, [](const Seed& s) { return s.rva; });
    b->funcs.count = 0;
    vec_reserve(&b->funcs, ns + 256);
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
        f->isa = builder_isa_at(b, s.rva);
        f->entry_block = bi;
        b->bytes[s.rva] |= BF_FUNC_START;
    }

    auto pdata_root = [&](Rva rva) -> Rva {
        if (!b->img->rtfunc_count) return RVA_NONE;
        const RtFunc* rt = image_rtfunc_at(b->img, rva);
        return rt ? rt->root : RVA_NONE;
    };
    Vec<u32> stack = {};
    const u32 nseeded = b->funcs.count;
    for (u32 fi = 0; fi < nseeded; ++fi)
        claim(b, owner, &stack, fi, b->funcs.data[fi].entry_block, pdata_root(b->funcs.data[fi].start));
    // Code reached only through EH metadata belongs to the function holding the anchor instruction (eh.cpp).
    for (u32 i = 0; i < b->d.links.count * 2; ++i) {      // twice: a link may be anchored in another linked chunk
        const ChunkLink& l = b->d.links.data[i % b->d.links.count];
        const u32 bi = block_at(b, l.chunk);
        const u32 ab = block_containing(b, l.anchor);
        if (bi == NONE || ab == NONE || owner[bi] != NONE) continue;
        const u32 parent = owner[ab];
        if (parent != NONE) claim(b, owner, &stack, parent, bi, pdata_root(b->funcs.data[parent].start));
    }
    for (u32 bi = 0; bi < nb; ++bi) {
        if (owner[bi] != NONE) continue;
        // Unreached code inside a .pdata range (chained chunk, or an __except body inside its primary range) belongs
        // to the root function.
        const RtFunc* rt = image_rtfunc_at(b->img, blocks[bi].start);
        u32 root = rt ? func_at(b->funcs.data, nseeded, rt->root) : NONE;
        if (root == NONE) root = user_owner(b, owner, bi, nseeded);
        if (root != NONE) {
            claim(b, owner, &stack, root, bi, pdata_root(b->funcs.data[root].start));
            continue;
        }
        Func* f = vec_push(&b->funcs);
        if (!f) break;
        f->start = blocks[bi].start;
        f->flags = FN_ORPHAN;
        f->isa = builder_isa_at(b, f->start);
        f->entry_block = bi;
        b->bytes[f->start] |= BF_FUNC_START;
        claim(b, owner, &stack, b->funcs.count - 1, bi, pdata_root(f->start));
    }

    // Demote single-parent jump-reached cold fragments (FN_JUMP-only / FN_JUMP|FN_GAP) back into their parent
    // function when reached by conditional/switch branch or lacking a frame prologue.
    constexpr u32 STRONG_FN_FLAGS = FN_ENTRY | FN_EXPORT | FN_CALL | FN_PDATA | FN_TLS | FN_GUARD | FN_SEH |
                                    FN_DATA_PTR | FN_SYMBOL | FN_PDB | FN_DEBUG | FN_USER | FN_VTABLE | FN_EH;
    constexpr u32 MULTI_PARENT = NONE - 1;
    const u32 nf0 = b->funcs.count;
    u32 cand_count = 0;
    for (u32 fi = 0; fi < nf0; ++fi)
        if ((b->funcs.data[fi].flags & FN_JUMP) && !(b->funcs.data[fi].flags & STRONG_FN_FLAGS)) ++cand_count;
    if (cand_count) {
        u32* entry_to_fn = arena_push_array_raw<u32>(&b->scratch, nb ? nb : 1);
        u32* parent_fn = arena_push_array_raw<u32>(&b->scratch, nf0);
        u8* edge_mask = arena_push_array<u8>(&b->scratch, nf0);
        u8* demoted = arena_push_array<u8>(&b->scratch, nf0);
        if (entry_to_fn && parent_fn && edge_mask && demoted) {
            memset(entry_to_fn, 0xFF, (size_t)nb * sizeof(u32));
            memset(parent_fn, 0xFF, (size_t)nf0 * sizeof(u32));
            for (u32 fi = 0; fi < nf0; ++fi) {
                const Func& fn = b->funcs.data[fi];
                if ((fn.flags & FN_JUMP) && !(fn.flags & STRONG_FN_FLAGS))
                    entry_to_fn[fn.entry_block] = fi;
            }
            const Edge* edges = b->edges.data;
            for (u32 bi = 0; bi < nb; ++bi) {
                const u32 src_fn = owner[bi];
                if (src_fn >= nf0) continue;
                const Block& blk = blocks[bi];
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const Edge& ed = edges[blk.first_edge + e];
                    if (ed.kind != EDGE_JUMP && ed.kind != EDGE_COND_TAKEN && ed.kind != EDGE_SWITCH) continue;
                    const u32 dst_fn = entry_to_fn[ed.to];
                    if (dst_fn == NONE || dst_fn == src_fn) continue;
                    if (parent_fn[dst_fn] == NONE) parent_fn[dst_fn] = src_fn;
                    else if (parent_fn[dst_fn] != src_fn) parent_fn[dst_fn] = MULTI_PARENT;
                    edge_mask[dst_fn] |= (u8)((ed.kind == EDGE_COND_TAKEN || ed.kind == EDGE_SWITCH) ? 1 : 2);
                }
            }
            // True when candidate `fi` behaves like an outlined cold fragment of parent `p` rather than a
            // standalone tail-called leaf function: either it branches back into `p`, or it tears down / accesses
            // the parent's stack frame (unbalanced `add rsp/esp, K`, unbalanced callee-saved `pop`, or `leave`).
            auto is_cold_fragment = [&](u32 fi, u32 p) -> bool {
                const Insn* insns = b->insns.data;
                const Image* img = b->img;
                if (arch_is_arm(img->arch)) {
                    if (edge_mask[fi] == 1) return true;    // reached solely by conditional/switch branch from one parent
                    bool has_push = false, has_pop = false;
                    for (u32 bi = 0; bi < nb; ++bi) {
                        if (owner[bi] != fi) continue;
                        const Block& blk = blocks[bi];
                        for (u32 e = 0; e < blk.edge_count; ++e)
                            if (owner[edges[blk.first_edge + e].to] == p) return true;
                        for (u32 ii = blk.first_insn; ii < blk.first_insn + blk.insn_count; ++ii) {
                            const u16 mn = insns[ii].mnemonic;
                            if (img->arch == ARCH_ARM32) {
                                if (mn == A32_PUSH) has_push = true;
                                else if (mn == A32_POP) has_pop = true;
                            } else {
                                if (mn == A64_STP) has_push = true;
                                else if (mn == A64_LDP) has_pop = true;
                            }
                        }
                    }
                    return has_pop && !has_push;
                }
                if (!arch_is_x86(img->arch)) return false;
                const bool x64 = img->arch == ARCH_X64;
                bool has_sub_sp = false, has_add_sp = false, has_push = false, has_pop = false;
                for (u32 bi = 0; bi < nb; ++bi) {
                    if (owner[bi] != fi) continue;
                    const Block& blk = blocks[bi];
                    for (u32 e = 0; e < blk.edge_count; ++e) {
                        const Edge& ed = edges[blk.first_edge + e];
                        if (owner[ed.to] == p) return true;         // branches back into parent function
                    }
                    for (u32 ii = blk.first_insn; ii < blk.first_insn + blk.insn_count; ++ii) {
                        const Insn& in = insns[ii];
                        if (in.rva >= img->mem_size) continue;
                        const u8* c = img->mem + in.rva;
                        const u32 rem = img->mem_size - in.rva;
                        if (in.mnemonic == ZYDIS_MNEMONIC_LEAVE) return true;
                        if (in.mnemonic == ZYDIS_MNEMONIC_PUSH) has_push = true;
                        else if (in.mnemonic == ZYDIS_MNEMONIC_POP) has_pop = true;
                        else if (in.mnemonic == ZYDIS_MNEMONIC_SUB && rem >= 3) {
                            // sub rsp/esp, imm (48 83 EC / 48 81 EC / 83 EC / 81 EC)
                            const u32 off = (x64 && (c[0] == 0x48 || c[0] == 0x4C)) ? 1u : 0u;
                            if (rem >= off + 2 && (c[off] == 0x83 || c[off] == 0x81) && c[off + 1] == 0xEC) has_sub_sp = true;
                        } else if (in.mnemonic == ZYDIS_MNEMONIC_ADD && rem >= 3) {
                            // add rsp/esp, imm (48 83 C4 / 48 81 C4 / 83 C4 / 81 C4)
                            const u32 off = (x64 && (c[0] == 0x48 || c[0] == 0x4C)) ? 1u : 0u;
                            if (rem >= off + 2 && (c[off] == 0x83 || c[off] == 0x81) && c[off + 1] == 0xC4) has_add_sp = true;
                        }
                    }
                }
                return (has_add_sp && !has_sub_sp) || (has_pop && !has_push);
            };
            u32 ndemoted = 0;
            for (u32 fi = 0; fi < nf0; ++fi) {
                const u32 p = parent_fn[fi];
                if (p >= nf0) continue;
                const Rva fstart = b->funcs.data[fi].start;
                if (has_frame_prologue(b->img, fstart)) continue;
                const Rva troot = pdata_root(fstart);
                if (troot != RVA_NONE && troot != pdata_root(b->funcs.data[p].start)) continue;
                if (!is_cold_fragment(fi, p)) continue;
                demoted[fi] = 1;
                ++ndemoted;
            }
            if (ndemoted) {
                u32* root_parent = arena_push_array_raw<u32>(&b->scratch, nf0);
                if (root_parent) {
                    for (u32 fi = 0; fi < nf0; ++fi) {
                        if (!demoted[fi]) { root_parent[fi] = NONE; continue; }
                        u32 cur = parent_fn[fi];
                        u32 hops = 0;
                        while (cur < nf0 && demoted[cur] && hops < nf0) {
                            cur = parent_fn[cur];
                            ++hops;
                        }
                        if (cur >= nf0 || demoted[cur]) {
                            demoted[fi] = 0;
                            --ndemoted;
                            root_parent[fi] = NONE;
                            continue;
                        }
                        const Rva troot = pdata_root(b->funcs.data[fi].start);
                        if (troot != RVA_NONE && troot != pdata_root(b->funcs.data[cur].start)) {
                            demoted[fi] = 0;
                            --ndemoted;
                            root_parent[fi] = NONE;
                            continue;
                        }
                        root_parent[fi] = cur;
                    }
                } else {
                    ndemoted = 0;
                }
                if (ndemoted) {
                    u32* old_to_new = arena_push_array_raw<u32>(&b->scratch, nf0);
                    u32* dem_parent = arena_push_array_raw<u32>(&b->scratch, ndemoted);
                    u32* dem_entry = arena_push_array_raw<u32>(&b->scratch, ndemoted);
                    if (old_to_new && dem_parent && dem_entry) {
                        u32 new_nf = 0, new_nseeded = 0;
                        for (u32 fi = 0; fi < nf0; ++fi) {
                            if (demoted[fi]) {
                                old_to_new[fi] = NONE;
                                const Rva s = b->funcs.data[fi].start;
                                if (s < b->img->mem_size) b->bytes[s] &= (u8)~BF_FUNC_START;
                            } else {
                                old_to_new[fi] = new_nf;
                                if (fi < nseeded) ++new_nseeded;
                                ++new_nf;
                            }
                        }
                        u32 dk = 0;
                        for (u32 fi = 0; fi < nf0; ++fi) {
                            if (!demoted[fi]) continue;
                            dem_parent[dk] = old_to_new[root_parent[fi]];
                            dem_entry[dk] = b->funcs.data[fi].entry_block;
                            ++dk;
                        }
                        for (u32 fi = 0; fi < nf0; ++fi) {
                            if (!demoted[fi] && old_to_new[fi] != fi) b->funcs.data[old_to_new[fi]] = b->funcs.data[fi];
                        }
                        b->funcs.count = new_nf;
                        for (u32 bi = 0; bi < nb; ++bi) {
                            const u32 of = owner[bi];
                            owner[bi] = (of < nf0 && !demoted[of]) ? old_to_new[of] : NONE;
                        }
                        for (u32 i = 0; i < dk; ++i) {
                            const u32 np = dem_parent[i];
                            claim(b, owner, &stack, np, dem_entry[i], pdata_root(b->funcs.data[np].start));
                        }
                        for (u32 i = 0; i < b->d.links.count * 2; ++i) {
                            const ChunkLink& l = b->d.links.data[i % b->d.links.count];
                            const u32 bi = block_at(b, l.chunk);
                            const u32 ab = block_containing(b, l.anchor);
                            if (bi == NONE || ab == NONE || owner[bi] != NONE) continue;
                            const u32 parent = owner[ab];
                            if (parent != NONE) claim(b, owner, &stack, parent, bi, pdata_root(b->funcs.data[parent].start));
                        }
                        for (u32 bi = 0; bi < nb; ++bi) {
                            if (owner[bi] != NONE) continue;
                            const RtFunc* rt = image_rtfunc_at(b->img, blocks[bi].start);
                            u32 root = rt ? func_at(b->funcs.data, new_nseeded, rt->root) : NONE;
                            if (root == NONE) root = user_owner(b, owner, bi, new_nseeded);
                            if (root != NONE) {
                                claim(b, owner, &stack, root, bi, pdata_root(b->funcs.data[root].start));
                                continue;
                            }
                            Func* f = vec_push(&b->funcs);
                            if (!f) break;
                            f->start = blocks[bi].start;
                            f->flags = FN_ORPHAN;
                            f->isa = builder_isa_at(b, f->start);
                            f->entry_block = bi;
                            b->bytes[f->start] |= BF_FUNC_START;
                            claim(b, owner, &stack, b->funcs.count - 1, bi, pdata_root(f->start));
                        }
                    }
                }
            }
        }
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
    constexpr u32 RB = 4096;
    job_for(nb, RB, 16, [&](u32 lo, u32 hi) {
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
    job_for(nb, RB, 16, [&](u32 lo, u32 hi) {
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
            blocks[nbi] = blk;
        }
    });
    // Stamp insns[].block in original block order (monotonically increasing first_insn = sequential writes to b->insns).
    job_for(nb, RB, 16, [&](u32 lo, u32 hi) {
        Insn* ins = b->insns.data;
        const Block* obs = b->blocks.data;
        for (u32 obi = lo; obi < hi; ++obi) {
            const u32 nbi = bmap[obi];
            const u32 f0 = obs[obi].first_insn, cnt = obs[obi].insn_count;
            for (u32 k = 0; k < cnt; ++k) ins[f0 + k].block = nbi;
        }
    });
    // `at` now holds each function's end block (the counting sort advanced it).
    job_for(nf, 2048, 16, [&](u32 lo, u32 hi) {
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
    if (!arch_is_x86(img->arch)) return false;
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
    // forced bitmask: bit 0 (1) = some call is followed by padding, bit 1 (2) = some call is followed by code only its
    // return reaches (next instruction in the same block, past a `nop` / lone int3). Order-independent: forced noreturn
    // iff bit 0 is set and bit 1 is not.
    u8* forced = (u8*)calloc(nf ? nf : 1, 1);
    if (!forced) { free(returns); return; }
    job_for(b->insns.count, 16384, 16, [&](u32 lo, u32 hi) {
        const u32 nins = b->insns.count;
        const u8* mem = b->img->mem;
        for (u32 i = lo; i < hi; ++i) {
            const Insn& in = insns[i];
            if ((in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET) || in.target == RVA_NONE) continue;
            const u32 g = func_start_at(b, in.target);
            if (g == NONE) continue;
            const u8 cur = __atomic_load_n(&forced[g], __ATOMIC_RELAXED);
            if (cur & 2) continue;
            if (call_before_padding(b, in)) {
                if (!(cur & 1)) __atomic_fetch_or(&forced[g], (u8)1, __ATOMIC_RELAXED);
                continue;
            }
            if (in.flow != FLOW_CALL) continue;
            u32 j = i + 1;
            if (arch_is_x86(b->img->arch)) {
                while (j < nins && j < i + 3 && insns[j].rva == insns[j - 1].rva + insns[j - 1].len &&
                       insns[j].len == 1 && insns[j].block == in.block &&
                       (mem[insns[j].rva] == 0x90 || mem[insns[j].rva] == 0xCC))
                    ++j;
            }
            if (j < nins && insns[j].rva == insns[j - 1].rva + insns[j - 1].len && insns[j].block == in.block &&
                insns[j].flow != FLOW_TRAP)
                __atomic_fetch_or(&forced[g], (u8)2, __ATOMIC_RELAXED);
        }
    });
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
        // One jump through an import slot: x86/x64 single jmp (optionally behind endbr64/32), or ARM64/ARM32/Thumb
        // 1..5 instruction PLT / Mach-O / PE import stub (`[bti c;] adrp; ldr; [add;] br` / `movw; movt; ldr; bx` / `add; add; ldr pc`).
        const Block& b0 = blocks[fn->first_block];
        const u32 first = b0.first_insn;
        const Insn* jmp_in = nullptr;
        if (arch_is_arm(img->arch)) {
            if (fn->block_count != 1 || fn->insn_count < 1 || fn->insn_count > 5 || b0.insn_count != fn->insn_count) continue;
            bool has_call = false;
            for (u32 k = 0; k + 1 < fn->insn_count; ++k) {
                const u8 fl = insns[first + k].flow;
                if (fl == FLOW_CALL || fl == FLOW_CALL_IND || fl == FLOW_CALL_NORET) { has_call = true; break; }
            }
            if (has_call) continue;
            jmp_in = &insns[first + fn->insn_count - 1];
        } else {
            const u8* code = img->mem + fn->start;
            const bool endbr = fn->insn_count == 2 && b0.insn_count == 2 &&
                               img->mem_size - fn->start >= 4 && code[0] == 0xF3 && code[1] == 0x0F && code[2] == 0x1E &&
                               (code[3] == 0xFA || code[3] == 0xFB);
            if (fn->insn_count != 1 && !endbr) continue;
            jmp_in = &insns[first + (endbr ? 1 : 0)];
        }
        if (jmp_in->flow != FLOW_JMP_IND || jmp_in->target == RVA_NONE) continue;
        const Symbol* imp = program_symbol_at(prog, jmp_in->target);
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
    // Preserve pending indirect-jump indices across sort_insns (which may reorder b->insns).
    u32 ind_keep = 0;
    for (u32 i = 0; i < b->d.ind_jumps.count; ++i) {
        const u32 ii = b->d.ind_jumps.data[i];
        if (ii < b->insns.count) b->d.ind_jumps.data[ind_keep++] = b->insns.data[ii].rva;
    }
    b->d.ind_jumps.count = ind_keep;
    if (!sort_insns(b)) return false;
    b->insns_sorted_prefix = b->insns.count;
    ind_keep = 0;
    for (u32 i = 0; i < b->d.ind_jumps.count; ++i) {
        const u32 ii = insn_index_of(b, b->d.ind_jumps.data[i]);
        if (ii != NONE) b->d.ind_jumps.data[ind_keep++] = ii;
    }
    b->d.ind_jumps.count = ind_keep;
    b->d.sw_refs_insns = 0;
    b->d.sw_tried_insns = NONE;
    resolve_pic(b);
    if (arch_is_arm(b->img->arch)) resolve_arm_pcrel(b);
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
