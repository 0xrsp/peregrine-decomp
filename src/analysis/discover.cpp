// Recursive-descent code discovery (PLAN.md §6.5 steps 2-3): decode from every seed, follow direct branches
// and calls, stop at returns, traps, indirect jumps and calls that don't return. Marks the byte map and
// appends instructions (unsorted; cfg.cpp sorts them).
#include "analysis/internal.h"

// Remembers the executable segment of the last lookup: flows almost always stay inside one segment.
struct ExecRange {
    Rva lo, hi;
};

static bool in_exec(const Image* img, ExecRange* cache, Rva rva) {
    if (rva >= cache->lo && rva < cache->hi) return true;
    const Segment* s = image_segment_at(img, rva);
    if (!s || !(s->flags & (SEG_EXEC | SEG_CODE))) return false;
    cache->lo = s->rva;
    cache->hi = s->rva + s->vsize;
    return true;
}

static void add_seed(Builder* b, Rva rva, u32 flags) {
    vec_push(&b->seeds, Seed{ rva, flags });
}

void collect_fixed_seeds(Builder* b) {
    const Image* img = b->img;
    ExecRange ex = {};
    if (img->entry != RVA_NONE && in_exec(img, &ex, img->entry)) add_seed(b, img->entry, FN_ENTRY);
    for (u32 i = 0; i < img->export_count; ++i) {
        const Export* e = &img->exports[i];
        if (e->rva != RVA_NONE && in_exec(img, &ex, e->rva)) add_seed(b, e->rva, FN_EXPORT);
    }
    for (u32 i = 0; i < img->rtfunc_count; ++i) {
        const RtFunc* f = &img->rtfuncs[i];
        if (!in_exec(img, &ex, f->begin)) continue;
        if (f->root == f->begin) add_seed(b, f->begin, FN_PDATA);
        else vec_push(&b->code_seeds, f->begin);        // chunk of another function
    }
    for (u32 i = 0; i < img->tls_count; ++i)
        if (in_exec(img, &ex, img->tls_callbacks[i])) add_seed(b, img->tls_callbacks[i], FN_TLS);
    for (u32 i = 0; i < img->guard_count; ++i)
        if (in_exec(img, &ex, img->guard_funcs[i])) add_seed(b, img->guard_funcs[i], FN_GUARD);
    for (u32 i = 0; i < img->seh_count; ++i)
        if (in_exec(img, &ex, img->seh_handlers[i])) add_seed(b, img->seh_handlers[i], FN_SEH);
    for (u32 i = 0; i < img->func_start_count; ++i)
        if (in_exec(img, &ex, img->func_starts[i])) add_seed(b, img->func_starts[i], FN_SYMBOL);
    for (u32 i = 0; i < img->sym_count; ++i)
        if (img->syms[i].kind == ISYM_FUNC && in_exec(img, &ex, img->syms[i].rva)) add_seed(b, img->syms[i].rva, FN_SYMBOL);
    const AnalysisOptions* o = b->opts;         // user edits (database)
    for (u32 i = 0; i < o->func_count; ++i)
        if (in_exec(img, &ex, o->funcs[i].start)) add_seed(b, o->funcs[i].start, FN_USER);
    for (u32 i = 0; i < o->code_count; ++i)
        if (in_exec(img, &ex, o->code[i])) vec_push(&b->code_seeds, o->code[i]);
    for (u32 i = 0; i < b->prog->pdb_func_count; ++i)
        if (in_exec(img, &ex, b->prog->pdb_funcs[i])) add_seed(b, b->prog->pdb_funcs[i], FN_PDB);
    for (u32 i = 0; i < b->prog->dbg_func_count; ++i)
        if (in_exec(img, &ex, b->prog->dbg_funcs[i])) add_seed(b, b->prog->dbg_funcs[i], FN_DEBUG);
    b->fixed_seeds = b->seeds.count;
}

static void push_work(Builder* b, Rva rva, u32 cs = NO_CS) {
    b->bytes[rva] |= BF_BLOCK_START;
    vec_push(&b->work, rva);
    vec_push(&b->work_cs, cs);
}

// x86-16 segment of the code that a near reference from `cs` reaches, or of a seed (cs unknown): the 64 KiB-aligned
// window of the linear address, which is CS for boot sectors (0000), option ROMs (C000) and BIOS code (F000).
static u32 seed_cs(const Image* img, Rva rva) {
    return (u32)x86_rm_cs_base(img->base + rva);
}

// Starts right after inter-function padding: 16-byte aligned with int3 (CC) before it, or at the segment start.
// Compilers pad between functions with CC and align loops inside functions with NOPs, so this marks jump
// targets that are really other (tail-called) functions. .pdata chunks of a function are excluded.
static bool after_padding(const Image* img, Rva t) {
    if (t & 15) return false;
    const Segment* s = image_segment_at(img, t);
    if (!s) return false;
    if (t != s->rva && img->mem[t - 1] != 0xCC) return false;
    const RtFunc* rt = image_rtfunc_at(img, t);
    return !rt || rt->root == rt->begin;
}

static bool has_reloc(const Image* img, Rva site) {
    u32 lo = 0, hi = img->reloc_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->relocs[mid] < site) lo = mid + 1;
        else hi = mid;
    }
    return lo < img->reloc_count && img->relocs[lo] == site;
}

// jmp [index*4 + table] (x86 switch). The case count comes from the guard right before the jump
// (cmp reg, N / ja default); without one, the table runs while its entries are relocated pointers into code.
// The table bytes are marked as data so they are never decoded.
static void recover_table(Builder* b, ExecRange* ex, Rva jmp, Rva table, u32 cs) {
    const Image* img = b->img;
    const bool rm = img->arch == ARCH_X86_16;
    const u32 ptr = image_ptr_size(img);
    u32 bound = 0;
    const u32 n = b->insns.count;       // insns[n - 1] is the jmp itself
    // Guard: cmp reg, N / ja default right before the jump; 16-bit code scales the index in between (shl bx, 1).
    for (u32 gap = 0; gap <= (rm ? 2u : 0u) && n >= 3 + gap && !bound; ++gap) {
        const Insn& ja = b->insns.data[n - 2 - gap];
        const Insn& cmp = b->insns.data[n - 3 - gap];
        u64 imm = 0;
        const u32 avail = img->mem_size - cmp.rva < 15 ? img->mem_size - cmp.rva : 15;
        if (cmp.rva + cmp.len == ja.rva && ja.flow == FLOW_JCC && x86_is_jump_above(ja.mnemonic) &&
            (gap || ja.rva + ja.len == jmp) && x86_cmp_imm(img->arch, img->mem + cmp.rva, avail, &imm) && imm < 4096)
            bound = (u32)imm + 1;
    }
    const u32 max = bound ? bound : 1024;
    u32 added = 0;
    for (u32 i = 0; i < max; ++i) {
        const u64 site = (u64)table + (u64)i * ptr;
        if (site + ptr > img->mem_size) break;
        if (b->bytes[site] & (BF_CODE | BF_CODE_TAIL)) break;
        if (!bound && !has_reloc(img, (Rva)site)) break;
        u64 va = 0;
        image_read_ptr(img, (Rva)site, &va);
        if (rm) va += cs;                                           // near offsets in the code segment
        const Rva t = image_rva(img, va);
        if (t == RVA_NONE || !in_exec(img, ex, t)) break;
        for (u32 k = 0; k < ptr; ++k) b->bytes[site + k] |= BF_DATA;
        vec_push(&b->cases, SwitchCase{ jmp, t });
        push_work(b, t, cs);
        ++added;
    }
    if (added) ++b->switches;
    else ++b->indirect_jumps;
}

static bool run_worklist(Builder* b) {
    const Image* img = b->img;
    u8* bytes = b->bytes;
    ExecRange ex = {};
    u32 since_check = 0;
    const bool rm = img->arch == ARCH_X86_16;
    while (b->work.count) {
        Rva rva = b->work.data[--b->work.count];
        u32 cs = b->work_cs.data[--b->work_cs.count];
        if (rm && cs == NO_CS) cs = seed_cs(img, rva);
        const Rva run_start = rva;
        Rva run_end = rva;
        for (;;) {
            if (++since_check >= 65536) {
                since_check = 0;
                if (cancelled(b)) return false;
                if (b->progress) b->progress->insns.store(b->insns.count, std::memory_order_relaxed);
            }
            if (!in_exec(img, &ex, rva)) { ++b->bad_paths; break; }
            const u8 f = bytes[rva];
            if (f & BF_CODE) break;                                 // already decoded from here
            if (f & (BF_CODE_TAIL | BF_DATA)) { ++b->bad_paths; break; }   // inside an instruction / jump table
            Insn in;
            const u32 avail = ex.hi - rva < 15 ? ex.hi - rva : 15;
            const u32 len = rm ? x86_decode_cs(img->arch, img->mem + rva, avail, img->base, rva, cs, &in)
                               : x86_decode(img->arch, img->mem + rva, avail, img->base, rva, &in);
            if (!len) { ++b->bad_paths; break; }
            bool overlap = false;
            for (u32 k = 1; k < len; ++k) overlap |= (bytes[rva + k] & (BF_CODE | BF_CODE_TAIL | BF_DATA)) != 0;
            if (overlap) { ++b->bad_paths; break; }
            bytes[rva] |= BF_CODE;
            for (u32 k = 1; k < len; ++k) bytes[rva + k] |= BF_CODE_TAIL;
            run_end = rva + len;
            // Real mode: far jmp / call load CS from the instruction; far jmp / call [slot] from memory (seg:off).
            u32 target_cs = cs;
            if (rm && (in.flow == FLOW_JMP || in.flow == FLOW_CALL || in.flow == FLOW_JMP_IND || in.flow == FLOW_CALL_IND)) {
                u16 seg = 0;
                u32 off = 0;
                u64 linear = 0;
                if (x86_far_target(img->arch, img->mem + rva, avail, &seg, &off)) {
                    target_cs = (u32)seg << 4;
                } else if (in.target != RVA_NONE && x86_far_indirect(img->arch, img->mem + rva, avail) &&
                           image_read_far_ptr(img, in.target, &linear)) {
                    u16 slot_seg = 0;
                    memcpy(&slot_seg, img->mem + in.target + 2, 2);
                    const Rva t = image_rva(img, linear);
                    if (t != RVA_NONE && in_exec(img, &ex, t)) {        // resolved: a direct far transfer
                        in.target = t;
                        in.flow = in.flow == FLOW_JMP_IND ? FLOW_JMP : FLOW_CALL;
                        target_cs = (u32)slot_seg << 4;
                    }
                }
            }

            // A lone int3 reached by flow is __debugbreak() and returns (DbgBreakPoint: int3; ret). Runs of CC are
            // padding between functions: stop there.
            if (in.flow == FLOW_TRAP && img->mem[rva] == 0xCC && len == 1 && rva + 1 < ex.hi && img->mem[rva + 1] != 0xCC)
                in.flow = FLOW_NONE;
            const Rva t = in.target;
            const bool code_target = t != RVA_NONE && in_exec(img, &ex, t);
            bool stop = false;
            switch (in.flow) {
                case FLOW_CALL:
                    if (t == rva + len) {       // call $+5; pop reg: i386 PIC base, not a call
                        in.flow = FLOW_NONE;
                        in.target = RVA_NONE;
                        break;
                    }
                    if (code_target) {
                        add_seed(b, t, FN_CALL);
                        push_work(b, t, target_cs);
                    }
                    // Also direct calls to import slots (relocated objects call their undefined symbols' slots).
                    if (t != RVA_NONE && is_noreturn_target(b, t)) in.flow = FLOW_CALL_NORET;
                    break;
                case FLOW_CALL_IND:    // through an IAT slot (or other memory): noreturn if the slot is
                    if (t != RVA_NONE && is_noreturn_target(b, t)) in.flow = FLOW_CALL_NORET;
                    break;
                case FLOW_JCC:
                case FLOW_JMP:
                    if (code_target) {
                        if (after_padding(img, t)) add_seed(b, t, FN_JUMP);
                        push_work(b, t, target_cs);
                    }
                    if (in.flow == FLOW_JMP) stop = true;
                    else if (rva + len < ex.hi) bytes[rva + len] |= BF_BLOCK_START;
                    break;
                case FLOW_JMP_TABLE:
                    if (!vec_push(&b->insns, in)) return false;     // before the table walk: it looks at the guard
                    recover_table(b, &ex, rva, t, cs);
                    goto next_work;
                case FLOW_JMP_IND:
                    if (t == RVA_NONE) ++b->indirect_jumps;     // jmp reg / [reg+...]: switch or computed
                    // jmp [slot] is a tail call through an import or function pointer: not counted
                    stop = true;
                    break;
                case FLOW_NONE:
                    break;
                default:                // ret, traps
                    stop = true;
                    break;
            }
            if (in.flow == FLOW_CALL_NORET) stop = true;
            if (!vec_push(&b->insns, in)) return false;
            if (stop) break;
            rva += len;
        }
    next_work:
        if (rm && run_end > run_start && !vec_push(&b->seg_runs, SegRun{ run_start, run_end, cs })) return false;
    }
    return true;
}

// Typical x86 prologues: push ebp / mov ebp, esp (MSVC encodes the mov as 8B EC, clang as 89 E5), and the
// hot-patch "mov edi, edi".
static bool x86_prologue(const Image* img, Rva rva) {
    if (rva + 3 > img->mem_size) return false;
    const u8* p = img->mem + rva;
    return (p[0] == 0x55 && ((p[1] == 0x8B && p[2] == 0xEC) || (p[1] == 0x89 && p[2] == 0xE5))) || (p[0] == 0x8B && p[1] == 0xFF);
}

// Pointers in data (found through base relocations) to code nobody reached: vtables, callback tables.
// x64: accepted unless they point into the middle of a .pdata function. x86 has no .pdata and code labels are
// absolute pointers too (SEH scope tables, jump tables in .rdata), so only targets that start with a prologue
// or right after inter-function padding count.
static void seed_data_pointers(Builder* b) {
    const Image* img = b->img;
    ExecRange ex = {};
    for (u32 i = 0; i < img->reloc_count; ++i) {
        const Rva site = img->relocs[i];
        if (in_exec(img, &ex, site)) continue;
        u64 va = 0;
        if (!image_read_ptr(img, site, &va)) continue;
        const Rva t = image_rva(img, va);
        if (t == RVA_NONE || !in_exec(img, &ex, t) || (b->bytes[t] & (BF_CODE | BF_CODE_TAIL))) continue;
        if (img->arch == ARCH_X64) {
            const RtFunc* rt = image_rtfunc_at(img, t);
            if (rt && rt->begin != t) continue;
        } else if (!x86_prologue(img, t) && !after_padding(img, t)) {
            continue;
        }
        add_seed(b, t, FN_DATA_PTR);
        push_work(b, t);
    }
}

// Data the file declares inside code (Mach-O LC_DATA_IN_CODE: jump tables): never decoded.
static void mark_known_data(Builder* b) {
    const Image* img = b->img;
    for (u32 i = 0; i < img->data_range_count; ++i) {
        const DataRange& d = img->data_ranges[i];
        if (d.rva >= img->mem_size) continue;
        const u32 n = d.size < img->mem_size - d.rva ? d.size : img->mem_size - d.rva;
        for (u32 k = 0; k < n; ++k) b->bytes[d.rva + k] |= BF_DATA;
    }
}

// User-defined data, strings and undefined ranges are never decoded.
static void mark_user_data(Builder* b) {
    const u32 mem = b->img->mem_size;
    auto mark = [&](const AnalysisRange* r, u32 n) {
        for (u32 i = 0; i < n; ++i)
            for (u64 k = r[i].rva; k < (u64)r[i].rva + r[i].size && k < mem; ++k) b->bytes[k] |= BF_DATA;
    };
    mark(b->opts->data, b->opts->data_count);
    mark(b->opts->strings, b->opts->string_count);
}

bool discover(Builder* b) {
    memset(b->bytes, 0, b->img->mem_size);
    mark_known_data(b);
    mark_user_data(b);
    b->insns.count = 0;
    b->seeds.count = b->fixed_seeds;
    b->work.count = 0;
    b->work_cs.count = 0;
    b->seg_runs.count = 0;
    b->bad_paths = 0;
    b->indirect_jumps = 0;
    b->switches = 0;
    b->cases.count = 0;
    // Pop order is LIFO: push in reverse so low addresses are decoded first (deterministic, cache friendly).
    for (u32 i = b->code_seeds.count; i-- > 0;) push_work(b, b->code_seeds.data[i]);
    for (u32 i = b->fixed_seeds; i-- > 0;) push_work(b, b->seeds.data[i].rva);
    if (!run_worklist(b)) return false;
    seed_data_pointers(b);
    if (!run_worklist(b)) return false;
    qsort(b->seg_runs.data, b->seg_runs.count, sizeof(SegRun), [](const void* x, const void* y) {
        const Rva p = ((const SegRun*)x)->start, q = ((const SegRun*)y)->start;
        return p < q ? -1 : p > q ? 1 : 0;
    });
    return true;
}
