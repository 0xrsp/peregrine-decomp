// Recursive-descent code discovery (DESIGN.md §6.5 steps 2-3): decode from every seed, follow direct branches
// and calls, stop at returns, traps, indirect jumps and calls that don't return. Marks the byte map and
// appends instructions (unsorted; cfg.cpp sorts them).
#include "analysis/internal.h"
#include "arch/zyd.h"
#include "core/jobs.h"
#include "core/timer.h"
#include <stdlib.h>
#include <xmmintrin.h>

bool in_exec(const Image* img, ExecRange* cache, Rva rva) {
    if (rva >= cache->lo && rva < cache->hi) return true;
    const Segment* s = image_segment_at(img, rva);
    if (!s || !(s->flags & (SEG_EXEC | SEG_CODE))) return false;
    cache->lo = s->rva;
    cache->hi = s->rva + s->vsize;
    return true;
}

void add_seed(Builder* b, Rva rva, u32 flags) {
    if (b->img->isa_range_count && !isa_is_x86(image_isa_at(b->img, rva))) return;     // bytecode: vm_pass.cpp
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

// A NOP used for alignment: 90, 0F 1F /0 (multi-byte nop), with any 66 / 2E prefixes.
bool is_nop_padding(const u8* p, u32 avail) {
    u32 i = 0;
    while (i < avail && i < 8 && (p[i] == 0x66 || p[i] == 0x2E)) ++i;
    if (i < avail && p[i] == 0x90) return true;
    return i + 1 < avail && p[i] == 0x0F && p[i + 1] == 0x1F;
}

void push_work(Builder* b, Rva rva, u32 cs) {
    b->bytes[rva] |= BF_BLOCK_START;
    // Work is popped soon (LIFO) and lands anywhere in the image: start loading what decoding it reads.
    if (rva >= b->dc_lo && rva < b->dc_hi) {
        _mm_prefetch((const char*)&b->dc_index[rva - b->dc_lo], _MM_HINT_T0);
        if (b->ins_pos) _mm_prefetch((const char*)&b->ins_pos[rva - b->dc_lo], _MM_HINT_T0);
    }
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
bool after_padding(const Image* img, Rva t) {
    if (t & 15) return false;
    const Segment* s = image_segment_at(img, t);
    if (!s) return false;
    if (t != s->rva && img->mem[t - 1] != 0xCC) return false;
    const RtFunc* rt = image_rtfunc_at(img, t);
    return !rt || rt->root == rt->begin;
}

bool has_reloc(const Image* img, Rva site) {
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
    if (added) {
        ++b->switches;
        SwitchTable* st = vec_push(&b->d.switches);
        if (st) *st = { jmp, table, RVA_NONE, RVA_NONE, added, 0, SWK_ABS, (u8)ptr, 0, 0, (u8)(bound != 0) };
    } else {
        ++b->indirect_jumps;
    }
}

static bool run_worklist_impl(Builder* b);

bool run_worklist(Builder* b) {
    const f64 t = timer_now();
    const bool ok = run_worklist_impl(b);
    pass_time(b, PASS_WORKLIST, t);
    return ok;
}

static void dc_init(Builder* b) {
    const Image* img = b->img;
    Rva lo = RVA_NONE, hi = 0;
    for (u32 i = 0; i < img->seg_count; ++i) {
        const Segment& s = img->segs[i];
        if (!(s.flags & (SEG_EXEC | SEG_CODE))) continue;
        u64 end = (u64)s.rva + s.vsize > img->mem_size ? img->mem_size : (u64)s.rva + s.vsize;
        // Only the bytes the file supplies (+ a page): the zero-fill tail of a section with a huge VirtualSize cost
        // 8 bytes of cache per byte (GiBs for a corrupt header). Code decoded past the span is simply not cached.
        if (s.file_size && s.file_size < s.vsize && (u64)s.rva + s.file_size + 4096 < end) end = (u64)s.rva + s.file_size + 4096;
        if (s.rva < lo) lo = s.rva;
        if (end > hi) hi = (Rva)end;
    }
    b->dc_hi = 1;                                       // tried (stays without a cache if allocation fails)
    if (lo < hi) {
        b->dc_index = (u32*)calloc((size_t)(hi - lo), sizeof(u32));
        b->ins_pos = b->dc_index ? (u32*)calloc((size_t)(hi - lo), sizeof(u32)) : nullptr;
        if (b->dc_index) { b->dc_lo = lo; b->dc_hi = hi; }
    }
}

static constexpr u32 DC_INDEX_BITS = 27;

static bool dc_store(Builder* b, u32 part, u32* slot, const Insn& in) {
    Vec<Insn>* v = &b->dc_parts[part];
    if (v->count >= (1u << DC_INDEX_BITS) - 1 || !vec_push(v, in)) return false;
    *slot = ((part << DC_INDEX_BITS) | (v->count - 1)) + 1;
    return true;
}

// Raw decode at `rva` through the cross-round cache (protected / long mode only: real mode depends on CS).
static u32 decode_cached(Builder* b, Rva rva, u32 avail, Insn* in) {
    const Image* img = b->img;
    if (!b->dc_index && b->dc_hi == 0) dc_init(b);
    u32* slot = b->dc_index && rva >= b->dc_lo && rva < b->dc_hi ? &b->dc_index[rva - b->dc_lo] : nullptr;
    if (slot && *slot) {
        const u32 v = *slot - 1;
        *in = b->dc_parts[v >> DC_INDEX_BITS].data[v & ((1u << DC_INDEX_BITS) - 1)];
        return in->flow == FLOW_INVALID ? 0 : in->len;
    }
    const u32 len = x86_decode(img->arch, img->mem + rva, avail, img->base, rva, in);
    if (slot) dc_store(b, 0, slot, *in);
    return len;
}

// ---- pre-decoding (.pdata ranges, jobs) ----
//
// The cache is a memo of x86_decode(rva): entries nobody asks for are harmless. Discovery decodes with
// avail = min(15, end of the executable segment its range cache holds - rva); pre-decoding only fills addresses
// with 15 bytes left in the one executable segment covering the range, where that is 15 as well.

struct PredecodeRange {
    Rva begin, end;
};

struct PredecodeJob {
    Builder* b;
    u32 part;
    const PredecodeRange* ranges;
    u32 count;
};

static void predecode_ranges(void* p) {
    PredecodeJob* j = (PredecodeJob*)p;
    Builder* b = j->b;
    const Image* img = b->img;
    u64 bytes = 0;
    for (u32 r = 0; r < j->count; ++r) bytes += j->ranges[r].end - j->ranges[r].begin;
    vec_reserve(&b->dc_parts[j->part], (u32)(bytes / 3 < 0x7FFFFFF ? bytes / 3 : 0x7FFFFFF));   // ~4 bytes per instruction
    for (u32 r = 0; r < j->count; ++r) {
        const PredecodeRange& pr = j->ranges[r];
        Rva rva = pr.begin;
        while (rva < pr.end && rva >= b->dc_lo && rva < b->dc_hi) {
            u32* slot = &b->dc_index[rva - b->dc_lo];
            Insn in;
            const u32 len = x86_decode(img->arch, img->mem + rva, 15, img->base, rva, &in);
            if (!*slot && !dc_store(b, j->part, slot, in)) return;
            rva += len ? len : 1;
        }
    }
}

void predecode(Builder* b) {
    const Image* img = b->img;
    if ((img->arch != ARCH_X64 && img->arch != ARCH_X86) || !img->rtfunc_count) return;
    if (!b->dc_index && b->dc_hi == 0) dc_init(b);
    if (!b->dc_index) return;
    const u32 threads = job_threads(PREDECODE_JOBS);
    if (threads < 2) return;                            // single-threaded: discovery decodes on demand anyway
    // Ranges sorted by begin (rtfuncs are), clipped to the next range and to the one executable segment covering
    // them with 15 bytes to spare: disjoint, so the jobs write disjoint cache slots.
    Vec<PredecodeRange> ranges = {};
    u64 total = 0;
    for (u32 i = 0; i < img->rtfunc_count; ++i) {
        const RtFunc& f = img->rtfuncs[i];
        Rva end = f.end;
        if (i + 1 < img->rtfunc_count && img->rtfuncs[i + 1].begin < end) end = img->rtfuncs[i + 1].begin;
        if (f.begin >= end || f.begin < b->dc_lo || end > b->dc_hi) continue;
        u32 covering = 0;
        u64 seg_end = 0;
        for (u32 s = 0; s < img->seg_count; ++s) {
            const Segment& sg = img->segs[s];
            if (!(sg.flags & (SEG_EXEC | SEG_CODE))) continue;
            const u64 se = (u64)sg.rva + sg.vsize;
            if (sg.rva < end && se > f.begin) {
                ++covering;
                seg_end = se < img->mem_size ? se : img->mem_size;
                if (sg.rva > f.begin) covering = 2;     // starts inside the range: not the segment for all of it
            }
        }
        if (covering != 1 || seg_end < 15) continue;
        if ((u64)end + 15 > seg_end) end = (Rva)(seg_end - 15);    // last bytes: discovery decodes them itself
        if (f.begin >= end) continue;
        vec_push(&ranges, PredecodeRange{ f.begin, end });
        total += end - f.begin;
    }
    PredecodeJob jobs[PREDECODE_JOBS];
    Job handles[PREDECODE_JOBS] = {};
    u32 n = 0, first = 0;
    const u64 per = total / threads + 1;
    for (u32 t = 0; t < threads && first < ranges.count; ++t) {
        u64 bytes = 0;
        u32 last = first;
        while (last < ranges.count && (bytes < per || t == threads - 1)) bytes += ranges.data[last].end - ranges.data[last].begin, ++last;
        jobs[n] = PredecodeJob{ b, 1 + n, ranges.data + first, last - first };
        ++n;
        first = last;
    }
    for (u32 i = 1; i < n; ++i) job_start(&handles[i], predecode_ranges, &jobs[i]);
    if (n) predecode_ranges(&jobs[0]);
    for (u32 i = 1; i < n; ++i) job_wait(&handles[i]);
    vec_free(&ranges);
}

static void note_insn_pos(Builder* b, Rva rva) {
    if (b->ins_pos && rva >= b->dc_lo && rva < b->dc_hi) b->ins_pos[rva - b->dc_lo] = b->insns.count;
}

static bool run_worklist_impl(Builder* b) {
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
            if (f & (BF_CODE_TAIL | BF_DATA)) {                     // inside an instruction / jump table
                ++b->bad_paths;
                if (!(f & BF_DATA)) decode_overlap(b, rva);         // into the middle of an instruction: other stream
                break;
            }
            Insn in;
            const u32 avail = ex.hi - rva < 15 ? ex.hi - rva : 15;
            const u32 len = rm ? x86_decode_cs(img->arch, img->mem + rva, avail, img->base, rva, cs, &in)
                               : decode_cached(b, rva, avail, &in);
            if (!len) { ++b->bad_paths; break; }
            bool overlap = false, data = false;
            for (u32 k = 1; k < len; ++k) {
                overlap |= (bytes[rva + k] & (BF_CODE | BF_CODE_TAIL | BF_DATA)) != 0;
                data |= (bytes[rva + k] & BF_DATA) != 0;
            }
            if (overlap) {
                ++b->bad_paths;
                if (!data) decode_overlap(b, rva);              // runs into decoded code: keep it as the other stream
                break;
            }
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
            // padding between functions: stop there, also when NOP padding follows (int3 + nop before a jump table).
            if (in.flow == FLOW_TRAP && img->mem[rva] == 0xCC && len == 1 && rva + 1 < ex.hi && img->mem[rva + 1] != 0xCC &&
                !is_nop_padding(img->mem + rva + 1, ex.hi - rva - 1))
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
                    note_insn_pos(b, rva);
                    if (!resolve_table_now(b, b->insns.count - 1)) recover_table(b, &ex, rva, t, cs);
                    goto next_work;
                case FLOW_JMP_IND:
                    if (t == RVA_NONE) {        // jmp reg / [reg+...]: switch (switch.cpp) or computed
                        ++b->indirect_jumps;
                        vec_push(&b->d.ind_jumps, b->insns.count);
                    }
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
            note_insn_pos(b, rva);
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

static bool rd32_at(const Image* img, u64 rva, u32* out) {
    if (rva + 4 > img->mem_size) return false;
    memcpy(out, img->mem + rva, 4);
    return true;
}

static bool reloc_to_exec(const Image* img, ExecRange* ex, Rva site) {
    u32 v;
    if (!has_reloc(img, site) || !rd32_at(img, site, &v)) return false;
    const Rva t = image_rva(img, v);
    return t != RVA_NONE && in_exec(img, ex, t);
}

// x86: the pointer at `site` has the shape of an SEH scope record field of a function nobody reached yet
// ({ enclosing level, filter or 0, handler }): a code label, not a function pointer.
static bool scope_record_shape(const Image* img, ExecRange* ex, Rva site) {
    auto level = [&](u64 at) {
        u32 v;
        return rd32_at(img, at, &v) && (v == 0xFFFFFFFEu || v == 0xFFFFFFFFu || v < 64);
    };
    if (site >= 8 && level(site - 8)) {                             // handler: previous word is the filter
        u32 filter;
        if (rd32_at(img, site - 4, &filter) && (filter == 0 || reloc_to_exec(img, ex, site - 4))) return true;
    }
    return site >= 4 && level(site - 4) && reloc_to_exec(img, ex, site + 4);      // filter: handler follows
}

// A `ret` follows at rva with eax unchanged: `mov eax, offset label` there is a C++ catch funclet handing back where
// its function continues (x86), not a callback.
static bool returns_eax(const Image* img, Rva rva) {
    for (u32 k = 0; k < 8 && rva < img->mem_size; ++k) {
        const u32 avail = img->mem_size - rva < 15 ? img->mem_size - rva : 15;
        Insn in;
        X86RegOps ops;
        const u32 len = x86_decode(img->arch, img->mem + rva, avail, img->base, rva, &in);
        if (!len) return false;
        if (in.flow == FLOW_RET) return true;
        if (in.flow != FLOW_NONE || !x86_reg_ops(img->arch, img->mem + rva, avail, &ops) || (ops.written & 1)) return false;
        rva += len;
    }
    return false;
}

// Pointers in data (found through base relocations) to code nobody reached: vtables, callback tables.
// x64: accepted unless they point into the middle of a .pdata function. x86 has no .pdata and code labels are
// absolute pointers too: words of recovered jump / EH tables are BF_DATA by now; without a prologue a target must
// not look like a scope record field and must decode cleanly to a terminator (gaps.cpp plausible_code).
static void seed_data_pointers(Builder* b) {
    const Image* img = b->img;
    ExecRange ex = {};
    for (u32 i = 0; i < img->reloc_count; ++i) {
        const Rva site = img->relocs[i];
        if (in_exec(img, &ex, site) || (b->bytes[site] & BF_DATA)) continue;     // BF_DATA: jump / EH tables
        u64 va = 0;
        if (!image_read_ptr(img, site, &va)) continue;
        const Rva t = image_rva(img, va);
        if (t == RVA_NONE || !in_exec(img, &ex, t) || (b->bytes[t] & BF_CODE_TAIL)) continue;
        // Already decoded (a switch case tail-jumping to a pointer-table function): still a function start.
        const bool decoded = (b->bytes[t] & BF_CODE) != 0;
        if (img->arch == ARCH_X64) {
            const RtFunc* rt = image_rtfunc_at(img, t);
            if (rt && rt->begin != t) continue;
        } else if (!x86_prologue(img, t) && !after_padding(img, t) &&
                   (decoded || scope_record_shape(img, &ex, site) || !plausible_code(b, t))) {
            continue;
        }
        add_seed(b, t, FN_DATA_PTR);
        if (!decoded) push_work(b, t);
    }
    // Code addresses taken by instructions: callbacks handed to other functions. x86: relocated immediates (`push
    // offset fn`, `mov [esp+4], offset fn`, `mov reg, offset fn`); x64: `lea reg, [rip+fn]` (leaf functions have no
    // .pdata entry to name them).
    if (img->format != FMT_PE || (img->arch != ARCH_X86 && img->arch != ARCH_X64)) return;
    const u32 ninsns = b->insns.count;
    for (u32 i = 0; i < ninsns; ++i) {
        const Insn& in = b->insns.data[i];
        Rva t = RVA_NONE;
        if (img->arch == ARCH_X64) {
            if (in.mnemonic != ZYDIS_MNEMONIC_LEA || in.target == RVA_NONE) continue;
            t = in.target;
            const RtFunc* rt = in_exec(img, &ex, t) ? image_rtfunc_at(img, t) : nullptr;
            if (rt && rt->begin != t) continue;
        } else {
            const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
            u32 v;
            if (in.len < 5 || !x86_imm_opcode(img->mem + in.rva, avail, false) || !has_reloc(img, in.rva + in.len - 4) ||
                !rd32_at(img, in.rva + in.len - 4, &v))
                continue;
            if (img->mem[in.rva] == 0xB8 && returns_eax(img, in.rva + in.len)) continue;
            t = image_rva(img, v);
        }
        if (t == RVA_NONE || !in_exec(img, &ex, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA))) continue;
        const bool decoded = (b->bytes[t] & BF_CODE) != 0;
        if (!x86_prologue(img, t) && !after_padding(img, t) && (decoded || !plausible_code(b, t))) continue;
        add_seed(b, t, FN_DATA_PTR);
        if (!decoded) push_work(b, t);
    }
}

// Resolves jump tables until no new ones appear (each resolution can uncover code with more switches).
static bool drain_switches(Builder* b) {
    for (u32 i = 0; i < 16; ++i) {
        const f64 t = timer_now();
        const u32 n = resolve_switches(b);
        pass_time(b, PASS_SWITCHES, t);
        if (!n) return true;
        if (!run_worklist(b)) return false;
    }
    return true;
}

// Drops call / jump / data-pointer seeds that are really EH code of another function (x86 __finally blocks entered
// with a local call, handlers whose table was found after the data-pointer pass), see eh.cpp.
static void drop_funclet_seeds(Builder* b) {
    if (!b->d.not_funcs.count) return;
    u32 n = b->fixed_seeds;
    for (u32 i = b->fixed_seeds; i < b->seeds.count; ++i) {
        const Seed& s = b->seeds.data[i];
        if ((s.flags & ~(u32)(FN_CALL | FN_DATA_PTR | FN_JUMP)) == 0 && is_not_func(b, s.rva)) continue;
        b->seeds.data[n++] = s;
    }
    b->seeds.count = n;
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
    // Bytecode inside the image (IL bodies of mixed .NET images): data to the x86 passes.
    for (u32 i = 0; i < img->isa_range_count; ++i) {
        const IsaRange& r = img->isa_ranges[i];
        if (isa_is_x86(r.isa) || r.rva >= img->mem_size) continue;
        const u32 n = r.size < img->mem_size - r.rva ? r.size : img->mem_size - r.rva;
        for (u32 k = 0; k < n; ++k) b->bytes[r.rva + k] |= BF_DATA;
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
    if (b->ins_pos) memset(b->ins_pos, 0, (size_t)(b->dc_hi - b->dc_lo) * sizeof(u32));
    b->pos_sorted = false;
    b->seeds.count = b->fixed_seeds;
    b->work.count = 0;
    b->work_cs.count = 0;
    b->seg_runs.count = 0;
    b->bad_paths = 0;
    b->indirect_jumps = 0;
    b->switches = 0;
    b->cases.count = 0;
    b->d.ind_jumps.count = 0;
    b->d.switches.count = 0;
    b->d.computed_jumps = 0;
    b->d.sw_tried_insns = NONE;
    b->d.sw_refs_insns = 0;
    b->d.sw_jumped.count = 0;
    b->d.links.count = 0;
    b->d.not_funcs.count = 0;
    b->d.eh_sites.count = 0;
    b->d.eh_scanned = 0;
    b->d.eh_x64_seeded = false;
    b->d.seh_refs.count = 0;
    b->d.cxx_refs.count = 0;
    b->d.eh_pushes.count = 0;
    b->overlaps.count = 0;
    // Pop order is LIFO: push in reverse so low addresses are decoded first (deterministic, cache friendly).
    for (u32 i = b->code_seeds.count; i-- > 0;) push_work(b, b->code_seeds.data[i]);
    for (u32 i = b->fixed_seeds; i-- > 0;) push_work(b, b->seeds.data[i].rva);
    if (!run_worklist(b) || !drain_switches(b)) return false;
    // Metadata that points at code: EH scope tables / FuncInfo, vftable slots. EH first: its data words are not
    // function pointers for the data-pointer seeding below.
    f64 t = timer_now();
    eh_seed(b);
    rtti_seed(b);
    pass_time(b, PASS_META_SEEDS, t);
    if (!run_worklist(b) || !drain_switches(b)) return false;
    t = timer_now();
    seed_data_pointers(b);
    pass_time(b, PASS_DATA_PTRS, t);
    if (!run_worklist(b) || !drain_switches(b)) return false;
    // Gap analysis last: everything reachable is claimed, jump tables are marked as data.
    for (u32 i = 0; i < 4; ++i) {
        t = timer_now();
        const u32 added = eh_seed(b) + gap_seed(b);
        pass_time(b, PASS_GAPS, t);
        if (!added) break;
        if (!run_worklist(b) || !drain_switches(b)) return false;
    }
    drop_funclet_seeds(b);
    qsort(b->seg_runs.data, b->seg_runs.count, sizeof(SegRun), [](const void* x, const void* y) {
        const Rva p = ((const SegRun*)x)->start, q = ((const SegRun*)y)->start;
        return p < q ? -1 : p > q ? 1 : 0;
    });
    return true;
}
