// Recursive-descent code discovery (DESIGN.md §6.5 steps 2-3): decode from every seed, follow direct branches
// and calls, stop at returns, traps, indirect jumps and calls that don't return. Marks the byte map and
// appends instructions (unsorted; cfg.cpp sorts them).
#include "analysis/internal.h"
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/zyd.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "core/timer.h"
#include <stdlib.h>
#include <xmmintrin.h>

static inline bool in_exec_fast(const Image* img, ExecRange* cache, Rva rva) {
    if (rva >= cache->lo && rva < cache->hi) return true;
    const Segment* s = image_segment_at(img, rva);
    if (!s || !(s->flags & (SEG_EXEC | SEG_CODE))) return false;
    cache->lo = s->rva;
    cache->hi = s->rva + s->vsize;
    return true;
}

bool in_exec(const Image* img, ExecRange* cache, Rva rva) {
    return in_exec_fast(img, cache, rva);
}

static inline bool rtfunc_interior(const Image* img, Rva rva) {
    if (!img->rtfunc_count) return false;
    const RtFunc* rt = image_rtfunc_at(img, rva);
    return rt && rt->root != rva;
}

void add_seed(Builder* b, Rva rva, u32 flags) {
    if (b->img->isa_range_count && !isa_is_native(image_isa_at(b->img, rva))) return;     // bytecode: vm_pass.cpp
    if ((flags == FN_CALL || flags == FN_JUMP) && rtfunc_interior(b->img, rva)) return;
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

static bool explicit_isa_range(const Image* img, Rva rva, u8* out_isa) {
    if (!img->isa_range_count) return false;
    u32 lo = 0, hi = img->isa_range_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (img->isa_ranges[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return false;
    const IsaRange& r = img->isa_ranges[lo - 1];
    if (rva - r.rva < r.size) {
        if (out_isa) *out_isa = r.isa;
        return true;
    }
    return false;
}

u8 builder_isa_at(const Builder* b, Rva rva) {
    if (b->isa_runs.count) {
        u32 lo = 0, hi = b->isa_runs.count;
        while (lo < hi) {
            const u32 mid = (lo + hi) / 2;
            if (b->isa_runs.data[mid].rva <= rva) lo = mid + 1;
            else hi = mid;
        }
        if (lo) {
            const IsaRange& r = b->isa_runs.data[lo - 1];
            if (rva - r.rva < r.size) return r.isa;
        }
    }
    return image_isa_at(b->img, rva);
}

void finalize_isa_runs(Builder* b) {
    Vec<IsaRange>* runs = &b->isa_runs;
    if (!runs->count) return;
    if (runs->count > 1) {
        IsaRange* tmp = (IsaRange*)malloc((size_t)runs->count * sizeof(IsaRange));
        if (tmp) {
            radix_sort(runs->data, tmp, runs->count, [](const IsaRange& r) { return r.rva; });
            free(tmp);
        } else {
            qsort(runs->data, runs->count, sizeof(IsaRange), [](const void* x, const void* y) {
                const Rva p = ((const IsaRange*)x)->rva, q = ((const IsaRange*)y)->rva;
                return p < q ? -1 : p > q ? 1 : 0;
            });
        }
    }
    u32 out = 0;
    bool any_diff = false;
    for (u32 i = 0; i < runs->count; ++i) {
        const IsaRange cur = runs->data[i];
        if (!cur.size) continue;
        if (cur.isa != b->img->isa) any_diff = true;
        if (out) {
            IsaRange& prev = runs->data[out - 1];
            const u64 prev_end = (u64)prev.rva + prev.size;
            const u64 cur_end = (u64)cur.rva + cur.size;
            if (cur.rva <= prev_end) {
                if (prev.isa == cur.isa) {
                    if (cur_end > prev_end) prev.size = (u32)(cur_end - prev.rva);
                    continue;
                }
                if (cur_end <= prev_end) continue;      // strictly covered by prior run
                if (cur.rva < prev_end) prev.size = cur.rva - prev.rva;
            }
        }
        runs->data[out++] = cur;
    }
    runs->count = (any_diff || b->img->isa_range_count) ? out : 0;
}

void push_work_isa(Builder* b, Rva rva, u8 isa) {
    if (rva >= b->img->mem_size) return;
    const u8 f = b->bytes[rva];
    if (!(f & BF_BLOCK_START)) b->bytes[rva] = f | BF_BLOCK_START;
    if (!arch_is_arm(b->img->arch)) {
        if (b->img->arch == ARCH_X86_16) {
            if (f & BF_CODE) return;
            vec_push(&b->work, rva);
            vec_push(&b->work_cs, NO_CS);
            return;
        }
        if (f & (BF_CODE | BF_BLOCK_START)) return;
        vec_push(&b->work, rva);
        return;
    }
    if (f & (BF_CODE | BF_BLOCK_START)) return;
    vec_push(&b->work, rva);
    vec_push(&b->work_isa, isa);
}

void push_work(Builder* b, Rva rva, u32 cs) {
    if (arch_is_arm(b->img->arch)) {
        push_work_isa(b, rva, image_isa_at(b->img, rva));
        return;
    }
    const u8 f = b->bytes[rva];
    if (!(f & BF_BLOCK_START)) b->bytes[rva] = f | BF_BLOCK_START;
    const bool rm = b->img->arch == ARCH_X86_16;
    if (!rm) {
        if (f & (BF_CODE | BF_BLOCK_START)) return;
        vec_push(&b->work, rva);
        return;
    }
    if (f & BF_CODE) return;
    vec_push(&b->work, rva);
    vec_push(&b->work_cs, cs);
}

// x86-16 segment of the code that a near reference from `cs` reaches, or of a seed (cs unknown): the 64 KiB-aligned
// window of the linear address, which is CS for boot sectors (0000), option ROMs (C000) and BIOS code (F000).
static u32 seed_cs(const Image* img, Rva rva) {
    return (u32)x86_rm_cs_base(img->base + rva);
}

// Starts right after inter-function padding: 16-byte aligned with int3 (CC) before it (x86/x64), or after
// zero / trap padding (ARM), or at the segment start. Compilers pad between functions with CC / traps and align
// loops inside functions with NOPs, so this marks jump targets that are really other (tail-called) functions.
// .pdata chunks of a function are excluded.
static inline bool after_padding_in_seg(const Image* img, Rva seg_lo, Rva t) {
    if (arch_is_arm(img->arch)) {
        const u8 isa = image_isa_at(img, t);
        const u32 align = arch_insn_align(isa);
        if (align > 1 && (t & (align - 1))) return false;
        if (t != seg_lo) {
            if (isa == ISA_ARM64 || isa == ISA_ARM32) {
                if (t < seg_lo + 4) return false;
                u32 w = 0;
                memcpy(&w, img->mem + t - 4, 4);
                const bool trap_or_zero = (w == 0) || arch_is_trap_padding(isa, img->mem + t - 4, 4);
                const bool nop_pro = arch_is_nop_padding(isa, img->mem + t - 4, 4) && has_frame_prologue_isa(img, t, isa);
                if (!trap_or_zero && !nop_pro) return false;
            } else if (isa == ISA_THUMB) {
                if (t < seg_lo + 2) return false;
                u16 h = 0;
                memcpy(&h, img->mem + t - 2, 2);
                // Do not mistake the 2nd halfword of a 32-bit Thumb-2 instruction (e.g. `b.w` ending in 0xBExx) for a 16-bit trap/nop!
                bool tail_of_32 = false;
                if (t >= seg_lo + 4) {
                    u16 h0 = 0;
                    memcpy(&h0, img->mem + t - 4, 2);
                    tail_of_32 = (h0 >= 0xE800u);
                }
                const bool trap_or_zero = !tail_of_32 && ((h == 0) || arch_is_trap_padding(isa, img->mem + t - 2, 2));
                const bool nop_pro = !tail_of_32 && arch_is_nop_padding(isa, img->mem + t - 2, 2) && has_frame_prologue_isa(img, t, isa);
                if (!trap_or_zero && !nop_pro) return false;
            }
        }
        const RtFunc* rt = image_rtfunc_at(img, t);
        return !rt || rt->root == t;
    }
    if (t & 15) return false;
    if (t != seg_lo && img->mem[t - 1] != 0xCC) return false;
    const RtFunc* rt = image_rtfunc_at(img, t);
    return !rt || rt->root == t;
}

// Frame-building prologue (x64 home-space save / push non-volatile / sub rsp / mov rax|r11, rsp; x86 push ebp;
// mov ebp, esp / hot-patch mov edi, edi / __SEH_prolog4; ARM64 PACIASP/PACIBSP/BTI c/STP/SUB SP; ARM32/Thumb
// PUSH/STMFD {..., lr}). Optionally skips IBT endbr64 / endbr32 on x86/x64.
bool has_frame_prologue_isa(const Image* img, Rva p, u8 isa) {
    if (p >= img->mem_size) return false;
    u32 avail = img->mem_size - p;
    const u8* c = img->mem + p;
    if (isa == ISA_ARM64) {
        if ((p & 3) || avail < 4) return false;
        u32 w = 0;
        memcpy(&w, c, 4);
        // PACIASP / PACIBSP / BTI c / BTI jc
        if (w == 0xD503233Fu || w == 0xD503237Fu || w == 0xD503245Fu || w == 0xD50324DFu) return true;
        // STP X29, X30, [SP, #-imm]! (pre-index)
        if ((w & 0xFFE07FFFu) == 0xA9A07BFDu) return true;
        // STP X19..X30, X19..X30, [SP, #-imm]! (callee-saved pre-index)
        if ((w & 0xFFE003E0u) == 0xA9A003E0u && (w & 31u) >= 19u && ((w >> 10) & 31u) >= 19u) return true;
        // STR X19..X30, [SP, #-imm]! (callee-saved pre-index)
        if ((w & 0xFFF00FE0u) == 0xF8100FE0u && (w & 31u) >= 19u) return true;
        // SUB SP, SP, #imm (64-bit, non-zero imm12, shift 0 or 1)
        if ((w & 0xFF0003FFu) == 0xD10003FFu && ((w >> 10) & 0xFFFu) != 0 && ((w >> 22) & 3u) <= 1u) return true;
        return false;
    }
    if (isa == ISA_ARM32) {
        if ((p & 3) || avail < 4) return false;
        u32 w = 0;
        memcpy(&w, c, 4);
        // STMFD sp!, {..., lr} / PUSH {..., lr} (unconditional)
        if ((w & 0xFFFF4000u) == 0xE92D4000u) return true;
        // STR lr, [sp, #-4]! (PUSH {lr})
        if (w == 0xE52DE004u) return true;
        return false;
    }
    if (isa == ISA_THUMB) {
        if ((p & 1) || avail < 2) return false;
        u16 h1 = 0;
        memcpy(&h1, c, 2);
        // 16-bit PUSH {..., lr}
        if ((h1 & 0xFF00u) == 0xB500u) return true;
        if (avail >= 4) {
            u16 h2 = 0;
            memcpy(&h2, c + 2, 2);
            // 32-bit PUSH.W {..., lr} / STMDB sp!, {..., lr}
            if (h1 == 0xE92Du && (h2 & 0x4000u) != 0) return true;
            // 32-bit STR.W lr, [sp, #-4]!
            if (h1 == 0xF84Du && h2 == 0xED04u) return true;
        }
        return false;
    }
    if (avail >= 4 && c[0] == 0xF3 && c[1] == 0x0F && c[2] == 0x1E && (c[3] == 0xFA || c[3] == 0xFB)) {
        c += 4;
        avail -= 4;
    }
    if (isa == ISA_X64) {
        if (avail >= 4 && c[0] == 0x48 && c[1] == 0x89 &&
            (c[2] == 0x5C || c[2] == 0x4C || c[2] == 0x54 || c[2] == 0x6C || c[2] == 0x74 || c[2] == 0x7C) && c[3] == 0x24)
            return true;                                            // mov [rsp+X], rbx / rcx / rdx / rbp / rsi / rdi
        if (avail >= 4 && c[0] == 0x4C && c[1] == 0x89 && c[3] == 0x24) return true;     // mov [rsp+X], r8 / r9
        if (avail >= 3 && c[0] == 0x48 && (c[1] == 0x83 || c[1] == 0x81) && c[2] == 0xEC) return true;  // sub rsp, imm
        if (avail >= 3 && c[0] == 0x48 && c[1] == 0x8B && c[2] == 0xC4) return true;     // mov rax, rsp
        if (avail >= 3 && c[0] == 0x4C && c[1] == 0x8B && c[2] == 0xDC) return true;     // mov r11, rsp
        if (avail >= 2 && c[0] == 0x40 && c[1] >= 0x53 && c[1] <= 0x57) return true;     // push rbx..rdi (REX form)
        if (avail >= 2 && c[0] == 0x41 && c[1] >= 0x54 && c[1] <= 0x57) return true;     // push r12..r15
        return avail >= 2 && (c[0] == 0x55 || c[0] == 0x53 || c[0] == 0x56 || c[0] == 0x57) &&
               (c[1] == 0x48 || c[1] == 0x41 || (c[1] >= 0x53 && c[1] <= 0x57));
    }
    if (avail >= 2 && c[0] == 0x8B && c[1] == 0xFF) return true;
    if (avail >= 3 && c[0] == 0x55 && ((c[1] == 0x8B && c[2] == 0xEC) || (c[1] == 0x89 && c[2] == 0xE5))) return true;
    return avail >= 8 && c[0] == 0x6A && c[2] == 0x68 && c[7] == 0xE8;
}

bool has_frame_prologue(const Image* img, Rva p) {
    return has_frame_prologue_isa(img, p, image_isa_at(img, p));
}

bool after_padding(const Image* img, Rva t) {
    if (!arch_is_arm(img->arch) && (t & 15)) return false;
    const Segment* s = image_segment_at(img, t);
    if (!s) return false;
    return after_padding_in_seg(img, s->rva, t);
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
static u32 recover_table(Builder* b, ExecRange* ex, u32 ii, Rva jmp, Rva table, u32 cs) {
    const Image* img = b->img;
    if (table == RVA_NONE) {
        ++b->indirect_jumps;
        return 0;
    }
    const bool rm = img->arch == ARCH_X86_16;
    const u32 ptr = image_ptr_size(img);
    u32 bound = 0;
    // Guard: cmp reg, N / ja default right before the jump; 16-bit code scales the index in between (shl bx, 1).
    for (u32 gap = 0; gap <= (rm ? 2u : 0u) && ii >= 2 + gap && !bound; ++gap) {
        const Insn& ja = b->insns.data[ii - 1 - gap];
        const Insn& cmp = b->insns.data[ii - 2 - gap];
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
    return added;
}

static bool run_worklist_impl(Builder* b);

bool run_worklist(Builder* b) {
    const f64 t = timer_now();
    const bool ok = run_worklist_impl(b);
    if (ok && arch_is_arm(b->img->arch)) finalize_isa_runs(b);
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
        if (b->dc_index) { b->dc_lo = lo; b->dc_hi = hi; }
    }
}

static constexpr u32 DC_INDEX_BITS = 27;

static inline bool dc_store(Builder* b, u32 part, u32* slot, const Insn& in) {
    Vec<Insn>* v = &b->dc_parts[part];
    if (v->count >= (1u << DC_INDEX_BITS) - 1) return false;
    if (v->count < v->cap) v->data[v->count++] = in;
    else if (!vec_push(v, in)) return false;
    *slot = ((part << DC_INDEX_BITS) | (v->count - 1)) + 1;
    return true;
}

// Raw decode at `rva` through the cross-round cache (protected / long mode and context-free ARM).
// Uses a sequential cursor (dc_part, dc_idx) so linear basic-block walks stream straight out of dc_parts in L1
// without touching the large dc_index table on every instruction.
static u32 decode_cached(Builder* b, Rva rva, u32 avail, Insn* in, u32* dc_part, u32* dc_idx, u8 isa = ISA_COUNT) {
    const u32 p = *dc_part;
    if (p != NONE) {
        const u32 ni = *dc_idx + 1;
        const Vec<Insn>& pv = b->dc_parts[p];
        if (ni < pv.count && pv.data[ni].rva == rva) {
            *dc_idx = ni;
            *in = pv.data[ni];
            return in->flow == FLOW_INVALID ? 0 : in->len;
        }
    }
    u32* slot = b->dc_index && rva >= b->dc_lo && rva < b->dc_hi ? &b->dc_index[rva - b->dc_lo] : nullptr;
    if (slot && *slot) {
        const u32 v = *slot - 1;
        const u32 part = v >> DC_INDEX_BITS;
        const u32 idx = v & ((1u << DC_INDEX_BITS) - 1);
        *dc_part = part;
        *dc_idx = idx;
        *in = b->dc_parts[part].data[idx];
        return in->flow == FLOW_INVALID ? 0 : in->len;
    }
    const Image* img = b->img;
    const u8 eff_isa = isa < ISA_COUNT ? isa : image_isa_at(img, rva);
    const u32 len = arch_is_x86(img->arch)
                        ? x86_decode(img->arch, img->mem + rva, avail, img->base, rva, in)
                        : arch_decode(eff_isa, img->mem + rva, avail, img->base, rva, in);
    if (slot && dc_store(b, 0, slot, *in)) {
        *dc_part = 0;
        *dc_idx = b->dc_parts[0].count - 1;
    } else {
        *dc_part = NONE;
    }
    return len;
}

// ---- pre-decoding (.pdata ranges, jobs) ----
//
// The cache is a memo of x86_decode / arch_decode(rva): entries nobody asks for are harmless. Discovery decodes with
// avail = min(max_len, end of the executable segment its range cache holds - rva); pre-decoding only fills addresses
// with max_len bytes left in the one executable segment covering the range.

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
    const bool is_x86 = arch_is_x86(img->arch);
    u64 bytes = 0;
    for (u32 r = 0; r < j->count; ++r) bytes += j->ranges[r].end - j->ranges[r].begin;
    vec_reserve(&b->dc_parts[j->part], (u32)(bytes / 3 < 0x7FFFFFF ? bytes / 3 : 0x7FFFFFF));   // ~4 bytes per instruction
    for (u32 r = 0; r < j->count; ++r) {
        const PredecodeRange& pr = j->ranges[r];
        Rva rva = pr.begin;
        if (is_x86) {
            while (rva < pr.end && rva >= b->dc_lo && rva < b->dc_hi) {
                u32* slot = &b->dc_index[rva - b->dc_lo];
                Insn in;
                const u32 len = x86_decode(img->arch, img->mem + rva, 15, img->base, rva, &in);
                if (!*slot && !dc_store(b, j->part, slot, in)) return;
                rva += len ? len : 1;
            }
            continue;
        }
        u8 it_state = 0;
        while (rva < pr.end && rva >= b->dc_lo && rva < b->dc_hi) {
            const u8 isa = image_isa_at(img, rva);
            if (!isa_is_arm(isa)) {
                it_state = 0;
                rva += 4;
                continue;
            }
            if (isa == ISA_ARM64 || isa == ISA_ARM32) {
                it_state = 0;
                if (rva & 3u) { rva = (rva + 3u) & ~3u; continue; }
                u32* slot = &b->dc_index[rva - b->dc_lo];
                Insn in;
                arch_decode(isa, img->mem + rva, 4, img->base, rva, &in);
                if (!*slot && !dc_store(b, j->part, slot, in)) return;
                rva += 4;
            } else {
                // ISA_THUMB: sequential 2/4-byte decode; skip caching inside IT blocks (context-dependent flow).
                if (rva & 1u) { ++rva; it_state = 0; continue; }
                const u8 prev_it = it_state;
                Insn in;
                const u32 len = thumb_decode(img->mem + rva, 4, img->base, rva, &in, &it_state);
                if (prev_it == 0) {
                    u32* slot = &b->dc_index[rva - b->dc_lo];
                    if (!*slot && !dc_store(b, j->part, slot, in)) return;
                }
                rva += len ? len : 2;
            }
        }
    }
}

void predecode(Builder* b) {
    const Image* img = b->img;
    if ((img->arch != ARCH_X64 && img->arch != ARCH_X86 && img->arch != ARCH_ARM64 && img->arch != ARCH_ARM32) ||
        !img->rtfunc_count)
        return;
    if (!b->dc_index && b->dc_hi == 0) dc_init(b);
    if (!b->dc_index) return;
    const u32 threads = job_threads(PREDECODE_JOBS);
    if (threads < 2) return;                            // single-threaded: discovery decodes on demand anyway
    const u32 max_len = arch_is_x86(img->arch) ? 15u : 4u;
    // Ranges sorted by begin (rtfuncs are), clipped to the next range and to the one executable segment covering
    // them with max_len bytes to spare: disjoint, so the jobs write disjoint cache slots.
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
        if (covering != 1 || seg_end < max_len) continue;
        if ((u64)end + max_len > seg_end) end = (Rva)(seg_end - max_len);  // last bytes: discovery decodes them itself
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

namespace {
struct SliceCtx {
    const Builder* b;
    u8* bytes;
    Rva lo, hi;
    Vec<Rva> work;
    Vec<Rva> call_work;
    Vec<Rva> escape_targets;    // cross-slice branch / call targets (need BF_BLOCK_START + push_work)
    Vec<Rva> escape_resume;     // uncached / overlap / boundary-crossing insns (resume without BF_BLOCK_START)
    Vec<Insn>* insns;           // persistent per-slice buffer in Builder
    Vec<Insn>* tmp;             // persistent per-slice sort scratch in Builder
    Vec<Seed> seeds;
    Vec<u32> ind_jumps;         // RVAs of indirect jumps (resolved after in-slice sort)
    u32 bad_paths;
    u32 indirect_jumps;
    bool oom;
};
}  // namespace

// Sorts one slice's instructions in place while hot in L1/L2 cache (256-bucket MSD + single-scan 1-or-2-pass LSD).
static void sort_slice_insns(Insn* a, Insn* tmp, u32 n, Rva lo, Rva hi) {
    if (n <= 1) return;
    bool sorted = true;
    for (u32 i = 1; i < n; ++i)
        if (a[i].rva < a[i - 1].rva) { sorted = false; break; }
    if (sorted) return;
    constexpr u32 NB = 256;
    const u32 span = hi > lo ? hi - lo : 1;
    u32 shift = 0;
    while ((span >> shift) >= NB) ++shift;
    u32 count[NB] = {}, off[NB + 1];
    for (u32 i = 0; i < n; ++i) ++count[(a[i].rva - lo) >> shift];
    u32 sum = 0;
    for (u32 bk = 0; bk < NB; ++bk) { off[bk] = sum; sum += count[bk]; count[bk] = off[bk]; }
    off[NB] = sum;
    for (u32 i = 0; i < n; ++i) tmp[count[(a[i].rva - lo) >> shift]++] = a[i];
    // Sort each L1-sized bucket from tmp into a. Within a bucket, (rva - lo) has at most `shift` varying low bits.
    for (u32 bk = 0; bk < NB; ++bk) {
        const u32 s = off[bk], e = off[bk + 1], m = e - s;
        if (!m) continue;
        if (m == 1) { a[s] = tmp[s]; continue; }
        if (m <= 32) {
            Insn* dst = a + s;
            dst[0] = tmp[s];
            for (u32 i = 1; i < m; ++i) {
                const Insn v = tmp[s + i];
                u32 j = i;
                while (j && dst[j - 1].rva > v.rva) { dst[j] = dst[j - 1]; --j; }
                dst[j] = v;
            }
            continue;
        }
        const Insn* src0 = tmp + s;
        if (shift <= 16) {
            // Single pass: check sorted + compute byte-0 and (if needed) byte-1 histograms over (rva - lo).
            bool bs = true;
            u32 c0[256] = {}, c1[256] = {};
            const bool two = shift > 8;
            const u32 k0 = src0[0].rva - lo;
            ++c0[k0 & 0xFFu];
            if (two) ++c1[(k0 >> 8) & 0xFFu];
            u32 diff = 0;
            for (u32 i = 1; i < m; ++i) {
                const Rva r = src0[i].rva;
                if (r < src0[i - 1].rva) bs = false;
                const u32 k = r - lo;
                diff |= k ^ k0;
                ++c0[k & 0xFFu];
                if (two) ++c1[(k >> 8) & 0xFFu];
            }
            if (bs) { memcpy(a + s, src0, (size_t)m * sizeof(Insn)); continue; }
            const bool p0 = (diff & 0xFFu) != 0;
            const bool p1 = two && ((diff >> 8) & 0xFFu) != 0;
            if (p0 && p1) {
                u32 sm0 = 0, sm1 = 0;
                for (u32 k = 0; k < 256; ++k) {
                    const u32 v0 = c0[k]; c0[k] = sm0; sm0 += v0;
                    const u32 v1 = c1[k]; c1[k] = sm1; sm1 += v1;
                }
                Insn* dst0 = a + s;
                for (u32 i = 0; i < m; ++i) dst0[c0[(src0[i].rva - lo) & 0xFFu]++] = src0[i];
                Insn* dst1 = tmp + s;
                for (u32 i = 0; i < m; ++i) dst1[c1[((dst0[i].rva - lo) >> 8) & 0xFFu]++] = dst0[i];
                memcpy(a + s, dst1, (size_t)m * sizeof(Insn));
            } else {
                u32* c = p1 ? c1 : c0;
                const u32 sh = p1 ? 8u : 0u;
                u32 sm = 0;
                for (u32 k = 0; k < 256; ++k) { const u32 v = c[k]; c[k] = sm; sm += v; }
                Insn* dst = a + s;
                for (u32 i = 0; i < m; ++i) dst[c[((src0[i].rva - lo) >> sh) & 0xFFu]++] = src0[i];
            }
            continue;
        }
        bool bs = true;
        u32 diff = 0;
        const Rva f0 = src0[0].rva - lo;
        for (u32 i = 1; i < m; ++i) {
            if (src0[i].rva < src0[i - 1].rva) bs = false;
            diff |= (src0[i].rva - lo) ^ f0;
        }
        if (bs) { memcpy(a + s, src0, (size_t)m * sizeof(Insn)); continue; }
        Insn *src = tmp + s, *dst = a + s;
        for (u32 sh = 0; sh < shift; sh += 8) {
            if (!((diff >> sh) & 0xFFu)) continue;
            u32 c2[256] = {};
            for (u32 i = 0; i < m; ++i) ++c2[((src[i].rva - lo) >> sh) & 0xFFu];
            u32 sm = 0;
            for (u32 k = 0; k < 256; ++k) { const u32 v = c2[k]; c2[k] = sm; sm += v; }
            for (u32 i = 0; i < m; ++i) dst[c2[((src[i].rva - lo) >> sh) & 0xFFu]++] = src[i];
            Insn* sw = src; src = dst; dst = sw;
        }
        if (src != a + s) memcpy(a + s, src, (size_t)m * sizeof(Insn));
    }
}

static inline bool decode_cached_ro(const Builder* b, Rva rva, Insn* in, u32* dc_part, u32* dc_idx) {
    const u32 p = *dc_part;
    if (p != NONE) {
        const u32 ni = *dc_idx + 1;
        const Vec<Insn>& pv = b->dc_parts[p];
        if (ni < pv.count && pv.data[ni].rva == rva) {
            *dc_idx = ni;
            *in = pv.data[ni];
            return true;
        }
    }
    const u32 s = b->dc_index[rva - b->dc_lo];
    if (!s) return false;
    const u32 v = s - 1;
    const u32 part = v >> DC_INDEX_BITS;
    const u32 idx = v & ((1u << DC_INDEX_BITS) - 1);
    *dc_part = part;
    *dc_idx = idx;
    *in = b->dc_parts[part].data[idx];
    return true;
}

static void slice_worker(void* arg) {
    SliceCtx* sc = (SliceCtx*)arg;
    const Builder* b = sc->b;
    const Image* img = b->img;
    u8* bytes = sc->bytes;
    const Rva slo = sc->lo, shi = sc->hi;
    ExecRange ex = {};
    u32 since_check = 0;
    u32 dc_part = NONE, dc_idx = 0;
    Vec<Insn>* insns = sc->insns;
    insns->count = 0;
    const u64 est = (u64)(shi - slo) / 4 + 256;
    if (!vec_reserve(insns, (u32)(est < (16u << 20) ? est : (16u << 20)))) { sc->oom = true; return; }
    Insn* idata = insns->data;
    u32 icnt = 0, icap = insns->cap;
    for (;;) {
        if (!sc->work.count) {
            if (!sc->call_work.count) break;
            const u32 n = sc->call_work.count;
            Rva* cw = sc->call_work.data;
            if (n > 1) {
                Rva* tmp = (Rva*)malloc((size_t)n * sizeof(Rva));
                if (tmp) { radix_sort_u32(cw, tmp, n); free(tmp); }
            }
            for (u32 i = n; i-- > 0;) {
                const Rva r = cw[i];
                if ((i + 1 == n || cw[i + 1] != r) && !(bytes[r] & BF_CODE)) vec_push(&sc->work, r);
            }
            sc->call_work.count = 0;
            if (!sc->work.count) break;
        }
        Rva rva = sc->work.data[--sc->work.count];
        for (;;) {
            if (++since_check >= 65536) {
                since_check = 0;
                if (cancelled(b)) { insns->count = icnt; return; }
            }
            if (rva < slo || rva >= shi) { vec_push(&sc->escape_resume, rva); break; }
            if (!in_exec_fast(img, &ex, rva)) { ++sc->bad_paths; break; }
            const u8 f = bytes[rva];
            if (f & BF_CODE) break;
            if (f & (BF_CODE_TAIL | BF_DATA)) {
                if (f & BF_DATA) ++sc->bad_paths;
                else vec_push(&sc->escape_resume, rva);
                break;
            }
            Insn in;
            if (!decode_cached_ro(b, rva, &in, &dc_part, &dc_idx)) {
                vec_push(&sc->escape_resume, rva);
                break;
            }
            if (in.flow == FLOW_INVALID || !in.len) { ++sc->bad_paths; break; }
            const u32 len = in.len;
            if (in.flow == FLOW_JMP_TABLE || (u64)rva + len > shi) {
                vec_push(&sc->escape_resume, rva);
                break;
            }
            if (len == 1) {
                bytes[rva] = f | BF_CODE;
            } else if (len <= 8 && (u64)rva + 8 <= shi) {
                u64 w;
                memcpy(&w, bytes + rva, 8);
                const u64 tail_mask = ~0ull >> (64 - (len - 1) * 8);
                const u64 hit = (w >> 8) & tail_mask & 0x4343434343434343ull;
                if (hit) {
                    if (hit & 0x4040404040404040ull) ++sc->bad_paths;
                    else vec_push(&sc->escape_resume, rva);
                    break;
                }
                // Write only the exact [rva, rva + len) bytes (never past rva + len) to avoid store-to-load
                // forwarding stalls when the next sequential instruction immediately loads bytes[rva + len].
                w |= (u64)BF_CODE | ((0x0202020202020202ull & tail_mask) << 8);
                u8* dst = bytes + rva;
                if (len == 8) {
                    memcpy(dst, &w, 8);
                } else {
                    if (len >= 4) { u32 w4 = (u32)w; memcpy(dst, &w4, 4); w >>= 32; dst += 4; }
                    if (len & 2)  { u16 w2 = (u16)w; memcpy(dst, &w2, 2); w >>= 16; dst += 2; }
                    if (len & 1)  { *dst = (u8)w; }
                }
            } else {
                u8 mask = 0;
                for (u32 k = 1; k < len; ++k) mask |= bytes[rva + k];
                if (mask & (BF_CODE | BF_CODE_TAIL | BF_DATA)) {
                    if (mask & BF_DATA) ++sc->bad_paths;
                    else vec_push(&sc->escape_resume, rva);
                    break;
                }
                bytes[rva] = f | BF_CODE;
                for (u32 k = 1; k < len; ++k) bytes[rva + k] |= BF_CODE_TAIL;
            }
            if (in.flow == FLOW_TRAP && img->mem[rva] == 0xCC && len == 1 && rva + 1 < ex.hi && img->mem[rva + 1] != 0xCC &&
                !is_nop_padding(img->mem + rva + 1, ex.hi - rva - 1))
                in.flow = FLOW_NONE;
            const Rva t = in.target;
            const bool code_target = t != RVA_NONE && in_exec_fast(img, &ex, t);
            bool stop = false;
            switch (in.flow) {
                case FLOW_CALL:
                    if (t == rva + len) {
                        in.flow = FLOW_NONE;
                        in.target = RVA_NONE;
                        break;
                    }
                    if (code_target) {
                        if ((!img->isa_range_count || isa_is_native(image_isa_at(img, t))) && !rtfunc_interior(img, t))
                            vec_push(&sc->seeds, Seed{ t, FN_CALL });
                        if (t >= slo && t < shi) {
                            const u8 tf = bytes[t];
                            if (!(tf & BF_BLOCK_START)) bytes[t] = tf | BF_BLOCK_START;
                            if (!(tf & (BF_CODE | BF_BLOCK_START))) vec_push(&sc->call_work, t);
                        } else {
                            vec_push(&sc->escape_targets, t);
                        }
                    }
                    if (t != RVA_NONE && is_noreturn_target(b, t)) in.flow = FLOW_CALL_NORET;
                    break;
                case FLOW_CALL_IND:
                    if (t != RVA_NONE && is_noreturn_target(b, t)) in.flow = FLOW_CALL_NORET;
                    break;
                case FLOW_JCC:
                case FLOW_JMP:
                    if (code_target) {
                        if (after_padding_in_seg(img, ex.lo, t) && (!img->isa_range_count || isa_is_native(image_isa_at(img, t))))
                            vec_push(&sc->seeds, Seed{ t, FN_JUMP });
                        if (t >= slo && t < shi) {
                            const u8 tf = bytes[t];
                            if (!(tf & BF_BLOCK_START)) bytes[t] = tf | BF_BLOCK_START;
                            if (!(tf & (BF_CODE | BF_BLOCK_START))) vec_push(&sc->work, t);
                        } else {
                            vec_push(&sc->escape_targets, t);
                        }
                    }
                    if (in.flow == FLOW_JMP) {
                        stop = true;
                    } else if (rva + len < shi) {
                        bytes[rva + len] |= BF_BLOCK_START;
                    } else if (rva + len < ex.hi) {
                        vec_push(&sc->escape_targets, rva + len);
                        stop = true;
                    }
                    break;
                case FLOW_JMP_IND:
                    if (t == RVA_NONE) {
                        ++sc->indirect_jumps;
                        vec_push(&sc->ind_jumps, rva);
                    }
                    stop = true;
                    break;
                case FLOW_NONE:
                    break;
                default:
                    stop = true;
                    break;
            }
            if (in.flow == FLOW_CALL_NORET) stop = true;
            if (icnt < icap) {
                idata[icnt++] = in;
            } else {
                insns->count = icnt;
                if (!vec_push(insns, in)) { sc->oom = true; return; }
                idata = insns->data;
                icnt = insns->count;
                icap = insns->cap;
            }
            if (stop) break;
            rva += len;
        }
    }
    insns->count = icnt;
    // Sort this slice in place while still hot in L2/L3 cache so b->insns starts out sorted across slices.
    if (insns->count > 1) {
        if (!vec_reserve(sc->tmp, insns->count)) { sc->oom = true; return; }
        sort_slice_insns(insns->data, sc->tmp->data, insns->count, slo, shi);
    }
    // Map recorded indirect-jump RVAs to their post-sort local indices.
    for (u32 k = 0; k < sc->ind_jumps.count; ++k) {
        const Rva r = sc->ind_jumps.data[k];
        u32 l = 0, h = insns->count;
        while (l < h) {
            const u32 m = (l + h) / 2;
            if (insns->data[m].rva < r) l = m + 1;
            else h = m;
        }
        sc->ind_jumps.data[k] = l;
    }
}

static bool run_worklist_parallel(Builder* b) {
    const u32 max_t = job_threads(16);
    const u32 span = b->dc_hi - b->dc_lo;
    if (max_t < 2 || span < 65536) return true;
    SliceCtx ctx[16] = {};
    Rva cuts[17];
    cuts[0] = b->dc_lo;
    for (u32 t = 1; t < max_t; ++t) cuts[t] = (b->dc_lo + (Rva)((u64)span * t / max_t)) & ~63u;
    cuts[max_t] = b->dc_hi;
    u32 parts = 0;
    for (u32 t = 0; t < max_t; ++t) {
        if (cuts[t] >= cuts[t + 1]) continue;
        ctx[parts].b = b;
        ctx[parts].bytes = b->bytes;
        ctx[parts].lo = cuts[t];
        ctx[parts].hi = cuts[t + 1];
        ctx[parts].insns = &b->slice_insns[parts];
        ctx[parts].tmp = &b->slice_tmp[parts];
        ++parts;
    }
    if (parts < 2) return true;
    // Partition initial work across the disjoint 64-byte-aligned slices (preserving descending push order).
    Vec<Rva> leftover = {};
    for (u32 i = 0; i < b->work.count; ++i) {
        const Rva r = b->work.data[i];
        if (r < b->dc_lo || r >= b->dc_hi) {
            vec_push(&leftover, r);
            continue;
        }
        u32 s = (u32)((u64)(r - b->dc_lo) * parts / span);
        if (s >= parts) s = parts - 1;
        while (s > 0 && r < ctx[s].lo) --s;
        while (s + 1 < parts && r >= ctx[s].hi) ++s;
        vec_push(&ctx[s].work, r);
    }
    b->work.count = 0;
    Job handles[16] = {};
    for (u32 i = 1; i < parts; ++i) job_start(&handles[i], slice_worker, &ctx[i]);
    slice_worker(&ctx[0]);
    for (u32 i = 1; i < parts; ++i) job_wait(&handles[i]);

    bool ok = !cancelled(b);
    u64 total_insns = b->insns.count;
    u32 bases[16];
    for (u32 i = 0; i < parts; ++i) {
        if (ctx[i].oom) ok = false;
        bases[i] = (u32)total_insns;
        total_insns += ctx[i].insns->count;
    }
    if (ok && total_insns <= 0x7FFFFFFFu && vec_reserve(&b->insns, (u32)total_insns + 1024)) {
        // Copy sorted slices into b->insns in parallel.
        struct CopySlice { Insn* dst; const Insn* src; u32 n; };
        CopySlice cs[16];
        for (u32 i = 0; i < parts; ++i)
            cs[i] = { b->insns.data + bases[i], ctx[i].insns->data, ctx[i].insns->count };
        auto copy_fn = [](void* p) {
            const CopySlice* c = (const CopySlice*)p;
            if (c->n) memcpy(c->dst, c->src, (size_t)c->n * sizeof(Insn));
        };
        for (u32 i = 1; i < parts; ++i) job_start(&handles[i], copy_fn, &cs[i]);
        copy_fn(&cs[0]);
        for (u32 i = 1; i < parts; ++i) job_wait(&handles[i]);
        b->insns.count = (u32)total_insns;
        b->insns_sorted_prefix = (u32)total_insns;

        for (u32 i = 0; i < parts; ++i) {
            SliceCtx& sc = ctx[i];
            for (u32 k = 0; k < sc.ind_jumps.count; ++k) vec_push(&b->d.ind_jumps, bases[i] + sc.ind_jumps.data[k]);
            for (u32 k = 0; k < sc.seeds.count; ++k) vec_push(&b->seeds, sc.seeds.data[k]);
            b->bad_paths += sc.bad_paths;
            b->indirect_jumps += sc.indirect_jumps;
        }
        for (u32 i = 0; i < leftover.count; ++i) vec_push(&b->work, leftover.data[i]);
        for (u32 i = 0; i < parts; ++i) {
            for (u32 k = 0; k < ctx[i].escape_targets.count; ++k) push_work(b, ctx[i].escape_targets.data[k]);
            for (u32 k = 0; k < ctx[i].escape_resume.count; ++k) vec_push(&b->work, ctx[i].escape_resume.data[k]);
        }
    } else {
        ok = false;
    }
    vec_free(&leftover);
    for (u32 i = 0; i < parts; ++i) {
        vec_free(&ctx[i].work);
        vec_free(&ctx[i].call_work);
        vec_free(&ctx[i].escape_targets);
        vec_free(&ctx[i].escape_resume);
        vec_free(&ctx[i].seeds);
        vec_free(&ctx[i].ind_jumps);
    }
    return ok;
}

static bool same_rtfunc(const Image* img, Rva a, Rva b) {
    if (!img->rtfunc_count) return false;
    const RtFunc* ra = image_rtfunc_at(img, a);
    const RtFunc* rb = image_rtfunc_at(img, b);
    return ra && rb && ra->root == rb->root;
}

static bool is_arm32_pc_switch_word(u32 w) {
    // ADD<cond> pc, pc, Rm, LSL #2  or  LDR<cond> pc, [pc, Rm, LSL #2]
    return (w & 0x0FFFFFF0u) == 0x008FF100u || (w & 0x0FFFFFF0u) == 0x079FF100u;
}

static bool run_worklist_impl(Builder* b) {
    const Image* img = b->img;
    u8* bytes = b->bytes;
    ExecRange ex = {};
    u32 since_check = 0;
    const bool rm = img->arch == ARCH_X86_16;
    const bool is_x86 = arch_is_x86(img->arch);
    const bool is_arm = arch_is_arm(img->arch);
    if (!rm && !b->dc_index && b->dc_hi == 0) dc_init(b);
    if (is_x86 && !rm && b->dc_index && b->dc_hi > b->dc_lo && b->insns.count == 0 && b->work.count >= 512) {
        if (!run_worklist_parallel(b)) return false;
    }
    if (b->insns.cap == 0 && b->dc_hi > b->dc_lo) {
        u64 est = (u64)(b->dc_hi - b->dc_lo) / 4 + 1024;
        if (est > (16u << 20)) est = 16u << 20;
        vec_reserve(&b->insns, (u32)est);
    }
    u32 dc_part = NONE, dc_idx = 0;
    for (;;) {
        if (!b->work.count) {
            if (!b->call_work.count) break;
            // Drain deferred call targets in ascending address order (LIFO pops from the back -> sort descending).
            const u32 n = b->call_work.count;
            Rva* cw = b->call_work.data;
            if (n > 1) {
                Rva* tmp = (Rva*)malloc((size_t)n * sizeof(Rva));
                if (tmp) {
                    radix_sort_u32(cw, tmp, n);
                    free(tmp);
                }
            }
            for (u32 i = n; i-- > 0;) {
                const Rva r = cw[i];
                if ((i + 1 == n || cw[i + 1] != r) && !(bytes[r] & BF_CODE)) vec_push(&b->work, r);
            }
            b->call_work.count = 0;
            if (!b->work.count) break;
        }
        Rva rva = b->work.data[--b->work.count];
        u32 cs = rm ? b->work_cs.data[--b->work_cs.count] : NO_CS;
        if (rm && cs == NO_CS) cs = seed_cs(img, rva);
        u8 cur_isa = is_arm && b->work_isa.count ? b->work_isa.data[--b->work_isa.count] : img->isa;
        u8 it_state = 0;
        Rva run_start = rva;
        Rva run_end = rva;
        u8 run_isa = cur_isa;
        for (;;) {
            if (++since_check >= 65536) {
                since_check = 0;
                if (cancelled(b)) return false;
                if (b->progress) b->progress->insns.store(b->insns.count, std::memory_order_relaxed);
            }
            if (!in_exec_fast(img, &ex, rva)) { ++b->bad_paths; break; }
            if (is_arm) {
                u8 exp_isa = 0;
                if (explicit_isa_range(img, rva, &exp_isa)) {
                    if (!isa_is_native(exp_isa)) break;
                    if (exp_isa != cur_isa) {
                        if (run_end > run_start && (img->arch == ARCH_ARM32 || run_isa != img->isa))
                            vec_push(&b->isa_runs, IsaRange{ run_start, run_end - run_start, run_isa });
                        cur_isa = exp_isa;
                        run_isa = cur_isa;
                        run_start = rva;
                        run_end = rva;
                        it_state = 0;
                    }
                }
                const u32 align = arch_insn_align(cur_isa);
                if (align > 1 && (rva & (align - 1))) { ++b->bad_paths; break; }
            }
            const u8 f = bytes[rva];
            if (f & BF_CODE) break;                                 // already decoded from here
            if (f & (BF_CODE_TAIL | BF_DATA)) {                     // inside an instruction / jump table
                ++b->bad_paths;
                if (!(f & BF_DATA)) decode_overlap(b, rva);         // into the middle of an instruction: other stream
                break;
            }
            Insn in;
            const u32 max_len = isa_is_x86(cur_isa) ? 15u : 4u;
            const u32 avail = ex.hi - rva < max_len ? ex.hi - rva : max_len;
            u32 len = 0;
            if (rm) {
                len = x86_decode_cs(img->arch, img->mem + rva, avail, img->base, rva, cs, &in);
            } else if (is_x86) {
                len = decode_cached(b, rva, avail, &in, &dc_part, &dc_idx);
            } else if (cur_isa == ISA_THUMB) {
                if (it_state == 0 && cur_isa == image_isa_at(img, rva)) {
                    len = decode_cached(b, rva, avail, &in, &dc_part, &dc_idx, ISA_THUMB);
                    if (len && in.mnemonic == A32_IT) {
                        // Advance IT state for subsequent instructions in this Thumb block.
                        Insn dummy;
                        thumb_decode(img->mem + rva, avail, img->base, rva, &dummy, &it_state);
                    }
                } else {
                    len = thumb_decode(img->mem + rva, avail, img->base, rva, &in, &it_state);
                    dc_part = NONE;
                }
            } else if (cur_isa == ISA_ARM64 || cur_isa == ISA_ARM32) {
                if (cur_isa == image_isa_at(img, rva)) {
                    len = decode_cached(b, rva, avail, &in, &dc_part, &dc_idx, cur_isa);
                } else {
                    len = arch_decode(cur_isa, img->mem + rva, avail, img->base, rva, &in);
                    dc_part = NONE;
                }
            } else {
                // ARM64EC x64 chunk
                len = x86_decode(arch_of_isa(cur_isa), img->mem + rva, avail, img->base, rva, &in);
                dc_part = NONE;
            }
            if (!len) { ++b->bad_paths; break; }
            if (len == 1) {
                bytes[rva] = f | BF_CODE;
            } else if (len <= 8 && (u64)rva + 8 <= img->mem_size) {
                u64 w;
                memcpy(&w, bytes + rva, 8);
                const u64 tail_mask = ~0ull >> (64 - (len - 1) * 8);
                const u64 hit = (w >> 8) & tail_mask & 0x4343434343434343ull;
                if (hit) {
                    ++b->bad_paths;
                    if (!(hit & 0x4040404040404040ull)) decode_overlap(b, rva);
                    break;
                }
                w |= (u64)BF_CODE | ((0x0202020202020202ull & tail_mask) << 8);
                memcpy(bytes + rva, &w, 8);
            } else {
                u8 mask = 0;
                for (u32 k = 1; k < len; ++k) mask |= bytes[rva + k];
                if (mask & (BF_CODE | BF_CODE_TAIL | BF_DATA)) {
                    ++b->bad_paths;
                    if (!(mask & BF_DATA)) decode_overlap(b, rva);  // runs into decoded code: keep it as the other stream
                    break;
                }
                bytes[rva] = f | BF_CODE;
                for (u32 k = 1; k < len; ++k) bytes[rva + k] |= BF_CODE_TAIL;
            }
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
                    if (t != RVA_NONE && in_exec_fast(img, &ex, t)) {        // resolved: a direct far transfer
                        in.target = t;
                        in.flow = in.flow == FLOW_JMP_IND ? FLOW_JMP : FLOW_CALL;
                        target_cs = (u32)slot_seg << 4;
                    }
                }
            }

            // A lone int3 reached by flow is __debugbreak() and returns (DbgBreakPoint: int3; ret). Runs of CC are
            // padding between functions: stop there, also when NOP padding follows (int3 + nop before a jump table).
            if (isa_is_x86(cur_isa) && in.flow == FLOW_TRAP && img->mem[rva] == 0xCC && len == 1 && rva + 1 < ex.hi && img->mem[rva + 1] != 0xCC &&
                !is_nop_padding(img->mem + rva + 1, ex.hi - rva - 1))
                in.flow = FLOW_NONE;

            // ARM32/Thumb interworking: BLX <label> switches ISA between ARM32 and Thumb.
            u8 target_isa = cur_isa;
            if ((cur_isa == ISA_ARM32 || cur_isa == ISA_THUMB) && (in.flow == FLOW_CALL || in.flow == FLOW_JMP)) {
                u8 sw_isa = cur_isa;
                if (arm32_branch_target_isa(img->mem + rva, avail, cur_isa == ISA_THUMB, &sw_isa)) target_isa = sw_isa;
            }
            const Rva t = in.target;
            const bool code_target = t != RVA_NONE && in_exec_fast(img, &ex, t);
            if (is_arm && code_target) {
                u8 exp_tisa = 0;
                if (explicit_isa_range(img, t, &exp_tisa)) target_isa = exp_tisa;
            }

            // ARM32 predicated PC-switch instructions (`ADDLS pc, pc, Rm, LSL #2` / `LDRLS pc, [pc, Rm, LSL #2]`):
            // ensure both the switch instruction is queued for switch.cpp and the fall-through `B default` is reached.
            if (cur_isa == ISA_ARM32 && len == 4) {
                u32 w = 0;
                memcpy(&w, img->mem + rva, 4);
                if (is_arm32_pc_switch_word(w)) {
                    const bool pred = (w >> 28) != 0xEu;
                    if (in.flow == FLOW_NONE) {
                        ++b->indirect_jumps;
                        vec_push(&b->d.ind_jumps, b->insns.count);
                    } else if (pred && rva + 4 < ex.hi) {
                        push_work_isa(b, rva + 4, ISA_ARM32);
                    }
                }
            } else if (cur_isa == ISA_THUMB && (in.mnemonic == A32_TBB || in.mnemonic == A32_TBH) && in.flow == FLOW_NONE) {
                ++b->indirect_jumps;
                vec_push(&b->d.ind_jumps, b->insns.count);
            }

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
                        if (rm) {
                            push_work(b, t, target_cs);
                        } else if (is_arm) {
                            push_work_isa(b, t, target_isa);
                        } else {
                            const u8 tf = bytes[t];
                            if (!(tf & BF_BLOCK_START)) bytes[t] = tf | BF_BLOCK_START;
                            if (!(tf & (BF_CODE | BF_BLOCK_START))) vec_push(&b->call_work, t);
                        }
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
                        const bool arm_tail = is_arm && in.flow == FLOW_JMP &&
                                              has_frame_prologue_isa(img, t, target_isa) && !same_rtfunc(img, rva, t);
                        if (after_padding_in_seg(img, ex.lo, t) || arm_tail) add_seed(b, t, FN_JUMP);
                        if (is_arm) push_work_isa(b, t, target_isa);
                        else push_work(b, t, target_cs);
                    }
                    if (in.flow == FLOW_JMP) stop = true;
                    else if (rva + len < ex.hi) bytes[rva + len] |= BF_BLOCK_START;
                    break;
                case FLOW_JMP_TABLE:
                    if (!vec_push(&b->insns, in)) return false;     // before the table walk: it looks at the guard
                    if (is_arm) {
                        ++b->indirect_jumps;
                        vec_push(&b->d.ind_jumps, b->insns.count - 1);
                    } else if (rm) {
                        if (!resolve_table_now(b, b->insns.count - 1)) recover_table(b, &ex, b->insns.count - 1, rva, t, cs);
                    } else if (!resolve_table_now(b, b->insns.count - 1)) {
                        ++b->indirect_jumps;
                        vec_push(&b->d.ind_jumps, b->insns.count - 1);
                    }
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
            if (b->insns.count < b->insns.cap) b->insns.data[b->insns.count++] = in;
            else if (!vec_push(&b->insns, in)) return false;
            if (stop) break;
            rva += len;
        }
    next_work:
        if (rm && run_end > run_start && !vec_push(&b->seg_runs, SegRun{ run_start, run_end, cs })) return false;
        if (is_arm && run_end > run_start && (img->arch == ARCH_ARM32 || run_isa != img->isa))
            if (!vec_push(&b->isa_runs, IsaRange{ run_start, run_end - run_start, run_isa })) return false;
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
        u8 target_isa = img->isa;
        if (img->arch == ARCH_ARM32) {
            const bool thumb_bit = (va & 1u) != 0;
            va &= ~1ull;
            target_isa = thumb_bit ? ISA_THUMB : ISA_ARM32;
        }
        const Rva t = image_rva(img, va);
        if (t == RVA_NONE || !in_exec(img, &ex, t) || (b->bytes[t] & BF_CODE_TAIL)) continue;
        if (img->arch == ARCH_ARM32) {
            u8 exp_isa = 0;
            if (explicit_isa_range(img, t, &exp_isa)) target_isa = exp_isa;
        } else if (img->arch == ARCH_ARM64) {
            target_isa = image_isa_at(img, t);
        }
        if (arch_is_arm(img->arch)) {
            const u32 align = arch_insn_align(target_isa);
            if (align > 1 && (t & (align - 1))) continue;
        }
        // Already decoded (a switch case tail-jumping to a pointer-table function): still a function start.
        const bool decoded = (b->bytes[t] & BF_CODE) != 0;
        if (arch_is_64(img->arch)) {
            const RtFunc* rt = image_rtfunc_at(img, t);
            if (rt && rt->begin != t) continue;
        } else if (arch_is_x86(img->arch)) {
            if (!x86_prologue(img, t) && !after_padding(img, t) &&
                (decoded || scope_record_shape(img, &ex, site) || !plausible_code(b, t)))
                continue;
        } else if (img->rtfunc_count) {
            const RtFunc* rt = image_rtfunc_at(img, t);
            if (rt && rt->begin != t) continue;
        } else {
            if (!has_frame_prologue_isa(img, t, target_isa) && !after_padding(img, t) && (decoded || !plausible_code(b, t)))
                continue;
        }
        add_seed(b, t, FN_DATA_PTR);
        if (!decoded) {
            if (arch_is_arm(img->arch)) push_work_isa(b, t, target_isa);
            else push_work(b, t);
        }
    }
    // Code addresses taken by instructions: callbacks handed to other functions. x86: relocated immediates (`push
    // offset fn`, `mov [esp+4], offset fn`, `mov reg, offset fn`); x64: `lea reg, [rip+fn]` (leaf functions have no
    // .pdata entry to name them).
    if (img->format != FMT_PE || (img->arch != ARCH_X86 && img->arch != ARCH_X64)) return;
    const u32 ninsns = b->insns.count;
    const u32 threads = job_threads(16);
    if (img->arch == ARCH_X64 && threads > 1 && ninsns >= 65536) {
        const u32 parts = threads < 16 ? threads : 16;
        Vec<Rva> cand[16] = {};
        const Insn* insns = b->insns.data;
        const u8* bytes = b->bytes;
        job_for(parts, 1, parts, [&](u32 p0, u32 p1) {
            for (u32 p = p0; p < p1; ++p) {
                const u32 ilo = (u32)((u64)ninsns * p / parts);
                const u32 ihi = (u32)((u64)ninsns * (p + 1) / parts);
                ExecRange lex = {};
                Vec<Rva>& dst = cand[p];
                for (u32 i = ilo; i < ihi; ++i) {
                    const Insn& in = insns[i];
                    if (in.mnemonic != ZYDIS_MNEMONIC_LEA || in.target == RVA_NONE) continue;
                    const Rva t = in.target;
                    if (!in_exec_fast(img, &lex, t) || (bytes[t] & (BF_CODE_TAIL | BF_DATA))) continue;
                    const RtFunc* rt = image_rtfunc_at(img, t);
                    if (rt && rt->begin != t) continue;
                    const bool decoded = (bytes[t] & BF_CODE) != 0;
                    if (!x86_prologue(img, t) && !after_padding(img, t) && (decoded || !plausible_code(b, t))) continue;
                    vec_push(&dst, t);
                }
            }
        });
        for (u32 p = 0; p < parts; ++p) {
            for (u32 k = 0; k < cand[p].count; ++k) {
                const Rva t = cand[p].data[k];
                add_seed(b, t, FN_DATA_PTR);
                if (!(b->bytes[t] & BF_CODE)) push_work(b, t);
            }
            vec_free(&cand[p]);
        }
        return;
    }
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
        if (n) {
            if (!run_worklist(b)) return false;
            continue;
        }
        // Fall back to recover_table for any x86 FLOW_JMP_TABLE still pending after resolve_switches returned RES_NONE.
        if (!arch_is_x86(b->img->arch)) return true;
        Vec<u32>* pending = &b->d.ind_jumps;
        u32 keep = 0;
        u32 fallback_added = 0;
        ExecRange ex = {};
        for (u32 k = 0; k < pending->count; ++k) {
            const u32 ii = pending->data[k];
            if (ii < b->insns.count && b->insns.data[ii].flow == FLOW_JMP_TABLE) {
                if (b->indirect_jumps) --b->indirect_jumps;
                const Insn& ji = b->insns.data[ii];
                fallback_added += recover_table(b, &ex, ii, ji.rva, ji.target, NO_CS);
            } else {
                pending->data[keep++] = ii;
            }
        }
        pending->count = keep;
        if (!fallback_added) return true;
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
    // Bytecode inside the image (IL bodies of mixed .NET images): data to the native passes.
    for (u32 i = 0; i < img->isa_range_count; ++i) {
        const IsaRange& r = img->isa_ranges[i];
        if (isa_is_native(r.isa) || r.rva >= img->mem_size) continue;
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
    b->insns_sorted_prefix = 0;
    b->seeds.count = b->fixed_seeds;
    b->work.count = 0;
    b->call_work.count = 0;
    b->work_cs.count = 0;
    b->work_isa.count = 0;
    b->seg_runs.count = 0;
    b->isa_runs.count = 0;
    b->bad_paths = 0;
    b->indirect_jumps = 0;
    b->switches = 0;
    b->cases.count = 0;
    b->vsa_xrefs.count = 0;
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
    hm_clear(&b->overlap_seen);
    // Pop order is LIFO: push sorted seeds in reverse so discovery sweeps strictly left-to-right through the image.
    const u32 ninit = b->code_seeds.count + b->fixed_seeds;
    if (b->img->arch != ARCH_X86_16 && ninit > 1) {
        Rva* init = (Rva*)malloc((size_t)ninit * sizeof(Rva) * 2);
        if (init) {
            u32 k = 0;
            for (u32 i = 0; i < b->code_seeds.count; ++i) init[k++] = b->code_seeds.data[i];
            for (u32 i = 0; i < b->fixed_seeds; ++i) init[k++] = b->seeds.data[i].rva;
            radix_sort_u32(init, init + ninit, ninit);
            for (u32 i = ninit; i-- > 0;)
                if (i + 1 == ninit || init[i + 1] != init[i]) push_work(b, init[i]);
            free(init);
        } else {
            for (u32 i = b->code_seeds.count; i-- > 0;) push_work(b, b->code_seeds.data[i]);
            for (u32 i = b->fixed_seeds; i-- > 0;) push_work(b, b->seeds.data[i].rva);
        }
    } else {
        for (u32 i = b->code_seeds.count; i-- > 0;) push_work(b, b->code_seeds.data[i]);
        for (u32 i = b->fixed_seeds; i-- > 0;) push_work(b, b->seeds.data[i].rva);
    }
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
