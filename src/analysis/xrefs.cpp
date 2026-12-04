// Cross references (DESIGN.md §6.5 step 8): code -> code from branch / call targets, code -> data from rip-relative
// and absolute memory operands, and pointers found through base relocations (in code: address immediates; in
// data: vtables, function pointer tables, pointer-to-string tables).
#include "analysis/aot.h"
#include "analysis/internal.h"
#include "arch/arch.h"
#include "arch/zyd.h"
#include "core/jobs.h"
#include "core/sort.h"
#include <xmmintrin.h>

static u8 code_xref_kind(const Image* img, const Insn& in) {
    switch (in.flow) {
        case FLOW_CALL: case FLOW_CALL_IND: case FLOW_CALL_NORET: return XREF_CALL;
        case FLOW_JMP: case FLOW_JCC: case FLOW_JMP_IND: return XREF_JUMP;
        case FLOW_JMP_TABLE: return XREF_READ;       // reads the table; the cases are added separately
        default: break;
    }
    if (!arch_is_x86(img->arch)) {
        const u32 avail = img->mem_size - in.rva < 4 ? img->mem_size - in.rva : 4;
        switch (arch_mem_access(image_isa_at(img, in.rva), img->mem + in.rva, avail)) {
            case MEM_WRITE: return XREF_WRITE;
            case MEM_OFFSET: return XREF_OFFSET;
            default: return XREF_READ;
        }
    }
    // Fast-path common mnemonics directly from Insn.mnemonic / opcode bytes instead of re-decoding with Zydis.
    switch ((ZydisMnemonic)in.mnemonic) {
        case ZYDIS_MNEMONIC_LEA:
            return XREF_OFFSET;
        case ZYDIS_MNEMONIC_CMP: case ZYDIS_MNEMONIC_TEST: case ZYDIS_MNEMONIC_PUSH:
        case ZYDIS_MNEMONIC_MOVZX: case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD:
        case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_COMISD:
        case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_UCOMISD:
        case ZYDIS_MNEMONIC_BT: case ZYDIS_MNEMONIC_BSF: case ZYDIS_MNEMONIC_BSR:
        case ZYDIS_MNEMONIC_IMUL: case ZYDIS_MNEMONIC_MUL: case ZYDIS_MNEMONIC_DIV: case ZYDIS_MNEMONIC_IDIV:
            return XREF_READ;
        case ZYDIS_MNEMONIC_MOV: {
            const u8* p = img->mem + in.rva;
            const u32 avail = img->mem_size - in.rva < in.len ? img->mem_size - in.rva : in.len;
            u32 i = 0;
            while (i < avail) {
                const u8 c = p[i];
                if (c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x2E || c == 0x36 ||
                    c == 0x3E || c == 0x26 || c == 0x64 || c == 0x65) ++i;
                else break;
            }
            if (img->arch == ARCH_X64 && i < avail && (p[i] & 0xF0) == 0x40) ++i;
            if (i < avail) {
                const u8 op = p[i];
                if (op == 0x8A || op == 0x8B) return XREF_READ;
                if (op == 0x88 || op == 0x89 || op == 0xC6 || op == 0xC7) return XREF_WRITE;
            }
            break;
        }
        default: break;
    }
    const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
    switch (x86_mem_access(img->arch, img->mem + in.rva, avail)) {
        case MEM_WRITE: return XREF_WRITE;
        case MEM_OFFSET: return XREF_OFFSET;
        default: return XREF_READ;
    }
}

// Start of the instruction covering `rva` (sorted instructions), or RVA_NONE.
static Rva insn_covering(const Builder* b, Rva rva) {
    u32 lo = 0, hi = b->insns.count;     // first instruction with start > rva
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (b->insns.data[mid].rva <= rva) lo = mid + 1;
        else hi = mid;
    }
    if (!lo) return RVA_NONE;
    const Insn& in = b->insns.data[lo - 1];
    return rva < in.rva + in.len ? in.rva : RVA_NONE;
}

namespace {
struct XrefPos {                        // sort record for the (to, from) order
    Rva to;
    u32 at;                             // index in the (from, to) order
};
struct KindJob {
    const Builder* b;
    u8* kinds;                          // per instruction
    Xref* out;                          // destination slice for pass 1
    u32 first, end;
    u32 count;                          // xrefs found in [first, end)
    u32 offset;                         // prefix sum of counts
    u8 pass;                            // 0 = compute kinds & count, 1 = fill out[offset..]
};
}  // namespace

static bool has_xref(const Image* img, const Insn& in) { return in.target != RVA_NONE && in.target < img->mem_size; }

// Memory access kinds decode the instruction again: spread over jobs, one instruction range each.
static void kind_range(void* p) {
    KindJob* j = (KindJob*)p;
    const Image* img = j->b->img;
    const Insn* insns = j->b->insns.data;
    if (j->pass == 0) {
        u32 cnt = 0;
        for (u32 i = j->first; i < j->end; ++i) {
            const Insn& in = insns[i];
            if (has_xref(img, in)) {
                j->kinds[i] = code_xref_kind(img, in);
                ++cnt;
            }
            if ((i & 0xFFFF) == 0 && cancelled(j->b)) return;
        }
        j->count = cnt;
        return;
    }
    Xref* dst = j->out + j->offset;
    // Zero first so struct padding bytes stay deterministic (hashed and cached by an_cache).
    if (j->count) memset(dst, 0, (size_t)j->count * sizeof(Xref));
    u32 k = 0;
    for (u32 i = j->first; i < j->end; ++i) {
        const Insn& in = insns[i];
        if (has_xref(img, in)) {
            dst[k].from = in.rva;
            dst[k].to = in.target;
            dst[k].kind = j->kinds[i];
            ++k;
        }
    }
}

static bool insn_xrefs(Builder* b) {
    const u32 n = b->insns.count;
    const Image* img = b->img;
    u8* kinds = (u8*)malloc(n ? n : 1);
    if (!kinds) return false;
    const u32 parts = n < 100000 ? 1 : job_threads(16);
    KindJob jobs[16];
    Job handles[16] = {};
    for (u32 i = 0; i < parts; ++i)
        jobs[i] = { b, kinds, nullptr, (u32)((u64)n * i / parts), (u32)((u64)n * (i + 1) / parts), 0, 0, 0 };
    for (u32 i = 1; i < parts; ++i) job_start(&handles[i], kind_range, &jobs[i]);
    kind_range(&jobs[0]);
    for (u32 i = 1; i < parts; ++i) job_wait(&handles[i]);
    if (cancelled(b)) { free(kinds); return false; }
    u32 total = 0;
    for (u32 i = 0; i < parts; ++i) {
        jobs[i].offset = total;
        total += jobs[i].count;
    }
    const u32 reserve = total + b->cases.count + b->vsa_xrefs.count + img->reloc_count + 256;
    if (!vec_reserve(&b->xrefs, reserve)) { free(kinds); return false; }
    for (u32 i = 0; i < parts; ++i) {
        jobs[i].out = b->xrefs.data;
        jobs[i].pass = 1;
    }
    for (u32 i = 1; i < parts; ++i) job_start(&handles[i], kind_range, &jobs[i]);
    kind_range(&jobs[0]);
    for (u32 i = 1; i < parts; ++i) job_wait(&handles[i]);
    b->xrefs.count = total;
    free(kinds);
    return true;
}

// Sorts the xrefs by (to, from) without duplicates (a site seen as a memory operand and as a relocation keeps the
// lowest kind), and the second index by (from, to). xrefs[0 .. sorted) are already in strictly increasing `from`
// order (one per instruction); the rest come in any order.
static bool sort_xrefs(Builder* b, u32 sorted) {
    const u32 n = b->xrefs.count;
    Xref* x = b->xrefs.data;
    arena_reset(&b->scratch);
    Xref* s = arena_push_array_raw<Xref>(&b->scratch, n ? n : 1);      // sort scratch, then the (from, to) order
    XrefPos* pos = arena_push_array_raw<XrefPos>(&b->scratch, (u64)(n ? n : 1) * 2);
    if (!s || !pos || !vec_reserve(&b->xrefs_from, n + 1)) return false;
    auto key = [](const Xref& r) { return ((u64)r.from << 32) | r.to; };
    radix_sort(x + sorted, s, n - sorted, key);
    // Merge both runs in (from, to) order, merging duplicates.
    u32 m = 0, i = 0, j = sorted;
    while (i < sorted || j < n) {
        const Xref& r = j == n || (i < sorted && key(x[i]) <= key(x[j])) ? x[i++] : x[j++];
        if (m && s[m - 1].from == r.from && s[m - 1].to == r.to) {
            if (r.kind < s[m - 1].kind) s[m - 1].kind = r.kind;
            continue;
        }
        s[m++] = r;
    }
    // Stable by `to`: (to, from) order. Prefetch ahead to hide DRAM latency on the gather/scatter.
    for (u32 k = 0; k < m; ++k) pos[k] = { s[k].to, k };
    radix_sort(pos, pos + m, m, [](const XrefPos& p) { return p.to; });
    u32* xf = b->xrefs_from.data;
    u8* bytes = b->bytes;
    Rva prev_to = RVA_NONE;
    for (u32 k = 0; k < m; ++k) {
        if (k + 16 < m) {
            const u32 pf = pos[k + 16].at;
            _mm_prefetch((const char*)&s[pf], _MM_HINT_T0);
            _mm_prefetch((const char*)&xf[pf], _MM_HINT_T0);
        }
        const u32 at = pos[k].at;
        const Xref r = s[at];
        x[k] = r;
        xf[at] = k;
        if (r.to != prev_to) {
            bytes[r.to] |= BF_XREF_TO;
            prev_to = r.to;
        }
    }
    b->xrefs.count = m;
    b->xrefs_from.count = m;
    return true;
}

bool build_xrefs(Builder* b) {
    const Image* img = b->img;
    b->xrefs.count = 0;
    if (!insn_xrefs(b)) return false;
    u32 sorted = b->xrefs.count;
    for (u32 i = 1; i < sorted; ++i)
        if (b->xrefs.data[i - 1].from >= b->xrefs.data[i].from) { sorted = 0; break; }
    if (!add_imm_xrefs(b)) return false;
    for (u32 i = 0; i < b->cases.count; ++i)
        if (!vec_push(&b->xrefs, Xref{ b->cases.data[i].jmp, b->cases.data[i].target, XREF_JUMP })) return false;
    for (u32 i = 0; i < b->vsa_xrefs.count; ++i) {
        const Xref& r = b->vsa_xrefs.data[i];
        if (r.to < img->mem_size && !vec_push(&b->xrefs, r)) return false;
    }
    for (u32 i = 0; i < img->reloc_count; ++i) {
        const Rva site = img->relocs[i];
        u64 va = 0;
        if (!image_read_ptr(img, site, &va)) continue;
        const Rva to = image_rva(img, va);
        if (to == RVA_NONE) continue;
        Rva from = site;
        u8 kind = XREF_DATA_PTR;
        if (b->bytes[site] & (BF_CODE | BF_CODE_TAIL)) {
            from = insn_covering(b, site);
            kind = XREF_OFFSET;
            if (from == RVA_NONE) continue;
        }
        if (!vec_push(&b->xrefs, Xref{ from, to, kind })) return false;
    }

    if (!aot_add_xrefs(b)) return false;      // runtime string literals (NativeAOT / GraalVM)
    return sort_xrefs(b, sorted);
}
