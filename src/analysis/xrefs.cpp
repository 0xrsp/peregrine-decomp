// Cross references (DESIGN.md §6.5 step 8): code -> code from branch / call targets, code -> data from rip-relative
// and absolute memory operands, and pointers found through base relocations (in code: address immediates; in
// data: vtables, function pointer tables, pointer-to-string tables).
#include "analysis/aot.h"
#include "analysis/internal.h"
#include "core/sort.h"

static u8 code_xref_kind(const Image* img, const Insn& in) {
    switch (in.flow) {
        case FLOW_CALL: case FLOW_CALL_IND: case FLOW_CALL_NORET: return XREF_CALL;
        case FLOW_JMP: case FLOW_JCC: case FLOW_JMP_IND: return XREF_JUMP;
        case FLOW_JMP_TABLE: return XREF_READ;       // reads the table; the cases are added separately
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
struct XrefKey {
    u64 key;
    u32 index;
};
}  // namespace

bool build_xrefs(Builder* b) {
    const Image* img = b->img;
    b->xrefs.count = 0;
    for (u32 i = 0; i < b->insns.count; ++i) {
        const Insn& in = b->insns.data[i];
        if (in.target == RVA_NONE || in.target >= img->mem_size) continue;
        if (!vec_push(&b->xrefs, Xref{ in.rva, in.target, code_xref_kind(img, in) })) return false;
        if ((i & 0xFFFF) == 0 && cancelled(b)) return false;
    }
    if (!add_imm_xrefs(b)) return false;
    for (u32 i = 0; i < b->cases.count; ++i)
        if (!vec_push(&b->xrefs, Xref{ b->cases.data[i].jmp, b->cases.data[i].target, XREF_JUMP })) return false;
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

    // Sort by (to, from); duplicates (same site seen as a memory operand and as a relocation) keep the lowest kind.
    const u32 n = b->xrefs.count;
    Xref* tmp = (Xref*)malloc((size_t)(n ? n : 1) * sizeof(Xref));
    if (!tmp) return false;
    radix_sort(b->xrefs.data, tmp, n, [](const Xref& x) { return ((u64)x.to << 32) | x.from; });
    free(tmp);
    u32 m = 0;
    for (u32 i = 0; i < n; ++i) {
        const Xref& x = b->xrefs.data[i];
        if (m && b->xrefs.data[m - 1].to == x.to && b->xrefs.data[m - 1].from == x.from) {
            if (x.kind < b->xrefs.data[m - 1].kind) b->xrefs.data[m - 1].kind = x.kind;
            continue;
        }
        b->xrefs.data[m++] = x;
        b->bytes[x.to] |= BF_XREF_TO;
    }
    b->xrefs.count = m;

    // Second index sorted by (from, to).
    XrefKey* keys = (XrefKey*)malloc((size_t)(m ? m : 1) * sizeof(XrefKey) * 2);
    if (!keys || !vec_reserve(&b->xrefs_from, m + 1)) { free(keys); return false; }
    for (u32 i = 0; i < m; ++i) keys[i] = { ((u64)b->xrefs.data[i].from << 32) | b->xrefs.data[i].to, i };
    radix_sort(keys, keys + m, m, [](const XrefKey& k) { return k.key; });
    for (u32 i = 0; i < m; ++i) b->xrefs_from.data[i] = keys[i].index;
    b->xrefs_from.count = m;
    free(keys);
    return true;
}
