// Annotation porting (Ghidra Version Tracking style): function annotations follow the function match, code
// annotations follow the instruction alignment of the matched pair, data annotations follow the data references of
// matched instructions.
#include "diff/internal.h"
#include "core/sort.h"
#include <stdlib.h>

static const char* s_port_status[] = { "exact", "changed", "unmapped" };
const char* port_status_name(u8 status) { return status < 3 ? s_port_status[status] : "?"; }

// Ordinal of the instruction at `rva` in the function's block order, or NONE.
static u32 insn_ordinal(const Analysis* a, u32 func, Rva rva) {
    const Func& f = a->funcs[func];
    u32 n = 0;
    for (u32 bi = 0; bi < f.block_count; ++bi) {
        const Block& b = a->blocks[f.first_block + bi];
        if (b.insn_count && rva >= a->insns[b.first_insn].rva && rva < b.start + b.size)
            for (u32 i = 0; i < b.insn_count; ++i)
                if (a->insns[b.first_insn + i].rva == rva) return n + i;
        n += b.insn_count;
    }
    return NONE;
}

static u32 insn_at_ordinal(const Analysis* a, u32 func, u32 ord) {
    const Func& f = a->funcs[func];
    for (u32 bi = 0; bi < f.block_count; ++bi) {
        const Block& b = a->blocks[f.first_block + bi];
        if (ord < b.insn_count) return b.first_insn + ord;
        ord -= b.insn_count;
    }
    return NONE;
}

namespace {
struct Porter {
    const DiffResult* r;
    u32 cached_match;             // match index whose FuncDiff is in `fd`
    FuncDiff fd;
};
}   // namespace

// Maps instruction address `ia` (an instruction start in A function fa) to the B instruction of its match.
static Rva map_insn(Porter* p, u32 mi, Rva ia, u8* status) {
    const DiffMatch& m = p->r->matches.data[mi];
    const Analysis* a = p->r->a;
    const Analysis* b = p->r->b;
    if (m.identical) {
        const u32 ord = insn_ordinal(a, m.a, ia);
        const u32 bi = ord == NONE ? NONE : insn_at_ordinal(b, m.b, ord);
        *status = PORT_EXACT;
        return bi == NONE ? RVA_NONE : b->insns[bi].rva;
    }
    if (p->cached_match != mi) {
        func_diff_free(&p->fd);
        p->cached_match = func_diff(&p->fd, a, m.a, b, m.b) ? mi : NONE;
    }
    *status = PORT_CHANGED;
    for (u32 i = 0; p->cached_match == mi && i < p->fd.lines.count; ++i)
        if (p->fd.lines.data[i].a == ia) return p->fd.lines.data[i].b;
    return RVA_NONE;
}

// Data address `da` in A -> B: through the instructions that reference it (first one that maps and agrees).
static Rva map_data(Porter* p, Rva da, u8* status) {
    const Analysis* a = p->r->a;
    const Analysis* b = p->r->b;
    u32 first;
    const u32 n = an_xrefs_to(a, da, &first);
    Rva found = RVA_NONE;
    u8 best_status = PORT_UNMAPPED;
    for (u32 i = 0; i < n; ++i) {
        const Xref& x = a->xrefs[first + i];
        const u32 fa = an_func_containing(a, x.from);
        if (fa == NONE || p->r->a_to_b[fa] == NONE) continue;
        u8 st;
        const Rva ib = map_insn(p, p->r->a_to_b[fa], x.from, &st);
        if (ib == RVA_NONE) continue;
        // The address operand that refers to `da` in A, and the same operand of the aligned B instruction.
        InsnInfo ia, ibi;
        insn_info(&a->prog->img, x.from, &ia);
        insn_info(&b->prog->img, ib, &ibi);
        u32 k = 0;
        while (k < ia.addr_count && ia.addrs[k] != da) ++k;
        if (k == ia.addr_count || k >= ibi.addr_count || ia.mnemonic != ibi.mnemonic) continue;
        found = ibi.addrs[k];
        best_status = st;
        if (st == PORT_EXACT) break;          // prefer evidence from an identical function
    }
    *status = best_status;
    return found;
}

u32 diff_port_annotations(const DiffResult* r, const Annotation* in, u32 n, PortedAnnotation* out) {
    Porter p = {};
    p.r = r;
    p.cached_match = NONE;
    u32 ported = 0;
    for (u32 i = 0; i < n; ++i) {
        const Annotation& an = in[i];
        PortedAnnotation& o = out[i];
        o = { an.rva, RVA_NONE, an.kind, PORT_UNMAPPED, 0.0f, an.text };
        switch (an.kind) {
            case ANN_FUNC_NAME: case ANN_PROTO: case ANN_FUNC_COMMENT: {
                const u32 fa = an_func_at(r->a, an.rva);
                if (fa == NONE || r->a_to_b[fa] == NONE) break;
                const DiffMatch& m = r->matches.data[r->a_to_b[fa]];
                o.dst = r->b->funcs[m.b].start;
                o.status = m.identical ? PORT_EXACT : PORT_CHANGED;
                o.confidence = m.score;
                break;
            }
            case ANN_LABEL: case ANN_COMMENT: {
                const u32 ia = an_insn_containing(r->a, an.rva);
                const u32 fa = ia == NONE ? NONE : an_func_containing(r->a, r->a->insns[ia].rva);
                if (fa == NONE || r->a_to_b[fa] == NONE) break;
                u8 st;
                const Rva ib = map_insn(&p, r->a_to_b[fa], r->a->insns[ia].rva, &st);
                if (ib == RVA_NONE) break;
                o.dst = ib + (an.rva - r->a->insns[ia].rva);
                o.status = st;
                o.confidence = r->matches.data[r->a_to_b[fa]].score;
                break;
            }
            case ANN_DATA_NAME: case ANN_DATA_COMMENT: {
                u8 st;
                const Rva db = map_data(&p, an.rva, &st);
                if (db == RVA_NONE) break;
                o.dst = db;
                o.status = st;
                o.confidence = st == PORT_EXACT ? 1.0f : 0.75f;
                break;
            }
            default: break;
        }
        ported += o.status != PORT_UNMAPPED;
    }
    func_diff_free(&p.fd);
    return ported;
}
