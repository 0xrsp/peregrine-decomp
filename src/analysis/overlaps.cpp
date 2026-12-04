// Overlapping instruction streams (anti-disassembly, DESIGN.md §1.1 "overlapping-instruction handling"): when a flow
// reaches a byte inside an instruction the main stream already decoded (or would decode an instruction running into
// one), the other stream is decoded here instead of being dropped. Its instructions go to Builder.overlaps (their
// bytes get BF_OVERLAP); as soon as it reaches bytes nobody owns it rejoins normal decoding (push_work), and when it
// lands on a main-stream instruction start the streams are in sync again.
#include "analysis/internal.h"
#include <stdlib.h>

namespace {

constexpr u32 MAX_OVERLAP_INSNS = 64;
constexpr u32 MAX_DEPTH = 4;

// Start of the main-stream instruction covering `rva` (BF_CODE at or before it), RVA_NONE.
Rva main_insn_covering(const Builder* b, Rva rva) {
    for (u32 back = 0; back < 15 && back <= rva; ++back)
        if (b->bytes[rva - back] & BF_CODE) return rva - back;
    return RVA_NONE;
}

bool known_overlap(const Builder* b, Rva rva) {
    if (!(b->bytes[rva] & BF_OVERLAP)) return false;
    u32 dummy = 0;
    return hm_get(&b->overlap_seen, rva, &dummy);
}

void decode_stream(Builder* b, Rva start, u32 depth) {
    const Image* img = b->img;
    u8* bytes = b->bytes;
    ExecRange ex = {};
    Rva p = start;
    for (u32 n = 0; n < MAX_OVERLAP_INSNS; ++n) {
        if (!in_exec(img, &ex, p) || (bytes[p] & BF_DATA)) return;
        if (bytes[p] & BF_CODE) return;                 // back in step with the main stream
        if (known_overlap(b, p)) return;
        Insn in;
        const u32 avail = ex.hi - p < 15 ? ex.hi - p : 15;
        const u32 len = x86_decode(img->arch, img->mem + p, avail, img->base, p, &in);
        if (!len) return;
        Rva shared = RVA_NONE;
        bool data = false;
        for (u32 k = 0; k < len; ++k) {
            const u8 f = bytes[p + k];
            data |= (f & BF_DATA) != 0;
            if (shared == RVA_NONE && (f & (BF_CODE | BF_CODE_TAIL))) shared = main_insn_covering(b, p + k);
        }
        if (data) return;
        if (shared == RVA_NONE) {                       // free bytes: the main stream takes over from here
            push_work(b, p);
            return;
        }
        if (!vec_push(&b->overlaps, OverlapInsn{ p, (u8)len, in.flow, in.mnemonic, in.target, shared })) return;
        if (!hm_put(&b->overlap_seen, p, 1)) { --b->overlaps.count; return; }
        for (u32 k = 0; k < len; ++k) bytes[p + k] |= BF_OVERLAP;
        const Rva t = in.target;
        const bool code_target = t != RVA_NONE && in_exec(img, &ex, t);
        if (code_target && (in.flow == FLOW_JMP || in.flow == FLOW_JCC || in.flow == FLOW_CALL)) {
            if (bytes[t] & BF_CODE_TAIL) {
                if (depth < MAX_DEPTH) decode_stream(b, t, depth + 1);
            } else if (!(bytes[t] & (BF_CODE | BF_DATA))) {
                if (in.flow == FLOW_CALL) add_seed(b, t, FN_CALL);
                push_work(b, t);
            }
        }
        if (flow_ends_block(in.flow) && in.flow != FLOW_JCC) return;
        p += len;
    }
}

}  // namespace

void decode_overlap(Builder* b, Rva start) {
    const u8 isa = builder_isa_at(b, start);
    if (isa == ISA_ARM64 || isa == ISA_ARM32 || isa == ISA_THUMB) return;
    if (b->img->arch != ARCH_X86 && b->img->arch != ARCH_X64) return;   // segmented / non-x86: not tracked
    decode_stream(b, start, 0);
}
