// Absolute addresses as instruction immediates (`mov reg, offset x`, `mov [mem], offset x`, `push offset x`). PE images
// mark them with base relocations; non-PIE ELF executables, objects (R_X86_64_32 / R_386_32 sites are immediates
// too) and raw images have nothing else, so immediates that land inside a segment become offset xrefs.
#include "analysis/internal.h"

bool x86_imm_opcode(const u8* p, u32 avail, bool x64) {
    u32 i = 0;
    while (i < avail && i < 4 && (p[i] == 0x66 || p[i] == 0x67 || p[i] == 0x2E || p[i] == 0x3E || p[i] == 0x26 ||
                                   p[i] == 0x36 || p[i] == 0x64 || p[i] == 0x65))
        ++i;
    if (x64 && i < avail && (p[i] & 0xF0) == 0x40) ++i;          // REX
    if (i >= avail) return false;
    return (p[i] >= 0xB8 && p[i] <= 0xBF) || p[i] == 0xC7 || p[i] == 0x68;
}

bool add_imm_xrefs(Builder* b) {
    const Image* img = b->img;
    if (!arch_is_x86(img->arch) || img->format == FMT_PE || img->format == FMT_TE) return true;
    const bool x64 = img->arch == ARCH_X64;
    for (u32 i = 0; i < b->insns.count; ++i) {
        const Insn& in = b->insns.data[i];
        const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
        if (!x86_imm_opcode(img->mem + in.rva, avail, x64)) continue;
        u64 v = 0;
        if (!x86_imm_operand(img->arch, img->mem + in.rva, avail, &v)) continue;
        if (img->arch == ARCH_X86_16) {     // a 16-bit offset in the data segment, taken as the code segment
            const u32 cs = seg_runs_cs(b->seg_runs.data, b->seg_runs.count, in.rva);
            if (cs == NO_CS || v > 0xFFFF) continue;
            v += cs;
        }
        const Rva to = image_rva(img, v);
        if (to == RVA_NONE || !image_segment_at(img, to)) continue;
        if (!vec_push(&b->xrefs, Xref{ in.rva, to, XREF_OFFSET })) return false;
    }
    return true;
}
