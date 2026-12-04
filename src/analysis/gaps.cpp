// Conservative gap analysis (DESIGN.md §6.5 step 7): executable bytes nothing claimed after recursive descent, jump
// tables, EH metadata and data pointers. A candidate start must
//   - follow inter-function padding (int3 / nop / zero bytes) at a 16-byte boundary, or directly follow a flow
//     terminator (ret / jmp) and start with a frame prologue (unpadded CRT objects put functions back to back;
//     without the prologue, code after a ret is far more often an unreached block of the same function),
//   - not lie inside a .pdata function (x64: those are chunks, not functions),
//   - decode linearly to a terminator inside the gap: no undecodable or unusual instructions (I/O, BCD, far
//     transfers ...), conditional branches stay inside the region or land on known code, calls go to code starts.
// Accepted starts become FN_GAP seeds; discover.cpp decodes them like any other function.
#include "analysis/internal.h"
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/x86_ops.h"
#include <string.h>

static constexpr u32 MAX_REGION = 8192;
static constexpr u32 MAX_INSNS = 2048;

static bool claimed(const Builder* b, Rva rva) {
    return (b->bytes[rva] & (BF_CODE | BF_CODE_TAIL | BF_DATA)) != 0;
}

// Padding bytes at `p` (int3, zero, alignment nops): their length, 0 if not padding.
static u32 padding_len(const Image* img, Rva p, Rva end) {
    const u8 c = img->mem[p];
    if (c == 0xCC || c == 0x00) return 1;
    if (!is_nop_padding(img->mem + p, end - p)) return 0;
    Insn in;
    const u32 left = end - p;
    return x86_decode(img->arch, img->mem + p, left < 15 ? left : 15, img->base, p, &in);
}

// Decoded instruction ending right at `at` ends the flow (ret / jmp / trap)?
static bool after_terminator(const Builder* b, Rva seg_lo, Rva at) {
    for (u32 k = 1; k <= 15 && at - k >= seg_lo && k <= at; ++k) {
        const u8 f = b->bytes[at - k];
        if (f & BF_CODE) {
            Insn in;
            const Image* img = b->img;
            const u32 left = img->mem_size - (at - k);
            const u32 len = x86_decode(img->arch, img->mem + at - k, left < 15 ? left : 15, img->base, at - k, &in);
            if (len != k) return false;
            return in.flow == FLOW_RET || in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND || in.flow == FLOW_JMP_TABLE ||
                   (in.flow == FLOW_TRAP && img->mem[at - k] != 0xCC);
        }
        if (!(f & BF_CODE_TAIL)) return false;
    }
    return false;
}

// Frame-building first instructions: x86 push ebp / mov ebp, esp (8B EC or 89 E5), hot-patch mov edi, edi,
// push N / push scopetable / call __SEH_prolog4; x64 non-volatile saves into the home space, push of a
// non-volatile register, sub rsp, mov rax / r11, rsp.
static bool strong_prologue(const Image* img, Rva p) {
    if (p + 8 > img->mem_size) return false;
    const u8* c = img->mem + p;
    if (img->arch == ARCH_X64) {
        if (c[0] == 0x48 && c[1] == 0x89 && (c[2] == 0x5C || c[2] == 0x4C || c[2] == 0x54 || c[2] == 0x6C || c[2] == 0x74 || c[2] == 0x7C) && c[3] == 0x24)
            return true;                                            // mov [rsp+X], rbx / rcx / rdx / rbp / rsi / rdi
        if (c[0] == 0x4C && c[1] == 0x89 && c[3] == 0x24) return true;     // mov [rsp+X], r8 / r9
        if (c[0] == 0x48 && (c[1] == 0x83 || c[1] == 0x81) && c[2] == 0xEC) return true;     // sub rsp, imm
        if (c[0] == 0x48 && c[1] == 0x8B && c[2] == 0xC4) return true;     // mov rax, rsp
        if (c[0] == 0x4C && c[1] == 0x8B && c[2] == 0xDC) return true;     // mov r11, rsp
        if (c[0] == 0x40 && c[1] >= 0x53 && c[1] <= 0x57) return true;     // push rbx..rdi (REX form)
        if (c[0] == 0x41 && c[1] >= 0x54 && c[1] <= 0x57) return true;     // push r12..r15
        return (c[0] == 0x55 || c[0] == 0x53 || c[0] == 0x56 || c[0] == 0x57) && (c[1] == 0x48 || c[1] == 0x41 || (c[1] >= 0x53 && c[1] <= 0x57));
    }
    if (c[0] == 0x8B && c[1] == 0xFF) return true;
    if (c[0] == 0x55 && ((c[1] == 0x8B && c[2] == 0xEC) || (c[1] == 0x89 && c[2] == 0xE5))) return true;
    return c[0] == 0x6A && c[2] == 0x68 && c[7] == 0xE8;
}

// Linear decode of a candidate in [start, end). Returns the end of the accepted region (after its terminator), or 0.
static Rva check_region(const Builder* b, Rva start, Rva end) {
    const Image* img = b->img;
    Rva at = start;
    for (u32 n = 0; n < MAX_INSNS && at < end && at - start < MAX_REGION; ++n) {
        for (Rva k = at; k < at + 1 && k < end; ++k)
            if (claimed(b, k)) return 0;
        Insn in;
        const u32 left = end - at < 15 ? end - at : 15;
        const u32 len = x86_decode(img->arch, img->mem + at, left, img->base, at, &in);
        if (!len || x86_is_unusual(in.mnemonic)) return 0;
        for (u32 k = 1; k < len; ++k)
            if (claimed(b, at + k)) return 0;
        if (n == 0) {
            // A function doesn't start with a branch, padding or `add [rax], al` (zero bytes).
            if (in.flow == FLOW_JCC || in.flow == FLOW_TRAP || img->mem[at] == 0x00 || is_nop_padding(img->mem + at, left))
                return 0;
        }
        const Rva t = in.target < img->mem_size ? in.target : RVA_NONE;
        switch (in.flow) {
            case FLOW_JCC:
                if (t == RVA_NONE) return 0;
                if (!(t >= start && t < end) && !(b->bytes[t] & BF_CODE)) return 0;
                break;
            case FLOW_CALL:
                if (t == RVA_NONE || !image_is_exec(img, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA))) return 0;
                break;
            case FLOW_JMP:
                if (t == RVA_NONE || !image_is_exec(img, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA))) return 0;
                return at + len;
            case FLOW_RET: case FLOW_JMP_IND: case FLOW_JMP_TABLE:
                return at + len;
            case FLOW_TRAP:
                if (img->mem[at] == 0xCC) return 0;         // int3 in the middle: padding reached, no terminator
                return at + len;
            case FLOW_INVALID:
                return 0;
            default:
                break;
        }
        at += len;
    }
    return 0;
}

// ---- ARM64 / ARM32 / Thumb-2 gap scanning ----------------------------------------------------------

static u32 arm_padding_len(u8 isa, const Image* img, Rva p, Rva end) {
    if (isa == ISA_ARM64) {
        if ((p & 3u) || end - p < 4) return 0;
        u32 w = 0;
        memcpy(&w, img->mem + p, 4);
        if (w == 0 || arm64_is_nop_padding(img->mem + p, 4) || arm64_is_trap_padding(img->mem + p, 4)) return 4;
        return 0;
    }
    if (isa == ISA_ARM32) {
        if ((p & 3u) || end - p < 4) return 0;
        u32 w = 0;
        memcpy(&w, img->mem + p, 4);
        if (w == 0 || arm32_is_nop_padding(img->mem + p, 4, false) || arm32_is_trap_padding(img->mem + p, 4, false))
            return 4;
        return 0;
    }
    if (isa == ISA_THUMB) {
        if ((p & 1u) || end - p < 2) return 0;
        const u32 avail = end - p < 4 ? end - p : 4;
        u16 h = 0;
        memcpy(&h, img->mem + p, 2);
        if (h == 0) return 2;
        if (arm32_is_nop_padding(img->mem + p, avail, true)) {
            if (avail >= 4 && h == 0xF3AFu) {
                u16 h2 = 0;
                memcpy(&h2, img->mem + p + 2, 2);
                if (h2 == 0x8000u) return 4;
            }
            return 2;
        }
        if (arm32_is_trap_padding(img->mem + p, avail, true)) {
            if (avail >= 4 && (h & 0xFFF0u) == 0xF7F0u) {
                u16 h2 = 0;
                memcpy(&h2, img->mem + p + 2, 2);
                if ((h2 & 0xF000u) == 0xA000u) return 4;
            }
            return 2;
        }
    }
    return 0;
}

static bool arm_after_terminator(const Builder* b, Rva seg_lo, Rva at) {
    if (at <= seg_lo) return true;
    // Literal pool or jump table immediately preceding a function start (common on ARM32/Thumb).
    if (b->bytes[at - 1] & BF_DATA) return true;
    const Image* img = b->img;
    for (u32 k = 2; k <= 4; k += 2) {
        if (at < seg_lo + k) break;
        const u8 f = b->bytes[at - k];
        if (f & BF_CODE) {
            const u8 isa = builder_isa_at(b, at - k);
            if (!isa_is_arm(isa)) return false;
            const u32 avail = img->mem_size - (at - k) < 4 ? img->mem_size - (at - k) : 4;
            Insn in;
            const u32 len = arch_decode(isa, img->mem + at - k, avail, img->base, at - k, &in);
            if (len != k) return false;
            return in.flow == FLOW_RET || in.flow == FLOW_JMP || in.flow == FLOW_JMP_IND ||
                   in.flow == FLOW_JMP_TABLE || in.flow == FLOW_TRAP || in.flow == FLOW_CALL_NORET;
        }
        if (!(f & BF_CODE_TAIL)) return false;
    }
    return false;
}

static Rva arm_check_region(const Builder* b, u8 isa, Rva start, Rva end) {
    const Image* img = b->img;
    const u32 align = arch_insn_align(isa);
    if (!isa_is_arm(isa) || (align > 1 && (start & (align - 1)))) return 0;
    Rva at = start;
    u8 it_state = 0;
    for (u32 n = 0; n < MAX_INSNS && at < end && at - start < MAX_REGION; ++n) {
        if (claimed(b, at)) return 0;
        const u32 left = end - at < 4 ? end - at : 4;
        if (left < align) return 0;
        Insn in;
        const u32 len = isa == ISA_THUMB ? thumb_decode(img->mem + at, left, img->base, at, &in, &it_state)
                                         : arch_decode(isa, img->mem + at, left, img->base, at, &in);
        if (!len || in.flow == FLOW_INVALID || len > left) return 0;
        for (u32 k = 1; k < len; ++k)
            if (claimed(b, at + k)) return 0;
        const bool is_zero = (len == 4 && img->mem[at] == 0 && img->mem[at + 1] == 0 && img->mem[at + 2] == 0 && img->mem[at + 3] == 0) ||
                             (len == 2 && img->mem[at] == 0 && img->mem[at + 1] == 0);
        if (is_zero) return 0;
        if (n == 0) {
            if (in.flow == FLOW_JCC || in.flow == FLOW_TRAP || arch_is_nop_padding(isa, img->mem + at, left) ||
                arch_is_trap_padding(isa, img->mem + at, left))
                return 0;
        }
        const Rva t = in.target < img->mem_size ? in.target : RVA_NONE;
        switch (in.flow) {
            case FLOW_JCC:
                if (t == RVA_NONE || (align > 1 && (t & (align - 1)))) return 0;
                if (!(t >= start && t < end) && !(b->bytes[t] & BF_CODE)) return 0;
                break;
            case FLOW_CALL: {
                u8 tisa = isa;
                if (isa == ISA_ARM32 || isa == ISA_THUMB)
                    arm32_branch_target_isa(img->mem + at, left, isa == ISA_THUMB, &tisa);
                const u32 talign = arch_insn_align(tisa);
                if (t == RVA_NONE || (talign > 1 && (t & (talign - 1))) || !image_is_exec(img, t) ||
                    (b->bytes[t] & (BF_CODE_TAIL | BF_DATA)))
                    return 0;
                break;
            }
            case FLOW_JMP: {
                u8 tisa = isa;
                if (isa == ISA_ARM32 || isa == ISA_THUMB)
                    arm32_branch_target_isa(img->mem + at, left, isa == ISA_THUMB, &tisa);
                const u32 talign = arch_insn_align(tisa);
                if (t == RVA_NONE || (talign > 1 && (t & (talign - 1))) || !image_is_exec(img, t) ||
                    (b->bytes[t] & (BF_CODE_TAIL | BF_DATA)))
                    return 0;
                return at + len;
            }
            case FLOW_RET: case FLOW_JMP_IND: case FLOW_JMP_TABLE:
                return at + len;
            case FLOW_TRAP:
                if (n == 0) return 0;
                return at + len;
            case FLOW_INVALID:
                return 0;
            default:
                break;
        }
        at += len;
    }
    return 0;
}

bool plausible_code(const Builder* b, Rva start) {
    const Image* img = b->img;
    if (!arch_is_x86(img->arch) && !arch_is_arm(img->arch)) return false;
    const Segment* seg = image_segment_at(img, start);
    if (!seg || claimed(b, start)) return false;
    const Rva hi = (u64)seg->rva + seg->vsize > img->mem_size ? img->mem_size : seg->rva + seg->vsize;
    Rva end = start;
    while (end < hi && !claimed(b, end) && end - start < MAX_REGION) ++end;
    if (arch_is_arm(img->arch)) return arm_check_region(b, builder_isa_at(b, start), start, end) != 0;
    return check_region(b, start, end) != 0;
}

static u32 arm_gap_seed(Builder* b) {
    const Image* img = b->img;
    u32 added = 0;
    for (u32 si = 0; si < img->seg_count; ++si) {
        const Segment* seg = &img->segs[si];
        if (!(seg->flags & (SEG_EXEC | SEG_CODE))) continue;
        const Rva lo = seg->rva;
        Rva hi = (u64)seg->rva + seg->vsize > img->mem_size ? img->mem_size : seg->rva + seg->vsize;
        if (seg->file_size && seg->file_size < seg->vsize && (u64)seg->rva + seg->file_size + 4096 < hi)
            hi = seg->rva + seg->file_size + 4096;
        Rva i = lo;
        while (i < hi) {
            if (claimed(b, i)) {
                ++i;
                constexpr u64 ones = 0x0101010101010101ull, claim_bits = ones * (BF_CODE | BF_CODE_TAIL | BF_DATA);
                for (u64 w; hi - i >= 8; i += 8) {
                    memcpy(&w, b->bytes + i, 8);
                    w &= claim_bits;
                    if ((w - ones) & ~w & (ones * 0x80)) break;
                }
                continue;
            }
            Rva e = i;
            while (e < hi && !claimed(b, e)) ++e;
            Rva pos = i;
            i8 term = pos == lo ? 1 : -1;
            while (pos < e) {
                const u8 isa = builder_isa_at(b, pos);
                if (!isa_is_arm(isa)) {
                    pos = (pos + 4u) & ~3u;
                    term = 0;
                    continue;
                }
                const u32 align = arch_insn_align(isa);
                if (align > 1 && (pos & (align - 1))) {
                    pos = (pos + align - 1) & ~(align - 1);
                    if (pos >= e) break;
                }
                bool padded = false;
                while (pos < e) {
                    const u32 pl = arm_padding_len(isa, img, pos, e);
                    if (!pl) break;
                    pos += pl;
                    padded = true;
                }
                if (pos >= e) break;
                const u32 pad_align_mask = isa == ISA_THUMB ? 3u : 15u;
                const bool aligned_after_pad = padded && !(pos & pad_align_mask);
                bool start_ok = false;
                if (!image_rtfunc_at(img, pos)) {
                    if (aligned_after_pad) {
                        start_ok = true;
                    } else if (has_frame_prologue_isa(img, pos, isa)) {
                        if (padded || !(pos & pad_align_mask)) {
                            start_ok = true;
                        } else if (term != 0) {
                            if (term < 0) term = arm_after_terminator(b, lo, pos) ? 1 : 0;
                            start_ok = term != 0;
                        }
                    }
                }
                const Rva end = start_ok ? arm_check_region(b, isa, pos, e) : 0;
                if (end) {
                    add_seed(b, pos, FN_GAP);
                    push_work_isa(b, pos, isa);
                    ++added;
                    pos = end;
                    term = 1;
                } else {
                    pos += align;
                    term = 0;
                }
            }
            i = e;
        }
    }
    return added;
}

u32 gap_seed(Builder* b) {
    const Image* img = b->img;
    if (arch_is_arm(img->arch)) return arm_gap_seed(b);
    if (!arch_is_x86(img->arch)) return 0;
    u32 added = 0;
    for (u32 si = 0; si < img->seg_count; ++si) {
        const Segment* seg = &img->segs[si];
        if (!(seg->flags & (SEG_EXEC | SEG_CODE))) continue;
        const Rva lo = seg->rva;
        Rva hi = (u64)seg->rva + seg->vsize > img->mem_size ? img->mem_size : seg->rva + seg->vsize;
        // Past the bytes the file supplies, a section is zero fill (BSS-like): nothing to find there, and a corrupt
        // VirtualSize of hundreds of MiB made this scan take seconds.
        if (seg->file_size && seg->file_size < seg->vsize && (u64)seg->rva + seg->file_size + 4096 < hi)
            hi = seg->rva + seg->file_size + 4096;
        Rva i = lo;
        while (i < hi) {
            if (claimed(b, i)) {
                ++i;
                // Skip claimed bytes eight at a time: no zero byte among the masked flags.
                constexpr u64 ones = 0x0101010101010101ull, claim_bits = ones * (BF_CODE | BF_CODE_TAIL | BF_DATA);
                for (u64 w; hi - i >= 8; i += 8) {
                    memcpy(&w, b->bytes + i, 8);
                    w &= claim_bits;
                    if ((w - ones) & ~w & (ones * 0x80)) break;
                }
                continue;
            }
            Rva e = i;
            while (e < hi && !claimed(b, e)) ++e;
            // Unclaimed run [i, e).
            Rva pos = i;
            // Compute after_terminator lazily: almost every unclaimed run begins with int3/nop padding and never uses `term`.
            i8 term = pos == lo ? 1 : -1;       // -1 = unknown, 0 = false, 1 = true
            while (pos < e) {
                bool padded = false;
                while (pos < e) {
                    const u32 pl = padding_len(img, pos, e);
                    if (!pl) break;
                    pos += pl;
                    padded = true;
                }
                if (pos >= e) break;
                const bool aligned_after_pad = padded && !(pos & 15);
                bool start_ok = false;
                if (aligned_after_pad) {
                    start_ok = !image_rtfunc_at(img, pos);
                } else if (!padded && term != 0 && strong_prologue(img, pos) && !image_rtfunc_at(img, pos)) {
                    if (term < 0) term = after_terminator(b, lo, pos) ? 1 : 0;
                    start_ok = term != 0;
                }
                const Rva end = start_ok ? check_region(b, pos, e) : 0;
                if (end) {
                    add_seed(b, pos, FN_GAP);
                    push_work(b, pos);
                    ++added;
                    pos = end;
                    term = 1;
                } else {
                    pos = (pos + 16) & ~15u;            // next possible aligned start
                    term = 0;
                }
            }
            i = e;
        }
    }
    return added;
}
