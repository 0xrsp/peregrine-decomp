// Stack frames (DESIGN.md §6.5 step 12). Per function:
//   - x64 UNWIND_INFO codes give the pushed non-volatile registers, the allocation and the frame register;
//   - a forward pass over the CFG tracks the stack pointer relative to its value at entry (push / pop, add / sub,
//     lea, leave, mov rsp <-> rbp, __chkstk / _alloca_probe with a constant in eax, __SEH_prolog4) and the frame
//     pointer once `mov rbp, rsp` / `lea rbp, [rsp+X]` establishes it;
//   - every explicit [rsp+X] / [rbp+X] operand becomes a slot at an entry-relative offset (return address at 0,
//     arguments above, locals below) with its widest size and read / write / address-taken access;
//   - the slot that receives `__security_cookie ^ sp` is the cookie slot.
// Offsets after an unknown stack adjustment (alloca, and rsp, -16) are not recorded through rsp (FRF_DYNAMIC).
#include "analysis/internal.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/x86_ops.h"
#include "core/jobs.h"
#include "core/sort.h"
#include "fmt/macho.h"

static constexpr i32 UNKNOWN = 0x7FFFFFFF;

namespace {
struct SpState {
    i32 sp;                 // stack pointer - entry sp, UNKNOWN if lost
    i32 fp;                 // frame register - entry sp, UNKNOWN if not established
};

struct FrameCtx {
    Builder* b;
    const Image* img;
    u32 ptr;
    u8 fp_reg;              // rbp / ebp, or the unwind frame register
    Vec<FrameSlot> tmp;
    Vec<FrameSlot> sort_tmp;
    Vec<SpState> in;        // per block of the function (index - first_block)
    Vec<u8> seen;
    Vec<u32> work;
    Vec<FrameSlot> out;     // slots of this context's functions (first_slot relative to it until merged)
    u32 first, end;         // function range [first, end)
};
}  // namespace

// x64 UNWIND_INFO: pushed registers, allocation, frame register / offset.
static void unwind_frame(const Image* img, Rva unwind, Frame* fr, u8* frame_reg, i32* frame_off) {
    u8 h[4];
    if ((u64)unwind + 4 > img->mem_size || (unwind & 3)) return;
    memcpy(h, img->mem + unwind, 4);
    const u32 count = h[2];
    if ((u64)unwind + 4 + count * 2 > img->mem_size) return;
    const u8 version = h[0] & 7;
    const u8 freg = h[3] & 0x0F;
    const u32 foff = (u32)(h[3] >> 4) * 16;
    const u8* codes = img->mem + unwind + 4;
    // Codes are listed in reverse prolog order: walk from the last one to replay the prolog.
    u32 slots[64];
    u32 n = 0;
    for (u32 i = 0; i < count && n < 64;) {
        const u8 op = codes[i * 2 + 1] & 0x0F, info = codes[i * 2 + 1] >> 4;
        slots[n++] = i;
        u32 len = 1;
        switch (op) {
            case 1: len = info == 0 ? 2 : 3; break;
            case 4: len = 2; break;
            case 5: len = 3; break;
            case 6: len = version >= 2 ? 1 : 2; break;
            case 7: len = 3; break;
            case 8: len = 2; break;
            case 9: len = 3; break;
            default: break;
        }
        i += len;
    }
    i32 sp = 0;
    for (u32 k = n; k-- > 0;) {
        const u32 i = slots[k];
        const u8 op = codes[i * 2 + 1] & 0x0F, info = codes[i * 2 + 1] >> 4;
        u16 a = 0, c = 0;
        if (i + 1 < count) memcpy(&a, codes + (i + 1) * 2, 2);
        if (i + 2 < count) memcpy(&c, codes + (i + 2) * 2, 2);
        switch (op) {
            case 0:                                     // UWOP_PUSH_NONVOL
                fr->saved_regs |= (u16)(1u << info);
                fr->saved_size += 8;
                sp -= 8;
                break;
            case 1: {                                   // UWOP_ALLOC_LARGE
                const u32 size = info == 0 ? (u32)a * 8 : ((u32)a | ((u32)c << 16));
                fr->alloc += size;
                sp -= (i32)size;
                break;
            }
            case 2:                                     // UWOP_ALLOC_SMALL
                fr->alloc += info * 8u + 8;
                sp -= (i32)(info * 8u + 8);
                break;
            case 3:                                     // UWOP_SET_FPREG
                *frame_reg = freg;
                *frame_off = sp + (i32)foff;
                break;
            case 4: case 5:                             // UWOP_SAVE_NONVOL(_FAR): into the home space / allocation
                fr->saved_regs |= (u16)(1u << info);
                break;
            default: break;
        }
    }
    fr->flags |= FRF_UNWIND;
}

static bool is_sp(const X86Op& o) { return o.type == XOP_REG && o.reg == GPR_SP; }

static void add_slot(FrameCtx* c, i32 offset, u32 size, u8 access) {
    if (!size) size = 1;
    vec_push(&c->tmp, FrameSlot{ offset, (u16)(size > 0xFFFF ? 0xFFFF : size), access, SLK_LOCAL });
}

// Effect of one instruction on the stack state; records its explicit stack operands first.
static void step(FrameCtx* c, Frame* fr, const X86Ins& in, SpState* st, i32* eax_const, bool* cookie_reg, u8* cookie_gpr,
                 bool seh_call) {
    const u32 ptr = c->ptr;
    // Explicit stack operands (not the frame arithmetic of lea rsp / rbp, [..]).
    const bool frame_lea = in.kind == X86K_LEA && in.ops[0].type == XOP_REG && (in.ops[0].reg == GPR_SP || in.ops[0].reg == c->fp_reg);
    for (u32 i = 0; i < in.visible && !frame_lea; ++i) {
        const X86Op& o = in.ops[i];
        if (o.type != XOP_MEM || o.index != GPR_NONE || o.seg != XSEG_NONE) continue;
        i32 base;
        if (o.base == GPR_SP && st->sp != UNKNOWN) base = st->sp;
        else if (o.base == c->fp_reg && c->fp_reg != GPR_NONE && st->fp != UNKNOWN) base = st->fp;
        else continue;
        const i64 off = (i64)base + o.disp;
        if (off < -0x10000000 || off > 0x10000000) continue;
        const u8 acc = o.agen ? (u8)SLA_ADDR : (u8)(((o.access & XACC_READ) ? SLA_READ : 0) | ((o.access & XACC_WRITE) ? SLA_WRITE : 0));
        add_slot(c, (i32)off, o.agen ? 0 : o.size, acc);
        // Cookie: the value loaded from __security_cookie (xor'ed with sp / bp) stored into the frame.
        if (*cookie_reg && in.kind == X86K_MOV && i == 0 && in.ops[1].type == XOP_REG && in.ops[1].reg == *cookie_gpr) {
            fr->flags |= FRF_COOKIE;
            fr->cookie_offset = (i32)off;
            *cookie_reg = false;
        }
    }
    const X86Op& d = in.ops[0];
    const X86Op& s = in.ops[1];
    const bool two = in.visible >= 2;
    if (in.kind == X86K_MOV && two && d.type == XOP_REG && s.type == XOP_MEM && c->img->security_cookie != RVA_NONE &&
        (s.base == GPR_IP || s.base == GPR_NONE) && s.index == GPR_NONE && image_rva(c->img, (u64)s.disp) == c->img->security_cookie) {
        *cookie_reg = true;
        *cookie_gpr = d.reg;
        return;
    }
    // __chkstk / _alloca_probe size: `mov eax, N` right before the call (x64: and through it to `sub rsp, rax`).
    const i32 eax_in = *eax_const;
    *eax_const = UNKNOWN;
    if (in.kind == X86K_MOV && two && d.type == XOP_REG && d.reg == GPR_AX && s.type == XOP_IMM && s.imm >= 0x1000 && s.imm < 0x1000000)
        *eax_const = (i32)s.imm;

    auto sp_add = [&](i64 v) { if (st->sp != UNKNOWN) st->sp = (i32)(st->sp + v); };
    switch (in.kind) {
        case X86K_PUSH: case X86K_PUSHF:
            sp_add(-(i64)(in.op_size ? in.op_size : ptr));
            return;
        case X86K_POP: case X86K_POPF:
            if (d.type == XOP_REG && d.reg == c->fp_reg && c->fp_reg != GPR_NONE) st->fp = UNKNOWN;
            sp_add(in.op_size ? in.op_size : ptr);
            return;
        case X86K_PUSHA: sp_add(-(i64)ptr * 8); return;
        case X86K_POPA: sp_add((i64)ptr * 8); return;
        case X86K_SUB: case X86K_ADD:
            if (two && is_sp(d)) {
                const i64 sign = in.kind == X86K_ADD ? 1 : -1;
                if (s.type == XOP_IMM) sp_add(sign * (i64)s.imm);
                else if (s.type == XOP_REG && s.reg == GPR_AX && eax_in != UNKNOWN) sp_add(sign * eax_in);  // x64 __chkstk
                else { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
                return;
            }
            break;
        case X86K_LEA:
            if (two && d.type == XOP_REG && s.type == XOP_MEM && s.index == GPR_NONE) {
                const bool from_sp = s.base == GPR_SP && st->sp != UNKNOWN;
                const bool from_fp = s.base == c->fp_reg && c->fp_reg != GPR_NONE && st->fp != UNKNOWN;
                if (d.reg == GPR_SP) {
                    st->sp = from_sp ? (i32)(st->sp + s.disp) : from_fp ? (i32)(st->fp + s.disp) : UNKNOWN;
                    return;
                }
                if (d.reg == c->fp_reg && c->fp_reg != GPR_NONE) {
                    st->fp = from_sp ? (i32)(st->sp + s.disp) : UNKNOWN;
                    return;
                }
            }
            break;
        case X86K_MOV:
            if (two && d.type == XOP_REG && s.type == XOP_REG) {
                if (d.reg == GPR_SP) { st->sp = s.reg == c->fp_reg ? st->fp : UNKNOWN; return; }
                if (d.reg == c->fp_reg && c->fp_reg != GPR_NONE) { st->fp = s.reg == GPR_SP ? st->sp : UNKNOWN; return; }
            }
            break;
        case X86K_LEAVE:
            st->sp = st->fp == UNKNOWN ? UNKNOWN : st->fp + (i32)ptr;
            st->fp = UNKNOWN;
            return;
        case X86K_AND:
            if (two && is_sp(d)) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; return; }       // alignment
            break;
        case X86K_CALL:
            if (seh_call) {
                // push N; push scopetable; call __SEH_prolog4: ebp = entry sp - 4 (saved ebp in the registration),
                // esp below the locals and saved registers.
                st->fp = -4;
                st->sp = UNKNOWN;
                fr->flags |= FRF_SEH | FRF_FRAME_PTR;
                return;
            }
            // x86 _chkstk / _alloca_probe move esp by eax themselves.
            if (ptr == 4 && eax_in != UNKNOWN && !(eax_in & 3)) {
                sp_add(-(i64)eax_in);
                fr->alloc += (u32)eax_in;
            }
            if (ptr == 8) *eax_const = eax_in;
            return;
        case X86K_RET:
            return;
        default:
            break;
    }
    if (x86_writes_gpr(&in, GPR_SP) && in.kind != X86K_CALL) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
    if (c->fp_reg != GPR_NONE && x86_writes_gpr(&in, c->fp_reg)) st->fp = UNKNOWN;
}

// Scope-table push right before a call: __SEH_prolog4 (x86).
static bool seh_prolog_call(const Builder* b, Rva call_rva) {
    for (u32 i = 0; i < b->d.seh_refs.count; ++i)
        if (b->d.seh_refs.data[i].anchor + 5 == call_rva) return true;
    return false;
}

static void frame_of(FrameCtx* c, u32 fi) {
    Builder* b = c->b;
    const Image* img = c->img;
    const Func& f = b->funcs.data[fi];
    Frame* fr = &b->d.frames.data[fi];
    *fr = {};
    fr->frame_reg = GPR_NONE;
    c->fp_reg = GPR_BP;
    i32 unwind_fp = UNKNOWN;
    if (img->arch == ARCH_X64) {
        const RtFunc* rt = image_rtfunc_at(img, f.start);
        if (rt && rt->begin == f.start && rt->root == rt->begin) {
            u8 freg = GPR_NONE;
            unwind_frame(img, rt->unwind, fr, &freg, &unwind_fp);
            if (freg != GPR_NONE) c->fp_reg = freg;
        }
    }
    c->tmp.count = 0;
    c->in.count = 0;
    c->work.count = 0;
    if (!vec_reserve(&c->in, f.block_count + 1) || !vec_reserve(&c->seen, f.block_count + 1)) return;
    for (u32 i = 0; i < f.block_count; ++i) c->in.data[i] = { UNKNOWN, UNKNOWN };
    c->in.count = f.block_count;
    const u32 entry = f.entry_block - f.first_block;
    if (entry >= f.block_count) return;
    c->in.data[entry] = { 0, UNKNOWN };
    vec_push(&c->work, entry);
    u8* seen = c->seen.data;
    memset(seen, 0, f.block_count);
    i32 established_fp = UNKNOWN;
    // Reachable blocks first (worklist, first state wins), then blocks only EH metadata reaches (with the frame
    // pointer the function established, the stack pointer unknown).
    for (u32 pass = 0; pass < 2; ++pass) {
        if (pass == 1) {
            for (u32 i = 0; i < f.block_count; ++i)
                if (!seen[i]) { c->in.data[i] = { UNKNOWN, established_fp }; vec_push(&c->work, i); }
        }
        while (c->work.count) {
            const u32 li = c->work.data[--c->work.count];
            if (seen[li]) continue;
            seen[li] = 1;
            const Block& blk = b->blocks.data[f.first_block + li];
            SpState st = c->in.data[li];
            i32 eax_const = UNKNOWN;
            bool cookie_reg = false;
            u8 cookie_gpr = GPR_NONE;
            for (u32 k = 0; k < blk.insn_count; ++k) {
                const Insn& ci = b->insns.data[blk.first_insn + k];
                // Direct x64 calls preserve eax_const and have no explicit stack operand; ret clears eax_const and is a no-op.
                if (ci.flow == FLOW_RET) {
                    eax_const = UNKNOWN;
                    continue;
                }
                if (c->ptr == 8 && (ci.flow == FLOW_CALL || (ci.flow == FLOW_CALL_NORET && img->mem[ci.rva] == 0xE8)))
                    continue;
                // Most instructions never touch rsp / rbp: a cheap decode screens them out before the full one.
                if (ci.target != img->security_cookie && !x86_may_use_stack(img->arch, img->mem + ci.rva, ci.len)) {
                    eax_const = UNKNOWN;
                    continue;
                }
                X86Ins in;
                if (!x86_decode_at(img, ci.rva, &in)) break;
                const bool seh = c->ptr == 4 && in.kind == X86K_CALL && seh_prolog_call(b, ci.rva);
                step(c, fr, in, &st, &eax_const, &cookie_reg, &cookie_gpr, seh);
                if (st.fp != UNKNOWN && established_fp == UNKNOWN) established_fp = st.fp;
            }
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = b->edges.data[blk.first_edge + e].to - f.first_block;
                if (to < f.block_count && !seen[to] && c->in.data[to].sp == UNKNOWN && c->in.data[to].fp == UNKNOWN) {
                    c->in.data[to] = st;
                    vec_push(&c->work, to);
                }
            }
        }
    }
    if (established_fp != UNKNOWN) {
        fr->frame_reg = c->fp_reg;
        fr->frame_reg_offset = established_fp;
        fr->flags |= FRF_FRAME_PTR;
    } else if (unwind_fp != UNKNOWN) {
        fr->frame_reg = c->fp_reg;
        fr->frame_reg_offset = unwind_fp;
    }

    // Saved registers / allocation without unwind data: pushes of non-volatile registers and the first
    // `sub sp, imm` in the entry block.
    if (!(fr->flags & FRF_UNWIND)) {
        const Block& eb = b->blocks.data[f.entry_block];
        for (u32 k = 0; k < eb.insn_count && k < 16; ++k) {
            X86Ins in;
            if (!x86_decode_at(img, b->insns.data[eb.first_insn + k].rva, &in)) break;
            if (in.kind == X86K_PUSH && in.visible == 1 && in.ops[0].type == XOP_REG && in.ops[0].reg < GPR_COUNT) {
                const u8 r = in.ops[0].reg;
                const bool nonvol = r == GPR_BX || r == GPR_BP || r == GPR_SI || r == GPR_DI || r >= GPR_R12;
                if (!nonvol) break;
                fr->saved_regs |= (u16)(1u << r);
                fr->saved_size += c->ptr;
            } else if (in.kind == X86K_SUB && in.visible == 2 && is_sp(in.ops[0]) && in.ops[1].type == XOP_IMM) {
                fr->alloc += (u32)in.ops[1].imm;
                break;
            } else if (in.kind == X86K_MOV || in.kind == X86K_LEA) {
                continue;                                   // mov ebp, esp / lea rbp, [rsp+X] between the pushes
            } else {
                break;
            }
        }
    }

    // Slots: sort by offset, merge, classify.
    Vec<FrameSlot>& t = c->tmp;
    if (t.count > 1 && vec_reserve(&c->sort_tmp, t.count)) {
        radix_sort(t.data, c->sort_tmp.data, t.count, [](const FrameSlot& s) { return (u32)s.offset ^ 0x80000000u; });
    }
    fr->first_slot = c->out.count;
    i32 min_off = -(i32)(fr->saved_size + fr->alloc);
    for (u32 i = 0; i < t.count; ++i) {
        FrameSlot s = t.data[i];
        if (fr->slot_count && c->out.data[c->out.count - 1].offset == s.offset) {
            FrameSlot& last = c->out.data[c->out.count - 1];
            if (s.size > last.size) last.size = s.size;
            last.access |= s.access;
            continue;
        }
        const i32 ptr = (i32)c->ptr;
        if (s.offset == 0) s.kind = SLK_RETADDR;
        else if (s.offset > 0) s.kind = img->arch == ARCH_X64 && s.offset < ptr * 5 ? SLK_HOME : SLK_ARG;
        else if (s.offset >= -(i32)fr->saved_size) s.kind = SLK_SAVED_REG;
        else s.kind = SLK_LOCAL;
        if ((fr->flags & FRF_COOKIE) && s.offset == fr->cookie_offset) s.kind = SLK_COOKIE;
        if (s.offset < min_off) min_off = s.offset;
        vec_push(&c->out, s);
        ++fr->slot_count;
    }
    fr->min_offset = min_off;
}

// ---- ARM64 & ARM32 / Thumb unwind & CFG frame tracking ----

static u32 popcount16(u16 m) {
    u32 n = 0;
    while (m) { m &= (u16)(m - 1); ++n; }
    return n;
}

static bool rd32_img(const Image* img, u64 off, u32* out) {
    if (off + 4 > img->mem_size) return false;
    memcpy(out, img->mem + off, 4);
    return true;
}

// PE ARM64 .pdata / .xdata (packed flag 1/2 and unpacked flag 0).
static void unwind_frame_arm64_pe(const Image* img, Rva uw, Frame* fr, u8* frame_reg, i32* frame_off) {
    const u32 flag = uw & 3u;
    if (flag == 1 || flag == 2) {
        // IMAGE_ARM64_RUNTIME_FUNCTION_ENTRY packed unwind word:
        // [1:0]=Flag, [12:2]=FuncLen/4, [15:13]=RegF, [19:16]=RegI, [20]=H, [22:21]=CR, [31:23]=FrameSize/16
        const u32 reg_f = (uw >> 13) & 7u;
        const u32 reg_i = (uw >> 16) & 0xFu;
        const u32 h = (uw >> 20) & 1u;
        const u32 cr = (uw >> 21) & 3u;
        const u32 frame_size = ((uw >> 23) & 0x1FFu) * 16u;
        u32 saved = reg_i * 8u;
        if (reg_f) saved += (reg_f + 1u) * 8u;
        if (cr == 1) saved += 8u;
        else if (cr == 2 || cr == 3) {
            saved += 16u;
            *frame_reg = 29;
            *frame_off = -(i32)frame_size;
            fr->flags |= FRF_FRAME_PTR;
        }
        if (h) saved += 64u;
        // Record saved X19..X28 (bits 0..9), X29 (bit 10), X30 (bit 11).
        for (u32 i = 0; i < reg_i && i < 10; ++i) fr->saved_regs |= (u16)(1u << i);
        if (cr == 1) fr->saved_regs |= (u16)(1u << 11);
        else if (cr == 2 || cr == 3) fr->saved_regs |= (u16)((1u << 10) | (1u << 11));
        if (saved > frame_size && frame_size) saved = frame_size;
        fr->saved_size = saved;
        fr->alloc = frame_size > saved ? frame_size - saved : 0;
        fr->flags |= FRF_UNWIND;
        return;
    }
    if (flag != 0 || !uw) return;
    u32 hdr = 0;
    if (!rd32_img(img, uw, &hdr)) return;
    if (((hdr >> 18) & 3u) != 0) return;            // Version != 0
    const bool epilog_in_hdr = ((hdr >> 21) & 1u) != 0;
    u32 epilog_count = (hdr >> 22) & 0x1Fu;
    u32 code_words = (hdr >> 27) & 0x1Fu;
    u64 off = (u64)uw + 4;
    if (epilog_count == 0 && code_words == 0) {
        u32 ext = 0;
        if (!rd32_img(img, off, &ext)) return;
        epilog_count = ext & 0xFFFFu;
        code_words = (ext >> 16) & 0xFFu;
        off += 4;
    }
    if (!epilog_in_hdr) off += (u64)epilog_count * 4;
    const u32 code_bytes = code_words * 4u;
    if (!code_bytes || off + code_bytes > img->mem_size) return;
    const u8* c = img->mem + off;
    // Collect prolog bytecode offsets (listed in reverse prolog order until end 0xE4/0xE5).
    u32 pos[128];
    u32 n = 0;
    for (u32 i = 0; i < code_bytes && n < 128;) {
        const u8 b = c[i];
        if (b == 0xE4 || b == 0xE5) break;          // end / end_c
        pos[n++] = i;
        u32 len = 1;
        if (b >= 0xC0 && b <= 0xDE) len = 2;
        else if (b == 0xE0) len = 4;
        else if (b == 0xE2) len = 2;
        else if (b == 0xE7) len = 3;
        i += len;
    }
    i32 sp = 0;
    u32 total_sub = 0;
    u32 saved = 0;
    for (u32 k = n; k-- > 0;) {
        const u32 i = pos[k];
        const u8 b = c[i];
        const u8 b1 = i + 1 < code_bytes ? c[i + 1] : 0;
        const u8 b2 = i + 2 < code_bytes ? c[i + 2] : 0;
        const u8 b3 = i + 3 < code_bytes ? c[i + 3] : 0;
        if (b <= 0x1F) {                            // alloc_s: 16 * Z
            const u32 sz = (u32)(b & 0x1Fu) * 16u;
            total_sub += sz;
            sp -= (i32)sz;
        } else if (b <= 0x3F) {                     // save_r19r20_x: stp x19, x20, [sp, #-Z*8]!
            const u32 sz = (u32)(b & 0x1Fu) * 8u;
            total_sub += sz;
            sp -= (i32)sz;
            saved += 16u;
            fr->saved_regs |= 3u;
        } else if (b <= 0x7F) {                     // save_fplr
            saved += 16u;
            fr->saved_regs |= (u16)((1u << 10) | (1u << 11));
        } else if (b <= 0xBF) {                     // save_fplr_x: stp x29, x30, [sp, #-(Z+1)*8]!
            const u32 sz = ((u32)(b & 0x3Fu) + 1u) * 8u;
            total_sub += sz;
            sp -= (i32)sz;
            saved += 16u;
            fr->saved_regs |= (u16)((1u << 10) | (1u << 11));
        } else if (b <= 0xC7) {                     // alloc_m
            const u32 sz = (((u32)(b & 7u) << 8) | b1) * 16u;
            total_sub += sz;
            sp -= (i32)sz;
        } else if (b <= 0xCB) {                     // save_regp
            const u32 x = (((u32)(b & 3u) << 2) | (b1 >> 6));
            saved += 16u;
            if (x < 11) fr->saved_regs |= (u16)(3u << x);
        } else if (b <= 0xCF) {                     // save_regp_x
            const u32 x = (((u32)(b & 3u) << 2) | (b1 >> 6));
            const u32 sz = ((u32)(b1 & 0x3Fu) + 1u) * 8u;
            total_sub += sz;
            sp -= (i32)sz;
            saved += 16u;
            if (x < 11) fr->saved_regs |= (u16)(3u << x);
        } else if (b <= 0xD3) {                     // save_reg
            const u32 x = (((u32)(b & 3u) << 2) | (b1 >> 6));
            saved += 8u;
            if (x < 12) fr->saved_regs |= (u16)(1u << x);
        } else if (b <= 0xD5) {                     // save_reg_x
            const u32 x = (((u32)(b & 1u) << 3) | (b1 >> 5));
            const u32 sz = ((u32)(b1 & 0x1Fu) + 1u) * 8u;
            total_sub += sz;
            sp -= (i32)sz;
            saved += 8u;
            if (x < 12) fr->saved_regs |= (u16)(1u << x);
        } else if (b <= 0xD7) {                     // save_lrpair
            saved += 16u;
            fr->saved_regs |= (u16)(1u << 11);
        } else if (b <= 0xD9) {                     // save_fregp
            saved += 16u;
        } else if (b <= 0xDB) {                     // save_fregp_x
            const u32 sz = ((u32)(b1 & 0x3Fu) + 1u) * 8u;
            total_sub += sz;
            sp -= (i32)sz;
            saved += 16u;
        } else if (b <= 0xDD) {                     // save_freg
            saved += 8u;
        } else if (b == 0xDE) {                     // save_freg_x
            const u32 sz = ((u32)(b1 & 0x1Fu) + 1u) * 8u;
            total_sub += sz;
            sp -= (i32)sz;
            saved += 8u;
        } else if (b == 0xE0) {                     // alloc_l
            const u32 sz = (((u32)b1 << 16) | ((u32)b2 << 8) | b3) * 16u;
            total_sub += sz;
            sp -= (i32)sz;
        } else if (b == 0xE1) {                     // set_fp: mov x29, sp
            *frame_reg = 29;
            *frame_off = sp;
            fr->flags |= FRF_FRAME_PTR;
        } else if (b == 0xE2) {                     // add_fp: add x29, sp, #(b1 * 8)
            *frame_reg = 29;
            *frame_off = sp + (i32)((u32)b1 * 8u);
            fr->flags |= FRF_FRAME_PTR;
        } else if (b == 0xE6) {                     // save_next
            saved += 16u;
        } else if (b == 0xE7) {                     // save_any_reg
            const bool p = (b1 & 0x20u) != 0;
            const bool pair = (b1 & 0x40u) != 0;
            const u32 rc = (b1 >> 4) & 1u;
            const u32 off_u = (u32)(b2 & 0x3Fu);
            const u32 elem = rc ? 16u : 8u;
            saved += pair ? elem * 2u : elem;
            if (p) {
                const u32 sz = (off_u + 1u) * (pair ? 16u : 8u);
                total_sub += sz;
                sp -= (i32)sz;
            }
        }
    }
    if (saved > total_sub && total_sub) saved = total_sub;
    fr->saved_size = saved;
    fr->alloc = total_sub > saved ? total_sub - saved : 0;
    fr->flags |= FRF_UNWIND;
}

// PE ARMNT (Thumb-2) .pdata / .xdata (packed flag 1/2 and unpacked flag 0).
static void unwind_frame_armnt_pe(const Image* img, Rva uw, Frame* fr, u8* frame_reg, i32* frame_off) {
    const u32 flag = uw & 3u;
    if (flag == 1 || flag == 2) {
        // IMAGE_ARM_RUNTIME_FUNCTION_ENTRY packed unwind word:
        // [1:0]=Flag, [12:2]=FuncLen/2, [14:13]=Ret, [15]=H, [18:16]=Reg, [19]=R, [20]=L, [21]=C, [31:22]=StackAdjust
        const u32 h = (uw >> 15) & 1u;
        const u32 reg = (uw >> 16) & 7u;
        const u32 r = (uw >> 19) & 1u;
        const u32 l = (uw >> 20) & 1u;
        const u32 ch = (uw >> 21) & 1u;
        const u32 sa = (uw >> 22) & 0x3FFu;
        u32 saved = 0;
        if (r == 0) {
            if (reg < 7) {
                saved += (reg + 1u) * 4u;
                for (u32 i = 0; i <= reg; ++i) fr->saved_regs |= (u16)(1u << (4u + i));
            }
        } else {
            saved += (reg + 1u) * 8u;
        }
        if (l) { saved += 4u; fr->saved_regs |= (u16)(1u << 14); }
        if (ch) {
            *frame_reg = 11;
            *frame_off = -(i32)saved;
            fr->flags |= FRF_FRAME_PTR;
        }
        if (h) saved += 16u;
        u32 alloc = 0;
        if (sa < 0x3F4u) alloc = sa * 4u;
        else alloc = ((sa & 3u) + 1u) * 4u;
        fr->saved_size = saved;
        fr->alloc = alloc;
        fr->flags |= FRF_UNWIND;
        return;
    }
    if (flag != 0 || !uw) return;
    u32 hdr = 0;
    if (!rd32_img(img, uw, &hdr)) return;
    if (((hdr >> 18) & 3u) != 0) return;
    const bool epilog_in_hdr = ((hdr >> 21) & 1u) != 0;
    u32 epilog_count = (hdr >> 23) & 0x1Fu;
    u32 code_words = (hdr >> 28) & 0xFu;
    u64 off = (u64)uw + 4;
    if (epilog_count == 0 && code_words == 0) {
        u32 ext = 0;
        if (!rd32_img(img, off, &ext)) return;
        epilog_count = ext & 0xFFFFu;
        code_words = (ext >> 16) & 0xFFu;
        off += 4;
    }
    if (!epilog_in_hdr) off += (u64)epilog_count * 4;
    const u32 code_bytes = code_words * 4u;
    if (!code_bytes || off + code_bytes > img->mem_size) return;
    const u8* c = img->mem + off;
    u32 saved = 0, alloc = 0;
    for (u32 i = 0; i < code_bytes;) {
        const u8 b = c[i];
        if (b >= 0xFD) break;                       // end / end+nop16 / end+nop32
        const u8 b1 = i + 1 < code_bytes ? c[i + 1] : 0;
        const u8 b2 = i + 2 < code_bytes ? c[i + 2] : 0;
        const u8 b3 = i + 3 < code_bytes ? c[i + 3] : 0;
        if (b <= 0x7F) {
            alloc += (u32)b * 4u;
            i += 1;
        } else if (b <= 0xBF) {
            const u16 mask = (u16)((((u32)(b & 0x3Fu) << 8) | b1) & 0x3FFFu);
            const u32 cnt = popcount16(mask);
            saved += cnt * 4u;
            fr->saved_regs |= (u16)((mask & 0x1FFFu) | ((mask & 0x2000u) ? (1u << 14) : 0u));
            i += 2;
        } else if (b <= 0xCF) {
            *frame_reg = (u8)(b & 0xFu);
            fr->flags |= FRF_FRAME_PTR;
            i += 1;
        } else if (b <= 0xD7) {
            const u32 n = (b & 3u) + 1u;
            const u32 lr = (b >> 2) & 1u;
            saved += (n + lr) * 4u;
            for (u32 r = 0; r < n; ++r) fr->saved_regs |= (u16)(1u << (4u + r));
            if (lr) fr->saved_regs |= (u16)(1u << 14);
            i += 1;
        } else if (b <= 0xDF) {
            const u32 n = (b & 3u) + 5u;
            const u32 lr = (b >> 2) & 1u;
            saved += (n + lr) * 4u;
            for (u32 r = 0; r < n; ++r) fr->saved_regs |= (u16)(1u << (4u + r));
            if (lr) fr->saved_regs |= (u16)(1u << 14);
            i += 1;
        } else if (b <= 0xE7) {
            saved += ((u32)(b & 7u) + 1u) * 8u;
            i += 1;
        } else if (b <= 0xEB) {
            alloc += (((u32)(b & 3u) << 8) | b1) * 4u;
            i += 2;
        } else if (b <= 0xED) {
            const u16 mask = (u16)(b1 | ((b & 1u) ? (1u << 14) : 0u));
            saved += popcount16(mask) * 4u;
            fr->saved_regs |= mask;
            i += 2;
        } else if (b == 0xEF) {
            saved += 4u;
            fr->saved_regs |= (u16)(1u << 14);
            i += 2;
        } else if (b == 0xF5 || b == 0xF6) {
            const u32 s = (b1 >> 4) & 0xFu, e = b1 & 0xFu;
            if (e >= s) saved += (e - s + 1u) * 8u;
            i += 2;
        } else if (b == 0xF7 || b == 0xF9) {
            alloc += (((u32)b1 << 8) | b2) * 4u;
            i += 3;
        } else if (b == 0xF8 || b == 0xFA) {
            alloc += (((u32)b1 << 16) | ((u32)b2 << 8) | b3) * 4u;
            i += 4;
        } else {
            i += 1;
        }
    }
    fr->saved_size = saved;
    fr->alloc = alloc;
    fr->flags |= FRF_UNWIND;
}

// Mach-O ARM64 compact unwind (__unwind_info).
static void unwind_frame_arm64_macho(const MachoInfo* mi, Rva start, Frame* fr, u8* frame_reg) {
    if (!mi || !mi->unwind_count) return;
    u32 lo = 0, hi = mi->unwind_count;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (mi->unwind[mid].rva < start) lo = mid + 1;
        else hi = mid;
    }
    if (lo >= mi->unwind_count || mi->unwind[lo].rva != start) return;
    const u32 enc = mi->unwind[lo].encoding;
    const u32 mode = enc & 0x0F000000u;
    if (mode == 0x02000000u) {                      // UNWIND_ARM64_MODE_FRAMELESS
        fr->alloc = ((enc >> 12) & 0xFFFu) * 16u;
        fr->flags |= FRF_UNWIND;
    } else if (mode == 0x04000000u) {               // UNWIND_ARM64_MODE_FRAME
        *frame_reg = 29;
        fr->flags |= FRF_UNWIND | FRF_FRAME_PTR;
        u32 saved = 16u;                            // X29 + X30
        fr->saved_regs |= (u16)((1u << 10) | (1u << 11));
        for (u32 p = 0; p < 5; ++p) {               // X19_X20 .. X27_X28 in bits [4:0]
            if (enc & (1u << p)) {
                saved += 16u;
                fr->saved_regs |= (u16)(3u << (p * 2u));
            }
        }
        for (u32 p = 0; p < 4; ++p) {               // D8_D9 .. D14_D15 in bits [11:8]
            if (enc & (1u << (8u + p))) saved += 16u;
        }
        fr->saved_size = saved;
    } else if (mode == 0x03000000u) {               // UNWIND_ARM64_MODE_DWARF (FDE offset in low 24 bits)
        fr->flags |= FRF_UNWIND;
    }
}

static bool a64_is_sp(const Arm64Operand& o) {
    return o.kind == A64O_REG && (o.reg_class == A64R_SP || o.reg_class == A64R_WSP);
}

static bool a64_is_gpr(const Arm64Operand& o, u8 r) {
    return o.kind == A64O_REG && (o.reg_class == A64R_X || o.reg_class == A64R_W) && o.reg == r;
}

static i64 a64_imm_val(const Arm64Operand& o) {
    if (o.shift == A64SH_LSL && o.shift_amt == 12 && o.imm >= 0 && o.imm < 0x1000) return o.imm << 12;
    return o.imm;
}

static void step_arm64(FrameCtx* c, Frame* fr, const Arm64Insn& ai, SpState* st, i32* min_sp) {
    auto note_sp = [&](i32 v) { if (v != UNKNOWN && v < *min_sp) *min_sp = v; };
    const bool is_pair = ai.op == A64_LDP || ai.op == A64_LDPSW || ai.op == A64_LDNP ||
                         ai.op == A64_STP || ai.op == A64_STNP;
    // Memory operand: record slot(s) and apply pre/post-index writeback on SP/FP.
    for (u32 i = 0; i < ai.nops; ++i) {
        const Arm64Operand& o = ai.ops[i];
        if (o.kind != A64O_MEM || o.idx_reg != 0xFF || o.addr_mode == A64M_LITERAL) continue;
        const bool sp_base = o.reg_class == A64R_SP || o.reg_class == A64R_WSP;
        const bool fp_base = !sp_base && (o.reg_class == A64R_X || o.reg_class == A64R_W) &&
                             c->fp_reg != GPR_NONE && o.reg == c->fp_reg;
        if (!sp_base && !fp_base) continue;
        const i32 base = sp_base ? st->sp : st->fp;
        if (base != UNKNOWN) {
            const i64 off = (i64)base + (o.addr_mode == A64M_POST ? 0 : o.imm);
            if (off >= -0x10000000 && off <= 0x10000000) {
                const u8 acc = ai.mem_access == MEM_WRITE ? (u8)SLA_WRITE : (u8)SLA_READ;
                if (is_pair) {
                    const u32 es = ai.mem_size >= 2 ? (u32)(ai.mem_size / 2) : (ai.size ? ai.size : 8u);
                    add_slot(c, (i32)off, es, acc);
                    add_slot(c, (i32)(off + (i64)es), es, acc);
                } else {
                    const u32 sz = ai.mem_size ? ai.mem_size : (ai.size ? ai.size : 8u);
                    add_slot(c, (i32)off, sz, acc);
                }
            }
            if (o.addr_mode == A64M_PRE || o.addr_mode == A64M_POST) {
                const i64 nw = (i64)base + o.imm;
                if (nw >= -0x10000000 && nw <= 0x10000000) {
                    if (sp_base) { st->sp = (i32)nw; note_sp(st->sp); }
                    else st->fp = (i32)nw;
                } else {
                    if (sp_base) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
                    else st->fp = UNKNOWN;
                }
            }
        }
        // Restoring X29 from memory invalidates tracked FP.
        if (ai.mem_access == MEM_READ && c->fp_reg != GPR_NONE) {
            if (ai.nops >= 1 && a64_is_gpr(ai.ops[0], c->fp_reg)) st->fp = UNKNOWN;
            if (is_pair && ai.nops >= 2 && a64_is_gpr(ai.ops[1], c->fp_reg)) st->fp = UNKNOWN;
        }
        return;
    }

    // ADD / SUB / MOV affecting SP or FP, or computing a stack slot address (`add x0, sp, #off`).
    if ((ai.op == A64_ADD || ai.op == A64_SUB || ai.op == A64_ADDS || ai.op == A64_SUBS) && ai.nops >= 3) {
        const Arm64Operand& d = ai.ops[0];
        const Arm64Operand& s1 = ai.ops[1];
        const Arm64Operand& s2 = ai.ops[2];
        const i64 sign = (ai.op == A64_ADD || ai.op == A64_ADDS) ? 1 : -1;
        if (s2.kind == A64O_IMM) {
            const i64 delta = sign * a64_imm_val(s2);
            if (a64_is_sp(d)) {
                if (a64_is_sp(s1) && st->sp != UNKNOWN) { st->sp = (i32)(st->sp + delta); note_sp(st->sp); }
                else if (c->fp_reg != GPR_NONE && a64_is_gpr(s1, c->fp_reg) && st->fp != UNKNOWN) {
                    st->sp = (i32)(st->fp + delta); note_sp(st->sp);
                } else { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
                return;
            }
            if (c->fp_reg != GPR_NONE && a64_is_gpr(d, c->fp_reg)) {
                if (a64_is_sp(s1) && st->sp != UNKNOWN) st->fp = (i32)(st->sp + delta);
                else if (a64_is_gpr(s1, c->fp_reg) && st->fp != UNKNOWN) st->fp = (i32)(st->fp + delta);
                else st->fp = UNKNOWN;
                return;
            }
            // Address of a stack variable taken: `add x0, sp, #0x20` / `sub x0, x29, #0x10`.
            if (d.kind == A64O_REG && d.reg != 31) {
                i32 base = UNKNOWN;
                if (a64_is_sp(s1)) base = st->sp;
                else if (c->fp_reg != GPR_NONE && a64_is_gpr(s1, c->fp_reg)) base = st->fp;
                if (base != UNKNOWN) {
                    const i64 off = (i64)base + delta;
                    if (off >= -0x10000000 && off <= 0x10000000) add_slot(c, (i32)off, 0, SLA_ADDR);
                }
            }
            return;
        }
        if (a64_is_sp(d)) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; return; }
        if (c->fp_reg != GPR_NONE && a64_is_gpr(d, c->fp_reg)) { st->fp = UNKNOWN; return; }
        return;
    }
    if (ai.op == A64_MOV && ai.nops >= 2) {
        const Arm64Operand& d = ai.ops[0];
        const Arm64Operand& s = ai.ops[1];
        if (a64_is_sp(d)) {
            if (c->fp_reg != GPR_NONE && a64_is_gpr(s, c->fp_reg)) { st->sp = st->fp; note_sp(st->sp); }
            else { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
            return;
        }
        if (c->fp_reg != GPR_NONE && a64_is_gpr(d, c->fp_reg)) {
            st->fp = a64_is_sp(s) ? st->sp : UNKNOWN;
            return;
        }
        return;
    }
    // Any other write to SP or FP invalidates it (exclude comparisons/stores/branches where op[0] is read-only).
    if (ai.nops >= 1 && ai.mem_access != MEM_WRITE &&
        ai.op != A64_CMP && ai.op != A64_CMN && ai.op != A64_TST &&
        ai.op != A64_CBZ && ai.op != A64_CBNZ && ai.op != A64_TBZ && ai.op != A64_TBNZ &&
        ai.op != A64_BR && ai.op != A64_BLR && ai.op != A64_RET) {
        if (a64_is_sp(ai.ops[0])) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
        else if (c->fp_reg != GPR_NONE && a64_is_gpr(ai.ops[0], c->fp_reg)) st->fp = UNKNOWN;
    }
}

static bool a32_is_gpr(const Arm32Operand& o, u8 r) {
    return o.kind == A32O_REG && o.reg_class == A32R_GPR && o.reg == r;
}

static void step_arm32(FrameCtx* c, Frame* fr, const Arm32Insn& ai, SpState* st, i32* min_sp) {
    auto note_sp = [&](i32 v) { if (v != UNKNOWN && v < *min_sp) *min_sp = v; };
    const bool uncond = ai.cond == A32C_AL;
    // PUSH / POP / VPUSH / VPOP / LDM / STM on SP.
    if (ai.op == A32_PUSH || ai.op == A32_POP) {
        if (uncond && st->sp != UNKNOWN) {
            const i32 delta = (i32)(popcount16(ai.reglist) * 4u);
            if (ai.op == A32_POP && c->fp_reg < 16 && (ai.reglist & (1u << c->fp_reg))) st->fp = UNKNOWN;
            st->sp += ai.op == A32_PUSH ? -delta : delta;
            note_sp(st->sp);
        }
        return;
    }
    if (ai.op == A32_VPUSH || ai.op == A32_VPOP) {
        if (uncond && st->sp != UNKNOWN && ai.nops >= 1 && ai.ops[0].kind == A32O_REGLIST) {
            const u32 es = ai.ops[0].reg_class == A32R_D ? 8u : 4u;
            const i32 delta = (i32)((u32)ai.ops[0].shift_amt * es);
            st->sp += ai.op == A32_VPUSH ? -delta : delta;
            note_sp(st->sp);
        }
        return;
    }
    if ((ai.op == A32_STM || ai.op == A32_LDM) && ai.writeback && ai.nops >= 1 &&
        (a32_is_gpr(ai.ops[0], 13) || (ai.ops[0].kind == A32O_MEM && ai.ops[0].reg_class == A32R_GPR && ai.ops[0].reg == 13))) {
        if (uncond && st->sp != UNKNOWN) {
            const i32 delta = (i32)(popcount16(ai.reglist) * 4u);
            const u8 am = ai.ops[0].addr_mode;
            const bool dec = am == A32M_DB || am == A32M_DA;
            if (ai.op == A32_LDM && c->fp_reg < 16 && (ai.reglist & (1u << c->fp_reg))) st->fp = UNKNOWN;
            st->sp += dec ? -delta : delta;
            note_sp(st->sp);
        }
        return;
    }
    // Single / double memory loads & stores on SP or FP.
    for (u32 i = 0; i < ai.nops; ++i) {
        const Arm32Operand& o = ai.ops[i];
        if (o.kind != A32O_MEM || o.idx_reg != 0xFF || o.addr_mode == A32M_LITERAL || o.reg_class != A32R_GPR) continue;
        const bool sp_base = o.reg == 13;
        const bool fp_base = !sp_base && c->fp_reg < 16 && o.reg == c->fp_reg;
        if (!sp_base && !fp_base) continue;
        const i32 base = sp_base ? st->sp : st->fp;
        if (base != UNKNOWN) {
            const i64 off = (i64)base + (o.addr_mode == A32M_POST ? 0 : o.imm);
            if (off >= -0x10000000 && off <= 0x10000000) {
                const u8 acc = ai.mem_access == MEM_WRITE ? (u8)SLA_WRITE : (u8)SLA_READ;
                const u32 sz = ai.mem_size ? ai.mem_size : (ai.op == A32_LDRD || ai.op == A32_STRD ? 8u : 4u);
                add_slot(c, (i32)off, sz, acc);
            }
            if (uncond && (o.addr_mode == A32M_PRE || o.addr_mode == A32M_POST)) {
                const i64 nw = (i64)base + o.imm;
                if (nw >= -0x10000000 && nw <= 0x10000000) {
                    if (sp_base) { st->sp = (i32)nw; note_sp(st->sp); }
                    else st->fp = (i32)nw;
                } else {
                    if (sp_base) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
                    else st->fp = UNKNOWN;
                }
            }
        }
        if (uncond && ai.mem_access == MEM_READ && c->fp_reg < 16 && ai.nops >= 1 && a32_is_gpr(ai.ops[0], c->fp_reg))
            st->fp = UNKNOWN;
        return;
    }
    if (!uncond) return;
    // ADD / SUB on SP or FP (R11 or R7).
    if ((ai.op == A32_ADD || ai.op == A32_SUB) && ai.nops >= 2) {
        const Arm32Operand& d = ai.ops[0];
        const i64 sign = ai.op == A32_ADD ? 1 : -1;
        // Handle both 2-operand (`sub sp, #imm`) and 3-operand (`sub sp, sp, #imm` / `add r11, sp, #imm`).
        const Arm32Operand& src = ai.nops >= 3 ? ai.ops[1] : ai.ops[0];
        const Arm32Operand& rhs = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
        if (rhs.kind == A32O_IMM) {
            const i64 delta = sign * rhs.imm;
            if (a32_is_gpr(d, 13)) {
                if (a32_is_gpr(src, 13) && st->sp != UNKNOWN) { st->sp = (i32)(st->sp + delta); note_sp(st->sp); }
                else if (c->fp_reg < 16 && a32_is_gpr(src, c->fp_reg) && st->fp != UNKNOWN) {
                    st->sp = (i32)(st->fp + delta); note_sp(st->sp);
                } else { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
                return;
            }
            if (d.kind == A32O_REG && d.reg_class == A32R_GPR && (d.reg == 11 || d.reg == 7) &&
                (c->fp_reg == GPR_NONE || c->fp_reg == d.reg) && a32_is_gpr(src, 13) && st->sp != UNKNOWN) {
                c->fp_reg = d.reg;
                st->fp = (i32)(st->sp + delta);
                return;
            }
            if (c->fp_reg < 16 && a32_is_gpr(d, c->fp_reg)) {
                st->fp = a32_is_gpr(src, c->fp_reg) && st->fp != UNKNOWN ? (i32)(st->fp + delta) : UNKNOWN;
                return;
            }
            if (d.kind == A32O_REG && d.reg_class == A32R_GPR && d.reg < 15) {
                i32 base = UNKNOWN;
                if (a32_is_gpr(src, 13)) base = st->sp;
                else if (c->fp_reg < 16 && a32_is_gpr(src, c->fp_reg)) base = st->fp;
                if (base != UNKNOWN) {
                    const i64 off = (i64)base + delta;
                    if (off >= -0x10000000 && off <= 0x10000000) add_slot(c, (i32)off, 0, SLA_ADDR);
                }
            }
            return;
        }
        if (a32_is_gpr(d, 13)) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; return; }
        if (c->fp_reg < 16 && a32_is_gpr(d, c->fp_reg)) { st->fp = UNKNOWN; return; }
        return;
    }
    if (ai.op == A32_MOV && ai.nops >= 2) {
        const Arm32Operand& d = ai.ops[0];
        const Arm32Operand& s = ai.ops[1];
        if (a32_is_gpr(d, 13)) {
            if (c->fp_reg < 16 && a32_is_gpr(s, c->fp_reg)) { st->sp = st->fp; note_sp(st->sp); }
            else { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
            return;
        }
        if (d.kind == A32O_REG && d.reg_class == A32R_GPR && (d.reg == 11 || d.reg == 7) &&
            (c->fp_reg == GPR_NONE || c->fp_reg == d.reg) && a32_is_gpr(s, 13)) {
            c->fp_reg = d.reg;
            st->fp = st->sp;
            return;
        }
        if (c->fp_reg < 16 && a32_is_gpr(d, c->fp_reg)) { st->fp = UNKNOWN; return; }
        return;
    }
    if (ai.nops >= 1 && ai.mem_access != MEM_WRITE &&
        ai.op != A32_CMP && ai.op != A32_CMN && ai.op != A32_TST && ai.op != A32_TEQ &&
        ai.op != A32_CBZ && ai.op != A32_CBNZ && ai.op != A32_BX && ai.op != A32_BLX) {
        if (a32_is_gpr(ai.ops[0], 13)) { st->sp = UNKNOWN; fr->flags |= FRF_DYNAMIC; }
        else if (c->fp_reg < 16 && a32_is_gpr(ai.ops[0], c->fp_reg)) st->fp = UNKNOWN;
    }
}

static void frame_of_arm(FrameCtx* c, u32 fi) {
    Builder* b = c->b;
    const Image* img = c->img;
    const Func& f = b->funcs.data[fi];
    Frame* fr = &b->d.frames.data[fi];
    *fr = {};
    fr->frame_reg = GPR_NONE;
    const bool is64 = img->arch == ARCH_ARM64;
    c->fp_reg = is64 ? 29 : (u8)GPR_NONE;
    i32 unwind_fp = UNKNOWN;
    u8 freg = GPR_NONE;

    if (img->format == FMT_PE || img->format == FMT_TE) {
        const RtFunc* rt = image_rtfunc_at(img, f.start);
        if (rt && rt->begin == f.start && rt->root == rt->begin) {
            if (is64) unwind_frame_arm64_pe(img, rt->unwind, fr, &freg, &unwind_fp);
            else unwind_frame_armnt_pe(img, rt->unwind, fr, &freg, &unwind_fp);
            if (freg != GPR_NONE) c->fp_reg = freg;
        }
    } else if (is64 && img->macho && img->macho->unwind_count) {
        unwind_frame_arm64_macho(img->macho, f.start, fr, &freg);
        if (freg != GPR_NONE) c->fp_reg = freg;
    }

    c->tmp.count = 0;
    c->in.count = 0;
    c->work.count = 0;
    if (!vec_reserve(&c->in, f.block_count + 1) || !vec_reserve(&c->seen, f.block_count + 1)) return;
    for (u32 i = 0; i < f.block_count; ++i) c->in.data[i] = { UNKNOWN, UNKNOWN };
    c->in.count = f.block_count;
    const u32 entry = f.entry_block - f.first_block;
    if (entry >= f.block_count) return;
    c->in.data[entry] = { 0, UNKNOWN };
    vec_push(&c->work, entry);
    u8* seen = c->seen.data;
    memset(seen, 0, f.block_count);
    i32 established_fp = UNKNOWN;
    i32 min_sp = 0;

    for (u32 pass = 0; pass < 2; ++pass) {
        if (pass == 1) {
            for (u32 i = 0; i < f.block_count; ++i)
                if (!seen[i]) { c->in.data[i] = { UNKNOWN, established_fp }; vec_push(&c->work, i); }
        }
        while (c->work.count) {
            const u32 li = c->work.data[--c->work.count];
            if (seen[li]) continue;
            seen[li] = 1;
            const Block& blk = b->blocks.data[f.first_block + li];
            SpState st = c->in.data[li];
            const bool thumb = !is64 && image_isa_at(img, blk.start) == ISA_THUMB;
            u8 it_state = 0;
            for (u32 k = 0; k < blk.insn_count; ++k) {
                const Insn& ci = b->insns.data[blk.first_insn + k];
                if (ci.rva >= img->mem_size) break;
                const u32 left = img->mem_size - ci.rva;
                const u32 avail = left < 4 ? left : 4;
                if (is64) {
                    Arm64Insn ai;
                    if (!arm64_decode_full(img->mem + ci.rva, avail, img->base + ci.rva, &ai)) break;
                    step_arm64(c, fr, ai, &st, &min_sp);
                } else {
                    Arm32Insn ai;
                    if (!arm32_decode_full(img->mem + ci.rva, avail, img->base + ci.rva, thumb, &ai, &it_state)) break;
                    step_arm32(c, fr, ai, &st, &min_sp);
                }
                if (st.fp != UNKNOWN && established_fp == UNKNOWN) established_fp = st.fp;
            }
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = b->edges.data[blk.first_edge + e].to - f.first_block;
                if (to < f.block_count && !seen[to] && c->in.data[to].sp == UNKNOWN && c->in.data[to].fp == UNKNOWN) {
                    c->in.data[to] = st;
                    vec_push(&c->work, to);
                }
            }
        }
    }

    if (established_fp != UNKNOWN && c->fp_reg != GPR_NONE) {
        fr->frame_reg = c->fp_reg;
        fr->frame_reg_offset = established_fp;
        fr->flags |= FRF_FRAME_PTR;
    } else if (unwind_fp != UNKNOWN && c->fp_reg != GPR_NONE) {
        fr->frame_reg = c->fp_reg;
        fr->frame_reg_offset = unwind_fp;
    }

    // Without unwind data (ELF, raw, stripped): recover saved_size / alloc from entry prologue + min_sp.
    if (!(fr->flags & FRF_UNWIND)) {
        const Block& eb = b->blocks.data[f.entry_block];
        const bool thumb = !is64 && image_isa_at(img, eb.start) == ISA_THUMB;
        u8 it_state = 0;
        u32 saved = 0, prolog_sub = 0;
        for (u32 k = 0; k < eb.insn_count && k < 16; ++k) {
            const Insn& ci = b->insns.data[eb.first_insn + k];
            if (ci.rva >= img->mem_size) break;
            const u32 left = img->mem_size - ci.rva;
            const u32 avail = left < 4 ? left : 4;
            if (is64) {
                Arm64Insn ai;
                if (!arm64_decode_full(img->mem + ci.rva, avail, img->base + ci.rva, &ai)) break;
                if (ai.op == A64_SUB && ai.nops >= 3 && a64_is_sp(ai.ops[0]) && a64_is_sp(ai.ops[1]) &&
                    ai.ops[2].kind == A64O_IMM) {
                    prolog_sub += (u32)a64_imm_val(ai.ops[2]);
                } else if ((ai.op == A64_STP || ai.op == A64_STR) && ai.nops >= 2) {
                    const Arm64Operand& m = ai.ops[ai.nops - 1];
                    if (m.kind == A64O_MEM && (m.reg_class == A64R_SP || m.reg_class == A64R_WSP)) {
                        if (m.addr_mode == A64M_PRE && m.imm < 0) prolog_sub += (u32)(-m.imm);
                        const u32 nreg = ai.op == A64_STP ? 2u : 1u;
                        for (u32 r = 0; r < nreg; ++r) {
                            const Arm64Operand& ro = ai.ops[r];
                            if (ro.kind == A64O_REG && ro.reg_class == A64R_X && ro.reg >= 19 && ro.reg <= 30) {
                                saved += 8u;
                                fr->saved_regs |= (u16)(1u << (ro.reg - 19u));
                            } else if (ro.kind == A64O_REG && (ro.reg_class == A64R_D || ro.reg_class == A64R_Q) &&
                                       ro.reg >= 8 && ro.reg <= 15) {
                                saved += ro.reg_class == A64R_Q ? 16u : 8u;
                            }
                        }
                    }
                }
            } else {
                Arm32Insn ai;
                if (!arm32_decode_full(img->mem + ci.rva, avail, img->base + ci.rva, thumb, &ai, &it_state)) break;
                if (ai.op == A32_PUSH) {
                    const u32 bytes = popcount16(ai.reglist) * 4u;
                    saved += bytes;
                    prolog_sub += bytes;
                    fr->saved_regs |= ai.reglist;
                } else if (ai.op == A32_VPUSH && ai.nops >= 1 && ai.ops[0].kind == A32O_REGLIST) {
                    const u32 es = ai.ops[0].reg_class == A32R_D ? 8u : 4u;
                    const u32 bytes = (u32)ai.ops[0].shift_amt * es;
                    saved += bytes;
                    prolog_sub += bytes;
                } else if (ai.op == A32_SUB && ai.nops >= 2 && a32_is_gpr(ai.ops[0], 13)) {
                    const Arm32Operand& rhs = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
                    if (rhs.kind == A32O_IMM && rhs.imm > 0) prolog_sub += (u32)rhs.imm;
                }
            }
        }
        const u32 total = (u32)(-min_sp) > prolog_sub ? (u32)(-min_sp) : prolog_sub;
        if (saved > total && total) saved = total;
        fr->saved_size = saved;
        fr->alloc = total > saved ? total - saved : 0;
    }

    // Slots: sort by offset, merge, classify (ARM: offset < 0 = local, offset >= 0 = incoming stack arg).
    Vec<FrameSlot>& t = c->tmp;
    if (t.count > 1 && vec_reserve(&c->sort_tmp, t.count)) {
        radix_sort(t.data, c->sort_tmp.data, t.count, [](const FrameSlot& s) { return (u32)s.offset ^ 0x80000000u; });
    }
    fr->first_slot = c->out.count;
    i32 min_off = -(i32)(fr->saved_size + fr->alloc);
    if (min_sp < min_off) min_off = min_sp;
    for (u32 i = 0; i < t.count; ++i) {
        FrameSlot s = t.data[i];
        if (fr->slot_count && c->out.data[c->out.count - 1].offset == s.offset) {
            FrameSlot& last = c->out.data[c->out.count - 1];
            if (s.size > last.size) last.size = s.size;
            last.access |= s.access;
            continue;
        }
        s.kind = s.offset >= 0 ? SLK_ARG : SLK_LOCAL;
        if (s.offset < min_off) min_off = s.offset;
        vec_push(&c->out, s);
        ++fr->slot_count;
    }
    fr->min_offset = min_off;
}

static void frames_range(void* p) {
    FrameCtx* c = (FrameCtx*)p;
    const bool arm = arch_is_arm(c->img->arch);
    for (u32 f = c->first; f < c->end; ++f) {
        if (arm) frame_of_arm(c, f);
        else frame_of(c, f);
        if ((f & 1023) == 0 && cancelled(c->b)) break;
    }
}

// Functions are independent: ranges with similar instruction counts run on jobs, each with its own slot list; the
// lists are concatenated in function order afterwards (same result as one pass).
bool build_frames(Builder* b) {
    b->d.frames.count = 0;
    b->d.slots.count = 0;
    const u32 nf = b->funcs.count;
    if (!vec_reserve(&b->d.frames, nf + 1)) return false;
    b->d.frames.count = nf;
    memset(b->d.frames.data, 0, (size_t)nf * sizeof(Frame));
    if (b->img->arch != ARCH_X64 && b->img->arch != ARCH_X86 && !arch_is_arm(b->img->arch)) return true;
    u32 parts = job_threads(8);
    if (b->insns.count < 50000) parts = 1;
    FrameCtx ctx[8] = {};
    Job jobs[8] = {};
    const u64 per = ((u64)b->insns.count + parts - 1) / parts;
    u32 f = 0;
    for (u32 i = 0; i < parts; ++i) {
        FrameCtx& c = ctx[i];
        c.b = b;
        c.img = b->img;
        c.ptr = image_ptr_size(b->img);
        c.first = f;
        u64 insns = 0;
        while (f < nf && (i == parts - 1 || insns < per)) insns += b->funcs.data[f++].insn_count;
        c.end = f;
    }
    for (u32 i = 1; i < parts; ++i) job_start(&jobs[i], frames_range, &ctx[i]);
    frames_range(&ctx[0]);
    bool ok = true;
    for (u32 i = 0; i < parts; ++i) {
        job_wait(&jobs[i]);
        FrameCtx& c = ctx[i];
        const u32 base = b->d.slots.count;
        if (!vec_reserve(&b->d.slots, base + c.out.count + 1)) ok = false;
        if (ok) {
            memcpy(b->d.slots.data + base, c.out.data, (size_t)c.out.count * sizeof(FrameSlot));
            b->d.slots.count = base + c.out.count;
            for (u32 k = c.first; k < c.end; ++k) b->d.frames.data[k].first_slot += base;
        }
        vec_free(&c.tmp);
        vec_free(&c.sort_tmp);
        vec_free(&c.in);
        vec_free(&c.seen);
        vec_free(&c.work);
        vec_free(&c.out);
    }
    return ok;
}
