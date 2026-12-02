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
#include "arch/x86_ops.h"
#include "core/jobs.h"
#include "core/sort.h"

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

static void frames_range(void* p) {
    FrameCtx* c = (FrameCtx*)p;
    for (u32 f = c->first; f < c->end; ++f) {
        frame_of(c, f);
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
    if (b->img->arch != ARCH_X64 && b->img->arch != ARCH_X86) return true;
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
        c.ptr = b->img->arch == ARCH_X64 ? 8 : 4;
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
