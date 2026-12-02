// x87 FPU (DESIGN.md §6.18): every x87 instruction. State lives in EmuCpu as fxsave lays it out: st[i] = ST(i)
// (relative to TOP, 80 bits + 6 zero bytes), fsw bits 11..13 = TOP, ftw = abridged tag word (one bit per *physical*
// register), plus the last-instruction pointers FIP / FCS / FOP / FDP / FDS.
//
// Every instruction runs as the same instruction on the host x87 unit, on the guest's whole x87 state: one asm
// statement saves the host's x87 / SSE state (fxsave64), loads the guest's (fxrstor64: control word with the guest's
// masks, status word incl. condition codes and TOP, tags, registers), loads the guest's status flags, calls a fixed
// stub (the instruction's opcode / ModRM bytes from a compiled-in table, memory operands on [rcx] = a local buffer),
// stores the flags, saves the result (fxsave64) and restores the host. Results, condition codes (also the ones the SDM
// leaves undefined: the guest's input CCs are the host's), stack faults, C1, tag updates, precision / rounding
// control, unmasked-exception responses (bias-adjusted #O / #U results, unchanged destinations) and fcomi / fcmov
// flags are therefore the host's. Only compiled-in instructions run on guest data, and none can fault: the stub's
// memory is local, and a pending exception never reaches the host (the #MF check below comes first).
//
// Not from the host: the #MF check (a waiting instruction faults while fsw & ~fcw & 0x3F: hardware derives ES / B
// from the flags and masks on every load), guest memory (read / write-checked before, written after), and the
// pointers (FIP = the instruction's address, FOP = its opcode bits, FDP / FDS = the memory operand), which the host
// can't know. Which saves expose the pointers is vendor policy (emu_x87_fx_ptrs): measured on AMD Zen 4, fnstenv /
// fnsave store them always, fxsave only while an exception is pending.
#include "emu/cpuid.h"
#include "emu/emu_ops.h"
#include <stddef.h>

// The stub table: 8-byte slots "opcode modrm ret" for D8..DF, per opcode 8 memory forms (/0 .. /7 on [rcx]) then 64
// register forms (C0..FF); after them the four 16-bit environment forms (66 D9 /4 /6, 66 DD /4 /6).
__asm__(".text\n"
        ".p2align 4\n"
        ".globl peregrine_x87_stubs\n"
        "peregrine_x87_stubs:\n"
        ".set pg_x87_op, 0xD8\n"
        ".rept 8\n"
        "  .set pg_x87_m, 0x01\n"
        "  .rept 8\n"
        "    .byte pg_x87_op, pg_x87_m, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC\n"
        "    .set pg_x87_m, pg_x87_m + 8\n"
        "  .endr\n"
        "  .set pg_x87_m, 0xC0\n"
        "  .rept 64\n"
        "    .byte pg_x87_op, pg_x87_m, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC\n"
        "    .set pg_x87_m, pg_x87_m + 1\n"
        "  .endr\n"
        "  .set pg_x87_op, pg_x87_op + 1\n"
        ".endr\n"
        ".byte 0x66, 0xD9, 0x21, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC\n"
        ".byte 0x66, 0xD9, 0x31, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC\n"
        ".byte 0x66, 0xDD, 0x21, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC\n"
        ".byte 0x66, 0xDD, 0x31, 0xC3, 0xCC, 0xCC, 0xCC, 0xCC\n");
extern "C" const u8 peregrine_x87_stubs[];

namespace {

constexpr u32 STUB_PER_OP = 72, STUB_ENV16 = 8 * STUB_PER_OP, STUB_COUNT = STUB_ENV16 + 4;
constexpr u16 FSW_SF = 0x40, FSW_ES = 0x80;

// ---- host execution ----

struct X87Run {
    alignas(16) u8 img[512];    // the guest's state in fxsave64 form (in / out)
    alignas(16) u8 host[512];   // the host's state while the stub runs
    alignas(16) u8 mem[128];    // memory operand (largest: fnsave, 108 bytes)
    u64 flags;                  // rflags in / out (status flags)
};
static_assert(offsetof(X87Run, host) == 512 && offsetof(X87Run, mem) == 1024 && offsetof(X87Run, flags) == 1152,
              "X87Run offsets are hard-coded in x87_run");

// Clobbers nothing but rcx and the flags: the final fxrstor64 restores the host's x87 / SSE state (xmm0-15, MXCSR).
void x87_run(X87Run* r, u32 stub) {
    const u8* fn = peregrine_x87_stubs + stub * 8;
    __asm__ volatile("fxsave64 512(%[r])\n\t"
                     "fxrstor64 (%[r])\n\t"
                     "pushq 1152(%[r])\n\t"
                     "popfq\n\t"
                     "leaq 1024(%[r]), %%rcx\n\t"
                     "callq *%[fn]\n\t"
                     "pushfq\n\t"
                     "popq 1152(%[r])\n\t"
                     "fxsave64 (%[r])\n\t"
                     "fxrstor64 512(%[r])"
                     :
                     : [r] "r"(r), [fn] "r"(fn)
                     : "rcx", "memory", "cc");
}

void img_load(X87Run* r, const EmuCpu* c) {
    memset(r->img, 0, 160);
    memcpy(r->img + 0, &c->fcw, 2);
    memcpy(r->img + 2, &c->fsw, 2);
    r->img[4] = c->ftw;
    const u32 mxcsr = 0x1F80;                   // any valid value: the host's own comes back with the host state
    memcpy(r->img + 24, &mxcsr, 4);
    for (u32 i = 0; i < 8; ++i) memcpy(r->img + 32 + i * 16, c->st[i], 10);
    r->flags = EMU_FLAGS_INIT | (c->rflags & EMU_STATUS_FLAGS);
}

void img_store(const X87Run* r, EmuCpu* c) {
    memcpy(&c->fcw, r->img + 0, 2);
    memcpy(&c->fsw, r->img + 2, 2);
    c->ftw = r->img[4];
    for (u32 i = 0; i < 8; ++i) memcpy(c->st[i], r->img + 32 + i * 16, 10);
    c->rflags = (c->rflags & ~EMU_STATUS_FLAGS) | (r->flags & EMU_STATUS_FLAGS);
}

// ---- decoded form (EmuInsn.aux) ----

enum : u32 {
    XA_STUB = 0x3FF,            // stub index
    XA_FOP_SHIFT = 10,          // bits 10..20: FOP = (opcode & 7) << 8 | ModRM
    XA_MEM = 1u << 21,          // memory operand
    XA_STORE = 1u << 22,        // ... written (else read)
    XA_NOWAIT = 1u << 23,       // no #MF check (fninit fnclex fnstcw fnstsw fnstenv fnsave, the 8087 / 287 nops)
    XA_CTRL = 1u << 24,         // control instruction: the pointers stay
    XA_KIND_SHIFT = 25,         // XK_*: pointer handling of the environment instructions
};
enum : u32 { XK_NONE, XK_INIT, XK_STENV, XK_LDENV, XK_SAVE };

// ---- pointers ----

bool vendor_amd(const Emu* e) {
    u32 r[4];
    emu_cpuid(e, 0, 0, r);
    return r[1] == 0x68747541;                  // "Auth"enticAMD
}

// FCS / FDS read as 0 where the model reports them deprecated (Intel CPUID.7.0:EBX[13]).
bool selectors_deprecated(const Emu* e) {
    u32 r[4];
    emu_cpuid(e, 7, 0, r);
    return !vendor_amd(e) && ((r[1] >> 13) & 1);
}

// Pointer fields of an environment image (fnstenv / fnsave layout), 32-bit (28 bytes) or 16-bit (14 bytes) format.
void env_put_ptrs(const Emu* e, u8* p, bool env16) {
    const EmuCpu* c = &e->cpu;
    const bool dep = selectors_deprecated(e);
    const u16 fcs = dep ? 0 : c->fcs, fds = dep ? 0 : c->fds;
    if (env16) {
        const u16 ip = (u16)c->fip, dp = (u16)c->fdp;
        memcpy(p + 6, &ip, 2);
        memcpy(p + 8, &fcs, 2);
        memcpy(p + 10, &dp, 2);
        memcpy(p + 12, &fds, 2);
        return;
    }
    const u32 ip = (u32)c->fip, dp = (u32)c->fdp, sel = fcs | (u32)(c->fop & 0x7FF) << 16;
    memcpy(p + 12, &ip, 4);
    memcpy(p + 16, &sel, 4);
    memcpy(p + 20, &dp, 4);
    memcpy(p + 24, &fds, 2);
}

// fldenv / frstor: the 16-bit format has no FOP (measured: it becomes 0).
void env_get_ptrs(EmuCpu* c, const u8* p, bool env16) {
    if (env16) {
        u16 ip, dp;
        memcpy(&ip, p + 6, 2);
        memcpy(&c->fcs, p + 8, 2);
        memcpy(&dp, p + 10, 2);
        memcpy(&c->fds, p + 12, 2);
        c->fip = ip;
        c->fdp = dp;
        c->fop = 0;
        return;
    }
    u32 ip, dp;
    memcpy(&ip, p + 12, 4);
    memcpy(&c->fcs, p + 16, 2);
    memcpy(&c->fop, p + 18, 2);
    memcpy(&dp, p + 20, 4);
    memcpy(&c->fds, p + 24, 2);
    c->fop &= 0x7FF;
    c->fip = ip;
    c->fdp = dp;
}

// Data pointer of a memory operand: the offset within its segment, and the segment's selector.
void data_ptr(EmuCpu* c, const EmuOp* m, u64 va) {
    u64 off = va;
    u16 sel = c->seg[EMU_DS];
    if (m->seg == EMU_FS) {
        off -= c->fs_base;
        sel = c->seg[EMU_FS];
    } else if (m->seg == EMU_GS) {
        off -= c->gs_base;
        sel = c->seg[EMU_GS];
    } else if (m->base == EMU_RSP || m->base == EMU_RBP) {
        sel = c->seg[EMU_SS];
    }
    c->fdp = off;
    c->fds = sel;
}

const EmuOp* mem_op(const EmuInsn* in) {
    for (u32 i = 0; i < in->opcount; ++i)
        if (in->op[i].kind == EMU_OPK_MEM) return &in->op[i];
    return nullptr;
}

bool env_kind(u32 kind) { return kind == XK_STENV || kind == XK_LDENV || kind == XK_SAVE; }

// Reads guest memory into out; stores check write access (a fault is a write fault) and read the old bytes.
bool access(Emu* e, u64 va, u8* out, u32 size, bool store) {
    return store ? emu_mem_read_rmw(&e->mem, va, out, size) : emu_mem_read(&e->mem, va, out, size);
}

// #MF code: the unmasked exception flags and SF (the Windows layer names the exception from them).
u32 raise_mf(Emu* e) {
    const EmuCpu* c = &e->cpu;
    return emu_raise(e, EMU_EXC_MF, (c->fsw & ~c->fcw & 0x3F) | (c->fsw & FSW_SF));
}

// ---- handlers ----

u32 op_x87(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    const u32 a = in->aux;
    if (!(a & XA_NOWAIT) && emu_x87_pending(c)) return raise_mf(e);
    X87Run r;
    img_load(&r, c);
    const EmuOp* m = nullptr;
    u64 va = 0;
    u32 size = 0;
    if (a & XA_MEM) {
        m = mem_op(in);
        if (!m) return emu_raise(e, EMU_EXC_UD);
        va = emu_ea(e, m);
        size = m->size < sizeof(r.mem) ? m->size : (u32)sizeof(r.mem);
        const bool store = (a & XA_STORE) != 0;
        if (env_kind(a >> XA_KIND_SHIFT)) {
            // environment images fault as the host's microcode probes them (measured): the first word (2 bytes in
            // the 16-bit formats, else 4), then the last byte, before any byte is written
            if (!access(e, va, r.mem, (a & XA_STUB) >= STUB_ENV16 ? 2 : 4, store) ||
                !access(e, va + size - 1, r.mem, 1, store))
                return emu_fault_mem(e);
        }
        if (!access(e, va, r.mem, size, store)) return emu_fault_mem(e);
    }
    x87_run(&r, a & XA_STUB);
    const u32 kind = a >> XA_KIND_SHIFT;
    const bool env16 = (a & XA_STUB) >= STUB_ENV16;
    if (kind == XK_STENV || kind == XK_SAVE) env_put_ptrs(e, r.mem, env16);
    // a store the host suppressed (unmasked exception) left the buffer as read: rewriting it changes nothing
    if ((a & XA_STORE) && !emu_mem_write(&e->mem, va, r.mem, size)) return emu_fault_mem(e);
    img_store(&r, c);
    switch (kind) {
        case XK_INIT: case XK_SAVE:
            c->fip = c->fdp = 0;
            c->fop = c->fcs = c->fds = 0;
            break;
        case XK_LDENV:
            env_get_ptrs(c, r.mem, env16);
            break;
        default:
            if (a & XA_CTRL) break;
            c->fip = in->va;
            c->fcs = c->seg[EMU_CS];
            c->fop = (u16)((a >> XA_FOP_SHIFT) & 0x7FF);
            if (m) data_ptr(c, m, va);
            break;
    }
    return EMU_EX_NEXT;
}

// fnstsw ax (non-waiting, control).
u32 op_fnstsw_ax(Emu* e, const EmuInsn*) {
    emu_gpr_set(&e->cpu, EMU_RAX, 2, e->cpu.fsw);
    return EMU_EX_NEXT;
}

u32 op_fwait(Emu* e, const EmuInsn*) {
    if (emu_x87_pending(&e->cpu)) return raise_mf(e);
    return EMU_EX_NEXT;
}

// ---- decode ----

bool any_form(const ZydisDecodedInstruction*, const ZydisDecodedOperand*) { return true; }

bool reg_form(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    return zi->operand_count_visible && zo[0].type == ZYDIS_OPERAND_TYPE_REGISTER;
}

// aux from the encoding (stub index, FOP, memory direction) plus the row's XA_NOWAIT / XA_CTRL / kind bits.
template <u32 ROW>
void setup(EmuInsn* out, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo) {
    const u32 op = zi->opcode & 7, reg = zi->raw.modrm.reg;
    const u32 modrm = (u32)zi->raw.modrm.mod << 6 | reg << 3 | zi->raw.modrm.rm;
    u32 a = ROW | (op << 8 | modrm) << XA_FOP_SHIFT;
    if (zi->raw.modrm.mod == 3) {
        a |= op * STUB_PER_OP + 8 + (modrm & 63);
    } else {
        a |= XA_MEM | (op * STUB_PER_OP + reg);
        for (u32 i = 0; i < zi->operand_count; ++i) {
            if (zo[i].type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
            if (zo[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) a |= XA_STORE;
            // 16-bit environment formats (operand-size prefix): fldenv / fnstenv 14 bytes, frstor / fnsave 94
            if (zo[i].size == 14 * 8 || zo[i].size == 94 * 8)
                a = (a & ~XA_STUB) | (STUB_ENV16 + (op == 1 ? 0 : 2) + (reg == 6 ? 1 : 0));
        }
    }
    out->aux = a;
}

constexpr u32 NW = XA_NOWAIT, CT = XA_CTRL;
constexpr u32 kind(u32 k) { return k << XA_KIND_SHIFT; }

#define X87_ROW(mn, flags) { ZYDIS_MNEMONIC_##mn, op_x87, 0, any_form, setup<(flags)> }
const EmuOpRow s_x87_rows[] = {
    // data movement
    X87_ROW(FLD, 0), X87_ROW(FILD, 0), X87_ROW(FBLD, 0), X87_ROW(FST, 0), X87_ROW(FSTP, 0), X87_ROW(FSTPNCE, 0),
    X87_ROW(FIST, 0), X87_ROW(FISTP, 0), X87_ROW(FISTTP, 0), X87_ROW(FBSTP, 0), X87_ROW(FXCH, 0),
    X87_ROW(FCMOVB, 0), X87_ROW(FCMOVE, 0), X87_ROW(FCMOVBE, 0), X87_ROW(FCMOVU, 0), X87_ROW(FCMOVNB, 0),
    X87_ROW(FCMOVNE, 0), X87_ROW(FCMOVNBE, 0), X87_ROW(FCMOVNU, 0),
    // arithmetic
    X87_ROW(FADD, 0), X87_ROW(FADDP, 0), X87_ROW(FIADD, 0), X87_ROW(FSUB, 0), X87_ROW(FSUBP, 0), X87_ROW(FISUB, 0),
    X87_ROW(FSUBR, 0), X87_ROW(FSUBRP, 0), X87_ROW(FISUBR, 0), X87_ROW(FMUL, 0), X87_ROW(FMULP, 0), X87_ROW(FIMUL, 0),
    X87_ROW(FDIV, 0), X87_ROW(FDIVP, 0), X87_ROW(FIDIV, 0), X87_ROW(FDIVR, 0), X87_ROW(FDIVRP, 0), X87_ROW(FIDIVR, 0),
    X87_ROW(FPREM, 0), X87_ROW(FPREM1, 0), X87_ROW(FABS, 0), X87_ROW(FCHS, 0), X87_ROW(FRNDINT, 0),
    X87_ROW(FSCALE, 0), X87_ROW(FSQRT, 0), X87_ROW(FXTRACT, 0),
    // comparisons
    X87_ROW(FCOM, 0), X87_ROW(FCOMP, 0), X87_ROW(FCOMPP, 0), X87_ROW(FUCOM, 0), X87_ROW(FUCOMP, 0),
    X87_ROW(FUCOMPP, 0), X87_ROW(FICOM, 0), X87_ROW(FICOMP, 0), X87_ROW(FCOMI, 0), X87_ROW(FCOMIP, 0),
    X87_ROW(FUCOMI, 0), X87_ROW(FUCOMIP, 0), X87_ROW(FTST, 0), X87_ROW(FXAM, 0),
    // transcendental
    X87_ROW(FSIN, 0), X87_ROW(FCOS, 0), X87_ROW(FSINCOS, 0), X87_ROW(FPTAN, 0), X87_ROW(FPATAN, 0),
    X87_ROW(FYL2X, 0), X87_ROW(FYL2XP1, 0), X87_ROW(F2XM1, 0),
    // constants
    X87_ROW(FLDZ, 0), X87_ROW(FLD1, 0), X87_ROW(FLDPI, 0), X87_ROW(FLDL2T, 0), X87_ROW(FLDL2E, 0),
    X87_ROW(FLDLG2, 0), X87_ROW(FLDLN2, 0),
    // stack / register management
    X87_ROW(FFREE, 0), X87_ROW(FFREEP, 0), X87_ROW(FINCSTP, 0), X87_ROW(FDECSTP, 0), X87_ROW(FNOP, 0),
    // control
    X87_ROW(FNINIT, NW | CT | kind(XK_INIT)), X87_ROW(FNCLEX, NW | CT), X87_ROW(FLDCW, CT), X87_ROW(FNSTCW, NW | CT),
    X87_ROW(FNSTENV, NW | CT | kind(XK_STENV)), X87_ROW(FLDENV, CT | kind(XK_LDENV)),
    X87_ROW(FNSAVE, NW | CT | kind(XK_SAVE)), X87_ROW(FRSTOR, CT | kind(XK_LDENV)),
    X87_ROW(FDISI8087_NOP, NW | CT), X87_ROW(FENI8087_NOP, NW | CT), X87_ROW(FSETPM287_NOP, NW | CT),
    { ZYDIS_MNEMONIC_FNSTSW, op_fnstsw_ax, 0, reg_form },
    X87_ROW(FNSTSW, NW | CT),
    { ZYDIS_MNEMONIC_FWAIT, op_fwait, 0, any_form },
};
#undef X87_ROW
static_assert(STUB_COUNT <= XA_STUB + 1, "stub index fits in aux");

}  // namespace

EMU_OPS_REGISTER(s_x87_rows);

void emu_x87_fx_ptrs(const Emu* e, EmuX87Ptrs* p) {
    const EmuCpu* c = &e->cpu;
    *p = {};
    if (vendor_amd(e) && !(c->fsw & FSW_ES)) return;    // AMD: only while an unmasked exception is pending
    const bool dep = selectors_deprecated(e);
    p->fop = c->fop;
    p->fip = c->fip;
    p->fdp = c->fdp;
    p->fcs = dep ? 0 : c->fcs;
    p->fds = dep ? 0 : c->fds;
}
