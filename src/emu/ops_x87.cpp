// x87 subset the system DLLs reach (DESIGN.md §6.18): loads / stores of every memory format (fld fst fstp
// fild fist fistp fisttp), register moves (fld / fst / fstp / fxch st(i), ffree, fincstp, fdecstp), fchs, fabs, the
// constants, and fprem / fprem1 (ucrtbase's fmod / remainder). No x87 arithmetic (fadd ... fcom) yet.
//
// State lives in EmuCpu as fxsave lays it out: st[i] = ST(i) (relative to TOP, 80 bits + 6 zero bytes), fsw bits
// 11..13 = TOP, ftw = abridged tag word with one bit per *physical* register (as fxsave stores it).
//
// Conversions and fprem run as the same instruction on the host x87 unit (one asm statement: save the host control
// word, load the guest's precision / rounding with every exception masked, operate, read the status word, restore),
// so results, condition codes and the flags raised are the host's. The guest's masks are applied in software: an
// unmasked exception other than precision leaves the destination and the stack unchanged and sets ES / B; the next
// waiting x87 instruction (or fwait) raises #MF. Only fixed host instructions run on guest data.
#include "emu/emu_ops.h"

namespace {

// ---- stack helpers ----

constexpr u16 FSW_IE = 1, FSW_SF = 0x40, FSW_ES = 0x80, FSW_C1 = 0x200, FSW_B = 0x8000;
constexpr u16 FSW_CC = 0x4700;          // C0 C1 C2 C3

const u8 INDEFINITE[10] = { 0, 0, 0, 0, 0, 0, 0, 0xC0, 0xFF, 0xFF };     // negative QNaN, the masked IE response

u32 top_of(const EmuCpu* c) { return (c->fsw >> 11) & 7; }
void set_top(EmuCpu* c, u32 t) { c->fsw = (u16)((c->fsw & ~0x3800u) | ((t & 7) << 11)); }
bool st_valid(const EmuCpu* c, u32 i) { return (c->ftw >> ((top_of(c) + i) & 7)) & 1; }
void set_valid(EmuCpu* c, u32 i, bool v) {
    const u32 bit = 1u << ((top_of(c) + i) & 7);
    c->ftw = (u8)(v ? c->ftw | bit : c->ftw & ~bit);
}

// st[] holds ST(0..7): TOP moves are rotations of the array.
void rotate_down(EmuCpu* c) {          // push: old ST7 becomes ST0
    u8 t[16];
    memcpy(t, c->st[7], 16);
    memmove(c->st[1], c->st[0], 7 * 16);
    memcpy(c->st[0], t, 16);
    set_top(c, top_of(c) - 1);
}
void rotate_up(EmuCpu* c) {            // pop: old ST0 becomes ST7
    u8 t[16];
    memcpy(t, c->st[0], 16);
    memmove(c->st[0], c->st[1], 7 * 16);
    memcpy(c->st[7], t, 16);
    set_top(c, top_of(c) + 1);
}

void put(EmuCpu* c, u32 i, const u8* v80) {
    memcpy(c->st[i], v80, 10);
    memset(c->st[i] + 10, 0, 6);
    set_valid(c, i, true);
}

void push(EmuCpu* c, const u8* v80) {
    rotate_down(c);
    put(c, 0, v80);
}

void pop(EmuCpu* c) {
    set_valid(c, 0, false);
    rotate_up(c);
}

// Records exception flags (0..6); ES / B when one is unmasked. True when the instruction may complete (all raised
// exceptions masked, or only precision).
bool raise_flags(EmuCpu* c, u16 flags) {
    c->fsw |= flags & 0x7F;
    const u16 unmasked = flags & ~c->fcw & 0x3F;
    if (unmasked) c->fsw |= FSW_ES | FSW_B;
    return (unmasked & ~0x20) == 0;
}

// Stack fault (IE + SF; C1 = 1 for overflow, 0 for underflow). True when masked (the caller continues with the
// indefinite value).
bool stack_fault(EmuCpu* c, bool overflow) {
    c->fsw = (u16)((c->fsw & ~FSW_C1) | (overflow ? FSW_C1 : 0));
    return raise_flags(c, FSW_IE | FSW_SF);
}

// #MF before a waiting x87 instruction when an unmasked exception is pending.
bool pending(const EmuCpu* c) { return (c->fsw & ~c->fcw & 0x3F) != 0; }

// ---- host x87 ----

struct X87Io {
    alignas(16) u8 a[16];   // 80-bit values
    alignas(16) u8 b[16];
    u64 m;                  // memory operand (m16 / m32 / m64), m80 uses a / b
    u16 cw, sw;
};

#define X87_PROLOG "fnstcw %[sv]\n\tfldcw %[cw]\n\tfnclex\n\t"
#define X87_EPILOG "\n\tfnclex\n\tfldcw %[sv]"

// a = load(m) (or a constant): the 80-bit value the guest pushes.
#define X87_LOAD(name, insn)                                                                    \
    void name(X87Io* h) {                                                                       \
        u16 save = 0;                                                                           \
        __asm__ volatile(X87_PROLOG insn "\n\tfstpt %[a]\n\tfnstsw %[sw]" X87_EPILOG              \
                         : [a] "=m"(h->a), [sw] "=m"(h->sw), [sv] "+m"(save)                    \
                         : [m] "m"(h->m), [b] "m"(h->b), [cw] "m"(h->cw));                      \
    }
X87_LOAD(h_flds, "flds %[m]")
X87_LOAD(h_fldl, "fldl %[m]")
X87_LOAD(h_fldt, "fldt %[b]")
X87_LOAD(h_filds, "filds %[m]")
X87_LOAD(h_fildl, "fildl %[m]")
X87_LOAD(h_fildll, "fildll %[m]")
X87_LOAD(h_fld1, "fld1")
X87_LOAD(h_fldl2t, "fldl2t")
X87_LOAD(h_fldl2e, "fldl2e")
X87_LOAD(h_fldpi, "fldpi")
X87_LOAD(h_fldlg2, "fldlg2")
X87_LOAD(h_fldln2, "fldln2")
X87_LOAD(h_fldz, "fldz")

// m = store(a) (m80 into b).
#define X87_STORE(name, insn)                                                                   \
    void name(X87Io* h) {                                                                       \
        u16 save = 0;                                                                           \
        __asm__ volatile(X87_PROLOG "fldt %[a]\n\t" insn "\n\tfnstsw %[sw]" X87_EPILOG            \
                         : [m] "=m"(h->m), [b] "=m"(h->b), [sw] "=m"(h->sw), [sv] "+m"(save)    \
                         : [a] "m"(h->a), [cw] "m"(h->cw));                                     \
    }
X87_STORE(h_fstps, "fstps %[m]")
X87_STORE(h_fstpl, "fstpl %[m]")
X87_STORE(h_fstpt, "fstpt %[b]")
X87_STORE(h_fistps, "fistps %[m]")
X87_STORE(h_fistpl, "fistpl %[m]")
X87_STORE(h_fistpll, "fistpll %[m]")
X87_STORE(h_fisttps, "fisttps %[m]")
X87_STORE(h_fisttpl, "fisttpl %[m]")
X87_STORE(h_fisttpll, "fisttpll %[m]")

// (a, b) = op(ST0 = a, ST1 = b): the status word right after the operation (its condition codes).
#define X87_BINARY(name, insn)                                                                  \
    void name(X87Io* h) {                                                                       \
        u16 save = 0;                                                                           \
        __asm__ volatile(X87_PROLOG "fldt %[b]\n\tfldt %[a]\n\t" insn                           \
                         "\n\tfnstsw %[sw]\n\tfstpt %[a]\n\tfstpt %[b]" X87_EPILOG                \
                         : [a] "+m"(h->a), [b] "+m"(h->b), [sw] "=m"(h->sw), [sv] "+m"(save)    \
                         : [cw] "m"(h->cw));                                                    \
    }
X87_BINARY(h_fprem, "fprem")
X87_BINARY(h_fprem1, "fprem1")

typedef void (*X87Fn)(X87Io* h);

void io_init(X87Io* h, const EmuCpu* c) {
    memset(h, 0, sizeof(*h));
    h->cw = (u16)(c->fcw | 0x3F);       // the guest's precision / rounding, every exception masked on the host
}

// ---- operand helpers ----

const EmuOp* mem_op(const EmuInsn* in) {
    for (u32 i = 0; i < in->opcount; ++i)
        if (in->op[i].kind == EMU_OPK_MEM) return &in->op[i];
    return nullptr;
}

// Register forms: aux = 0x100 | modrm.rm (the st(i) of D8..DF C0+i encodings); memory forms: aux = 0.
void setup_rm(EmuInsn* out, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand*) {
    out->aux = zi->raw.modrm.mod == 3 ? 0x100u | zi->raw.modrm.rm : 0;
}
bool any_form(const ZydisDecodedInstruction*, const ZydisDecodedOperand*) { return true; }

// ---- loads ----

u32 op_fld(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    u8 v[10];
    u16 flags = 0;
    if (in->aux & 0x100) {
        const u32 i = in->aux & 7;
        if (st_valid(c, i)) memcpy(v, c->st[i], 10);
        else if (stack_fault(c, false)) memcpy(v, INDEFINITE, 10);
        else return EMU_EX_NEXT;
    } else {
        const EmuOp* m = mem_op(in);
        if (!m) return emu_raise(e, EMU_EXC_UD);
        X87Io h;
        io_init(&h, c);
        const u64 va = emu_ea(e, m);
        X87Fn fn;
        const bool integer = in->mnemonic == ZYDIS_MNEMONIC_FILD;
        if (m->size == 10) {
            if (!emu_mem_read(&e->mem, va, h.b, 10)) return emu_fault_mem(e);
            fn = h_fldt;
        } else {
            if (!emu_mem_read(&e->mem, va, &h.m, m->size <= 8 ? m->size : 8)) return emu_fault_mem(e);
            fn = integer ? (m->size == 2 ? h_filds : m->size == 4 ? h_fildl : h_fildll) : (m->size == 4 ? h_flds : h_fldl);
        }
        fn(&h);
        memcpy(v, h.a, 10);
        flags = h.sw & 0x3F;
    }
    if (st_valid(c, 7)) {                               // the register ST0 would become is in use: overflow
        if (!stack_fault(c, true)) return EMU_EX_NEXT;
        memcpy(v, INDEFINITE, 10);
        flags = 0;
    } else {
        c->fsw &= (u16)~FSW_C1;
    }
    if (flags && !raise_flags(c, flags)) return EMU_EX_NEXT;
    push(c, v);
    return EMU_EX_NEXT;
}

// ---- stores ----

// fst / fstp / fist / fistp / fisttp: aux bit 0x200 = pop afterwards (set by setup_store from the mnemonic).
u32 op_fst(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    const bool popping = in->mnemonic == ZYDIS_MNEMONIC_FSTP || in->mnemonic == ZYDIS_MNEMONIC_FISTP ||
                         in->mnemonic == ZYDIS_MNEMONIC_FISTTP;
    u8 v[10];
    bool empty = false;
    if (st_valid(c, 0)) {
        memcpy(v, c->st[0], 10);
    } else {
        if (!stack_fault(c, false)) return EMU_EX_NEXT;
        memcpy(v, INDEFINITE, 10);
        empty = true;
    }
    if (in->aux & 0x100) {                              // st(i) destination: an exact copy
        const u32 i = in->aux & 7;
        if (!empty) c->fsw &= (u16)~FSW_C1;
        put(c, i, v);
        if (popping) pop(c);
        return EMU_EX_NEXT;
    }
    const EmuOp* m = mem_op(in);
    if (!m) return emu_raise(e, EMU_EXC_UD);
    X87Io h;
    io_init(&h, c);
    memcpy(h.a, v, 10);
    X87Fn fn;
    switch (in->mnemonic) {
        case ZYDIS_MNEMONIC_FIST: case ZYDIS_MNEMONIC_FISTP:
            fn = m->size == 2 ? h_fistps : m->size == 4 ? h_fistpl : h_fistpll;
            break;
        case ZYDIS_MNEMONIC_FISTTP:
            fn = m->size == 2 ? h_fisttps : m->size == 4 ? h_fisttpl : h_fisttpll;
            break;
        default:
            fn = m->size == 4 ? h_fstps : m->size == 8 ? h_fstpl : h_fstpt;
            break;
    }
    fn(&h);
    const u64 va = emu_ea(e, m);
    const u16 flags = empty ? 0 : h.sw & 0x3F;
    // check the store first (a fault leaves the x87 state unchanged), then the exceptions
    u8 probe[10];
    if (!emu_mem_read_rmw(&e->mem, va, probe, m->size <= 10 ? m->size : 10)) return emu_fault_mem(e);
    if (flags && !raise_flags(c, flags)) return EMU_EX_NEXT;
    const bool ok = m->size == 10 ? emu_mem_write(&e->mem, va, h.b, 10) : emu_mem_write(&e->mem, va, &h.m, m->size);
    if (!ok) return emu_fault_mem(e);
    if (!empty) c->fsw = (u16)((c->fsw & ~FSW_C1) | (h.sw & FSW_C1));
    if (popping) pop(c);
    return EMU_EX_NEXT;
}

// ---- register operations ----

u32 op_fxch(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    const u32 i = (in->aux & 0x100) ? in->aux & 7 : 1;
    u8 a[10], b[10];
    const bool va = st_valid(c, 0), vb = st_valid(c, i);
    if (!va || !vb) {
        if (!stack_fault(c, false)) return EMU_EX_NEXT;
    } else {
        c->fsw &= (u16)~FSW_C1;
    }
    memcpy(a, va ? c->st[0] : INDEFINITE, 10);
    memcpy(b, vb ? c->st[i] : INDEFINITE, 10);
    put(c, 0, b);
    put(c, i, a);
    return EMU_EX_NEXT;
}

// fchs / fabs: sign bit of ST0 (aux 0 = fchs, 1 = fabs).
u32 op_fsign(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    if (!st_valid(c, 0)) {
        if (!stack_fault(c, false)) return EMU_EX_NEXT;
        put(c, 0, INDEFINITE);
    }
    c->fsw &= (u16)~FSW_C1;
    if (in->aux) c->st[0][9] &= 0x7F;
    else c->st[0][9] ^= 0x80;
    return EMU_EX_NEXT;
}

u32 op_ffree(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    set_valid(c, in->aux & 7, false);
    return EMU_EX_NEXT;
}

// fincstp / fdecstp: TOP +- 1 without touching tags (aux 1 = inc), C1 = 0.
u32 op_fstp_move(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    if (in->aux) rotate_up(c);
    else rotate_down(c);
    c->fsw &= (u16)~FSW_C1;
    return EMU_EX_NEXT;
}

// fprem / fprem1 (aux = host function): ST0 = partial remainder of ST0 / ST1; C2 = incomplete, C0 C3 C1 = quotient
// bits 2 1 0.
u32 op_fprem(Emu* e, const EmuInsn* in) {
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    X87Io h;
    io_init(&h, c);
    if (!st_valid(c, 0) || !st_valid(c, 1)) {
        if (!stack_fault(c, false)) return EMU_EX_NEXT;
        memcpy(h.a, st_valid(c, 0) ? c->st[0] : INDEFINITE, 10);
        put(c, 0, h.a);
        put(c, 1, st_valid(c, 1) ? c->st[1] : INDEFINITE);
    }
    memcpy(h.a, c->st[0], 10);
    memcpy(h.b, c->st[1], 10);
    (in->aux ? h_fprem1 : h_fprem)(&h);
    // an invalid operand leaves C0 C1 C3 undefined: the host keeps its own, the guest keeps its own
    if (h.sw & FSW_IE) h.sw = (u16)((h.sw & ~(FSW_CC & ~0x400)) | (c->fsw & FSW_CC & ~0x400));
    if (!raise_flags(c, h.sw & 0x3F)) return EMU_EX_NEXT;
    put(c, 0, h.a);
    c->fsw = (u16)((c->fsw & ~FSW_CC) | (h.sw & FSW_CC));
    return EMU_EX_NEXT;
}

// fldz fld1 fldl2t fldl2e fldpi fldlg2 fldln2: aux = index into the host constant loads.
X87Fn const s_consts[] = { h_fldz, h_fld1, h_fldl2t, h_fldl2e, h_fldpi, h_fldlg2, h_fldln2 };

u32 op_fldk(Emu* e, const EmuInsn* in) {
    X87Fn const* table = s_consts;
    EmuCpu* c = &e->cpu;
    if (pending(c)) return emu_raise(e, EMU_EXC_MF);
    X87Io h;
    io_init(&h, c);
    table[in->aux % ARRAY_COUNT(s_consts)](&h);
    if (st_valid(c, 7)) {
        if (!stack_fault(c, true)) return EMU_EX_NEXT;
        memcpy(h.a, INDEFINITE, 10);
    } else {
        c->fsw &= (u16)~FSW_C1;
    }
    push(c, h.a);
    return EMU_EX_NEXT;
}

const EmuOpRow s_x87_rows[] = {
    { ZYDIS_MNEMONIC_FLD, op_fld, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FILD, op_fld, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FST, op_fst, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FSTP, op_fst, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FIST, op_fst, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FISTP, op_fst, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FISTTP, op_fst, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FXCH, op_fxch, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FFREE, op_ffree, 0, any_form, setup_rm },
    { ZYDIS_MNEMONIC_FCHS, op_fsign, 0, any_form },
    { ZYDIS_MNEMONIC_FABS, op_fsign, 1, any_form },
    { ZYDIS_MNEMONIC_FINCSTP, op_fstp_move, 1, any_form },
    { ZYDIS_MNEMONIC_FDECSTP, op_fstp_move, 0, any_form },
    { ZYDIS_MNEMONIC_FPREM, op_fprem, 0, any_form },
    { ZYDIS_MNEMONIC_FPREM1, op_fprem, 1, any_form },
    { ZYDIS_MNEMONIC_FLDZ, op_fldk, 0, any_form }, { ZYDIS_MNEMONIC_FLD1, op_fldk, 1, any_form },
    { ZYDIS_MNEMONIC_FLDL2T, op_fldk, 2, any_form }, { ZYDIS_MNEMONIC_FLDL2E, op_fldk, 3, any_form },
    { ZYDIS_MNEMONIC_FLDPI, op_fldk, 4, any_form }, { ZYDIS_MNEMONIC_FLDLG2, op_fldk, 5, any_form },
    { ZYDIS_MNEMONIC_FLDLN2, op_fldk, 6, any_form },
};

}  // namespace

EMU_OPS_REGISTER(s_x87_rows);
