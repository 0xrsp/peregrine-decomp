#pragma once
// Instruction-handler authoring API of the emulator (docs/notes/emu-core.md "Adding an instruction"). Include only
// from src/emu/**.cpp (brings in Zydis, a private dependency of peregrine_core).
//
// A group file (ops_<group>.cpp) defines handlers and registers a table of rows; nothing else to edit:
//
//     namespace {
//     u32 op_add(Emu* e, const EmuInsn* in) {
//         u64 a, b;
//         EMU_RD(&in->op[0], a);
//         EMU_RD(&in->op[1], b);
//         const u64 r = a + b;
//         EMU_WR(&in->op[0], r);                              // memory first: a fault leaves state unchanged
//         emu_flags_add(&e->cpu, a, b, r, in->op[0].size);
//         return EMU_EX_NEXT;
//     }
//     const EmuOpRow s_rows[] = { { ZYDIS_MNEMONIC_ADD, op_add } };
//     }
//     EMU_OPS_REGISTER(s_rows);
//
// Handler contract: read every input first, then write memory, then registers / flags, so a fault (EMU_EX_FAULT)
// leaves the guest state unchanged and the instruction can be restarted. cpu.rip holds the instruction's own
// address while the handler runs; emu_next(in) is the fall-through address. Branch handlers set cpu.rip and return
// EMU_EX_JUMP.
#include "emu/emu.h"
#include <Zydis.h>

// ---- instruction table rows ----

// Optional operand-form filter: a mnemonic may have several rows; rows with a predicate are tried first (in
// registration order), then the row without one.
typedef bool (*EmuOpMatchFn)(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo);
// Optional decode-time hook: fills extra fields of the record (aux, or rewrites operands) after the generic fill.
typedef void (*EmuOpSetupFn)(EmuInsn* out, const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo);

struct EmuOpRow {
    u16 mnemonic;           // ZydisMnemonic
    EmuOpFn fn;
    u32 aux;                // copied into EmuInsn.aux (condition code, operation kind ...)
    EmuOpMatchFn match;     // null: every form
    EmuOpSetupFn setup;     // null: none
};

struct EmuOpTableReg {
    const EmuOpRow* rows;
    u32 count;
    const char* file;
    EmuOpTableReg* next;
};
void emu_ops_register(EmuOpTableReg* r);
struct EmuOpAutoReg {
    EmuOpAutoReg(EmuOpTableReg* r) { emu_ops_register(r); }
};
// Registers a static EmuOpRow array at static-init time (peregrine_core links with /WHOLEARCHIVE).
#define EMU_OPS_REGISTER(table)                                                                 \
    static EmuOpTableReg table##_reg = { table, (u32)ARRAY_COUNT(table), __FILE__, nullptr };   \
    static EmuOpAutoReg table##_auto(&table##_reg)

// The row for a decoded instruction, or null (unimplemented).
const EmuOpRow* emu_ops_lookup(const ZydisDecodedInstruction* zi, const ZydisDecodedOperand* zo);
// A handler specialized for the decoded operand form of a catch-all row (ops_fast.cpp), or null: same semantics.
EmuOpFn emu_fast_pick(const EmuInsn* in);

// ---- values ----

inline u64 emu_mask(u32 size) { return size >= 8 ? ~0ull : (1ull << (size * 8)) - 1; }
inline u64 emu_msb(u32 size) { return 1ull << (size * 8 - 1); }
inline u64 emu_sext(u64 v, u32 size) {
    switch (size) {
        case 1: return (u64)(i64)(i8)v;
        case 2: return (u64)(i64)(i16)v;
        case 4: return (u64)(i64)(i32)v;
        default: return v;
    }
}

// GPR by number and size: 32-bit writes zero the upper half, 8 / 16-bit writes merge (x86 rules).
inline u64 emu_gpr_get(const EmuCpu* c, u8 r, u32 size) { return c->gpr[r] & emu_mask(size); }
inline void emu_gpr_set(EmuCpu* c, u8 r, u32 size, u64 v) {
    if (size >= 8) c->gpr[r] = v;
    else if (size == 4) c->gpr[r] = (u32)v;
    else c->gpr[r] = (c->gpr[r] & ~emu_mask(size)) | (v & emu_mask(size));
}

// Effective address of a memory operand (segment base added for fs / gs; lea operands carry no segment).
inline u64 emu_ea(const Emu* e, const EmuOp* o) {
    u64 a = (u64)o->val;
    if (o->base != EMU_NOREG) a += e->cpu.gpr[o->base];
    if (o->index != EMU_NOREG) a += e->cpu.gpr[o->index] * o->scale;
    if (o->flags & EMU_OPF_ADDR32) a = (u32)a;
    if (o->seg == EMU_FS) a += e->cpu.fs_base;
    else if (o->seg == EMU_GS) a += e->cpu.gs_base;
    return a;
}

// Guest memory of 1..8 bytes as a zero-extended value (larger sizes access the low 8 bytes only: use emu_rd_vec or
// emu_mem_read for wide operands). False on a fault (e->mem.fault set; return emu_fault_mem(e)).
inline bool emu_load(Emu* e, u64 va, u32 size, u64* v) {
    *v = 0;
    return emu_mem_read(&e->mem, va, v, size <= 8 ? size : 8);
}
inline bool emu_store(Emu* e, u64 va, u32 size, u64 v) { return emu_mem_write(&e->mem, va, &v, size <= 8 ? size : 8); }

// Operand value, zero-extended (GPR / GPR8H / MEM up to 8 bytes / IMM / SEG). False only on a memory fault.
inline bool emu_rd(Emu* e, const EmuOp* o, u64* v) {
    switch (o->kind) {
        case EMU_OPK_GPR: *v = e->cpu.gpr[o->reg] & emu_mask(o->size); return true;
        case EMU_OPK_GPR8H: *v = (e->cpu.gpr[o->reg] >> 8) & 0xFF; return true;
        case EMU_OPK_MEM:
            if (o->flags & EMU_OPF_RMW) {
                *v = 0;
                return emu_mem_read_rmw(&e->mem, emu_ea(e, o), v, o->size <= 8 ? o->size : 8);
            }
            return emu_load(e, emu_ea(e, o), o->size, v);
        case EMU_OPK_IMM: *v = (u64)o->val & emu_mask(o->size); return true;
        case EMU_OPK_SEG: *v = e->cpu.seg[o->reg]; return true;
        default: *v = 0; return true;
    }
}

// Writes an operand with the x86 size rules (see emu_gpr_set). False only on a memory fault.
inline bool emu_wr(Emu* e, const EmuOp* o, u64 v) {
    switch (o->kind) {
        case EMU_OPK_GPR: emu_gpr_set(&e->cpu, o->reg, o->size, v); return true;
        case EMU_OPK_GPR8H: e->cpu.gpr[o->reg] = (e->cpu.gpr[o->reg] & ~0xFF00ull) | ((v & 0xFF) << 8); return true;
        case EMU_OPK_MEM: return emu_store(e, emu_ea(e, o), o->size, v);
        case EMU_OPK_SEG: e->cpu.seg[o->reg] = (u16)v; return true;
        default: return true;
    }
}

// Vector operands: an xmm register or o->size bytes of memory (zero-extended into 16 bytes on reads).
inline bool emu_rd_vec(Emu* e, const EmuOp* o, EmuXmm* v) {
    if (o->kind == EMU_OPK_XMM) { *v = e->cpu.xmm[o->reg]; return true; }
    memset(v, 0, sizeof(*v));
    if (o->kind == EMU_OPK_MEM) return emu_mem_read(&e->mem, emu_ea(e, o), v, o->size <= 16 ? o->size : 16);
    u64 x;
    if (!emu_rd(e, o, &x)) return false;
    v->q[0] = x;
    return true;
}
inline bool emu_wr_vec(Emu* e, const EmuOp* o, const EmuXmm* v) {
    if (o->kind == EMU_OPK_XMM) { e->cpu.xmm[o->reg] = *v; return true; }
    if (o->kind == EMU_OPK_MEM) return emu_mem_write(&e->mem, emu_ea(e, o), v, o->size <= 16 ? o->size : 16);
    return emu_wr(e, o, v->q[0]);
}

#define EMU_RD(op, var)                                         \
    do {                                                        \
        if (!emu_rd(e, (op), &(var))) return emu_fault_mem(e);  \
    } while (0)
#define EMU_WR(op, value)                                       \
    do {                                                        \
        if (!emu_wr(e, (op), (value))) return emu_fault_mem(e); \
    } while (0)

// Stack (64-bit mode: rsp). Push writes first and moves rsp only when the write succeeded.
inline bool emu_push(Emu* e, u64 v, u32 size = 8) {
    const u64 sp = e->cpu.gpr[EMU_RSP] - size;
    if (!emu_store(e, sp, size, v)) return false;
    e->cpu.gpr[EMU_RSP] = sp;
    return true;
}
inline bool emu_pop(Emu* e, u64* v, u32 size = 8) {
    if (!emu_load(e, e->cpu.gpr[EMU_RSP], size, v)) return false;
    e->cpu.gpr[EMU_RSP] += size;
    return true;
}

// ---- flags (exact Intel definitions; undefined flags noted per helper) ----

inline u64 emu_parity(u64 r) { return (__builtin_popcount((u32)(r & 0xFF)) & 1) ? 0 : EMU_PF; }
inline u64 emu_szp(u64 r, u32 size) {
    r &= emu_mask(size);
    return (r ? 0 : EMU_ZF) | ((r & emu_msb(size)) ? EMU_SF : 0) | emu_parity(r);
}
inline void emu_flags_put(EmuCpu* c, u64 mask, u64 bits) { c->rflags = (c->rflags & ~mask) | (bits & mask); }
inline bool emu_flag(const EmuCpu* c, u64 f) { return (c->rflags & f) != 0; }

// r = a + b + cin (cin 0 / 1: adc).
inline void emu_flags_add(EmuCpu* c, u64 a, u64 b, u64 r, u32 size, u64 cin = 0) {
    const u64 m = emu_mask(size);
    a &= m; b &= m; r &= m;
    u64 f = emu_szp(r, size);
    if (cin ? r <= a : r < a) f |= EMU_CF;
    if ((a ^ r) & (b ^ r) & emu_msb(size)) f |= EMU_OF;
    f |= (a ^ b ^ r) & EMU_AF;
    emu_flags_put(c, EMU_STATUS_FLAGS, f);
}
// r = a - b - bin (bin 0 / 1: sbb); also cmp.
inline void emu_flags_sub(EmuCpu* c, u64 a, u64 b, u64 r, u32 size, u64 bin = 0) {
    const u64 m = emu_mask(size);
    a &= m; b &= m; r &= m;
    u64 f = emu_szp(r, size);
    if (bin ? a <= b : a < b) f |= EMU_CF;
    if ((a ^ b) & (a ^ r) & emu_msb(size)) f |= EMU_OF;
    f |= (a ^ b ^ r) & EMU_AF;
    emu_flags_put(c, EMU_STATUS_FLAGS, f);
}
// and / or / xor / test: CF = OF = 0, SF ZF PF from r; AF undefined (0 here, as Intel and AMD hardware leave it).
inline void emu_flags_logic(EmuCpu* c, u64 r, u32 size) { emu_flags_put(c, EMU_STATUS_FLAGS, emu_szp(r, size)); }
// inc / dec: CF unchanged.
inline void emu_flags_inc(EmuCpu* c, u64 a, u64 r, u32 size) {
    a &= emu_mask(size); r &= emu_mask(size);
    u64 f = emu_szp(r, size) | ((a ^ r) & EMU_AF);
    if (r == emu_msb(size)) f |= EMU_OF;
    emu_flags_put(c, EMU_STATUS_FLAGS & ~EMU_CF, f);
}
inline void emu_flags_dec(EmuCpu* c, u64 a, u64 r, u32 size) {
    a &= emu_mask(size); r &= emu_mask(size);
    u64 f = emu_szp(r, size) | ((a ^ r) & EMU_AF);
    if (a == emu_msb(size)) f |= EMU_OF;
    emu_flags_put(c, EMU_STATUS_FLAGS & ~EMU_CF, f);
}
// Shifts with count already masked (& 31, or & 63 for 64-bit) and != 0 (count 0 leaves every flag unchanged: the
// caller skips the helper). OF is defined only for count 1 and AF is undefined (set like recent Intel cores do:
// OF as for count 1 on the final result, AF = 0); CF is undefined for shl / shr counts above the operand width.
inline void emu_flags_shl(EmuCpu* c, u64 a, u32 count, u64 r, u32 size) {
    const u32 bits = size * 8;
    a &= emu_mask(size);
    u64 f = emu_szp(r, size);
    const u64 cf = count <= bits ? (a >> (bits - count)) & 1 : 0;
    if (cf) f |= EMU_CF;
    if ((((r & emu_mask(size)) & emu_msb(size)) != 0) != (cf != 0)) f |= EMU_OF;
    emu_flags_put(c, EMU_STATUS_FLAGS, f);
}
inline void emu_flags_shr(EmuCpu* c, u64 a, u32 count, u64 r, u32 size) {
    a &= emu_mask(size);
    u64 f = emu_szp(r, size);
    if (count <= size * 8 && ((a >> (count - 1)) & 1)) f |= EMU_CF;
    if (a & emu_msb(size)) f |= EMU_OF;
    emu_flags_put(c, EMU_STATUS_FLAGS, f);
}
inline void emu_flags_sar(EmuCpu* c, u64 a, u32 count, u64 r, u32 size) {
    const i64 s = (i64)emu_sext(a & emu_mask(size), size);
    u64 f = emu_szp(r, size);
    if ((s >> (count - 1 < 63 ? count - 1 : 63)) & 1) f |= EMU_CF;
    emu_flags_put(c, EMU_STATUS_FLAGS, f);
}

// Condition codes in x86 encoding order (the low nibble of jcc / setcc / cmovcc opcodes):
// 0 O, 1 NO, 2 B/C, 3 AE/NC, 4 E/Z, 5 NE/NZ, 6 BE, 7 A, 8 S, 9 NS, A P, B NP, C L, D GE, E LE, F G.
inline bool emu_cond(const EmuCpu* c, u32 cc) {
    const u64 f = c->rflags;
    bool r;
    switch (cc >> 1) {
        case 0: r = f & EMU_OF; break;
        case 1: r = f & EMU_CF; break;
        case 2: r = f & EMU_ZF; break;
        case 3: r = f & (EMU_CF | EMU_ZF); break;
        case 4: r = f & EMU_SF; break;
        case 5: r = f & EMU_PF; break;
        case 6: r = ((f & EMU_SF) != 0) != ((f & EMU_OF) != 0); break;
        default: r = (f & EMU_ZF) || (((f & EMU_SF) != 0) != ((f & EMU_OF) != 0)); break;
    }
    return (cc & 1) ? !r : r;
}
// Condition code of a jcc / setcc / cmovcc mnemonic, or -1.
int emu_cc_of(u16 mnemonic);
