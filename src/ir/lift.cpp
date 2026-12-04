// x86 -> PIR (DESIGN.md §6.6 step 1). Every instruction of the function is re-decoded with full operands and lifted
// into ops over full registers (sub-registers become TRUNC / INSERT / ZEXT), stack slots (offsets from the entry
// stack pointer, so the stack pointer itself never appears) and one memory space. Flags are only materialized when
// a later instruction reads them, as one producer op that comparisons fold into. Unknown instructions become
// intrinsic calls; nothing fails a function.
#include "ir/x86_code.h"
#include "analysis/dynimport.h"
#include "analysis/graalvm.h"
#include <stdio.h>
#include <string.h>

namespace {
struct SlotKey {
    i32 off;
    u32 size;
    u32 loc;
    bool read;                      // an op reads the slot (rd_stack)
};

struct PendingStub {
    u32 block;
    Rva target;
    Track t;
};

struct Lift {
    PirFunc* f;
    Decompiler* dc;
    FuncCode* c;
    Track t;
    const DInsn* d;
    u32 blk;
    bool x64;
    u8 ptr;
    u32 mem;                        // V_LOC value of memory
    u32 flags;                      // V_LOC value of the flags
    Vec<SlotKey> slots;             // provisional stack slots (off, size)
    Vec<u32> slot_ops;              // the COPY ops reading / writing them, in op order (group_slots rewrites them)
    i32 written[32];                // stack offsets written since the last call in this block
    u8 wsize[32];                   // their store sizes
    bool wpush[32];                 // written by a push
    bool pushing;                   // the store being lifted is a push
    i64 frame_lo;                   // x86: stack pointer after the prologue (locals above, outgoing arguments below)
    u64 wmask;                      // registers (0..47) written since the last call in this block
    bool blk_call;                  // this block has a call
    u8 kept_ret;                    // since this block's last call: 1 = eax, 2 = xmm0, 4 = edx kept their value through it
    u8 edx_state;                   // x86: 0 = untouched in block, 1 = written not yet read, 2 = read after write
    u32 nwritten;
    Vec<PendingStub> stubs;
    i32 save_offs[32];              // callee-saved register save slots (escape extents)
    Rva save_rva[32];               // their instructions (pushes: register saves, never argument stores)
    u32 nsave;
    u32 dyn_val;                    // pointer returned by an alloca lifted in this block, NONE if none
    u32 dyn_zone;                   // its stack zone (sp_zone_of, pir.h)
    i64 dyn_off;                    // stack offset the pointer stands for (first address taken in the zone)
    bool dyn_off_set;
};
}  // namespace

// ---- emitting ----

static u32 place(Lift* L, u32 op) {
    if (op == NONE) return NONE;
    PirFunc* f = L->f;
    PirOp& o = f->ops.data[op];
    o.block = L->blk;
    o.addr = L->d ? L->d->rva : RVA_NONE;
    vec_push(&f->order, op);
    ++f->blocks.data[L->blk].count;
    if (o.dst != NONE && f->vals.data[o.dst].kind == V_SSA) f->vals.data[o.dst].def = op;
    return op;
}

static u32 emit(Lift* L, u16 kind, u8 size, u32 dst, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 s[3] = { a, b, c };
    return place(L, pir_op(L->f, kind, size, dst, s, n));
}

static u32 tmp(Lift* L, u16 kind, u8 size, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 dst = pir_new_val(L->f, V_SSA, size, NONE);
    emit(L, kind, size, dst, n, a, b, c);
    return dst;
}

static u32 tmp_aux(Lift* L, u16 kind, u8 size, u8 aux, u16 aux2, u32 n, u32 a = NONE, u32 b = NONE, u32 c = NONE) {
    const u32 dst = pir_new_val(L->f, V_SSA, size, NONE);
    const u32 op = emit(L, kind, size, dst, n, a, b, c);
    L->f->ops.data[op].aux = aux;
    L->f->ops.data[op].aux2 = aux2;
    return dst;
}

static u32 cst(Lift* L, u64 c, u32 size) { return pir_const(L->f, c, (u8)size); }
static u32 vsize(Lift* L, u32 v) { return L->f->vals.data[v].size; }

static u32 stack_const(Lift* L, i64 off) { return pir_stack_const(L->f, off, L->ptr); }

static u32 addr_const(Lift* L, u64 va) { return cst(L, va, L->ptr); }

static u32 trunc(Lift* L, u32 v, u32 size, u32 off = 0) {
    if (vsize(L, v) == size && !off) return v;
    if (pir_is_const(L->f, v)) return cst(L, pir_cval(L->f, v) >> (off * 8), size);
    return tmp_aux(L, P_TRUNC, (u8)size, 0, (u16)off, 1, v);
}

static u32 zext(Lift* L, u32 v, u32 size) {
    if (vsize(L, v) == size) return v;
    if (vsize(L, v) > size) return trunc(L, v, size);
    return tmp(L, P_ZEXT, (u8)size, 1, v);
}

static u32 sext(Lift* L, u32 v, u32 size) {
    if (vsize(L, v) == size) return v;
    if (vsize(L, v) > size) return trunc(L, v, size);
    return tmp(L, P_SEXT, (u8)size, 1, v);
}

static u32 bin(Lift* L, u16 kind, u32 a, u32 b) { return tmp(L, kind, (u8)vsize(L, a), 2, a, b); }

// ---- registers ----

static u32 loc_val(Lift* L, u16 reg) {
    const u32 loc = pir_reg_loc(L->f, reg);
    return loc == NONE ? NONE : L->f->locs.data[loc].val;
}

static u32 x87_reg(Lift* L, int i) { return (u32)(PR_ST0 + ((L->t.ftop + i) & 7)); }

static u32 undef(Lift* L, u32 size) { return tmp(L, P_UNDEF, (u8)size, 0); }

namespace {
struct RegTable {
    u8 cls[ZYDIS_REGISTER_MAX_VALUE + 1];
    i8 id[ZYDIS_REGISTER_MAX_VALUE + 1];
    u16 width[2][ZYDIS_REGISTER_MAX_VALUE + 1];     // bits, [0] = 32-bit mode, [1] = 64-bit
};
}  // namespace

static RegTable make_reg_table() {
    RegTable t;
    for (u32 r = 0; r <= ZYDIS_REGISTER_MAX_VALUE; ++r) {
        t.cls[r] = (u8)ZydisRegisterGetClass((ZydisRegister)r);
        t.id[r] = (i8)ZydisRegisterGetId((ZydisRegister)r);
        t.width[0][r] = (u16)ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LEGACY_32, (ZydisRegister)r);
        t.width[1][r] = (u16)ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, (ZydisRegister)r);
    }
    return t;
}

static const RegTable s_regs = make_reg_table();      // before main: Zydis' register tables are constant data

// Register number and width of a non-GPR register (vector / x87 / mmx / mask / segment), PR_NONE if not tracked.
static u16 other_reg(Lift* L, ZydisRegister r, u32* size) {
    if ((u32)r > ZYDIS_REGISTER_MAX_VALUE) { *size = 0; return PR_NONE; }
    const ZydisRegisterClass cls = (ZydisRegisterClass)s_regs.cls[r];
    const int id = s_regs.id[r];
    *size = s_regs.width[L->x64][r] / 8u;
    switch (cls) {
        case ZYDIS_REGCLASS_XMM: case ZYDIS_REGCLASS_YMM: case ZYDIS_REGCLASS_ZMM:
            return id >= 0 && id < 32 ? (u16)(PR_VEC0 + id) : PR_NONE;
        case ZYDIS_REGCLASS_X87: *size = 8; return (u16)x87_reg(L, id);
        case ZYDIS_REGCLASS_MMX: return (u16)(PR_MM0 + (id & 7));
        case ZYDIS_REGCLASS_MASK: return (u16)(PR_K0 + (id & 7));
        case ZYDIS_REGCLASS_SEGMENT: return id >= 0 && id < 6 ? (u16)(PR_SEG + id) : PR_NONE;
        default: return PR_NONE;
    }
}

// Address `off` in the zone of the alloca lifted in this block: its pointer + delta. The first address taken there is
// the allocated block (MSVC: `sub rsp, rax; lea rbx, [rsp+20h]`, the outgoing arguments stay below it).
static bool dyn_usable(Lift* L, i64 off) {
    const u32 z = sp_zone_of(off);
    return z && L->dyn_val != NONE && z == L->dyn_zone;
}

static u32 dyn_addr(Lift* L, i64 off) {
    if (!L->dyn_off_set) { L->dyn_off = off; L->dyn_off_set = true; }
    return off == L->dyn_off ? L->dyn_val : bin(L, P_ADD, L->dyn_val, cst(L, (u64)(off - L->dyn_off), L->ptr));
}

static u32 sp_addr(Lift* L, i64 off) { return dyn_usable(L, off) ? dyn_addr(L, off) : stack_const(L, off); }

static u32 rd_reg(Lift* L, ZydisRegister r) {
    u32 size, off;
    const int g = gpr_of(r, &size, &off);
    if (g >= 0) {
        if (g == AR_SP && L->t.r[AR_SP].kind == AV_SP) return trunc(L, sp_addr(L, L->t.r[AR_SP].v), size);
        if (g == AR_DX && L->edx_state == 1) L->edx_state = 2;
        const u32 v = loc_val(L, (u16)g);
        return trunc(L, v, size, off);
    }
    if (r == ZYDIS_REGISTER_RIP || r == ZYDIS_REGISTER_EIP) return addr_const(L, L->dc->an->prog->img.base + L->d->rva + L->d->in.length);
    const u16 reg = other_reg(L, r, &size);
    if (reg == PR_NONE) return undef(L, size ? size : 4);
    const u32 v = loc_val(L, reg);
    return trunc(L, v, size);
}

static void wr_reg(Lift* L, ZydisRegister r, u32 v) {
    PirFunc* f = L->f;
    u32 size, off;
    const int g = gpr_of(r, &size, &off);
    if (g >= 0) {
        if (g == AR_SP) return;                     // the stack pointer is tracked, not lifted
        const u32 lv = loc_val(L, (u16)g);
        L->wmask |= 1ull << g;
        if (g == AR_DX) L->edx_state = 1;
        v = size == vsize(L, v) ? v : zext(L, v, size);
        if (size == L->ptr && !off) emit(L, P_COPY, (u8)size, lv, 1, v);
        else if (L->x64 && size == 4) emit(L, P_ZEXT, 8, lv, 1, v);
        else {
            const u32 op = emit(L, P_INSERT, L->ptr, lv, 2, lv, v);
            f->ops.data[op].aux2 = (u16)off;
        }
        return;
    }
    const u16 reg = other_reg(L, r, &size);
    if (reg == PR_NONE) return;
    const u32 lv = loc_val(L, reg);
    if (reg < PR_ST0) L->wmask |= 1ull << reg;
    const u32 full = f->locs.data[pir_reg_loc(f, reg)].size;
    if (vsize(L, v) > full) v = trunc(L, v, full);
    if (vsize(L, v) == full) { emit(L, P_COPY, (u8)full, lv, 1, v); return; }
    const bool vex = L->d && (L->d->in.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX ||
                              L->d->in.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX);
    // VEX zeroes the bits above the written width. Legacy SSE keeps bits 128.. of ymm / zmm; mixing that with AVX is
    // rare (and slow), so full 16-byte legacy writes are treated as zero-extending too: xmm values stay 16 bytes.
    if (reg >= PR_VEC0 && reg < PR_ST0 && (vex || vsize(L, v) >= 16)) { emit(L, P_ZEXT, (u8)full, lv, 1, v); return; }
    const u32 op = emit(L, P_INSERT, (u8)full, lv, 2, lv, v);
    f->ops.data[op].aux2 = 0;
}

// ---- stack slots ----

static SlotKey* slot_of(Lift* L, i32 off, u32 size) {
    for (u32 i = L->slots.count; i-- > 0;)
        if (L->slots.data[i].off == off && L->slots.data[i].size == size) return &L->slots.data[i];
    const u32 loc = pir_loc(L->f, LS_STACK, 0, size, off);
    return vec_push(&L->slots, SlotKey{ off, size, loc, false }) ? &L->slots.data[L->slots.count - 1] : nullptr;
}

static bool slot_ok(i64 off, u32 size) { return off > -0x1000000 && off < 0x1000000 && size && size <= 64; }

static u32 rd_stack(Lift* L, i64 off, u32 size) {
    if (!slot_ok(off, size)) return tmp(L, P_LOAD, (u8)size, 2, stack_const(L, off), L->mem);
    SlotKey* k = slot_of(L, (i32)off, size);
    if (!k) return undef(L, size);
    k->read = true;
    const u32 v = tmp(L, P_COPY, (u8)size, 1, L->f->locs.data[k->loc].val);
    if (v != NONE && L->f->vals.data[v].def != NONE) vec_push(&L->slot_ops, L->f->vals.data[v].def);
    return v;
}

static void wr_stack(Lift* L, i64 off, u32 size, u32 v) {
    if (!slot_ok(off, size)) { emit(L, P_STORE, (u8)size, L->mem, 3, stack_const(L, off), v, L->mem); return; }
    const SlotKey* k = slot_of(L, (i32)off, size);
    if (!k) return;
    const u32 op = emit(L, P_COPY, (u8)size, L->f->locs.data[k->loc].val, 1, v);
    if (op != NONE) vec_push(&L->slot_ops, op);
    if (L->nwritten < ARRAY_COUNT(L->written)) {
        L->wsize[L->nwritten] = (u8)size;
        L->wpush[L->nwritten] = L->pushing;
        L->written[L->nwritten++] = (i32)off;
    }
}

// ---- memory operands ----

// Address of a memory operand. Stack-relative addresses (known stack pointer / frame register) set *stack.
static u32 mem_addr(Lift* L, const XOp& o, bool* stack, i64* soff) {
    *stack = false;
    const auto& m = o.mem;
    const u8 asize = L->ptr;
    if (m.base == ZYDIS_REGISTER_RIP || m.base == ZYDIS_REGISTER_EIP)
        return addr_const(L, L->dc->an->prog->img.base + L->d->rva + L->d->in.length + (u64)m.disp.value);
    u32 sz, off;
    const int gb = m.base != ZYDIS_REGISTER_NONE ? gpr_of(m.base, &sz, &off) : -1;
    const int gi = m.index != ZYDIS_REGISTER_NONE ? gpr_of(m.index, &sz, &off) : -1;
    // Below an alloca only the stack pointer itself addresses stack slots (outgoing arguments); other registers hold
    // pointers into the allocated block, lifted as values.
    if (gb >= 0 && L->t.r[gb].kind == AV_SP && (gb == AR_SP || !sp_zone_of(L->t.r[gb].v)) &&
        (m.index == ZYDIS_REGISTER_NONE || (gi >= 0 && L->t.r[gi].kind == AV_CONST)) && m.type != ZYDIS_MEMOP_TYPE_VSIB) {
        *stack = true;
        *soff = L->t.r[gb].v + m.disp.value + (gi >= 0 ? L->t.r[gi].v * m.scale : 0);
        // below an alloca: addresses and accesses inside the allocated block go through its pointer
        if (dyn_usable(L, *soff) && (m.type == ZYDIS_MEMOP_TYPE_AGEN || (L->dyn_off_set && *soff >= L->dyn_off))) {
            *stack = false;
            return dyn_addr(L, *soff);
        }
        return stack_const(L, *soff);
    }
    u32 acc = NONE;
    if (m.base != ZYDIS_REGISTER_NONE) acc = zext(L, rd_reg(L, m.base), asize);
    if (m.index != ZYDIS_REGISTER_NONE && m.type != ZYDIS_MEMOP_TYPE_VSIB) {
        u32 x = zext(L, rd_reg(L, m.index), asize);
        if (m.scale > 1) x = bin(L, P_MUL, x, cst(L, m.scale, asize));
        acc = acc == NONE ? x : bin(L, P_ADD, acc, x);
    }
    if (acc == NONE) return addr_const(L, (u64)m.disp.value & pir_mask(asize));
    if (m.disp.value) acc = bin(L, P_ADD, acc, cst(L, (u64)m.disp.value, asize));
    return acc;
}

static u8 seg_of(const XOp& o) {
    return o.mem.segment == ZYDIS_REGISTER_FS ? 'f' : o.mem.segment == ZYDIS_REGISTER_GS ? 'g' : 0;
}

static u32 rd_mem(Lift* L, const XOp& o, u32 size) {
    bool stack;
    i64 off;
    const u32 a = mem_addr(L, o, &stack, &off);
    if (stack && !seg_of(o)) {
        if (off == 0 && size == L->ptr)
            return tmp_aux(L, P_INTRIN, L->ptr, 0, (u16)pir_name(L->f, "_ReturnAddress"), 0);
        return rd_stack(L, off, size);
    }
    return tmp_aux(L, P_LOAD, (u8)size, seg_of(o), 0, 2, a, L->mem);
}

static void wr_mem(Lift* L, const XOp& o, u32 v) {
    bool stack;
    i64 off;
    const u32 a = mem_addr(L, o, &stack, &off);
    if (stack && !seg_of(o)) { wr_stack(L, off, vsize(L, v), v); return; }
    const u32 op = emit(L, P_STORE, (u8)vsize(L, v), L->mem, 3, a, v, L->mem);
    L->f->ops.data[op].aux = seg_of(o);
}

static u32 opsize(const XOp& o) { return o.size / 8 ? o.size / 8 : 1; }

static u32 rd_sized(Lift* L, u32 i, u32 size) {
    const XOp& o = L->d->op[i];
    switch (o.type) {
        case ZYDIS_OPERAND_TYPE_REGISTER: return rd_reg(L, o.reg.value);
        case ZYDIS_OPERAND_TYPE_MEMORY: {
            if (o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) { bool s; i64 off; return mem_addr(L, o, &s, &off); }
            return rd_mem(L, o, size);
        }
        case ZYDIS_OPERAND_TYPE_IMMEDIATE:
        {
            // the constant remembers its operand (decompiler constant naming: user equates)
            const u32 c = cst(L, o.imm.is_signed ? (u64)o.imm.value.s : o.imm.value.u, size);
            L->f->vals.data[c].var = L->d->rva;
            L->f->vals.data[c].ver = (u16)i;
            return c;
        }
        default: return undef(L, size);
    }
}

static u32 rd(Lift* L, u32 i) { return rd_sized(L, i, opsize(L->d->op[i])); }

static void wr(Lift* L, u32 i, u32 v) {
    const XOp& o = L->d->op[i];
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) wr_reg(L, o.reg.value, v);
    else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) wr_mem(L, o, v);
}

// ---- flags ----

// Flags producer. Partial kinds (inc / dec / bt / adc / sbb) take the previous flags as s2, else s2 = `c`.
static void set_flags(Lift* L, u8 kind, u32 a, u32 b = NONE, u32 c = NONE) {
    const DInsn* d = L->d;
    if (!(d->fl_write & d->live_after)) return;
    const bool partial = kind == FK_INC || kind == FK_DEC || kind == FK_CF || kind == FK_ZF || kind == FK_ADC || kind == FK_SBB;
    const u32 op = emit(L, P_FLAGS, a != NONE ? (u8)vsize(L, a) : 1, L->flags, 3, a, b, partial ? L->flags : c);
    L->f->ops.data[op].aux = kind;
}

static u32 cond(Lift* L, u8 cc) { return tmp_aux(L, P_COND, 1, cc, 0, 1, L->flags); }

static u8 cc_of(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_SETO: case ZYDIS_MNEMONIC_CMOVO: return CC_O;
        case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_SETNO: case ZYDIS_MNEMONIC_CMOVNO: return CC_NO;
        case ZYDIS_MNEMONIC_JB: case ZYDIS_MNEMONIC_SETB: case ZYDIS_MNEMONIC_CMOVB: return CC_B;
        case ZYDIS_MNEMONIC_JNB: case ZYDIS_MNEMONIC_SETNB: case ZYDIS_MNEMONIC_CMOVNB: return CC_AE;
        case ZYDIS_MNEMONIC_JZ: case ZYDIS_MNEMONIC_SETZ: case ZYDIS_MNEMONIC_CMOVZ: return CC_E;
        case ZYDIS_MNEMONIC_JNZ: case ZYDIS_MNEMONIC_SETNZ: case ZYDIS_MNEMONIC_CMOVNZ: return CC_NE;
        case ZYDIS_MNEMONIC_JBE: case ZYDIS_MNEMONIC_SETBE: case ZYDIS_MNEMONIC_CMOVBE: return CC_BE;
        case ZYDIS_MNEMONIC_JNBE: case ZYDIS_MNEMONIC_SETNBE: case ZYDIS_MNEMONIC_CMOVNBE: return CC_A;
        case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_SETS: case ZYDIS_MNEMONIC_CMOVS: return CC_S;
        case ZYDIS_MNEMONIC_JNS: case ZYDIS_MNEMONIC_SETNS: case ZYDIS_MNEMONIC_CMOVNS: return CC_NS;
        case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_SETP: case ZYDIS_MNEMONIC_CMOVP: return CC_P;
        case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_SETNP: case ZYDIS_MNEMONIC_CMOVNP: return CC_NP;
        case ZYDIS_MNEMONIC_JL: case ZYDIS_MNEMONIC_SETL: case ZYDIS_MNEMONIC_CMOVL: return CC_L;
        case ZYDIS_MNEMONIC_JNL: case ZYDIS_MNEMONIC_SETNL: case ZYDIS_MNEMONIC_CMOVNL: return CC_GE;
        case ZYDIS_MNEMONIC_JLE: case ZYDIS_MNEMONIC_SETLE: case ZYDIS_MNEMONIC_CMOVLE: return CC_LE;
        case ZYDIS_MNEMONIC_JNLE: case ZYDIS_MNEMONIC_SETNLE: case ZYDIS_MNEMONIC_CMOVNLE: return CC_G;
        default: return 0xFF;
    }
}

// ---- intrinsics / unknown instructions ----

static const char* lower_name(Lift* L, const char* prefix, const char* s) {
    char buf[64];
    u32 n = (u32)snprintf(buf, sizeof(buf), "%s", prefix);
    for (; *s && n + 1 < sizeof(buf); ++s) buf[n++] = (*s >= 'A' && *s <= 'Z') ? (char)(*s + 32) : *s;
    buf[n] = 0;
    return arena_strdup(&L->dc->arena, buf, n);
}

// The intrinsic name of the instruction being lifted (intrin_names.cpp), else `__mnemonic`.
static const char* intrin_name(Lift* L, ZydisMnemonic m) {
    char buf[64];
    if (L->d && L->d->in.mnemonic == m)
        if (const char* n = x86_intrin_name(L->d, buf, sizeof(buf))) return n == buf ? arena_strdup(&L->dc->arena, buf, (u32)strlen(buf)) : n;
    return lower_name(L, "__", ZydisMnemonicGetString(m));
}

static bool side_effect_category(const XIn& in) {
    switch (in.meta.category) {
        case ZYDIS_CATEGORY_SYSTEM: case ZYDIS_CATEGORY_SYSCALL: case ZYDIS_CATEGORY_INTERRUPT: case ZYDIS_CATEGORY_IO:
        case ZYDIS_CATEGORY_IOSTRINGOP: case ZYDIS_CATEGORY_SEMAPHORE: case ZYDIS_CATEGORY_SYSRET: case ZYDIS_CATEGORY_RET:
        case ZYDIS_CATEGORY_UNCOND_BR: case ZYDIS_CATEGORY_COND_BR: case ZYDIS_CATEGORY_CALL:
            return true;
        default: return (in.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0;
    }
}

static bool skip_operand(const XOp& o) {
    if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    const ZydisRegisterClass cls = ZydisRegisterGetClass(o.reg.value);
    if (cls == ZYDIS_REGCLASS_FLAGS || cls == ZYDIS_REGCLASS_IP) return true;
    if (o.reg.value == ZYDIS_REGISTER_MXCSR) return true;      // not tracked: stmxcsr has no input of its own
    u32 s, off;
    return gpr_of(o.reg.value, &s, &off) == AR_SP && o.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN;
}

// Unknown / vector instruction: every written operand gets `name(read operands...)`.
static void lift_generic(Lift* L, const char* name = nullptr) {
    const DInsn* d = L->d;
    PirFunc* f = L->f;
    if (!name) name = intrin_name(L, d->in.mnemonic);
    const u16 nid = (u16)pir_name(f, name);
    u32 args[12];
    u32 n = 0;
    for (u32 i = 0; i < d->in.operand_count && n < 10; ++i) {
        const XOp& o = d->op[i];
        if (skip_operand(o) || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) {
            if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE || (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.type == ZYDIS_MEMOP_TYPE_AGEN))
                args[n++] = rd(L, i);
            continue;
        }
        args[n++] = rd(L, i);
    }
    // several outputs: later intrinsic ops must not see registers the earlier ones already wrote
    u32 nwrites = 0;
    for (u32 i = 0; i < d->in.operand_count; ++i)
        nwrites += !skip_operand(d->op[i]) && (d->op[i].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) &&
                   (d->op[i].type == ZYDIS_OPERAND_TYPE_REGISTER || d->op[i].type == ZYDIS_OPERAND_TYPE_MEMORY);
    if (nwrites > 1)
        for (u32 i = 0; i < n; ++i)
            if (f->vals.data[args[i]].kind == V_LOC) args[i] = tmp(L, P_COPY, f->vals.data[args[i]].size, 1, args[i]);
    bool wrote = false;
    // processor state that is no value of the IR (MXCSR, segment / control registers): reading or writing it is an
    // effect, ordered through memory (ldmxcsr was dropped as an unused value, two stmxcsr would merge across it)
    bool side = side_effect_category(d->in);
    for (u32 i = 0; i < d->in.operand_count; ++i) {
        const XOp& o = d->op[i];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const ZydisRegisterClass cls = ZydisRegisterGetClass(o.reg.value);
        if (o.reg.value == ZYDIS_REGISTER_MXCSR ||
            ((o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) && (cls == ZYDIS_REGCLASS_SEGMENT || cls == ZYDIS_REGCLASS_TABLE ||
                                                              cls == ZYDIS_REGCLASS_CONTROL || cls == ZYDIS_REGCLASS_DEBUG ||
                                                              cls == ZYDIS_REGCLASS_TEST)))
            side = true;
    }
    u32 out = 0;
    for (u32 i = 0; i < d->in.operand_count; ++i) {
        const XOp& o = d->op[i];
        if (skip_operand(o) || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER && o.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
        const u32 size = opsize(o);
        u32 a2[12];
        memcpy(a2, args, n * sizeof(u32));
        u32 m = n;
        const u32 dst = pir_new_val(f, V_SSA, (u8)(size > 255 ? 255 : size), NONE);
        // every further output its own name (same-named pure intrinsics with equal arguments would merge)
        char suffix[16];
        snprintf(suffix, sizeof(suffix), "_out%u", out + 1);
        const u16 id = out == 0 ? nid : (u16)pir_name(f, lower_name(L, name, suffix));
        if (side && out == 0) a2[m++] = L->mem;
        const u32 op = place(L, pir_op(f, P_INTRIN, (u8)(size > 255 ? 255 : size), dst, a2, m));
        f->ops.data[op].aux2 = id;
        if (side && out == 0) f->ops.data[op].flags |= OPF_SIDE;
        wr(L, i, dst);
        wrote = true;
        ++out;
    }
    if (!wrote) {
        args[n++] = L->mem;
        const u32 op = place(L, pir_op(f, P_INTRIN, 0, L->mem, args, n));
        f->ops.data[op].aux2 = nid;
        f->ops.data[op].flags |= OPF_SIDE;
    }
    if (d->fl_write & d->live_after) set_flags(L, FK_UNKNOWN, NONE);
}

static void intrin_side(Lift* L, const char* name, u32 n, const u32* args) {
    u32 a[8];
    for (u32 i = 0; i < n; ++i) a[i] = args[i];
    a[n++] = L->mem;
    const u32 op = place(L, pir_op(L->f, P_INTRIN, 0, L->mem, a, n));
    L->f->ops.data[op].aux2 = (u16)pir_name(L->f, name);
    L->f->ops.data[op].flags |= OPF_SIDE;
}

// Dynamic stack allocation into zone z: `p = _alloca(size)`; addresses below it then derive from p (dyn_addr).
static void lift_alloca(Lift* L, u32 z, u32 size) {
    PirFunc* f = L->f;
    // Peel a lone sub-register write into AR_AX in this block (`mov ax, ...; call _alloca_probe`) so the
    // uninitialized upper bytes don't survive as an __insert.
    if (size == loc_val(L, AR_AX) && L->blk < f->blocks.count) {
        const PirBlock& B = f->blocks.data[L->blk];
        u32 writes = 0, last_op = NONE;
        for (u32 k = 0; k < B.count; ++k) {
            const u32 oi = f->order.data[B.first + k];
            if (f->ops.data[oi].dst == size) { ++writes; last_op = oi; }
        }
        if (writes == 1 && last_op != NONE) {
            const PirOp& wo = f->ops.data[last_op];
            if (wo.kind == P_INSERT && wo.aux2 == 0 && wo.nsrc == 2) size = wo.src[1];
            else if (wo.kind == P_ZEXT && wo.nsrc == 1) size = wo.src[0];
        }
    }
    const u32 a[2] = { zext(L, size, L->ptr), L->mem };
    const u32 dst = pir_new_val(f, V_SSA, L->ptr, NONE);
    const u32 op = place(L, pir_op(f, P_INTRIN, L->ptr, dst, a, 2));
    f->ops.data[op].aux2 = (u16)pir_name(f, "_alloca");
    f->ops.data[op].flags |= OPF_SIDE;
    L->dyn_val = dst;
    L->dyn_zone = z;
    L->dyn_off_set = false;
    if (L->d->fl_write & L->d->live_after) set_flags(L, FK_UNKNOWN, NONE);
}

// ---- calls / returns ----

namespace {
struct CallSite {
    u8 kind;                        // CalleeKind
    u32 func;
    const Import* imp;
    Rva target;                     // function start / import slot / RVA_NONE
    u32 tval;                       // target value
    bool noreturn;
};
}  // namespace

static void lift_ret(Lift* L);

static ZydisRegister gpr_reg(Lift* L, u32 g, u32 size) {
    static const ZydisRegister r64[16] = {
        ZYDIS_REGISTER_RAX, ZYDIS_REGISTER_RCX, ZYDIS_REGISTER_RDX, ZYDIS_REGISTER_RBX, ZYDIS_REGISTER_RSP, ZYDIS_REGISTER_RBP,
        ZYDIS_REGISTER_RSI, ZYDIS_REGISTER_RDI, ZYDIS_REGISTER_R8, ZYDIS_REGISTER_R9, ZYDIS_REGISTER_R10, ZYDIS_REGISTER_R11,
        ZYDIS_REGISTER_R12, ZYDIS_REGISTER_R13, ZYDIS_REGISTER_R14, ZYDIS_REGISTER_R15 };
    static const ZydisRegister r32[16] = {
        ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_ECX, ZYDIS_REGISTER_EDX, ZYDIS_REGISTER_EBX, ZYDIS_REGISTER_ESP, ZYDIS_REGISTER_EBP,
        ZYDIS_REGISTER_ESI, ZYDIS_REGISTER_EDI, ZYDIS_REGISTER_R8D, ZYDIS_REGISTER_R9D, ZYDIS_REGISTER_R10D, ZYDIS_REGISTER_R11D,
        ZYDIS_REGISTER_R12D, ZYDIS_REGISTER_R13D, ZYDIS_REGISTER_R14D, ZYDIS_REGISTER_R15D };
    static const ZydisRegister r16[4] = { ZYDIS_REGISTER_AX, ZYDIS_REGISTER_CX, ZYDIS_REGISTER_DX, ZYDIS_REGISTER_BX };
    static const ZydisRegister r8[4] = { ZYDIS_REGISTER_AL, ZYDIS_REGISTER_CL, ZYDIS_REGISTER_DL, ZYDIS_REGISTER_BL };
    (void)L;
    if (size == 8) return r64[g & 15];
    if (size == 4) return r32[g & 15];
    if (size == 2) return r16[g & 3];
    return r8[g & 3];
}

static bool escaped_range(Lift* L, i64 lo, i64 hi);

// Stack arguments at a call: `min` slots (what the callee reads), extended over the slots stored since the previous
// call when `extend`; a stored double / int64 covers two x86 slots and is read as one argument. The extension stops
// at a local whose address is taken (the outgoing area doubles as locals when no call needs stack arguments:
// `mov [rsp+20h], 0; lea r9, [rsp+20h]`). `widths`: how wide the callee reads each slot (summary), when known.
static u32 call_stack_args(Lift* L, const CallConvDesc* cc, i64 sp, u32 min, bool extend, u32* args, u32* n,
                           const u8* widths = nullptr) {
    u32 added = 0;
    for (u32 k = 0; k < 16 && *n < 44;) {
        const i64 off = sp + cc->home_space + (i64)k * cc->ptr_size;
        u32 wsz = 0;
        bool local = false;
        for (u32 j = 0; j < L->nwritten; ++j)
            if (L->written[j] == (i32)off && L->wsize[j] > wsz) {
                wsz = L->wsize[j];
                // x86: arguments pushed (or stored below the frame) for this call end where the frame's own locals
                // begin; a `mov [esp+n], x` there was a local's store (`volatile` spill), not an argument
                local = !L->x64 && !L->wpush[j] && sp < L->frame_lo && off >= L->frame_lo;
            }
        if (local && k >= min) break;
        // a narrower store (`mov dword ptr [rsp+0x28], 0x104`) passes that width: the rest of the slot is stale; so
        // does a callee reading only the low bytes (stores in another block: `mov dword ptr [rsp+0x20], 4` before a join)
        u32 sz = wsz > cc->ptr_size && wsz <= 8 ? wsz : wsz && wsz < cc->ptr_size ? wsz : cc->ptr_size;
        if (widths && widths[k] && widths[k] < sz && sz <= cc->ptr_size) sz = widths[k];
        if (k >= min && (!(extend && wsz) || escaped_range(L, off, off + sz))) break;
        args[(*n)++] = rd_stack(L, off, sz);
        ++added;
        k += sz > cc->ptr_size ? sz / cc->ptr_size : 1;
    }
    return added;
}

// GraalVM SubstrateVM internal Java methods use the Graal x64 calling convention (ACC_GRAAL64 on Windows,
// ACC_GRAAL64_SYSV on Linux/macOS); exports, imports, CRT startup, and IsolateEnterStub__* keep the platform ABI.
static bool is_graal_internal_func(const Analysis* a, u32 func) {
    const Program* p = a->prog;
    const GvmInfo* g = p->gvm;
    if (!g || p->img.arch != ARCH_X64 || func >= a->func_count) return false;
    const Func& fn = a->funcs[func];
    if (fn.flags & (FN_ENTRY | FN_EXPORT | FN_THUNK | FN_SIG)) return false;
    const char* name = fn.name;
    if (!name) {
        if (const Symbol* s = program_symbol_at(p, fn.start)) name = s->display ? s->display : s->name;
    }
    if (name && name[0]) {
        if (!strncmp(name, "IsolateEnterStub__", 18) || !strncmp(name, "graal_", 6) ||
            !strcmp(name, "main") || !strcmp(name, "wmain") || !strcmp(name, "WinMain") ||
            !strcmp(name, "DllMain") || !strncmp(name, "__", 2))
            return false;
        if (strstr(name, "::") || strchr(name, '$') || strchr(name, '.')) return true;
    }
    return g->code_size && fn.start >= g->code_start && fn.start < g->code_start + g->code_size;
}

static const CallConvDesc* graal_func_cc(const Decompiler* dc, u32 func) {
    if (is_graal_internal_func(dc->an, func))
        return abi_cc(dc->an->prog->img.abi == ABI_WIN64 ? ACC_GRAAL64 : ACC_GRAAL64_SYSV);
    return abi_cc(dc->cc);
}

// Call arguments: from the prototype, the callee summary, or every candidate register (pruned after SSA by
// pir_prune_calls) plus the stack slots written since the previous call.
static void lift_call_site(Lift* L, const CallSite& cs, bool tail) {
    PirFunc* f = L->f;
    Decompiler* dc = L->dc;
    const CallConvDesc* cc = f->cc;
    // variadic prototypes only fix the return type: arguments come from the stores before the call
    const DecompProto* proto = decomp_proto_ref(dc, cs.target);
    const bool has_proto = proto && proto->nargs != 0xFF && !proto->variadic;
    const FuncSummary* sum = cs.kind == CALLEE_FUNC ? decomp_summary(dc, cs.func) : nullptr;
    if (sum && sum->state != 2) sum = nullptr;
    const CallConvDesc* ccc = has_proto && proto->cc != ACC_DEFAULT ? abi_cc((AbiCc)proto->cc)
                            : cs.kind == CALLEE_IMPORT              ? abi_cc(dc->cc)
                            : cs.kind == CALLEE_FUNC                ? graal_func_cc(dc, cs.func)
                                                                    : cc;

    u32 args[48];
    u32 n = 0;
    args[n++] = cs.tval;
    args[n++] = L->mem;
    u32 nreg = 0, nstack = 0;
    // stack arguments start above the return address the call pushes; a tail jump reuses the caller's own one
    const i64 sp = (L->t.r[AR_SP].kind == AV_SP ? L->t.r[AR_SP].v : 0) + (tail ? (i64)cc->ptr_size : 0);
    const bool sp_ok = L->t.r[AR_SP].kind == AV_SP;
    // Register argument list for this callee: the cc's, or ecx / edx for x86 thiscall / fastcall summaries.
    static const u8 fast[2] = { AR_CX, AR_DX };
    const u8* iregs = ccc->int_args;
    u32 niregs = ccc->int_arg_count;
    if (!niregs && sum && sum->int_args) { iregs = fast; niregs = 2; }
    // register arguments a summary asks for: Win64 stack arguments come after all four register positions
    const u32 sum_nr = !sum ? 0 : ccc->positional && sum->stack_args ? niregs : sum->int_args < niregs ? sum->int_args : niregs;
    if (has_proto) {
        u32 regi = 0, flti = 0;
        for (u32 i = 0; i < proto->nargs && n < 40; ++i) {
            const bool fl = proto->arg_kind[i] == ARGK_FLOAT;
            const u32 sz = proto->arg_size[i] ? proto->arg_size[i] : ccc->ptr_size;
            const u32 pos = ccc->positional ? i : (fl ? flti : regi);
            if (fl && pos < ccc->float_arg_count) {
                args[n++] = trunc(L, loc_val(L, ccc->float_args[pos]), sz > 8 ? 8 : sz);
                ++flti;
            } else if (!fl && pos < niregs) {
                args[n++] = trunc(L, loc_val(L, iregs[pos]), sz > ccc->ptr_size ? ccc->ptr_size : sz);
                ++regi;
            } else {
                args[n++] = sp_ok ? rd_stack(L, sp + ccc->home_space + (i64)nstack * ccc->ptr_size, sz <= 4 ? 4 : sz)
                                  : undef(L, sz);
                nstack += sz > ccc->ptr_size ? sz / ccc->ptr_size : 1;
            }
        }
    } else if (sum) {
        const u32 nr = sum_nr;
        for (u32 i = 0; i < nr; ++i) {
            const bool fl = ccc->positional && ((sum->float_mask >> i) & 1);
            const u32 w = i < 6 && sum->int_width[i] && sum->int_width[i] < ccc->ptr_size ? sum->int_width[i] : ccc->ptr_size;
            args[n++] = fl ? trunc(L, loc_val(L, ccc->float_args[i]), 8) : trunc(L, loc_val(L, iregs[i]), w);
        }
        if (!ccc->positional)
            for (u32 i = 0; i < ccc->float_arg_count && i < 8; ++i)
                if ((sum->float_mask >> i) & 1) args[n++] = trunc(L, loc_val(L, ccc->float_args[i]), 8);
        // variadic callees read fewer stack slots than the caller stores: take the slots written for this call too
        if (sp_ok) nstack = call_stack_args(L, ccc, sp, sum->stack_args, sum->variadic != 0, args, &n, sum->stack_width);
    } else {
        // Unknown callee: all register candidates (pruned after SSA) + stack slots written since the last call.
        for (u32 i = 0; i < niregs; ++i) args[n++] = loc_val(L, iregs[i]);
        nreg = niregs;
        for (u32 i = 0; i < ccc->float_arg_count; ++i) args[n++] = loc_val(L, ccc->float_args[i]);
        if (sp_ok) nstack = call_stack_args(L, ccc, sp, 0, true, args, &n);
    }
    const u32 op = place(L, pir_op(f, P_CALL, 0, L->mem, args, n));
    vec_push(&f->call_masks, (u64)op);                 // which argument registers this call site set up
    vec_push(&f->call_masks, L->wmask);
    L->wmask = 0;
    L->blk_call = true;
    PirOp& o = f->ops.data[op];
    // pruning info: 0x80 = exact (prototype), 0x81 = exact from a summary (aux2 = register arguments to narrow),
    // else the number of integer candidates (aux2 = float candidates | stack arguments << 8)
    o.aux = has_proto ? 0x80 : sum ? 0x81 : (u8)nreg;
    o.aux2 = (u16)(has_proto ? 0 : sum ? sum_nr : ccc->float_arg_count | (nstack << 8));
    if (cs.noreturn) o.flags |= OPF_NORET;
    if (tail) o.flags |= OPF_TAIL;
    L->nwritten = 0;
    if (cs.noreturn) return;

    // Outputs and clobbers.
    // A prototype's return type sizes the int output (`int f()` leaves the upper half of rax undefined) or removes it.
    const bool known_ret = proto && proto->nargs != 0xFF && proto->ret != RET_UNKNOWN;
    const u32 ret = ccc->ret_int;
    // x86: does the call return in st0 (callee code or the caller popping it)?
    bool x87 = false;
    if (!L->x64 && L->d) {
        const u32 rest = (u32)(L->c->insns + L->c->count - (L->d + 1));
        u32 lim = 0;
        while (lim < rest && lim < 32 && L->d[1 + lim].rva > L->d->rva) ++lim;
        x87 = track_call_returns_x87(dc, L->d, L->d + 1, lim);
    }
    // a callee returning in st0 leaves eax undefined: reading it is no second result of the call
    const bool x87_only = !known_ret && (x87 || (sum && sum->ret == RET_X87));
    // volatile registers the callee never writes (on any path, its callees included) keep their value
    const u64 keep = sum ? ccc->volatile_mask & ~sum->written : 0;
    L->kept_ret = (u8)((!known_ret && ((keep >> ret) & 1) ? 1 : 0) |
                       (ccc->ret_float != AR_ST0 && !known_ret && ((keep >> ccc->ret_float) & 1) ? 2 : 0) |
                       (!L->x64 && !known_ret && ((keep >> AR_DX) & 1) ? 4 : 0));
    u32 r;
    if (!known_ret && ((keep >> ret) & 1)) {
        // eax untouched: no result
    } else if ((known_ret && proto->ret != RET_INT) || x87_only) {
        emit(L, P_UNDEF, L->ptr, loc_val(L, (u16)ret), 0);
    } else if (known_ret && proto->ret_size && proto->ret_size < L->ptr) {
        r = tmp_aux(L, P_CALLOUT, proto->ret_size, CO_INT, 0, 1, L->mem);
        emit(L, P_ZEXT, L->ptr, loc_val(L, (u16)ret), 1, r);
    } else {
        r = tmp_aux(L, P_CALLOUT, L->ptr, CO_INT, 0, 1, L->mem);
        emit(L, P_COPY, L->ptr, loc_val(L, (u16)ret), 1, r);
    }
    if (!L->x64 && !((keep >> AR_DX) & 1)) {
        r = tmp_aux(L, P_CALLOUT, 4, CO_INT_HI, 0, 1, L->mem);
        emit(L, P_COPY, 4, loc_val(L, AR_DX), 1, r);
        L->edx_state = 0;
    }
    if (ccc->ret_float != AR_ST0 && known_ret && proto->ret != RET_FLOAT) {
        const u32 lv = loc_val(L, ccc->ret_float);        // a prototype returning no float leaves xmm0 clobbered
        emit(L, P_UNDEF, (u8)L->f->vals.data[lv].size, lv, 0);
    } else if (ccc->ret_float != AR_ST0 && !(!known_ret && ((keep >> ccc->ret_float) & 1))) {
        r = tmp_aux(L, P_CALLOUT, 16, CO_FLOAT, 0, 1, L->mem);
        emit(L, P_ZEXT, 64, loc_val(L, ccc->ret_float), 1, r);
    }
    for (u32 i = 0; i < 48; ++i) {
        if (!abi_is_volatile(ccc, (u8)i) || i == ret || (!L->x64 && i == AR_DX) || i == ccc->ret_float || ((keep >> i) & 1)) continue;
        const u32 lv = loc_val(L, (u16)i);
        emit(L, P_UNDEF, (u8)L->f->vals.data[lv].size, lv, 0);
    }
    if (x87) {
        r = tmp_aux(L, P_CALLOUT, 8, CO_X87, 0, 1, L->mem);
        emit(L, P_COPY, 8, loc_val(L, (u16)x87_reg(L, -1)), 1, r);
    }
    if (tail) lift_ret(L);
}

// `call r8` after `mov r8, [__guard_dispatch_icall_fptr]` in the same block: the CFG / XFG dispatch with the target in
// rax, r8 is no argument. Returns the register, or -1.
static int dispatch_reg(Lift* L) {
    const DInsn* d = L->d;
    u32 s, off;
    const int g = d->op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(d->op[0].reg.value, &s, &off) : -1;
    const Image* img = &L->dc->an->prog->img;
    if (g < 0 || (!img->guard_dispatch_slot && !img->guard_xfg_dispatch_slot)) return -1;
    const DInsn* first = L->c->insns + L->c->blk_insn[L->blk];
    for (const DInsn* p = d; p-- > first;) {
        if (!p->ok) return -1;
        if (!((p->wr >> g) & 1)) continue;
        const bool slot = p->target != RVA_NONE && (p->target == img->guard_dispatch_slot || p->target == img->guard_xfg_dispatch_slot);
        return p->in.mnemonic == ZYDIS_MNEMONIC_MOV && p->op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && slot ? g : -1;
    }
    return -1;
}

// `call rdi` after `mov rdi, [__imp_X]` in the same block (an import called more than once, its address kept in a
// register): the import itself, so the call gets its name and prototype. Null otherwise.
static const Import* register_import(Lift* L) {
    const DInsn* d = L->d;
    u32 s, off;
    const int g = d->op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(d->op[0].reg.value, &s, &off) : -1;
    if (g < 0 || s != L->ptr) return nullptr;
    const DInsn* first = L->c->insns + L->c->blk_insn[L->blk];
    for (const DInsn* p = d; p-- > first;) {
        if (!p->ok) return nullptr;
        if (!((p->wr >> g) & 1)) continue;
        if (p->in.mnemonic != ZYDIS_MNEMONIC_MOV || p->op[1].type != ZYDIS_OPERAND_TYPE_MEMORY || p->target == RVA_NONE) return nullptr;
        const Import* imp = import_at(L->dc, p->target);
        return imp && !imp->delayed ? imp : nullptr;
    }
    return nullptr;
}

static void lift_call(Lift* L, bool tail) {
    const DInsn* d = L->d;
    CallSite cs = {};
    cs.kind = callee_of(L->dc, d, &cs.func, &cs.imp);
    cs.target = RVA_NONE;
    if (cs.kind == CALLEE_CHKSTK) {
        // x86 __alloca_probe with a size only known at run time moves esp itself
        if (const u32 z = track_dyn_alloc(L->dc, L->c, &L->t, d)) lift_alloca(L, z, loc_val(L, AR_AX));
        return;
    }
    if (cs.kind == CALLEE_SEH_PROLOG) { L->nwritten = 0; return; }
    if (cs.kind == CALLEE_SEH_EPILOG) {
        L->nwritten = 0;
        if (tail) lift_ret(L);
        return;
    }
    if (cs.kind == CALLEE_COOKIE && !L->dc->opt.no_idioms) return;
    if (cs.kind == CALLEE_GUARD_CHECK) return;     // CFG target check: preserves the registers (x86 then calls ecx)
    const u64 base = L->dc->an->prog->img.base;
    int dreg = -1;
    if (cs.kind == CALLEE_GUARD_DISPATCH) {
        cs.tval = loc_val(L, AR_AX);            // CFG dispatch: the call goes to the target in rax
    } else if (cs.kind == CALLEE_UNKNOWN && (dreg = dispatch_reg(L)) >= 0) {
        cs.kind = CALLEE_GUARD_DISPATCH;
        cs.tval = loc_val(L, AR_AX);
        L->wmask &= ~(1ull << dreg);            // holds the dispatch function: not set up as an argument
    } else if (cs.kind == CALLEE_IMPORT || (cs.kind == CALLEE_UNKNOWN && (cs.imp = register_import(L)) != nullptr)) {
        cs.kind = CALLEE_IMPORT;
        cs.target = cs.imp->iat;
        cs.tval = tmp(L, P_LOAD, L->ptr, 2, addr_const(L, base + cs.target), L->mem);
    } else if (d->op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE && d->target != RVA_NONE) {
        cs.target = d->target;
        cs.tval = addr_const(L, base + d->target);
    } else {
        cs.tval = rd(L, 0);
        cs.tval = zext(L, cs.tval, L->ptr);
    }
    cs.noreturn = d->flow == FLOW_CALL_NORET;
    if (cs.kind == CALLEE_FUNC && (L->dc->an->funcs[cs.func].flags & FN_NORETURN)) cs.noreturn = true;
    if (const DecompProto* p = decomp_proto_ref(L->dc, cs.target))
        if (p->noreturn) cs.noreturn = true;
    if (tail) cs.noreturn = false;
    lift_call_site(L, cs, tail);
}

static void lift_ret(Lift* L) {
    PirFunc* f = L->f;
    u32 s[4];
    u32 n = 0;
    s[n++] = loc_val(L, AR_AX);
    s[n++] = f->cc->ret_float != AR_ST0 ? loc_val(L, f->cc->ret_float) : NONE;
    s[n++] = !L->x64 && L->t.ftop == -1 ? loc_val(L, (u16)x87_reg(L, 0)) : NONE;
    if (!L->x64) s[n++] = loc_val(L, AR_DX);
    const u32 op = place(L, pir_op(f, P_RET, 0, NONE, s, n));
    // aux: eax (1) / xmm0 (2) / edx (4) only survived a call that left them alone;
    // x86 edx in this block: (8) read after write (scratch), (16) written and unread after.
    u8 stale = 0;
    if (L->blk_call) {
        if ((L->kept_ret & 1) && !((L->wmask >> AR_AX) & 1)) stale |= 1;
        if ((L->kept_ret & 2) && !((L->wmask >> f->cc->ret_float) & 1)) stale |= 2;
        if (!L->x64 && (L->kept_ret & 4) && !((L->wmask >> AR_DX) & 1)) stale |= 4;
    }
    if (!L->x64) {
        if (L->edx_state == 2) stale |= 8;
        else if (L->edx_state == 1) stale |= 16;
    }
    if (op != NONE) f->ops.data[op].aux = stale;
}

// ---- x87 ----

static u32 f64v(Lift* L, u32 v) {
    if (vsize(L, v) == 8) return v;
    return tmp(L, P_F2F, 8, 1, v);
}

static bool lift_x87(Lift* L) {
    const DInsn* d = L->d;
    const XIn& in = d->in;
    const XOp* op = d->op;
    const u32 nvis = in.operand_count_visible;
    auto st = [&](int i) { return loc_val(L, (u16)x87_reg(L, i)); };
    auto set_st = [&](int i, u32 v) { emit(L, P_COPY, 8, st(i), 1, v); };
    auto fconst = [&](f64 x) { u64 b; memcpy(&b, &x, 8); return cst(L, b, 8); };
    u16 fop = 0;
    bool rev = false, intsrc = false;
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_FLD: {
            const u32 v = op[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? f64v(L, rd(L, 0)) : st(op[0].reg.value - ZYDIS_REGISTER_ST0);
            set_st(-1, v);
            return true;
        }
        case ZYDIS_MNEMONIC_FILD: set_st(-1, tmp(L, P_I2F, 8, 1, rd(L, 0))); return true;
        case ZYDIS_MNEMONIC_FLDZ: set_st(-1, fconst(0.0)); return true;
        case ZYDIS_MNEMONIC_FLD1: set_st(-1, fconst(1.0)); return true;
        case ZYDIS_MNEMONIC_FLDPI: set_st(-1, fconst(3.14159265358979323846)); return true;
        case ZYDIS_MNEMONIC_FLDL2E: set_st(-1, fconst(1.4426950408889634)); return true;
        case ZYDIS_MNEMONIC_FLDLN2: set_st(-1, fconst(0.6931471805599453)); return true;
        case ZYDIS_MNEMONIC_FLDLG2: set_st(-1, fconst(0.3010299956639812)); return true;
        case ZYDIS_MNEMONIC_FLDL2T: set_st(-1, fconst(3.3219280948873622)); return true;
        case ZYDIS_MNEMONIC_FST: case ZYDIS_MNEMONIC_FSTP: {
            if (op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                const u32 sz = opsize(op[0]);
                u32 v = st(0);
                if (sz != 8) v = tmp(L, P_F2F, (u8)(sz == 4 ? 4 : 8), 1, v);
                wr(L, 0, v);
            } else {
                set_st(op[0].reg.value - ZYDIS_REGISTER_ST0, st(0));
            }
            return true;
        }
        case ZYDIS_MNEMONIC_FIST: case ZYDIS_MNEMONIC_FISTP:
            wr(L, 0, tmp(L, P_F2IR, (u8)opsize(op[0]), 1, st(0)));
            return true;
        case ZYDIS_MNEMONIC_FISTTP:
            wr(L, 0, tmp(L, P_F2I, (u8)opsize(op[0]), 1, st(0)));
            return true;
        case ZYDIS_MNEMONIC_FCHS: set_st(0, tmp(L, P_FNEG, 8, 1, st(0))); return true;
        case ZYDIS_MNEMONIC_FABS: set_st(0, tmp(L, P_FABS, 8, 1, st(0))); return true;
        case ZYDIS_MNEMONIC_FSQRT: set_st(0, tmp(L, P_FSQRT, 8, 1, st(0))); return true;
        case ZYDIS_MNEMONIC_FXCH: {
            const int i = nvis ? (int)(op[nvis - 1].reg.value - ZYDIS_REGISTER_ST0) : 1;
            const u32 a = st(0), b = st(i);
            const u32 ta = tmp(L, P_COPY, 8, 1, a);
            set_st(0, b);
            set_st(i, ta);
            return true;
        }
        case ZYDIS_MNEMONIC_FCOMI: case ZYDIS_MNEMONIC_FCOMIP: case ZYDIS_MNEMONIC_FUCOMI: case ZYDIS_MNEMONIC_FUCOMIP:
            set_flags(L, FK_FCMP, st(0), st(op[nvis - 1].reg.value - ZYDIS_REGISTER_ST0));
            return true;
        case ZYDIS_MNEMONIC_FLDCW: {
            const u32 v = rd(L, 0);
            intrin_side(L, "__fldcw", 1, &v);
            return true;
        }
        case ZYDIS_MNEMONIC_FNSTCW: {
            const u32 v = tmp_aux(L, P_INTRIN, 2, 0, (u16)pir_name(L->f, "__fnstcw"), 1, L->mem);
            L->f->ops.data[L->f->vals.data[v].def].flags |= OPF_SIDE;
            wr(L, 0, v);
            return true;
        }
        case ZYDIS_MNEMONIC_FWAIT: case ZYDIS_MNEMONIC_FNINIT: case ZYDIS_MNEMONIC_FNCLEX:
        case ZYDIS_MNEMONIC_FFREE: case ZYDIS_MNEMONIC_FFREEP: case ZYDIS_MNEMONIC_FINCSTP: case ZYDIS_MNEMONIC_FDECSTP:
        case ZYDIS_MNEMONIC_FNOP:
            return true;
        case ZYDIS_MNEMONIC_FADD: case ZYDIS_MNEMONIC_FADDP: fop = P_FADD; break;
        case ZYDIS_MNEMONIC_FIADD: fop = P_FADD; intsrc = true; break;
        case ZYDIS_MNEMONIC_FSUB: case ZYDIS_MNEMONIC_FSUBP: fop = P_FSUB; break;
        case ZYDIS_MNEMONIC_FISUB: fop = P_FSUB; intsrc = true; break;
        case ZYDIS_MNEMONIC_FSUBR: case ZYDIS_MNEMONIC_FSUBRP: fop = P_FSUB; rev = true; break;
        case ZYDIS_MNEMONIC_FISUBR: fop = P_FSUB; rev = true; intsrc = true; break;
        case ZYDIS_MNEMONIC_FMUL: case ZYDIS_MNEMONIC_FMULP: fop = P_FMUL; break;
        case ZYDIS_MNEMONIC_FIMUL: fop = P_FMUL; intsrc = true; break;
        case ZYDIS_MNEMONIC_FDIV: case ZYDIS_MNEMONIC_FDIVP: fop = P_FDIV; break;
        case ZYDIS_MNEMONIC_FIDIV: fop = P_FDIV; intsrc = true; break;
        case ZYDIS_MNEMONIC_FDIVR: case ZYDIS_MNEMONIC_FDIVRP: fop = P_FDIV; rev = true; break;
        case ZYDIS_MNEMONIC_FIDIVR: fop = P_FDIV; rev = true; intsrc = true; break;
        default: return false;
    }
    // Arithmetic: memory form `op m` = st0 op m; register forms `op st(i), st(j)`.
    int dst = 0;
    u32 src;
    if (nvis >= 1 && op[nvis - 1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
        src = rd(L, nvis - 1);
        src = intsrc ? tmp(L, P_I2F, 8, 1, src) : f64v(L, src);
    } else if (nvis >= 2) {
        dst = (int)(op[0].reg.value - ZYDIS_REGISTER_ST0);
        src = st((int)(op[1].reg.value - ZYDIS_REGISTER_ST0));
    } else {
        dst = 1;                    // faddp with no operands: st(1) = st(1) op st(0)
        src = st(0);
    }
    const u32 a = st(dst);
    set_st(dst, rev ? tmp(L, fop, 8, 2, src, a) : tmp(L, fop, 8, 2, a, src));
    return true;
}

// ---- SSE / AVX scalar ----

static bool is_vex(const DInsn* d) {
    return d->in.encoding == ZYDIS_INSTRUCTION_ENCODING_VEX || d->in.encoding == ZYDIS_INSTRUCTION_ENCODING_EVEX;
}

// Low `size` bytes of operand i (register: TRUNC of the vector register; memory: load of `size`).
static u32 low(Lift* L, u32 i, u32 size) {
    const XOp& o = L->d->op[i];
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) return rd_mem(L, o, size);
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) return trunc(L, rd_reg(L, o.reg.value), size);
    return rd_sized(L, i, size);
}

// Writes a scalar result into the low part of vector register operand 0 (legacy: merge with op 0; VEX: with op 1).
static void wr_scalar(Lift* L, u32 v) {
    const DInsn* d = L->d;
    const XOp& o = d->op[0];
    if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) { wr(L, 0, v); return; }
    // The other lanes of a scalar result are treated as don't-care (zero): compilers never read them back for
    // scalar code, and it keeps float variables plain `double`s instead of vector merges.
    u32 size;
    const u16 reg = other_reg(L, o.reg.value, &size);
    if (reg == PR_NONE) return;
    emit(L, P_ZEXT, 64, loc_val(L, reg), 1, v);
    L->wmask |= 1ull << reg;
}

// FMA (vfmadd / vfmsub / vfnmadd / vfnmsub / vfmaddsub / vfmsubadd, forms 132 / 213 / 231). The form only decides
// which operand is the addend: 132 = op0 * op2 + op1, 213 = op0 * op1 + op2, 231 = op1 * op2 + op0. Scalars become
// C's fma / fmaf (negated operands for the sub / negated forms: exact), packed forms the _mm_fmadd_ps family.
static bool lift_fma(Lift* L) {
    const DInsn* d = L->d;
    const char* s = ZydisMnemonicGetString(d->in.mnemonic);
    if (!s || strncmp(s, "vf", 2) || d->in.operand_count_visible != 3 || d->op[0].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
    s += 2;
    const bool nmul = *s == 'n';
    if (nmul) ++s;
    char opn[12];
    u32 n = 0;
    while (*s >= 'a' && *s <= 'z' && n + 1 < sizeof(opn)) opn[n++] = *s++;
    opn[n] = 0;
    if (strcmp(opn, "madd") && strcmp(opn, "msub") && strcmp(opn, "maddsub") && strcmp(opn, "msubadd")) return false;
    if ((s[0] != '1' && s[0] != '2') || !s[1] || !s[2]) return false;
    const char form[4] = { s[0], s[1], s[2], 0 };
    const char* ty = s + 3;
    const bool scalar = !strcmp(ty, "ss") || !strcmp(ty, "sd");
    if (!scalar && strcmp(ty, "ps") && strcmp(ty, "pd")) return false;
    if (nmul && n > 4) return false;
    u32 x, y, z;                                    // operand indexes: x * y + z
    if (!strcmp(form, "132")) { x = 0; y = 2; z = 1; }
    else if (!strcmp(form, "213")) { x = 0; y = 1; z = 2; }
    else if (!strcmp(form, "231")) { x = 1; y = 2; z = 0; }
    else return false;
    PirFunc* f = L->f;
    if (scalar) {
        if (n != 4) return false;
        const u32 fs = ty[1] == 's' ? 4 : 8;
        u32 a = low(L, x, fs), b = low(L, y, fs), c = low(L, z, fs);
        if (nmul) a = tmp(L, P_FNEG, (u8)fs, 1, a);
        if (opn[1] == 's') c = tmp(L, P_FNEG, (u8)fs, 1, c);
        const u16 nid = (u16)pir_name(f, fs == 4 ? "fmaf" : "fma");
        wr_scalar(L, tmp_aux(L, P_INTRIN, (u8)fs, 0, nid, 3, a, b, c));
        return true;
    }
    const u32 w = opsize(d->op[0]);
    char name[40];
    snprintf(name, sizeof(name), "%s_f%s%s_%s", w >= 64 ? "_mm512" : w >= 32 ? "_mm256" : "_mm", nmul ? "n" : "", opn, ty);
    const u16 nid = (u16)pir_name(f, arena_strdup(&L->dc->arena, name, (u32)strlen(name)));
    const u32 a = rd(L, x), b = rd(L, y), c = rd(L, z);
    wr(L, 0, tmp_aux(L, P_INTRIN, (u8)(w > 255 ? 255 : w), 0, nid, 3, a, b, c));
    return true;
}

static bool lift_sse(Lift* L) {
    const DInsn* d = L->d;
    const XIn& in = d->in;
    const XOp* op = d->op;
    const u32 nvis = in.operand_count_visible;
    const bool vex = is_vex(d);
    const u32 s1 = nvis >= 3 && vex ? 1 : 0;     // first source (VEX 3-operand forms)
    const u32 s2 = nvis - 1;                     // last source
    u16 fop = 0;
    u32 fs = 0;
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_MOVSS: case ZYDIS_MNEMONIC_VMOVSS: fs = 4; [[fallthrough]];
        case ZYDIS_MNEMONIC_MOVSD: case ZYDIS_MNEMONIC_VMOVSD: {
            if (in.meta.category == ZYDIS_CATEGORY_STRINGOP) return false;
            if (!fs) fs = 8;
            if (op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) { wr(L, 0, low(L, s2, fs)); return true; }
            if (op[s2].type == ZYDIS_OPERAND_TYPE_MEMORY) { wr_reg(L, op[0].reg.value, zext(L, low(L, s2, fs), 16)); return true; }
            wr_scalar(L, low(L, s2, fs));
            return true;
        }
        case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVAPD: case ZYDIS_MNEMONIC_MOVUPD:
        case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVDQU: case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVUPS:
        case ZYDIS_MNEMONIC_VMOVAPD: case ZYDIS_MNEMONIC_VMOVUPD: case ZYDIS_MNEMONIC_VMOVDQA: case ZYDIS_MNEMONIC_VMOVDQU:
        case ZYDIS_MNEMONIC_LDDQU: case ZYDIS_MNEMONIC_MOVNTDQ: case ZYDIS_MNEMONIC_MOVNTPS: case ZYDIS_MNEMONIC_VMOVNTDQ:
        case ZYDIS_MNEMONIC_VMOVDQU8: case ZYDIS_MNEMONIC_VMOVDQU64: case ZYDIS_MNEMONIC_VMOVDQU32:
        case ZYDIS_MNEMONIC_MOVNTPD: case ZYDIS_MNEMONIC_VMOVNTPS: case ZYDIS_MNEMONIC_VMOVNTPD: case ZYDIS_MNEMONIC_MOVNTDQA:
        case ZYDIS_MNEMONIC_VMOVNTDQA: case ZYDIS_MNEMONIC_MOVNTI: case ZYDIS_MNEMONIC_VLDDQU:
            if (nvis != 2) return false;
            if (op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                ZydisRegisterGetClass(op[1].reg.value) == ZYDIS_REGCLASS_MASK) return false;
            wr(L, 0, rd(L, 1));                     // non-temporal hints change nothing the code can observe
            return true;
        case ZYDIS_MNEMONIC_MOVLPS: case ZYDIS_MNEMONIC_MOVLPD: case ZYDIS_MNEMONIC_MOVHPS: case ZYDIS_MNEMONIC_MOVHPD:
        case ZYDIS_MNEMONIC_VMOVLPS: case ZYDIS_MNEMONIC_VMOVLPD: case ZYDIS_MNEMONIC_VMOVHPS: case ZYDIS_MNEMONIC_VMOVHPD: {
            // 8 bytes into / out of one half of an xmm register
            const u32 half = in.mnemonic == ZYDIS_MNEMONIC_MOVHPS || in.mnemonic == ZYDIS_MNEMONIC_MOVHPD ||
                             in.mnemonic == ZYDIS_MNEMONIC_VMOVHPS || in.mnemonic == ZYDIS_MNEMONIC_VMOVHPD ? 8 : 0;
            if (op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                if (op[s2].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
                wr(L, 0, trunc(L, rd_reg(L, op[s2].reg.value), 8, half));
                return true;
            }
            if (op[0].type != ZYDIS_OPERAND_TYPE_REGISTER || op[s2].type != ZYDIS_OPERAND_TYPE_MEMORY ||
                op[s1].type != ZYDIS_OPERAND_TYPE_REGISTER) return false;
            const u32 base = trunc(L, rd_reg(L, op[s1].reg.value), 16);
            const u32 r = tmp_aux(L, P_INSERT, 16, 0, (u16)half, 2, base, rd_mem(L, op[s2], 8));
            wr_reg(L, op[0].reg.value, r);
            return true;
        }
        case ZYDIS_MNEMONIC_MOVD: case ZYDIS_MNEMONIC_MOVQ: case ZYDIS_MNEMONIC_VMOVD: case ZYDIS_MNEMONIC_VMOVQ: {
            if (nvis != 2) return false;
            const u32 sz = opsize(op[0]) < opsize(op[1]) ? opsize(op[0]) : opsize(op[1]);
            const u32 v = low(L, 1, sz > 8 ? 8 : sz);
            const ZydisRegisterClass c0 = op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? ZydisRegisterGetClass(op[0].reg.value)
                                                                                    : ZYDIS_REGCLASS_INVALID;
            if (c0 == ZYDIS_REGCLASS_XMM) wr_reg(L, op[0].reg.value, zext(L, v, 16));
            else wr(L, 0, v);
            return true;
        }
        case ZYDIS_MNEMONIC_ADDSS: case ZYDIS_MNEMONIC_VADDSS: fs = 4; fop = P_FADD; break;
        case ZYDIS_MNEMONIC_ADDSD: case ZYDIS_MNEMONIC_VADDSD: fs = 8; fop = P_FADD; break;
        case ZYDIS_MNEMONIC_SUBSS: case ZYDIS_MNEMONIC_VSUBSS: fs = 4; fop = P_FSUB; break;
        case ZYDIS_MNEMONIC_SUBSD: case ZYDIS_MNEMONIC_VSUBSD: fs = 8; fop = P_FSUB; break;
        case ZYDIS_MNEMONIC_MULSS: case ZYDIS_MNEMONIC_VMULSS: fs = 4; fop = P_FMUL; break;
        case ZYDIS_MNEMONIC_MULSD: case ZYDIS_MNEMONIC_VMULSD: fs = 8; fop = P_FMUL; break;
        case ZYDIS_MNEMONIC_DIVSS: case ZYDIS_MNEMONIC_VDIVSS: fs = 4; fop = P_FDIV; break;
        case ZYDIS_MNEMONIC_DIVSD: case ZYDIS_MNEMONIC_VDIVSD: fs = 8; fop = P_FDIV; break;
        case ZYDIS_MNEMONIC_MINSS: case ZYDIS_MNEMONIC_VMINSS: fs = 4; fop = P_FMIN; break;
        case ZYDIS_MNEMONIC_MINSD: case ZYDIS_MNEMONIC_VMINSD: fs = 8; fop = P_FMIN; break;
        case ZYDIS_MNEMONIC_MAXSS: case ZYDIS_MNEMONIC_VMAXSS: fs = 4; fop = P_FMAX; break;
        case ZYDIS_MNEMONIC_MAXSD: case ZYDIS_MNEMONIC_VMAXSD: fs = 8; fop = P_FMAX; break;
        case ZYDIS_MNEMONIC_SQRTSS: case ZYDIS_MNEMONIC_VSQRTSS: wr_scalar(L, tmp(L, P_FSQRT, 4, 1, low(L, s2, 4))); return true;
        case ZYDIS_MNEMONIC_SQRTSD: case ZYDIS_MNEMONIC_VSQRTSD: wr_scalar(L, tmp(L, P_FSQRT, 8, 1, low(L, s2, 8))); return true;
        case ZYDIS_MNEMONIC_CVTSI2SS: case ZYDIS_MNEMONIC_VCVTSI2SS:
            wr_scalar(L, tmp(L, P_I2F, 4, 1, rd(L, s2)));
            return true;
        case ZYDIS_MNEMONIC_CVTSI2SD: case ZYDIS_MNEMONIC_VCVTSI2SD:
            wr_scalar(L, tmp(L, P_I2F, 8, 1, rd(L, s2)));
            return true;
        case ZYDIS_MNEMONIC_CVTSS2SD: case ZYDIS_MNEMONIC_VCVTSS2SD:
            wr_scalar(L, tmp(L, P_F2F, 8, 1, low(L, s2, 4)));
            return true;
        case ZYDIS_MNEMONIC_CVTSD2SS: case ZYDIS_MNEMONIC_VCVTSD2SS:
            wr_scalar(L, tmp(L, P_F2F, 4, 1, low(L, s2, 8)));
            return true;
        case ZYDIS_MNEMONIC_CVTTSS2SI: case ZYDIS_MNEMONIC_VCVTTSS2SI:
            wr(L, 0, tmp(L, P_F2I, (u8)opsize(op[0]), 1, low(L, s2, 4)));
            return true;
        case ZYDIS_MNEMONIC_CVTTSD2SI: case ZYDIS_MNEMONIC_VCVTTSD2SI:
            wr(L, 0, tmp(L, P_F2I, (u8)opsize(op[0]), 1, low(L, s2, 8)));
            return true;
        case ZYDIS_MNEMONIC_CVTSS2SI: case ZYDIS_MNEMONIC_VCVTSS2SI:
            wr(L, 0, tmp(L, P_F2IR, (u8)opsize(op[0]), 1, low(L, s2, 4)));
            return true;
        case ZYDIS_MNEMONIC_CVTSD2SI: case ZYDIS_MNEMONIC_VCVTSD2SI:
            wr(L, 0, tmp(L, P_F2IR, (u8)opsize(op[0]), 1, low(L, s2, 8)));
            return true;
        case ZYDIS_MNEMONIC_UCOMISS: case ZYDIS_MNEMONIC_COMISS: case ZYDIS_MNEMONIC_VUCOMISS: case ZYDIS_MNEMONIC_VCOMISS:
            set_flags(L, FK_FCMP, low(L, 0, 4), low(L, 1, 4));
            return true;
        case ZYDIS_MNEMONIC_UCOMISD: case ZYDIS_MNEMONIC_COMISD: case ZYDIS_MNEMONIC_VUCOMISD: case ZYDIS_MNEMONIC_VCOMISD:
            set_flags(L, FK_FCMP, low(L, 0, 8), low(L, 1, 8));
            return true;
        case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_PXOR: case ZYDIS_MNEMONIC_VXORPS:
        case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_VPXOR: case ZYDIS_MNEMONIC_VPXORD: case ZYDIS_MNEMONIC_VPXORQ:
            if (op[s1].type == ZYDIS_OPERAND_TYPE_REGISTER && op[s2].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                op[s1].reg.value == op[s2].reg.value && op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                wr_reg(L, op[0].reg.value, cst(L, 0, opsize(op[0])));       // the whole register (xmm / ymm) is zero
                return true;
            }
            return false;
        case ZYDIS_MNEMONIC_PCMPEQB: case ZYDIS_MNEMONIC_PCMPEQW: case ZYDIS_MNEMONIC_PCMPEQD: case ZYDIS_MNEMONIC_PCMPEQQ:
        case ZYDIS_MNEMONIC_VPCMPEQB: case ZYDIS_MNEMONIC_VPCMPEQW: case ZYDIS_MNEMONIC_VPCMPEQD: case ZYDIS_MNEMONIC_VPCMPEQQ:
            // all-ones idiom: no read of the register (after a call it holds an unrelated output)
            if (op[s1].type == ZYDIS_OPERAND_TYPE_REGISTER && op[s2].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                op[s1].reg.value == op[s2].reg.value && op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                (ZydisRegisterGetClass(op[0].reg.value) == ZYDIS_REGCLASS_XMM ||
                 ZydisRegisterGetClass(op[0].reg.value) == ZYDIS_REGCLASS_YMM)) {
                const u32 sz = opsize(op[0]);
                const u16 nid = (u16)pir_name(L->f, sz > 16 ? "_mm256_set1_epi32" : "_mm_set1_epi32");
                wr_reg(L, op[0].reg.value, tmp_aux(L, P_INTRIN, (u8)sz, 0, nid, 1, cst(L, 0xFFFFFFFF, 4)));
                return true;
            }
            return false;
        default: return false;
    }
    const u32 a = low(L, s1, fs), b = low(L, s2, fs);
    wr_scalar(L, tmp(L, fop, (u8)fs, 2, a, b));
    return true;
}

// ---- string instructions ----

static bool lift_string(Lift* L) {
    const DInsn* d = L->d;
    const XIn& in = d->in;
    const u32 s = in.operand_width / 8 ? in.operand_width / 8 : 1;
    const bool rep = (in.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE | ZYDIS_ATTRIB_HAS_REPNE)) != 0;
    const u32 asz = L->ptr;
    const ZydisRegister rdi = gpr_reg(L, AR_DI, asz), rsi = gpr_reg(L, AR_SI, asz), rcx = gpr_reg(L, AR_CX, asz);
    const ZydisRegister acc = gpr_reg(L, AR_AX, s);
    const u32 step = cst(L, s, asz);
    auto advance = [&](ZydisRegister r, u32 by) { wr_reg(L, r, bin(L, P_ADD, rd_reg(L, r), by)); };
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_STOSB: case ZYDIS_MNEMONIC_STOSW: case ZYDIS_MNEMONIC_STOSD: case ZYDIS_MNEMONIC_STOSQ: {
            if (rep) {
                const u32 cnt = rd_reg(L, rcx);
                const u32 a[3] = { rd_reg(L, rdi), rd_reg(L, acc), cnt };
                static const char* const nm[9] = { "", "memset", "__stosw", "", "__stosd", "", "", "", "__stosq" };
                intrin_side(L, nm[s], 3, a);
                advance(rdi, s == 1 ? cnt : bin(L, P_MUL, cnt, step));
                wr_reg(L, rcx, cst(L, 0, asz));
            } else {
                emit(L, P_STORE, (u8)s, L->mem, 3, rd_reg(L, rdi), rd_reg(L, acc), L->mem);
                advance(rdi, step);
            }
            return true;
        }
        case ZYDIS_MNEMONIC_MOVSB: case ZYDIS_MNEMONIC_MOVSW: case ZYDIS_MNEMONIC_MOVSD: case ZYDIS_MNEMONIC_MOVSQ: {
            if (rep) {
                const u32 cnt = rd_reg(L, rcx);
                const u32 a[3] = { rd_reg(L, rdi), rd_reg(L, rsi), cnt };
                static const char* const nm[9] = { "", "memcpy", "__movsw", "", "__movsd", "", "", "", "__movsq" };
                intrin_side(L, nm[s], 3, a);
                const u32 bytes = s == 1 ? cnt : bin(L, P_MUL, cnt, step);
                advance(rdi, bytes);
                advance(rsi, bytes);
                wr_reg(L, rcx, cst(L, 0, asz));
            } else {
                const u32 v = tmp(L, P_LOAD, (u8)s, 2, rd_reg(L, rsi), L->mem);
                emit(L, P_STORE, (u8)s, L->mem, 3, rd_reg(L, rdi), v, L->mem);
                advance(rdi, step);
                advance(rsi, step);
            }
            return true;
        }
        case ZYDIS_MNEMONIC_LODSB: case ZYDIS_MNEMONIC_LODSW: case ZYDIS_MNEMONIC_LODSD: case ZYDIS_MNEMONIC_LODSQ:
            if (rep) return false;
            wr_reg(L, acc, tmp(L, P_LOAD, (u8)s, 2, rd_reg(L, rsi), L->mem));
            advance(rsi, step);
            return true;
        case ZYDIS_MNEMONIC_SCASB: case ZYDIS_MNEMONIC_SCASW: case ZYDIS_MNEMONIC_SCASD: case ZYDIS_MNEMONIC_SCASQ: {
            if (rep) {
                const u32 p = rd_reg(L, rdi), val = rd_reg(L, acc), cnt = rd_reg(L, rcx);
                const bool ne = (in.attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0;
                static const char* const enm[9] = { "", "__repe_scasb", "__repe_scasw", "", "__repe_scasd", "", "", "", "__repe_scasq" };
                static const char* const nnm[9] = { "", "__repne_scasb", "__repne_scasw", "", "__repne_scasd", "", "", "", "__repne_scasq" };
                const u32 a[4] = { p, val, cnt, L->mem };
                const u32 n = pir_new_val(L->f, V_SSA, (u8)asz, NONE);
                const u32 op = place(L, pir_op(L->f, P_INTRIN, (u8)asz, n, a, 4));
                L->f->ops.data[op].aux2 = (u16)pir_name(L->f, ne ? nnm[s] : enm[s]);
                const u32 adv = s == 1 ? n : bin(L, P_MUL, n, step);
                const u32 nrdi = bin(L, P_ADD, p, adv);
                wr_reg(L, rdi, nrdi);
                wr_reg(L, rcx, bin(L, P_SUB, cnt, n));
                if (d->fl_write & d->live_after) {
                    const u32 last = tmp(L, P_LOAD, (u8)s, 2, bin(L, P_SUB, nrdi, step), L->mem);
                    set_flags(L, FK_SUB, val, last);
                }
                return true;
            }
            set_flags(L, FK_SUB, rd_reg(L, acc), tmp(L, P_LOAD, (u8)s, 2, rd_reg(L, rdi), L->mem));
            advance(rdi, step);
            return true;
        }
        case ZYDIS_MNEMONIC_CMPSB: case ZYDIS_MNEMONIC_CMPSW: case ZYDIS_MNEMONIC_CMPSD: case ZYDIS_MNEMONIC_CMPSQ: {
            if (rep) {
                const u32 p1 = rd_reg(L, rsi), p2 = rd_reg(L, rdi), cnt = rd_reg(L, rcx);
                const bool ne = (in.attributes & ZYDIS_ATTRIB_HAS_REPNE) != 0;
                static const char* const enm[9] = { "", "memcmp", "__repe_cmpsw", "", "__repe_cmpsd", "", "", "", "__repe_cmpsq" };
                static const char* const nnm[9] = { "", "__repne_cmpsb", "__repne_cmpsw", "", "__repne_cmpsd", "", "", "", "__repne_cmpsq" };
                const u32 a[4] = { p1, p2, cnt, L->mem };
                const u32 res = pir_new_val(L->f, V_SSA, 4, NONE);
                const u32 op = place(L, pir_op(L->f, P_INTRIN, 4, res, a, 4));
                L->f->ops.data[op].aux2 = (u16)pir_name(L->f, ne ? nnm[s] : enm[s]);
                set_flags(L, FK_SUB, res, cst(L, 0, 4));
                const u32 adv = s == 1 ? cnt : bin(L, P_MUL, cnt, step);
                wr_reg(L, rdi, bin(L, P_ADD, p2, adv));
                wr_reg(L, rsi, bin(L, P_ADD, p1, adv));
                wr_reg(L, rcx, cst(L, 0, asz));
                return true;
            }
            set_flags(L, FK_SUB, tmp(L, P_LOAD, (u8)s, 2, rd_reg(L, rsi), L->mem), tmp(L, P_LOAD, (u8)s, 2, rd_reg(L, rdi), L->mem));
            advance(rdi, step);
            advance(rsi, step);
            return true;
        }
        default: return false;
    }
}

// ---- atomics / multi-output instructions ----

// Memory operand 0 handed to an MSVC intrinsic by address, `name(address, args...)` (_Interlocked*, _bittest*): the
// op yields a `rsize`-byte result (the old value / bit). When the intrinsic writes the operand, a hidden op gives
// memory a new version, so no load forwards a value across it. NONE when operand 0 is not memory (or fs / gs).
static u32 mem_intrin(Lift* L, const char* name, u32 rsize, u32 n, const u32* args, bool writes) {
    const XOp& o = L->d->op[0];
    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || seg_of(o) || n > 3) return NONE;
    bool stack;
    i64 off;
    const u32 addr = mem_addr(L, o, &stack, &off);     // a stack slot escapes (pir_find_escapes) and becomes memory
    PirFunc* f = L->f;
    u32 a[5] = { addr };
    for (u32 i = 0; i < n; ++i) a[i + 1] = args[i];
    a[n + 1] = L->mem;
    const u16 nid = (u16)pir_name(f, name);
    const u32 old = pir_new_val(f, V_SSA, (u8)rsize, NONE);
    u32 op = place(L, pir_op(f, P_INTRIN, (u8)rsize, old, a, n + 2));
    f->ops.data[op].aux2 = nid;
    f->ops.data[op].aux = (u8)opsize(o);
    f->ops.data[op].flags |= OPF_SIDE | OPF_MEMARG;
    if (writes) {
        const u32 m[2] = { addr, L->mem };
        op = place(L, pir_op(f, P_INTRIN, 0, L->mem, m, 2));
        f->ops.data[op].aux2 = nid;
        f->ops.data[op].flags |= OPF_SIDE | OPF_HIDE;
    }
    return old;
}

// Locked read-modify-write of memory operand 0: `names` by operand size (1 / 2 / 4 / 8 bytes), the old value.
static u32 interlocked(Lift* L, const char* const* names, u32 n, const u32* args) {
    const u32 s = opsize(L->d->op[0]);
    if (s != 1 && s != 2 && s != 4 && s != 8) return NONE;
    return mem_intrin(L, names[s == 8 ? 3 : s == 4 ? 2 : s == 2 ? 1 : 0], s, n, args, true);
}

// bt / bts / btr / btc: CF = the tested bit; the others set / clear / flip it. A register bit offset into memory
// addresses a bit string (any distance from the operand), and lock makes it atomic: both as the MSVC intrinsic.
static bool lift_bt(Lift* L, ZydisMnemonic m) {
    const DInsn* d = L->d;
    PirFunc* f = L->f;
    const XOp* op = d->op;
    const u32 s = opsize(op[0]);
    const u32 k = m == ZYDIS_MNEMONIC_BT ? 0 : m == ZYDIS_MNEMONIC_BTS ? 1 : m == ZYDIS_MNEMONIC_BTR ? 2 : 3;
    const bool lock = (d->in.attributes & ZYDIS_ATTRIB_HAS_LOCK) != 0;
    const bool bitstr = op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && op[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE;
    u32 n = rd(L, 1);
    if (bitstr || lock) {
        static const char* const plain[4][2] = { { "_bittest", "_bittest64" }, { "_bittestandset", "_bittestandset64" },
                                                 { "_bittestandreset", "_bittestandreset64" },
                                                 { "_bittestandcomplement", "_bittestandcomplement64" } };
        static const char* const atomic[4][2] = { { nullptr, nullptr }, { "_interlockedbittestandset", "_interlockedbittestandset64" },
                                                  { "_interlockedbittestandreset", "_interlockedbittestandreset64" }, { nullptr, nullptr } };
        if (s != 4 && s != 8) return false;
        const u32 w = s == 8;
        if (!bitstr) n = cst(L, pir_cval(f, n) & (s * 8 - 1), s);   // an immediate offset stays in the operand
        const u32 old = mem_intrin(L, lock && atomic[k][w] ? atomic[k][w] : plain[k][w], 1, 1, &n, k != 0);
        if (old == NONE) return false;
        set_flags(L, FK_CF, old);
        return true;
    }
    const u32 a = rd(L, 0);
    n = pir_is_const(f, n) ? cst(L, pir_cval(f, n) & (s * 8 - 1), s) : bin(L, P_AND, zext(L, n, s), cst(L, s * 8 - 1, s));
    if (d->fl_write & d->live_after) set_flags(L, FK_CF, trunc(L, bin(L, P_AND, bin(L, P_SHR, a, n), cst(L, 1, s)), 1));
    if (k == 0) return true;
    const u32 mask = bin(L, P_SHL, cst(L, 1, s), n);
    wr(L, 0, k == 1 ? bin(L, P_OR, a, mask) : k == 2 ? bin(L, P_AND, a, tmp(L, P_NOT, (u8)s, 1, mask)) : bin(L, P_XOR, a, mask));
    return true;
}

static const char* const s_xadd_names[4] = { "_InterlockedExchangeAdd8", "_InterlockedExchangeAdd16", "_InterlockedExchangeAdd",
                                             "_InterlockedExchangeAdd64" };
static const char* const s_cmpxchg_names[4] = { "_InterlockedCompareExchange8", "_InterlockedCompareExchange16",
                                                "_InterlockedCompareExchange", "_InterlockedCompareExchange64" };

// xadd d, s: s = old d, d = old d + s.
static void lift_xadd(Lift* L) {
    const u32 s = opsize(L->d->op[0]);
    const u32 b = rd_sized(L, 1, s);
    u32 old = NONE;
    if (L->d->in.attributes & ZYDIS_ATTRIB_HAS_LOCK) old = interlocked(L, s_xadd_names, 1, &b);
    if (old != NONE) {
        set_flags(L, FK_ADD, old, b);
        wr(L, 1, old);
        return;
    }
    old = rd(L, 0);
    const u32 r = bin(L, P_ADD, old, b);
    set_flags(L, FK_ADD, old, b);
    const u32 keep = tmp(L, P_COPY, (u8)s, 1, old);   // `old` may name the source register written next
    wr(L, 1, keep);
    wr(L, 0, r);
}

// lock add / sub / and / or / xor / inc / dec of memory as the _Interlocked* intrinsic: the flags from its old value
// (inc / dec: _InterlockedIncrement / Decrement return the new one).
static bool lift_locked_op(Lift* L, ZydisMnemonic m) {
    static const char* const and_nm[4] = { "_InterlockedAnd8", "_InterlockedAnd16", "_InterlockedAnd", "_InterlockedAnd64" };
    static const char* const or_nm[4] = { "_InterlockedOr8", "_InterlockedOr16", "_InterlockedOr", "_InterlockedOr64" };
    static const char* const xor_nm[4] = { "_InterlockedXor8", "_InterlockedXor16", "_InterlockedXor", "_InterlockedXor64" };
    static const char* const inc_nm[4] = { nullptr, "_InterlockedIncrement16", "_InterlockedIncrement", "_InterlockedIncrement64" };
    static const char* const dec_nm[4] = { nullptr, "_InterlockedDecrement16", "_InterlockedDecrement", "_InterlockedDecrement64" };
    const u32 s = opsize(L->d->op[0]);
    if (m == ZYDIS_MNEMONIC_INC || m == ZYDIS_MNEMONIC_DEC) {
        const bool up = m == ZYDIS_MNEMONIC_INC;
        if (s != 1) {
            const u32 nv = interlocked(L, up ? inc_nm : dec_nm, 0, nullptr);
            if (nv == NONE) return false;
            set_flags(L, FK_RESULT, nv);                // ZF / SF / PF of the new value (CF kept, OF: left unknown)
            return true;
        }
        const u32 one = cst(L, up ? 1 : 0xFF, 1);
        const u32 old = interlocked(L, s_xadd_names, 1, &one);
        if (old == NONE) return false;
        set_flags(L, up ? FK_INC : FK_DEC, old);
        return true;
    }
    const u32 b = rd_sized(L, 1, s);
    const u32 arg = m == ZYDIS_MNEMONIC_SUB ? tmp(L, P_NEG, (u8)s, 1, b) : b;
    const char* const* nm = m == ZYDIS_MNEMONIC_ADD || m == ZYDIS_MNEMONIC_SUB ? s_xadd_names
                          : m == ZYDIS_MNEMONIC_AND ? and_nm : m == ZYDIS_MNEMONIC_OR ? or_nm : xor_nm;
    const u32 old = interlocked(L, nm, 1, &arg);
    if (old == NONE) return false;
    if (m == ZYDIS_MNEMONIC_ADD) set_flags(L, FK_ADD, old, b);
    else if (m == ZYDIS_MNEMONIC_SUB) set_flags(L, FK_SUB, old, b);
    else set_flags(L, FK_LOGIC, bin(L, m == ZYDIS_MNEMONIC_AND ? P_AND : m == ZYDIS_MNEMONIC_OR ? P_OR : P_XOR, old, b));
    return true;
}

// cmpxchg d, s: compares the accumulator with d (flags as cmp acc, d); equal: d = s, else acc = d.
static bool lift_cmpxchg(Lift* L) {
    const DInsn* d = L->d;
    const u32 s = opsize(d->op[0]);
    if (s != 1 && s != 2 && s != 4 && s != 8) return false;
    const ZydisRegister ra = gpr_reg(L, AR_AX, s);
    const u32 acc = tmp(L, P_COPY, (u8)s, 1, rd_reg(L, ra));
    const u32 src = rd_sized(L, 1, s);
    u32 old = NONE;
    if (d->in.attributes & ZYDIS_ATTRIB_HAS_LOCK) {
        const u32 a[2] = { src, acc };
        old = interlocked(L, s_cmpxchg_names, 2, a);
    }
    if (old == NONE) {
        // plain form: the destination always gets written (the old value back when not equal)
        old = tmp(L, P_COPY, (u8)s, 1, rd(L, 0));
        const u32 eq = tmp(L, P_EQ, 1, 2, acc, old);
        wr(L, 0, tmp(L, P_SELECT, (u8)s, 3, eq, src, old));
    }
    set_flags(L, FK_SUB, acc, old);
    wr_reg(L, ra, old);                             // equal: acc already holds the old value
    return true;
}

// cmpxchg8b m64: compares edx:eax with m64 (ZF); equal: m64 = ecx:ebx, else edx:eax = m64.
static bool lift_cmpxchg8b(Lift* L) {
    const u32 cmp = tmp(L, P_CONCAT, 8, 2, rd_reg(L, ZYDIS_REGISTER_EDX), rd_reg(L, ZYDIS_REGISTER_EAX));
    const u32 xchg = tmp(L, P_CONCAT, 8, 2, rd_reg(L, ZYDIS_REGISTER_ECX), rd_reg(L, ZYDIS_REGISTER_EBX));
    const u32 a[2] = { xchg, cmp };
    const u32 old = mem_intrin(L, "_InterlockedCompareExchange64", 8, 2, a, true);
    if (old == NONE) return false;
    set_flags(L, FK_SUB, cmp, old);
    wr_reg(L, ZYDIS_REGISTER_EAX, trunc(L, old, 4, 0));
    wr_reg(L, ZYDIS_REGISTER_EDX, trunc(L, old, 4, 4));
    return true;
}

// cmpxchg16b m128: compares rdx:rax with m128 (ZF); equal: m128 = rcx:rbx, else rdx:rax = m128.
static bool lift_cmpxchg16b(Lift* L) {
    if (!L->x64) return false;
    const u32 cmp_lo = tmp(L, P_COPY, 8, 1, rd_reg(L, ZYDIS_REGISTER_RAX));
    const u32 cmp_hi = tmp(L, P_COPY, 8, 1, rd_reg(L, ZYDIS_REGISTER_RDX));
    const u32 xchg_lo = rd_reg(L, ZYDIS_REGISTER_RBX);
    const u32 xchg_hi = rd_reg(L, ZYDIS_REGISTER_RCX);
    const u32 cmp = tmp(L, P_CONCAT, 16, 2, cmp_hi, cmp_lo);
    const u32 a[3] = { xchg_hi, xchg_lo, cmp };
    const u32 ok = mem_intrin(L, "_InterlockedCompareExchange128", 1, 3, a, true);
    if (ok == NONE) return false;
    set_flags(L, FK_ZF, ok);
    const u32 old_lo = tmp_aux(L, P_INTRIN, 8, 0, (u16)pir_name(L->f, "__cmpxchg16b_lo"), 1, ok);
    const u32 old_hi = tmp_aux(L, P_INTRIN, 8, 0, (u16)pir_name(L->f, "__cmpxchg16b_hi"), 1, ok);
    wr_reg(L, ZYDIS_REGISTER_RAX, tmp(L, P_SELECT, 8, 3, ok, cmp_lo, old_lo));
    wr_reg(L, ZYDIS_REGISTER_RDX, tmp(L, P_SELECT, 8, 3, ok, cmp_hi, old_hi));
    return true;
}

// cpuid: one `__cpuidex(info, eax, ecx)` value (int[4]); eax / ebx / ecx / edx are its elements.
static void lift_cpuid(Lift* L) {
    PirFunc* f = L->f;
    const u32 leaf = rd_reg(L, ZYDIS_REGISTER_EAX), sub = rd_reg(L, ZYDIS_REGISTER_ECX);
    const u32 a[3] = { leaf, sub, L->mem };
    const u32 info = pir_new_val(f, V_SSA, 16, NONE);
    const u32 op = place(L, pir_op(f, P_INTRIN, 16, info, a, 3));
    f->ops.data[op].aux2 = (u16)pir_name(f, "__cpuidex");
    f->ops.data[op].flags |= OPF_SIDE;
    static const ZydisRegister regs[4] = { ZYDIS_REGISTER_EAX, ZYDIS_REGISTER_EBX, ZYDIS_REGISTER_ECX, ZYDIS_REGISTER_EDX };
    for (u32 i = 0; i < 4; ++i) wr_reg(L, regs[i], trunc(L, info, 4, i * 4));
}

// rdtsc / xgetbv / rdpmc: one 64-bit value, edx:eax its halves.
static void lift_edx_eax(Lift* L, const char* name, bool side) {
    PirFunc* f = L->f;
    u32 a[2];
    u32 n = 0;
    if (L->d->in.mnemonic == ZYDIS_MNEMONIC_XGETBV || L->d->in.mnemonic == ZYDIS_MNEMONIC_RDPMC)
        a[n++] = rd_reg(L, ZYDIS_REGISTER_ECX);
    if (side) a[n++] = L->mem;
    const u32 v = pir_new_val(f, V_SSA, 8, NONE);
    const u32 op = place(L, pir_op(f, P_INTRIN, 8, v, a, n));
    f->ops.data[op].aux2 = (u16)pir_name(f, name);
    if (side) f->ops.data[op].flags |= OPF_SIDE;
    wr_reg(L, ZYDIS_REGISTER_EAX, trunc(L, v, 4, 0));
    wr_reg(L, ZYDIS_REGISTER_EDX, trunc(L, v, 4, 4));
}

// rdtscp: 64-bit timestamp in edx:eax plus processor aux id in ecx.
static void lift_rdtscp(Lift* L) {
    PirFunc* f = L->f;
    const u32 a[1] = { L->mem };
    const u32 ts = pir_new_val(f, V_SSA, 8, NONE);
    const u32 op = place(L, pir_op(f, P_INTRIN, 8, ts, a, 1));
    f->ops.data[op].aux2 = (u16)pir_name(f, "__rdtscp");
    f->ops.data[op].flags |= OPF_SIDE;
    const u32 aux = tmp_aux(L, P_INTRIN, 4, 0, (u16)pir_name(f, "__rdtscp_aux"), 1, ts);
    wr_reg(L, ZYDIS_REGISTER_EAX, trunc(L, ts, 4, 0));
    wr_reg(L, ZYDIS_REGISTER_EDX, trunc(L, ts, 4, 4));
    wr_reg(L, ZYDIS_REGISTER_ECX, aux);
}

// pcmpistri / pcmpistrm: the result intrinsic; the flags are _mm_cmpistr{c,z,s,o,a} of the same operands.
static void lift_cmpistr(Lift* L, bool mask) {
    PirFunc* f = L->f;
    const u32 a = rd(L, 0), b = rd(L, 1), imm = rd(L, 2);
    const u32 r = tmp_aux(L, P_INTRIN, mask ? 16 : 4, 0, (u16)pir_name(f, mask ? "_mm_cmpistrm" : "_mm_cmpistri"), 3, a, b, imm);
    set_flags(L, FK_CMPSTR, a, b, imm);
    if (mask) wr_reg(L, ZYDIS_REGISTER_XMM0, r);
    else wr_reg(L, ZYDIS_REGISTER_ECX, r);
}

// ---- integer instructions ----

static void lift_muldiv(Lift* L, ZydisMnemonic m) {
    const DInsn* d = L->d;
    const u32 s = opsize(d->op[0]);
    const u32 src = rd(L, 0);
    const bool sign = m == ZYDIS_MNEMONIC_IMUL || m == ZYDIS_MNEMONIC_IDIV;
    const ZydisRegister ra = gpr_reg(L, AR_AX, s), rdx = gpr_reg(L, AR_DX, s);
    if (m == ZYDIS_MNEMONIC_MUL || m == ZYDIS_MNEMONIC_IMUL) {
        const u32 a = rd_reg(L, ra);
        const u32 w = 2 * s;
        const u32 p = tmp(L, P_MUL, (u8)w, 2, sign ? sext(L, a, w) : zext(L, a, w), sign ? sext(L, src, w) : zext(L, src, w));
        set_flags(L, sign ? FK_SMUL : FK_UMUL, a, src);         // before the writes: `a` names rax
        if (s == 1) wr_reg(L, ZYDIS_REGISTER_AX, p);
        else {
            wr_reg(L, ra, trunc(L, p, s, 0));
            wr_reg(L, rdx, trunc(L, p, s, s));
        }
        return;
    }
    const u32 w = 2 * s;
    const u32 num = s == 1 ? rd_reg(L, ZYDIS_REGISTER_AX) : tmp(L, P_CONCAT, (u8)w, 2, rd_reg(L, rdx), rd_reg(L, ra));
    const u32 den = sign ? sext(L, src, w) : zext(L, src, w);
    const u32 q = trunc(L, tmp(L, sign ? P_SDIV : P_UDIV, (u8)w, 2, num, den), s);
    const u32 r = trunc(L, tmp(L, sign ? P_SREM : P_UREM, (u8)w, 2, num, den), s);
    if (s == 1) {
        wr_reg(L, ZYDIS_REGISTER_AL, q);
        wr_reg(L, ZYDIS_REGISTER_AH, r);
    } else {
        wr_reg(L, ra, q);
        wr_reg(L, rdx, r);
    }
}

static void lift_shift(Lift* L, u16 kind) {
    const DInsn* d = L->d;
    const u32 s = opsize(d->op[0]);
    const u32 a = rd(L, 0);
    const u32 mask = s == 8 ? 63 : 31;
    u32 n;
    if (d->in.operand_count_visible >= 2) n = rd(L, 1);
    else n = cst(L, 1, 1);
    if (pir_is_const(L->f, n)) {
        const u64 c = pir_cval(L->f, n) & mask;
        if (!c) return;                             // shift by 0: no change, flags untouched
        n = cst(L, c, 1);
    } else {
        n = bin(L, P_AND, n, cst(L, mask, vsize(L, n)));
    }
    const u32 r = tmp(L, kind, (u8)s, 2, a, n);
    wr(L, 0, r);
    set_flags(L, kind == P_ROL || kind == P_ROR ? FK_UNKNOWN : FK_RESULT, r);
}

static void lift_insn(Lift* L) {
    const DInsn* d = L->d;
    const XIn& in = d->in;
    const XOp* op = d->op;
    const ZydisMnemonic m = in.mnemonic;
    const u32 nvis = in.operand_count_visible;
    PirFunc* f = L->f;
    if (!d->ok) {
        intrin_side(L, "__invalid", 0, nullptr);
        return;
    }
    if (in.meta.isa_ext == ZYDIS_ISA_EXT_X87 && lift_x87(L)) return;
    if (in.meta.category == ZYDIS_CATEGORY_STRINGOP && lift_string(L)) return;
    switch (m) {
        case ZYDIS_MNEMONIC_NOP: case ZYDIS_MNEMONIC_ENDBR32: case ZYDIS_MNEMONIC_ENDBR64: case ZYDIS_MNEMONIC_PREFETCH:
        case ZYDIS_MNEMONIC_PREFETCHT0: case ZYDIS_MNEMONIC_PREFETCHT1: case ZYDIS_MNEMONIC_PREFETCHT2:
        case ZYDIS_MNEMONIC_PREFETCHNTA: case ZYDIS_MNEMONIC_PREFETCHW: case ZYDIS_MNEMONIC_LFENCE:
        case ZYDIS_MNEMONIC_SFENCE: case ZYDIS_MNEMONIC_CLD: case ZYDIS_MNEMONIC_VZEROUPPER:
        case ZYDIS_MNEMONIC_JMP: case ZYDIS_MNEMONIC_RET:
            return;                                 // control flow is lifted per block (lift_block)
        case ZYDIS_MNEMONIC_MOV:
            if (op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && ZydisRegisterGetClass(op[0].reg.value) != ZYDIS_REGCLASS_GPR8 &&
                ZydisRegisterGetClass(op[0].reg.value) > ZYDIS_REGCLASS_GPR64) {
                lift_generic(L);
                return;
            }
            wr(L, 0, rd_sized(L, 1, opsize(op[0])));
            return;
        case ZYDIS_MNEMONIC_MOVZX: wr(L, 0, zext(L, rd(L, 1), opsize(op[0]))); return;
        case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD: wr(L, 0, sext(L, rd(L, 1), opsize(op[0]))); return;
        case ZYDIS_MNEMONIC_LEA: {
            bool stack = false;
            i64 off = 0;
            u32 a;
            if (op[1].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                a = mem_addr(L, op[1], &stack, &off);
                u32 gs, goff;
                const int dst_g = op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(op[0].reg.value, &gs, &goff) : -1;
                if (stack && off == 0 && !seg_of(op[1]) && op[1].mem.index == ZYDIS_REGISTER_NONE &&
                    opsize(op[0]) == L->ptr && dst_g != AR_SP && dst_g != AR_BP)
                    a = tmp_aux(L, P_INTRIN, L->ptr, 0, (u16)pir_name(f, "_AddressOfReturnAddress"), 0);
            } else {
                a = rd(L, 1);
            }
            const u32 s = opsize(op[0]);
            wr(L, 0, vsize(L, a) == s ? a : vsize(L, a) > s ? trunc(L, a, s) : zext(L, a, s));
            return;
        }
        case ZYDIS_MNEMONIC_XCHG: {
            if (op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                op[0].reg.value == op[1].reg.value)
                return;
            const u32 a = rd(L, 0), b = rd(L, 1);
            const u32 ta = tmp(L, P_COPY, (u8)vsize(L, a), 1, a);
            wr(L, 0, b);
            wr(L, 1, ta);
            return;
        }
        case ZYDIS_MNEMONIC_PUSH: {
            const u32 w = in.operand_width / 8;
            const u32 v = rd_sized(L, 0, w);
            if (L->t.r[AR_SP].kind == AV_SP) {
                const u32 nw = L->nwritten;
                L->pushing = true;
                wr_stack(L, L->t.r[AR_SP].v - w, w, zext(L, v, w));
                L->pushing = false;
                // a prologue register save can sit where the next call's first stack argument goes (frames without
                // locals: push rsi; sub rsp, 20h): it is no argument store
                for (u32 i = 0; i < L->nsave && L->nwritten > nw; ++i)
                    if (L->save_rva[i] == L->d->rva) L->nwritten = nw;
            }
            else emit(L, P_STORE, (u8)w, L->mem, 3, bin(L, P_SUB, loc_val(L, AR_SP), cst(L, w, L->ptr)), zext(L, v, w), L->mem);
            return;
        }
        case ZYDIS_MNEMONIC_POP: {
            const u32 w = in.operand_width / 8;
            const u32 v = L->t.r[AR_SP].kind == AV_SP ? rd_stack(L, L->t.r[AR_SP].v, w)
                                                      : tmp(L, P_LOAD, (u8)w, 2, loc_val(L, AR_SP), L->mem);
            wr(L, 0, v);
            return;
        }
        case ZYDIS_MNEMONIC_LEAVE: {
            const AbsVal bp = L->t.r[AR_BP];
            const u32 v = bp.kind == AV_SP ? rd_stack(L, bp.v, L->ptr) : tmp(L, P_LOAD, L->ptr, 2, loc_val(L, AR_BP), L->mem);
            wr_reg(L, gpr_reg(L, AR_BP, L->ptr), v);
            return;
        }
        case ZYDIS_MNEMONIC_CALL: lift_call(L, false); return;
        case ZYDIS_MNEMONIC_ADD: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_OR:
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_ADC: case ZYDIS_MNEMONIC_SBB: {
            const u32 s = opsize(op[0]);
            if (m == ZYDIS_MNEMONIC_SUB)
                if (const u32 z = track_dyn_alloc(L->dc, L->c, &L->t, d)) {
                    lift_alloca(L, z, rd_sized(L, 1, s));
                    return;
                }
            if ((m == ZYDIS_MNEMONIC_XOR || m == ZYDIS_MNEMONIC_SUB) && op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && op[0].reg.value == op[1].reg.value) {
                // Zeroing idiom: 0 without reading the register (its old value may be undefined, e.g. after a call,
                // where two reads of a sub-register would not be recognized as the same value).
                const u32 z = cst(L, 0, s);
                set_flags(L, FK_LOGIC, z);
                wr(L, 0, z);
                return;
            }
            if ((in.attributes & ZYDIS_ATTRIB_HAS_LOCK) && m != ZYDIS_MNEMONIC_ADC && m != ZYDIS_MNEMONIC_SBB && lift_locked_op(L, m)) return;
            // `sbb r, r` is -CF whatever r held (MSVC's `-(x != 0)` masks): not a read of r, which may be undefined
            const bool sbb_self = m == ZYDIS_MNEMONIC_SBB && op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                  op[1].type == ZYDIS_OPERAND_TYPE_REGISTER && op[0].reg.value == op[1].reg.value;
            const u32 a = sbb_self ? cst(L, 0, s) : rd(L, 0), b = sbb_self ? a : rd_sized(L, 1, s);
            u32 r;
            u8 fk = FK_LOGIC;
            switch (m) {
                case ZYDIS_MNEMONIC_ADD: r = bin(L, P_ADD, a, b); fk = FK_ADD; break;
                case ZYDIS_MNEMONIC_SUB: r = bin(L, P_SUB, a, b); fk = FK_SUB; break;
                case ZYDIS_MNEMONIC_AND: r = bin(L, P_AND, a, b); break;
                case ZYDIS_MNEMONIC_OR: r = bin(L, P_OR, a, b); break;
                case ZYDIS_MNEMONIC_XOR: r = bin(L, P_XOR, a, b); break;
                case ZYDIS_MNEMONIC_ADC: r = bin(L, P_ADD, bin(L, P_ADD, a, b), zext(L, cond(L, CC_B), s)); fk = FK_ADC; break;
                default: r = bin(L, P_SUB, bin(L, P_SUB, a, b), zext(L, cond(L, CC_B), s)); fk = FK_SBB; break;
            }
            // flags first: `a` may name the destination register itself, which the write below redefines
            if (fk == FK_LOGIC) set_flags(L, FK_LOGIC, r);
            else set_flags(L, fk, a, b);
            wr(L, 0, r);
            return;
        }
        case ZYDIS_MNEMONIC_CMP: {
            const u32 a = rd(L, 0), b = rd_sized(L, 1, opsize(op[0]));
            set_flags(L, FK_SUB, a, b);
            return;
        }
        case ZYDIS_MNEMONIC_TEST: {
            if (!(d->fl_write & d->live_after)) return;
            const u32 a = rd(L, 0), b = rd_sized(L, 1, opsize(op[0]));
            set_flags(L, FK_LOGIC, bin(L, P_AND, a, b));
            return;
        }
        case ZYDIS_MNEMONIC_INC: case ZYDIS_MNEMONIC_DEC: {
            if ((in.attributes & ZYDIS_ATTRIB_HAS_LOCK) && lift_locked_op(L, m)) return;
            const u32 a = rd(L, 0);
            const u32 r = bin(L, m == ZYDIS_MNEMONIC_INC ? P_ADD : P_SUB, a, cst(L, 1, vsize(L, a)));
            set_flags(L, m == ZYDIS_MNEMONIC_INC ? FK_INC : FK_DEC, a);
            wr(L, 0, r);
            return;
        }
        case ZYDIS_MNEMONIC_NEG: {
            const u32 a = rd(L, 0);
            const u32 r = tmp(L, P_NEG, (u8)vsize(L, a), 1, a);
            set_flags(L, FK_NEG, a);
            wr(L, 0, r);
            return;
        }
        case ZYDIS_MNEMONIC_NOT: {
            const u32 a = rd(L, 0);
            wr(L, 0, tmp(L, P_NOT, (u8)vsize(L, a), 1, a));
            return;
        }
        case ZYDIS_MNEMONIC_IMUL:
            if (nvis >= 2) {
                const u32 s = opsize(op[0]);
                const u32 a = nvis == 3 ? rd(L, 1) : rd(L, 0);
                const u32 b = rd_sized(L, nvis == 3 ? 2 : 1, s);
                const u32 r = bin(L, P_MUL, a, b);
                set_flags(L, FK_SMUL, a, b);
                wr(L, 0, r);
                return;
            }
            lift_muldiv(L, m);
            return;
        case ZYDIS_MNEMONIC_MUL: case ZYDIS_MNEMONIC_DIV: case ZYDIS_MNEMONIC_IDIV:
            lift_muldiv(L, m);
            return;
        case ZYDIS_MNEMONIC_SHL: lift_shift(L, P_SHL); return;
        case ZYDIS_MNEMONIC_SHR: lift_shift(L, P_SHR); return;
        case ZYDIS_MNEMONIC_SAR: lift_shift(L, P_SAR); return;
        case ZYDIS_MNEMONIC_ROL: lift_shift(L, P_ROL); return;
        case ZYDIS_MNEMONIC_ROR: lift_shift(L, P_ROR); return;
        case ZYDIS_MNEMONIC_BT: case ZYDIS_MNEMONIC_BTS: case ZYDIS_MNEMONIC_BTR: case ZYDIS_MNEMONIC_BTC:
            if (lift_bt(L, m)) return;
            break;
        case ZYDIS_MNEMONIC_BSF: case ZYDIS_MNEMONIC_BSR: {
            if (op[0].type != ZYDIS_OPERAND_TYPE_REGISTER) break;
            const u32 s = opsize(op[0]);
            const u32 a = rd(L, 1);
            const u32 r = tmp_aux(L, P_INTRIN, (u8)s, 0, (u16)pir_name(f, intrin_name(L, m)), 1, a);
            set_flags(L, FK_ZERO, a);
            wr(L, 0, r);
            return;
        }
        case ZYDIS_MNEMONIC_XADD: lift_xadd(L); return;
        case ZYDIS_MNEMONIC_CMPXCHG: if (lift_cmpxchg(L)) return; break;
        case ZYDIS_MNEMONIC_CMPXCHG8B: if (lift_cmpxchg8b(L)) return; break;
        case ZYDIS_MNEMONIC_CMPXCHG16B: if (lift_cmpxchg16b(L)) return; break;
        case ZYDIS_MNEMONIC_CPUID: lift_cpuid(L); return;
        case ZYDIS_MNEMONIC_RDTSC: lift_edx_eax(L, "__rdtsc", true); return;
        case ZYDIS_MNEMONIC_RDPMC: lift_edx_eax(L, "__readpmc", true); return;
        case ZYDIS_MNEMONIC_RDTSCP: lift_rdtscp(L); return;
        case ZYDIS_MNEMONIC_XGETBV: lift_edx_eax(L, "_xgetbv", false); return;
        case ZYDIS_MNEMONIC_RDRAND: {
            const u32 s = opsize(op[0]);
            if (s != 2 && s != 4 && s != 8) break;
            const char* nm = s == 8 ? "_rdrand64_step" : s == 4 ? "_rdrand32_step" : "_rdrand16_step";
            const u32 v = tmp_aux(L, P_INTRIN, (u8)s, 0, (u16)pir_name(f, nm), 1, L->mem);
            f->ops.data[f->vals.data[v].def].flags |= OPF_SIDE;
            wr(L, 0, v);
            if (d->fl_write & d->live_after) {
                const u32 ok = tmp_aux(L, P_INTRIN, 1, 0, (u16)pir_name(f, "_rdrand_ok"), 1, v);
                set_flags(L, FK_CF, ok);
            }
            return;
        }
        case ZYDIS_MNEMONIC_LSL: {
            const u32 s = opsize(op[0]);
            const u32 sel = rd(L, 1);
            const u32 lim = tmp_aux(L, P_INTRIN, (u8)s, 0, (u16)pir_name(f, "__segmentlimit"), 1, sel);
            wr(L, 0, lim);
            if (d->fl_write & d->live_after) {
                const u32 ok = tmp_aux(L, P_INTRIN, 1, 0, (u16)pir_name(f, "__segmentlimit_ok"), 1, sel);
                set_flags(L, FK_ZF, ok);
            }
            return;
        }
        case ZYDIS_MNEMONIC_PCMPISTRI: case ZYDIS_MNEMONIC_VPCMPISTRI: lift_cmpistr(L, false); return;
        case ZYDIS_MNEMONIC_PCMPISTRM: case ZYDIS_MNEMONIC_VPCMPISTRM: lift_cmpistr(L, true); return;
        case ZYDIS_MNEMONIC_CLC: set_flags(L, FK_CF, cst(L, 0, 1)); return;
        case ZYDIS_MNEMONIC_STC: set_flags(L, FK_CF, cst(L, 1, 1)); return;
        case ZYDIS_MNEMONIC_CBW: wr_reg(L, ZYDIS_REGISTER_AX, sext(L, rd_reg(L, ZYDIS_REGISTER_AL), 2)); return;
        case ZYDIS_MNEMONIC_CWDE: wr_reg(L, ZYDIS_REGISTER_EAX, sext(L, rd_reg(L, ZYDIS_REGISTER_AX), 4)); return;
        case ZYDIS_MNEMONIC_CDQE: wr_reg(L, ZYDIS_REGISTER_RAX, sext(L, rd_reg(L, ZYDIS_REGISTER_EAX), 8)); return;
        case ZYDIS_MNEMONIC_CWD: case ZYDIS_MNEMONIC_CDQ: case ZYDIS_MNEMONIC_CQO: {
            const u32 s = m == ZYDIS_MNEMONIC_CWD ? 2 : m == ZYDIS_MNEMONIC_CDQ ? 4 : 8;
            const u32 a = rd_reg(L, gpr_reg(L, AR_AX, s));
            wr_reg(L, gpr_reg(L, AR_DX, s), bin(L, P_SAR, a, cst(L, s * 8 - 1, 1)));
            return;
        }
        case ZYDIS_MNEMONIC_BSWAP: {
            const u32 s = opsize(op[0]);
            const char* nm = s == 8 ? "_byteswap_uint64" : s == 4 ? "_byteswap_ulong" : "_byteswap_ushort";
            const u32 a = rd(L, 0);
            wr(L, 0, tmp_aux(L, P_INTRIN, (u8)s, 0, (u16)pir_name(f, nm), 1, a));
            return;
        }
        case ZYDIS_MNEMONIC_INT3: {
            const Block& blk = L->dc->an->blocks[L->c->first_block + L->blk];
            if (!blk.edge_count) {
                const u32 bstart = L->c->blk_insn[L->blk];
                const u32 bend = L->c->blk_insn[L->blk + 1];
                const u32 idx = (u32)(L->d - L->c->insns);
                bool trailing = true;
                for (u32 j = idx + 1; j < bend && trailing; ++j)
                    trailing = L->c->insns[j].ok && L->c->insns[j].in.mnemonic == ZYDIS_MNEMONIC_INT3;
                if (trailing) {
                    u32 prev = idx;
                    while (prev > bstart && L->c->insns[prev - 1].ok && L->c->insns[prev - 1].in.mnemonic == ZYDIS_MNEMONIC_INT3)
                        --prev;
                    if (prev > bstart && L->c->insns[prev - 1].ok && L->c->insns[prev - 1].in.meta.category == ZYDIS_CATEGORY_CALL)
                        return;
                }
            }
            intrin_side(L, "__debugbreak", 0, nullptr);
            return;
        }
        case ZYDIS_MNEMONIC_UD2: intrin_side(L, "__ud2", 0, nullptr); return;
        case ZYDIS_MNEMONIC_HLT: intrin_side(L, "__halt", 0, nullptr); return;
        case ZYDIS_MNEMONIC_INT:
            if (op[0].imm.value.u == 0x29) {
                const u32 a = rd_reg(L, ZYDIS_REGISTER_ECX);
                intrin_side(L, "__fastfail", 1, &a);
                return;
            }
            if (op[0].imm.value.u == 0x2C) { intrin_side(L, "__int2c", 0, nullptr); return; }
            break;
        case ZYDIS_MNEMONIC_SHLD: case ZYDIS_MNEMONIC_SHRD: {
            // double-width shifts: 32-bit = a half of the 64-bit (hi:lo) shifted (`(unsigned int)(((unsigned __int64)src
            // << 32 | dst) >> n)`), 64-bit = __shiftleft128 / __shiftright128 (the count masked like the CPU does)
            const u32 s = opsize(op[0]);
            if (nvis != 3 || (s != 4 && s != 8)) break;
            const u32 mask = s == 8 ? 63 : 31;
            u32 n = rd(L, 2);
            if (pir_is_const(f, n)) {
                const u64 c = pir_cval(f, n) & mask;
                if (!c) return;                     // no change, flags untouched
                n = cst(L, c, 1);
            } else {
                n = bin(L, P_AND, n, cst(L, mask, vsize(L, n)));
            }
            const bool left = m == ZYDIS_MNEMONIC_SHLD;
            const u32 dst = rd(L, 0), src = rd(L, 1);
            u32 r;
            if (s == 4) {
                const u32 w = left ? tmp(L, P_CONCAT, 8, 2, dst, src) : tmp(L, P_CONCAT, 8, 2, src, dst);
                r = trunc(L, tmp(L, left ? P_SHL : P_SHR, 8, 2, w, n), 4, left ? 4 : 0);
            } else {
                const u16 nid = (u16)pir_name(f, left ? "__shiftleft128" : "__shiftright128");
                r = left ? tmp_aux(L, P_INTRIN, 8, 0, nid, 3, src, dst, n) : tmp_aux(L, P_INTRIN, 8, 0, nid, 3, dst, src, n);
            }
            wr(L, 0, r);
            if (d->fl_write & d->live_after) set_flags(L, FK_UNKNOWN, NONE);
            return;
        }
        case ZYDIS_MNEMONIC_SHLX: case ZYDIS_MNEMONIC_SHRX: case ZYDIS_MNEMONIC_SARX: case ZYDIS_MNEMONIC_RORX: {
            // BMI2: no flags, the count is masked like the classic shifts'
            if (nvis != 3) break;
            const u32 s = opsize(op[0]);
            const u32 mask = s == 8 ? 63 : 31;
            u32 n = rd(L, 2);
            n = pir_is_const(f, n) ? cst(L, pir_cval(f, n) & mask, 1) : bin(L, P_AND, n, cst(L, mask, vsize(L, n)));
            const u16 k = m == ZYDIS_MNEMONIC_SHLX ? P_SHL : m == ZYDIS_MNEMONIC_SHRX ? P_SHR : m == ZYDIS_MNEMONIC_SARX ? P_SAR : P_ROR;
            wr(L, 0, tmp(L, k, (u8)s, 2, rd(L, 1), n));
            return;
        }
        default: break;
    }
    const u8 cc = cc_of(m);
    if (cc != 0xFF) {
        if (in.meta.category == ZYDIS_CATEGORY_CMOV) {
            const u32 s = opsize(op[0]);
            const u32 c = cond(L, cc);
            wr(L, 0, tmp(L, P_SELECT, (u8)s, 3, c, rd(L, 1), rd(L, 0)));
            return;
        }
        if (in.meta.category == ZYDIS_CATEGORY_SETCC) { wr(L, 0, cond(L, cc)); return; }
        if (in.meta.category == ZYDIS_CATEGORY_COND_BR) return;    // lifted with the block terminator
    }
    if (lift_sse(L) || lift_fma(L)) return;
    lift_generic(L);
}

// ---- blocks ----

static void add_succ(Lift* L, u32 b) { vec_push(&L->f->succs, b); ++L->f->blocks.data[L->blk].nsucc; }

static u32 stub_block(Lift* L, Rva target) {
    PirFunc* f = L->f;
    for (u32 i = 0; i < L->stubs.count; ++i)
        if (L->stubs.data[i].target == target) return L->stubs.data[i].block;
    PirBlock* b = vec_push(&f->blocks);
    if (!b) return NONE;
    b->start = RVA_NONE;
    b->flags = PB_SYNTH;
    vec_push(&L->stubs, PendingStub{ f->blocks.count - 1, target, L->t });
    return f->blocks.count - 1;
}

static u32 edge_target(Lift* L, u32 lb, u8 kind) {
    const Analysis* a = L->dc->an;
    const Block& blk = a->blocks[L->c->first_block + lb];
    for (u32 e = 0; e < blk.edge_count; ++e) {
        const Edge& ed = a->edges[blk.first_edge + e];
        if (ed.kind == kind && ed.to - L->c->first_block < L->c->nblocks) return ed.to - L->c->first_block;
    }
    return NONE;
}

static void lift_terminator(Lift* L, u32 lb, const DInsn* last) {
    PirFunc* f = L->f;
    const Analysis* a = L->dc->an;
    const Block& blk = a->blocks[L->c->first_block + lb];
    PirBlock& pb = f->blocks.data[L->blk];
    pb.succ = f->succs.count;
    if (!last || !last->ok) {
        const u32 fall = edge_target(L, lb, EDGE_FALL);
        if (fall != NONE) { emit(L, P_BRANCH, 0, NONE, 0); add_succ(L, fall); }
        return;
    }
    const XIn& in = last->in;
    const u8 cc = cc_of(in.mnemonic);
    if (last->flow == FLOW_JCC) {
        u32 c;
        if (cc != 0xFF) c = cond(L, cc);
        else if (in.mnemonic == ZYDIS_MNEMONIC_JCXZ || in.mnemonic == ZYDIS_MNEMONIC_JECXZ || in.mnemonic == ZYDIS_MNEMONIC_JRCXZ) {
            const u32 x = rd(L, 1 < in.operand_count ? 1 : 0);
            c = tmp(L, P_EQ, 1, 2, x, cst(L, 0, vsize(L, x)));
        } else {
            // loop / loope / loopne: rcx -= 1, branch while rcx != 0 (and ZF for the e / ne forms)
            const ZydisRegister rcx = gpr_reg(L, AR_CX, L->ptr);
            const u32 x = bin(L, P_SUB, rd_reg(L, rcx), cst(L, 1, L->ptr));
            wr_reg(L, rcx, x);
            c = tmp(L, P_NE, 1, 2, x, cst(L, 0, L->ptr));
            if (in.mnemonic == ZYDIS_MNEMONIC_LOOPE) c = tmp(L, P_LAND, 1, 2, c, cond(L, CC_E));
            if (in.mnemonic == ZYDIS_MNEMONIC_LOOPNE) c = tmp(L, P_LAND, 1, 2, c, cond(L, CC_NE));
        }
        u32 taken = edge_target(L, lb, EDGE_COND_TAKEN);
        u32 fall = edge_target(L, lb, EDGE_COND_FALL);
        if (taken == NONE && last->target != RVA_NONE && an_func_at(a, last->target) != NONE) taken = stub_block(L, last->target);
        if (taken == NONE) taken = edge_target(L, lb, EDGE_JUMP);
        if (taken != NONE && fall != NONE) {
            emit(L, P_CBRANCH, 0, NONE, 1, c);
            add_succ(L, taken);
            add_succ(L, fall);
        } else if (taken != NONE || fall != NONE) {
            emit(L, P_BRANCH, 0, NONE, 0);
            add_succ(L, taken != NONE ? taken : fall);
        }
        return;
    }
    if (last->flow == FLOW_RET) { lift_ret(L); return; }
    if (last->flow == FLOW_JMP) {
        const u32 to = edge_target(L, lb, EDGE_JUMP);
        if (to != NONE && !(blk.flags & BLK_TAILCALL)) { emit(L, P_BRANCH, 0, NONE, 0); add_succ(L, to); return; }
        lift_call(L, true);                         // tail call
        return;
    }
    if (last->flow == FLOW_JMP_IND || last->flow == FLOW_JMP_TABLE) {
        // jmp [__imp_X]: thunk / tail call through the IAT; jmp rax to a pointer looked up at run time
        if (blk.flags & BLK_TAILCALL || (last->target != RVA_NONE && import_at(L->dc, last->target)) ||
            (!blk.edge_count && a->dynimport_count && an_dynimport_use(a, last->rva))) {
            lift_call(L, true);
            return;
        }
        const u32 target = zext(L, rd(L, 0), L->ptr);
        u32 index = NONE;
        if (last->op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && last->op[0].mem.index != ZYDIS_REGISTER_NONE)
            index = rd_reg(L, last->op[0].mem.index);
        const bool sw = (blk.flags & BLK_SWITCH) != 0;
        emit(L, sw ? P_SWITCH : P_JMPIND, 0, NONE, index != NONE ? 2 : 1, target, index);
        for (u32 e = 0; e < blk.edge_count; ++e) {
            const Edge& ed = a->edges[blk.first_edge + e];
            const u32 to = ed.to - L->c->first_block;
            if (to < L->c->nblocks) add_succ(L, to);
        }
        return;
    }
    if (last->flow == FLOW_TRAP || last->flow == FLOW_CALL_NORET || last->flow == FLOW_INVALID) return;
    const u32 fall = edge_target(L, lb, EDGE_FALL);
    if (fall != NONE) { emit(L, P_BRANCH, 0, NONE, 0); add_succ(L, fall); }
}

// A save slot; `rva` = the push that stores it (no argument store), RVA_NONE for a store-based save. The same slot
// pushed on two paths (shrink-wrapped prologues) keeps both pushes.
static void add_save(Lift* L, i64 off, Rva rva = RVA_NONE) {
    for (u32 i = 0; i < L->nsave; ++i) {
        if (L->save_offs[i] != off) continue;
        if (rva == RVA_NONE || L->save_rva[i] == rva) return;
        if (L->save_rva[i] == RVA_NONE) { L->save_rva[i] = rva; return; }
    }
    if (L->nsave < ARRAY_COUNT(L->save_offs)) {
        L->save_rva[L->nsave] = rva;
        L->save_offs[L->nsave++] = (i32)off;
    }
}

static bool top_of_frame(const Lift* L, i64 sp) {
    if (sp == 0) return true;
    for (u32 i = 0; i < L->nsave; ++i)
        if (L->save_offs[i] == sp) return true;
    return false;
}

// Callee-saved register pushes before the first call of block b; `top_only`: only those right below the return
// address or an earlier save (a shrink-wrapped prologue after an early-out test; argument pushes go below the frame).
static void scan_saves(Lift* L, u32 b, bool top_only) {
    FuncCode* c = L->c;
    Track t = c->entry[b];
    if (!t.valid) return;
    for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
        const DInsn& d = c->insns[i];
        if (d.ok && d.in.mnemonic == ZYDIS_MNEMONIC_PUSH && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
            t.r[AR_SP].kind == AV_SP && (!top_only || top_of_frame(L, t.r[AR_SP].v))) {
            u32 s, off;
            const int g = gpr_of(d.op[0].reg.value, &s, &off);
            if (g == AR_BX || g == AR_BP || g == AR_SI || g == AR_DI || g >= AR_R12)
                add_save(L, t.r[AR_SP].v - d.in.operand_width / 8, d.rva);
        }
        if (d.ok && d.in.meta.category == ZYDIS_CATEGORY_CALL) {
            u32 fn;
            const Import* imp;
            if (callee_of(L->dc, &d, &fn, &imp) == CALLEE_SEH_PROLOG) {
                const Rva r2 = i >= c->blk_insn[b] + 2 && c->insns[i - 2].ok && c->insns[i - 2].in.mnemonic == ZYDIS_MNEMONIC_PUSH
                                   ? c->insns[i - 2].rva
                                   : RVA_NONE;
                const Rva r1 = i >= c->blk_insn[b] + 1 && c->insns[i - 1].ok && c->insns[i - 1].in.mnemonic == ZYDIS_MNEMONIC_PUSH
                                   ? c->insns[i - 1].rva
                                   : RVA_NONE;
                add_save(L, -4, r2);
                if (r1 != RVA_NONE) add_save(L, -8, r1);
                track_step(L->dc, c, &t, &d, i + 1 < c->blk_insn[b + 1] ? &c->insns[i + 1] : nullptr);
                continue;
            }
            break;
        }
        track_step(L->dc, c, &t, &d, nullptr);
    }
}

// Frame offset a full-width callee-saved register (GPR or Win64 xmm6..15) still holding its entry value is stored to
// by `d`, or 1 (none): `mov [r11-38h], r15` (shrink-wrapped saves after `mov r11, rsp`), `movaps [rsp+20h], xmm6`.
static i64 saved_reg_slot(Lift* L, const Track& t, const DInsn& d, u64 modified) {
    if (!d.ok || d.in.operand_count_visible != 2 || d.op[0].type != ZYDIS_OPERAND_TYPE_MEMORY ||
        d.op[1].type != ZYDIS_OPERAND_TYPE_REGISTER || d.op[0].mem.index != ZYDIS_REGISTER_NONE || d.op[0].mem.segment == ZYDIS_REGISTER_FS ||
        d.op[0].mem.segment == ZYDIS_REGISTER_GS)
        return 1;
    u32 s, off;
    const int gb = gpr_of(d.op[0].mem.base, &s, &off);
    if (gb < 0 || t.r[gb].kind != AV_SP) return 1;
    const i64 slot = t.r[gb].v + d.op[0].mem.disp.value;
    if (slot >= 0 || sp_zone_of(slot)) return 1;
    const ZydisRegister r = d.op[1].reg.value;
    switch (d.in.mnemonic) {
        case ZYDIS_MNEMONIC_MOV: {
            const int g = gpr_of(r, &s, &off);
            return g >= 0 && g != AR_SP && s == L->ptr && !abi_is_volatile(L->f->cc, (u8)g) && !((modified >> g) & 1) ? slot : 1;
        }
        case ZYDIS_MNEMONIC_MOVAPS: case ZYDIS_MNEMONIC_MOVDQA: case ZYDIS_MNEMONIC_MOVUPS: case ZYDIS_MNEMONIC_MOVDQU:
        case ZYDIS_MNEMONIC_VMOVAPS: case ZYDIS_MNEMONIC_VMOVDQA: {
            const int id = ZydisRegisterGetId(r);
            return ZydisRegisterGetClass(r) == ZYDIS_REGCLASS_XMM && id >= 0 && id < 32 &&
                           !abi_is_volatile(L->f->cc, (u8)(AR_XMM0 + id)) && !((modified >> (AR_XMM0 + id)) & 1)
                       ? slot
                       : 1;
        }
        default: return 1;
    }
}

// x86: the stack pointer once the entry block's prologue (register pushes, `mov ebp, esp`, `and esp, -n`,
// `sub esp, n`, a stack probe) has run: the frame's locals and saves lie at or above it, argument pushes below.
static i64 frame_bottom(Lift* L) {
    FuncCode* c = L->c;
    const u32 entry = L->dc->an->funcs[c->func].entry_block - c->first_block;
    if (L->x64 || entry >= c->nblocks) return 0;
    Track t = c->entry[entry];
    if (!t.valid || t.r[AR_SP].kind != AV_SP) return 0;
    i64 lo = t.r[AR_SP].v;
    for (u32 i = c->blk_insn[entry]; i < c->blk_insn[entry + 1]; ++i) {
        const DInsn& d = c->insns[i];
        if (!d.ok) break;
        const XOp* o = d.op;
        u32 s, off;
        const int g0 = o[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(o[0].reg.value, &s, &off) : -1;
        const int g1 = d.in.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(o[1].reg.value, &s, &off) : -1;
        const bool imm1 = d.in.operand_count_visible > 1 && o[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE;
        bool prologue = false;
        switch (d.in.mnemonic) {
            case ZYDIS_MNEMONIC_PUSH:
                prologue = g0 >= 0;
                if (!prologue && o[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    for (u32 j = i + 1; j < c->blk_insn[entry + 1] && j <= i + 2; ++j) {
                        u32 fn;
                        const Import* imp;
                        if (c->insns[j].ok && c->insns[j].in.mnemonic == ZYDIS_MNEMONIC_CALL &&
                            callee_of(L->dc, &c->insns[j], &fn, &imp) == CALLEE_SEH_PROLOG) {
                            prologue = true;
                            break;
                        }
                    }
                }
                break;
            case ZYDIS_MNEMONIC_MOV: prologue = (g0 == AR_BP && g1 == AR_SP) || (g0 == AR_AX && imm1); break;
            case ZYDIS_MNEMONIC_AND: case ZYDIS_MNEMONIC_SUB: prologue = g0 == AR_SP && imm1; break;
            case ZYDIS_MNEMONIC_CALL: {
                u32 fn;
                const Import* imp;
                const u8 ck = callee_of(L->dc, &d, &fn, &imp);
                prologue = ck == CALLEE_CHKSTK || ck == CALLEE_SEH_PROLOG;
                break;
            }
            default: break;
        }
        if (!prologue) break;
        track_step(L->dc, c, &t, &d, i + 1 < c->blk_insn[entry + 1] ? &c->insns[i + 1] : nullptr);
        if (t.r[AR_SP].kind != AV_SP) break;
        if (t.r[AR_SP].v < lo) lo = t.r[AR_SP].v;
    }
    return lo;
}

// Callee-saved register saves bound the escape extents of stack locals: pushes in the entry block or at the top of
// the frame (never argument stores), and stores of callee-saved registers no path has modified yet (save slots never
// lie inside another local).
static void find_saves(Lift* L) {
    FuncCode* c = L->c;
    const u32 entry = L->dc->an->funcs[c->func].entry_block - c->first_block;
    L->nsave = 0;
    if (entry >= c->nblocks) return;
    scan_saves(L, entry, false);
    for (u32 b = 0; b < c->nblocks; ++b)
        if (b != entry) scan_saves(L, b, true);
    // registers some path from the entry may have written at each block entry (forward, to a fixpoint)
    const Analysis* a = L->dc->an;
    u64* mod_in = arena_push_array<u64>(&L->dc->arena, c->nblocks);
    if (!mod_in) return;
    memset(mod_in, 0, c->nblocks * sizeof(u64));
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < c->nblocks; ++b) {
            u64 m = mod_in[b];
            for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) m |= c->insns[i].wr;
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < c->nblocks && (mod_in[to] | m) != mod_in[to]) { mod_in[to] |= m; changed = true; }
            }
        }
        if (!changed) break;
    }
    for (u32 b = 0; b < c->nblocks; ++b) {
        if (!c->entry[b].valid) continue;
        Track t = c->entry[b];
        u64 m = mod_in[b];
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const DInsn& d = c->insns[i];
            const i64 slot = saved_reg_slot(L, t, d, m);
            if (slot != 1) add_save(L, slot);
            m |= d.wr;
            track_step(L->dc, c, &t, &d, i + 1 < c->blk_insn[b + 1] ? &c->insns[i + 1] : nullptr);
        }
    }
}

// Upper bound for a stack object at `x` from the stack zone / return address and callee-saved register save slots.
static i64 save_bound(const Lift* L, i64 x) {
    if (x >= 0) return 0x1000000;
    // an address at a register save slot is the end of the object below it (`lea rax, [rsp+buf+size]`): code never
    // takes the address of its own saves
    for (u32 i = 0; i < L->nsave; ++i)
        if (L->save_offs[i] == x) return x;
    i64 end = 0;
    if (const u32 z = sp_zone_of(x)) end = sp_zone_base(z) + SP_ZONE_GAP / 2;     // below an alloca
    for (u32 i = 0; i < L->nsave; ++i)
        if (L->save_offs[i] > x && L->save_offs[i] < end) end = L->save_offs[i];
    return end;
}

static i64 esc_obj_end(const Lift* L, const PirEscObj& o) {
    const i64 lim = save_bound(L, o.off);
    const i64 hi = (i64)o.off + (i64)o.size;
    return hi < lim ? hi : lim;
}

// End of the escape extent that starts at `x`: the next escaped offset, saved-register slot, or the return address.
// Interior escapes inside a known escaped object (PirFunc.esc_objs) do not truncate the object's span.
static i64 extent_end(Lift* L, i64 x) {
    if (x >= 0) {
        i64 end = x + L->ptr;
        for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
            const PirEscObj& o = L->f->esc_objs.data[i];
            const i64 ohi = esc_obj_end(L, o);
            if (o.off <= x && x < ohi && ohi > end) end = ohi;
        }
        return end;
    }
    const i64 save_end = save_bound(L, x);
    if (save_end == x) return x;
    i64 min_end = x;
    for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
        const PirEscObj& o = L->f->esc_objs.data[i];
        const i64 ohi = esc_obj_end(L, o);
        if (o.off <= x && x < ohi) {
            const i64 cap = ohi < save_end ? ohi : save_end;
            if (cap > min_end) min_end = cap;
        }
    }
    if (min_end > x) {
        bool grew = true;
        while (grew) {
            grew = false;
            for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
                const PirEscObj& o = L->f->esc_objs.data[i];
                const i64 ohi = esc_obj_end(L, o);
                if (o.off < min_end && ohi > min_end) {
                    const i64 cap = ohi < save_end ? ohi : save_end;
                    if (cap > min_end) { min_end = cap; grew = true; }
                }
            }
        }
    }
    i64 end = save_end;
    for (u32 i = 0; i < L->f->escapes.count; ++i) {
        const i64 y = L->f->escapes.data[i];
        if (y > x && y < end && y >= min_end) end = y;
    }
    return end;
}

static bool escaped_range(Lift* L, i64 lo, i64 hi) {
    for (u32 i = 0; i < L->f->escapes.count; ++i) {
        const i64 x = L->f->escapes.data[i];
        if (lo < extent_end(L, x) && hi > x) return true;
    }
    for (u32 i = 0; i < L->f->esc_objs.count; ++i) {
        const PirEscObj& o = L->f->esc_objs.data[i];
        const i64 ohi = esc_obj_end(L, o);
        if (ohi > o.off && lo < ohi && hi > o.off) return true;
    }
    return false;
}

namespace {
struct Group {
    i32 lo, hi;
    u32 loc;
    bool escaped;
};
}  // namespace

// Clamps PirFunc.esc_objs to stack zone / save bounds, expands each object's end across strictly overlapping
// provisional slot groups, merges strictly overlapping objects into sorted non-overlapping spans, and records them
// in PirFunc.esc_ranges.
static void normalize_esc_objs(Lift* L, const Group* g0, u32 ng0) {
    PirFunc* f = L->f;
    if (!f->esc_objs.count) return;
    u32 kept = 0;
    for (u32 i = 0; i < f->esc_objs.count; ++i) {
        const PirEscObj o = f->esc_objs.data[i];
        const i64 lo = o.off;
        const i64 lim = save_bound(L, lo);
        i64 hi = lo + (i64)o.size;
        if (hi > lim) hi = lim;
        if (hi <= lo) continue;
        for (u32 k = 0; k < ng0; ++k) {
            if ((i64)g0[k].lo < hi && (i64)g0[k].hi > lo) {
                const i64 nhi = (i64)g0[k].hi < lim ? (i64)g0[k].hi : lim;
                if (nhi > hi) hi = nhi;
            }
        }
        f->esc_objs.data[kept++] = PirEscObj{ (i32)lo, (u32)(hi - lo) };
    }
    f->esc_objs.count = kept;
    if (!kept) return;
    for (u32 i = 1; i < kept; ++i) {
        const PirEscObj x = f->esc_objs.data[i];
        u32 j = i;
        while (j > 0 && (f->esc_objs.data[j - 1].off > x.off ||
                         (f->esc_objs.data[j - 1].off == x.off && f->esc_objs.data[j - 1].size < x.size))) {
            f->esc_objs.data[j] = f->esc_objs.data[j - 1];
            --j;
        }
        f->esc_objs.data[j] = x;
    }
    u32 out_n = 0;
    for (u32 i = 0; i < kept; ++i) {
        const PirEscObj cur = f->esc_objs.data[i];
        if (out_n) {
            PirEscObj& prev = f->esc_objs.data[out_n - 1];
            const i64 prev_hi = (i64)prev.off + (i64)prev.size;
            if ((i64)cur.off < prev_hi) {
                const i64 cur_hi = (i64)cur.off + (i64)cur.size;
                const i64 lim = save_bound(L, prev.off);
                const i64 nhi = cur_hi < lim ? cur_hi : lim;
                if (nhi > prev_hi) prev.size = (u32)(nhi - prev.off);
                continue;
            }
        }
        f->esc_objs.data[out_n++] = cur;
    }
    f->esc_objs.count = out_n;
    for (u32 i = 0; i < out_n; ++i) {
        const PirEscObj& o = f->esc_objs.data[i];
        vec_push(&f->esc_ranges, o.off);
        vec_push(&f->esc_ranges, (i32)((i64)o.off + (i64)o.size));
    }
}

// One piece [lo, hi) of a value `v` stored at slot offset `voff` that straddles groups: `t = trunc(v)` written into
// group `gr` (copy or insert), placed before op `anchor`. With `reuse`, op `anchor` itself becomes the write.
static void write_piece(Lift* L, u32 anchor, u32 v, i32 voff, i32 lo, i32 hi, const Group& gr, bool reuse) {
    PirFunc* f = L->f;
    const u32 t = pir_new_op_before(f, anchor, P_TRUNC, (u8)(hi - lo), &v, 1);
    if (t == NONE) return;
    f->ops.data[f->vals.data[t].def].aux2 = (u16)(lo - voff);
    const PirLoc gl = f->locs.data[gr.loc];
    const bool whole = gl.off == lo && (i32)gl.size == hi - lo;
    u32 w = anchor;
    if (!reuse) {
        const u32 srcs[2] = { gl.val, t };
        const u32 d = whole ? pir_new_op_before(f, anchor, P_COPY, (u8)gl.size, &t, 1)
                            : pir_new_op_before(f, anchor, P_INSERT, (u8)gl.size, srcs, 2);
        if (d == NONE) return;
        w = f->vals.data[d].def;
    }
    PirOp* op = &f->ops.data[w];
    op->kind = whole ? P_COPY : P_INSERT;
    op->nsrc = whole ? 1 : 2;
    op->src[0] = whole ? t : gl.val;
    op->src[1] = whole ? NONE : t;
    op->aux2 = whole ? 0 : (u16)(lo - gl.off);
    op->size = (u8)gl.size;
    op->dst = gl.val;
}

// Provisional (offset, size) slots -> disjoint groups; partial accesses become TRUNC / INSERT, escaped groups memory.
// A group is split where no read crosses: a wide store only there (`movdqu [rsp+30h], xmm0` zeroing two 8-byte
// locals) is stored piecewise, so each part is its own variable instead of `__insert(var, x, 8)` updates.
static void group_slots(Lift* L) {
    PirFunc* f = L->f;
    for (u32 i = 0; i < f->escapes.count; ++i)
        if (f->escapes.data[i] < 0 && extent_end(L, f->escapes.data[i]) == f->escapes.data[i]) vec_push(&f->end_addrs, f->escapes.data[i]);
    const u32 n = L->slots.count;
    if (!n) {
        normalize_esc_objs(L, nullptr, 0);
        return;
    }
    // sort slots by offset (insertion sort on a copy: slot counts are small)
    SlotKey* s = arena_push_array<SlotKey>(&L->dc->arena, n);
    u32* group_of = arena_push_array<u32>(&L->dc->arena, n);
    Group* g = arena_push_array<Group>(&L->dc->arena, 2 * n);
    Group* g0 = arena_push_array<Group>(&L->dc->arena, n);
    i32* pts = arena_push_array<i32>(&L->dc->arena, 2 * n);
    const u32 nprov = f->locs.count;
    u32* prov = arena_push_array<u32>(&L->dc->arena, nprov);
    if (!s || !group_of || !g || !g0 || !pts || !prov) {
        normalize_esc_objs(L, nullptr, 0);
        return;
    }
    memcpy(s, L->slots.data, n * sizeof(SlotKey));
    for (u32 i = 1; i < n; ++i) {
        const SlotKey k = s[i];
        u32 j = i;
        while (j > 0 && (s[j - 1].off > k.off || (s[j - 1].off == k.off && s[j - 1].size < k.size))) { s[j] = s[j - 1]; --j; }
        s[j] = k;
    }
    // overlapping slots -> groups; escaped groups stay whole
    u32 ng0 = 0;
    for (u32 i = 0; i < n; ++i) {
        const i32 lo = s[i].off, hi = s[i].off + (i32)s[i].size;
        if (ng0 && lo < g0[ng0 - 1].hi) {
            if (hi > g0[ng0 - 1].hi) g0[ng0 - 1].hi = hi;
        } else {
            g0[ng0++] = Group{ lo, hi, NONE, false };
        }
    }
    normalize_esc_objs(L, g0, ng0);
    u32 ng = 0;
    for (u32 i = 0, first = 0; i < ng0; ++i) {
        u32 last = first;
        while (last < n && s[last].off < g0[i].hi) ++last;
        const bool esc = g0[i].hi - g0[i].lo > 64 || escaped_range(L, g0[i].lo, g0[i].hi);
        // split points: slot bounds inside the group that no read slot crosses
        u32 np = 0;
        for (u32 j = first; j < last && !esc; ++j) {
            const i32 b[2] = { s[j].off, s[j].off + (i32)s[j].size };
            for (u32 q = 0; q < 2; ++q) {
                const i32 p = b[q];
                if (p <= g0[i].lo || p >= g0[i].hi) continue;
                bool ok = true;
                for (u32 r = first; r < last && ok; ++r)
                    ok = !(s[r].read && s[r].off < p && p < s[r].off + (i32)s[r].size);     // a group is never split inside a read slot
                for (u32 r = 0; r < np && ok; ++r) ok = pts[r] != p;
                if (ok) pts[np++] = p;
            }
        }
        for (u32 a = 1; a < np; ++a) {
            const i32 x = pts[a];
            u32 b = a;
            while (b && pts[b - 1] > x) { pts[b] = pts[b - 1]; --b; }
            pts[b] = x;
        }
        i32 lo = g0[i].lo;
        for (u32 q = 0; q <= np; ++q) {
            const i32 hi = q < np ? pts[q] : g0[i].hi;
            if (ng < 2 * n) g[ng++] = Group{ lo, hi, NONE, esc };
            lo = hi;
        }
        for (u32 j = first; j < last; ++j) {          // the group holding each slot's start
            u32 k = ng - 1;
            while (k > 0 && g[k].lo > s[j].off) --k;
            group_of[j] = k;
        }
        first = last;
    }
    for (u32 i = 0; i < nprov; ++i) prov[i] = NONE;
    for (u32 i = 0; i < n; ++i) prov[s[i].loc] = group_of[i];
    for (u32 i = 0; i < ng; ++i) {
        if (!g[i].escaped) g[i].loc = pir_loc(f, LS_STACK, 0, (u32)(g[i].hi - g[i].lo), g[i].lo);
        else { vec_push(&f->esc_ranges, g[i].lo); vec_push(&f->esc_ranges, g[i].hi); }
    }
    // Rewrite the COPY ops that touch provisional slots.
    for (u32 q = 0; q < L->slot_ops.count; ++q) {
        const u32 k = L->slot_ops.data[q];
        PirOp* op = &f->ops.data[k];
        if (op->kind != P_COPY) continue;
        const u32 sv = op->src[0], dv = op->dst;
        const u32 sl = f->vals.data[sv].kind == V_LOC ? f->vals.data[sv].loc : NONE;
        const u32 dl = f->vals.data[dv].kind == V_LOC ? f->vals.data[dv].loc : NONE;
        if (sl != NONE && sl < nprov && prov[sl] != NONE) {
            const PirLoc pl = f->locs.data[sl];
            const Group& gr = g[prov[sl]];
            if (gr.escaped) {
                const u32 a = stack_const(L, pl.off);
                op = &f->ops.data[k];
                op->kind = P_LOAD;
                op->nsrc = 2;
                op->src[0] = a;
                op->src[1] = L->mem;
            } else {
                const PirLoc& gl = f->locs.data[gr.loc];
                op->src[0] = gl.val;
                if (gl.size != pl.size || gl.off != pl.off) {
                    op->kind = P_TRUNC;
                    op->aux2 = (u16)(pl.off - gl.off);
                }
            }
        } else if (dl != NONE && dl < nprov && prov[dl] != NONE) {
            const PirLoc pl = f->locs.data[dl];
            const u32 gi = prov[dl];
            const Group gr = g[gi];
            const i32 end = pl.off + (i32)pl.size;
            if (gr.escaped) {
                const u32 a = stack_const(L, pl.off);
                op = &f->ops.data[k];
                op->kind = P_STORE;
                op->nsrc = 3;
                op->src[2] = L->mem;
                op->src[1] = op->src[0];
                op->src[0] = a;
                op->dst = L->mem;
            } else if (end > gr.hi) {
                // a store across groups: one piece each
                const u32 v = op->src[0];
                for (u32 gj = gi + 1; gj < ng && g[gj].lo < end; ++gj)
                    write_piece(L, k, v, pl.off, g[gj].lo, end < g[gj].hi ? end : g[gj].hi, g[gj], false);
                write_piece(L, k, v, pl.off, pl.off, gr.hi, gr, true);
            } else {
                const PirLoc& gl = f->locs.data[gr.loc];
                if (gl.size != pl.size || gl.off != pl.off) {
                    op->kind = P_INSERT;
                    op->nsrc = 2;
                    op->src[1] = op->src[0];
                    op->src[0] = gl.val;
                    op->aux2 = (u16)(pl.off - gl.off);
                    op->size = (u8)gl.size;
                }
                op->dst = gl.val;
            }
        }
    }
    pir_apply_inserts(f);
}

bool pir_lift(PirFunc* f, Decompiler* dc, u32 func) {
    const Analysis* a = dc->an;
    if (a->prog->img.arch == ARCH_ARM64) return pir_lift_arm64(f, dc, func);
    if (a->prog->img.arch == ARCH_ARM32) return pir_lift_arm32(f, dc, func);
    if (func < a->func_count && !isa_is_x86(a->funcs[func].isa)) return false;     // bytecode: no lifter yet (MANAGED.md T4)
    pir_reset(f);
    f->an = a;
    f->prog = a->prog;
    f->dc = dc;
    f->func = func;
    f->arch = a->prog->img.arch;
    f->ptr = arch_is_64(f->arch) ? 8 : 4;
    f->cc = graal_func_cc(dc, func);
    FuncCode* c = arena_push_array<FuncCode>(&dc->arena, 1);
    if (!c || !code_load(dc, func, c)) return false;
    Lift L = {};
    L.f = f;
    L.dc = dc;
    L.c = c;
    L.x64 = f->arch == ARCH_X64;
    L.ptr = f->ptr;
    f->mem_loc = pir_loc(f, LS_MEM, 0, 0, 0);
    f->flags_loc = pir_loc(f, LS_FLAGS, 0, 1, 0);
    L.mem = f->locs.data[f->mem_loc].val;
    L.flags = f->locs.data[f->flags_loc].val;
    if (c->saves && c->saves->n != NONE) {           // x64: kept with the cached code
        L.nsave = c->saves->n;
        memcpy(L.save_offs, c->saves->off, sizeof(L.save_offs));
        memcpy(L.save_rva, c->saves->rva, sizeof(L.save_rva));
    } else {
        find_saves(&L);
        if (c->saves) {
            c->saves->n = L.nsave;
            memcpy(c->saves->off, L.save_offs, sizeof(L.save_offs));
            memcpy(c->saves->rva, L.save_rva, sizeof(L.save_rva));
        }
    }
    L.frame_lo = frame_bottom(&L);

    if (!vec_reserve(&f->blocks, c->nblocks + 8)) {
        code_release(dc, c);
        return false;
    }
    for (u32 b = 0; b < c->nblocks; ++b) {
        PirBlock* pb = vec_push(&f->blocks);
        pb->start = a->blocks[c->first_block + b].start;
    }
    f->entry = a->funcs[func].entry_block - c->first_block;
    if (f->entry >= c->nblocks) f->entry = 0;
    if (c->conflicts) pir_warn(f, "stack delta differs at %u joins", c->conflicts);
    if (c->bad_rets) pir_warn(f, "stack not balanced at %u returns", c->bad_rets);

    for (u32 b = 0; b < c->nblocks; ++b) {
        L.blk = b;
        f->blocks.data[b].first = f->order.count;
        L.t = c->entry[b];
        L.nwritten = 0;
        L.wmask = 0;
        L.blk_call = false;
        L.kept_ret = 0;
        L.edx_state = 0;
        L.dyn_val = NONE;
        if (!L.t.valid) {
            memset(&L.t, 0, sizeof(L.t));      // unreachable (or only through unresolved jumps): unknown stack
        }
        const u32 end = c->blk_insn[b + 1];
        const DInsn* last = nullptr;
        for (u32 i = c->blk_insn[b]; i < end; ++i) {
            L.d = &c->insns[i];
            last = L.d;
            const bool is_term = i + 1 == end && flow_ends_block(L.d->flow) && L.d->flow != FLOW_TRAP && L.d->flow != FLOW_INVALID &&
                                 L.d->flow != FLOW_CALL_NORET;
            if (!is_term) lift_insn(&L);
            if (!is_term) track_step(dc, c, &L.t, L.d, i + 1 < end ? &c->insns[i + 1] : nullptr);
        }
        L.d = last;
        lift_terminator(&L, b, last);
        vec_push(&f->blk_wmask, PirBlkMask{ L.wmask, (u8)(L.blk_call ? 1 : 0) });
    }
    while (f->blk_wmask.count < f->blocks.count) vec_push(&f->blk_wmask, PirBlkMask{ 0, 1 });   // tail-call stubs
    // Tail-call stubs for conditional jumps to other functions.
    for (u32 i = 0; i < L.stubs.count; ++i) {
        const PendingStub ps = L.stubs.data[i];
        L.blk = ps.block;
        L.t = ps.t;
        L.dyn_val = NONE;
        f->blocks.data[ps.block].first = f->order.count;
        f->blocks.data[ps.block].succ = f->succs.count;
        L.d = nullptr;
        CallSite cs = {};
        cs.func = an_func_at(a, ps.target);
        cs.kind = cs.func != NONE ? CALLEE_FUNC : CALLEE_UNKNOWN;
        cs.target = ps.target;
        cs.tval = addr_const(&L, a->prog->img.base + ps.target);
        lift_call_site(&L, cs, true);
    }
    group_slots(&L);
    vec_free(&L.slots);
    vec_free(&L.slot_ops);
    vec_free(&L.stubs);
    code_release(dc, c);
    return true;
}
