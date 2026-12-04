// Jump tables behind indirect jumps through a register or a non-absolute memory operand (DESIGN.md §6.5 step 5):
//   MSVC x64     lea rdx, [__ImageBase]; mov ecx, [rdx+rax*4+table_rva]; add rcx, rdx; jmp rcx
//   clang / GCC  lea rcx, [table]; movsxd rax, [rcx+rax*4]; add rax, rcx; (notrack) jmp rax
//   two-level    movzx eax, byte [rdx+rax+index_rva]; mov ecx, [rdx+rax*4+table_rva]; ...
//   absolute     mov rax, [rdx+rax*8]; jmp rax / jmp [rdx+rax*8]
// A short path of instructions leading to the jump (fall-through predecessors, else a conditional jump that targets
// the path) is evaluated forward over a tiny abstract domain: constants, opaque values with an identity (copies
// keep it), table loads and load + constant sums. The guard `cmp idx, N` + `ja` / `jae` (or `jbe` / `jb` taken)
// bounds the index; `and idx, 2^k-1` bounds it too. Entries are validated (executable, inside the same .pdata
// function on x64); unbounded tables run while entries stay valid.
#include "analysis/internal.h"
#include "arch/arch.h"
#include "arch/arm32.h"
#include "arch/arm64.h"
#include "arch/x86_ops.h"
#include "core/jobs.h"
#include "core/sort.h"

static constexpr u32 MAX_PATH = 40;
static constexpr u32 MAX_UNBOUNDED = 512;
static constexpr u32 MAX_BOUND = 4096;

namespace {
enum VKind : u8 {
    VK_SYM,                 // opaque value with an identity
    VK_CONST,
    VK_LOAD,                // entry read from table[index]
    VK_SUM,                 // entry + constant base
    VK_PTR,                 // value loaded from a fixed address (function pointer variable): c = its VA
};
// Where an opaque value came from: jumps through values that never touched a table are dispatch / tail calls.
enum VOrigin : u8 { ORG_OTHER, ORG_INIT, ORG_MEM, ORG_CALL };

struct Val {
    u8 kind;
    u8 origin;              // VK_SYM: VOrigin
    u8 rel;                 // VK_LOAD: `table` is an RVA whose base register is unknown yet (MSVC loads the table
                            // entry before materializing __ImageBase in some functions)
    u8 size;                // VK_LOAD / VK_SUM: entry size
    u8 sext;                // entries are sign-extended
    u8 shift;               // VK_SYM: left-shift factor (0..3) from shl / add reg,reg / lea [reg*k]
    u32 id;                 // VK_SYM: identity; VK_LOAD / VK_SUM: identity of the index
    u32 base_id;            // VK_LOAD / VK_SUM that was rel: identity of the base register assumed to be __ImageBase
    i64 bias;               // VK_SYM / VK_LOAD / VK_SUM: additive offset from sym(id)
    u64 c;                  // VK_CONST: value; VK_SUM: what the entry is added to
    u64 table;              // VK_LOAD / VK_SUM: VA of entry 0
};

struct IndexBound {         // what is known about an index identity: lo <= sym(id) < hi
    u32 id;
    bool has_lo, has_hi;
    i64 lo, hi;
    u64 index_table;        // two-level: the byte / word table this index was read from (VA), 0 if none
    u32 index_count;
    u8 index_size;
    u32 rel_base_id;        // the index table was read assuming this unknown base register holds __ImageBase
};

struct StackSlot {          // [rsp+X] / [rbp+X] spill slots (unoptimized code keeps the index there)
    u8 base;
    i64 disp;
    Val v;
};

struct Slice {
    const Builder* b;
    Val regs[GPR_COUNT];
    StackSlot slots[8];
    u32 slot_count;
    IndexBound bounds[16];
    u32 bound_count;
    u32 next_id;
    bool cmp_valid;
    u32 cmp_id;
    i64 cmp_bias;
    u64 cmp_imm;
    Rva prev_call_next;
};
}  // namespace

static inline u64 disp_va(bool x64, i64 disp) { return x64 ? (u64)disp : (u64)(u32)disp; }
static inline u64 addr_add(bool x64, u64 a, u64 b) { return x64 ? (a + b) : ((a + b) & 0xFFFFFFFFull); }

static u8 x86_pic_thunk_reg(const Image* img, Rva t) {
    if (t == RVA_NONE || t >= img->mem_size || img->mem_size - t < 4) return GPR_NONE;
    const u8* p = img->mem + t;
    if (p[0] != 0x8B || (p[1] & 0xC7) != 0x04 || p[2] != 0x24 || p[3] != 0xC3) return GPR_NONE;
    const u8 reg = (p[1] >> 3) & 7;
    return reg == GPR_SP ? GPR_NONE : reg;
}

static Val fresh(Slice* s, u8 origin = ORG_OTHER) {
    Val v = {};
    v.kind = VK_SYM;
    v.origin = origin;
    v.id = ++s->next_id;
    return v;
}

static Val constant(u64 c) {
    Val v = {};
    v.kind = VK_CONST;
    v.c = c;
    return v;
}

static IndexBound* bound_of(Slice* s, u32 id) {
    for (u32 i = 0; i < s->bound_count; ++i)
        if (s->bounds[i].id == id) return &s->bounds[i];
    return nullptr;
}

static IndexBound* set_bound_range(Slice* s, u32 id, bool has_lo, i64 lo, bool has_hi, i64 hi) {
    IndexBound* ib = bound_of(s, id);
    if (!ib) {
        if (s->bound_count == ARRAY_COUNT(s->bounds)) return nullptr;
        ib = &s->bounds[s->bound_count++];
        *ib = {};
        ib->id = id;
    }
    if (has_lo && (!ib->has_lo || lo > ib->lo)) {
        ib->lo = lo;
        ib->has_lo = true;
    }
    if (has_hi && (!ib->has_hi || hi < ib->hi)) {
        ib->hi = hi;
        ib->has_hi = true;
    }
    return ib;
}

static bool eval_bound(const IndexBound* ib, i64 bias, i64* out_lo, u32* out_count) {
    if (!ib || !ib->has_hi) return false;
    i64 eff_lo = (ib->has_lo ? ib->lo : 0) + bias;
    const i64 eff_hi = ib->hi + bias;
    if (eff_lo < 0 && eff_hi > 0) eff_lo = 0;
    if (eff_hi <= eff_lo || (eff_hi - eff_lo) > (i64)MAX_BOUND) return false;
    *out_lo = eff_lo;
    *out_count = (u32)(eff_hi - eff_lo);
    return true;
}

static bool read_entry(const Image* img, u64 va, u32 size, u64* out) {
    if (va < img->base) return false;
    const u64 rva = va - img->base;
    if (rva >= img->mem_size || size > img->mem_size - rva) return false;
    const u8* p = img->mem + rva;
    switch (size) {
        case 1: *out = p[0]; return true;
        case 2: { u16 v; memcpy(&v, p, 2); *out = v; return true; }
        case 4: { u32 v; memcpy(&v, p, 4); *out = v; return true; }
        case 8: { u64 v; memcpy(&v, p, 8); *out = v; return true; }
        default: return false;
    }
}

static StackSlot* slot_of(Slice* s, const X86Op& m, bool create) {
    if (m.type != XOP_MEM || m.index != GPR_NONE || m.seg != XSEG_NONE || (m.base != GPR_SP && m.base != GPR_BP)) return nullptr;
    for (u32 i = 0; i < s->slot_count; ++i)
        if (s->slots[i].base == m.base && s->slots[i].disp == m.disp) return &s->slots[i];
    if (!create) return nullptr;
    StackSlot* sl = &s->slots[s->slot_count < ARRAY_COUNT(s->slots) ? s->slot_count++ : ARRAY_COUNT(s->slots) - 1];
    sl->base = m.base;
    sl->disp = m.disp;
    sl->v = fresh(s, ORG_MEM);
    return sl;
}

// Value loaded through memory operand `m` (`size` bytes, sign-extended or not).
static Val load(Slice* s, const X86Op& m, u32 size, bool sext) {
    if (StackSlot* sl = slot_of(s, m, true)) return sl->v;
    if (m.seg != XSEG_NONE) return fresh(s, ORG_MEM);
    const bool x64 = s->b->img->arch == ARCH_X64;
    const u64 disp_u = disp_va(x64, m.disp);
    if (m.index == GPR_NONE && (m.base == GPR_IP || m.base == GPR_NONE)) {     // [rip+X] / [abs]: pointer variable
        Val v = {};
        v.kind = VK_PTR;
        v.c = disp_u;
        return v;
    }
    if (m.index == GPR_NONE && m.base < GPR_COUNT && s->regs[m.base].kind == VK_CONST && size == (x64 ? 8u : 4u)) {
        Val v = {};
        v.kind = VK_PTR;
        v.c = addr_add(x64, s->regs[m.base].c, disp_u);
        return v;
    }
    // x86 index-in-base table: movzx eax, byte [eax + table] (or pre-shifted word/dword [eax + table]).
    const bool index_in_base = m.index == GPR_NONE && (size == 1 || size == 2 || size == 4) && m.base < GPR_COUNT &&
                               s->regs[m.base].kind == VK_SYM && disp_u != 0 && !x64;
    if (!index_in_base && (m.index == GPR_NONE || m.index >= GPR_COUNT)) return fresh(s, ORG_MEM);
    Val base = index_in_base ? constant(0) : m.base == GPR_NONE ? constant(0) : m.base < GPR_COUNT ? s->regs[m.base] : fresh(s);
    Val index = s->regs[index_in_base ? m.base : m.index];
    const u32 raw_scale = index_in_base ? 1u : (m.scale ? (u32)m.scale : 1u);
    if (raw_scale == 1 && base.kind == VK_SYM && index.kind == VK_CONST) {     // [idx + imagebase + X]
        const Val t = base; base = index; index = t;
    }
    if (base.kind == VK_SYM && !m.disp) return fresh(s, ORG_MEM);       // [reg + reg]: no table constant anywhere
    if (index.kind != VK_SYM) return fresh(s);
    const u32 eff_scale = raw_scale << index.shift;
    if (eff_scale != size) return fresh(s);
    bool rel = false;
    if (base.kind != VK_CONST) {
        // MSVC x64 may load the entry through a register that receives __ImageBase on another path; the disp is then
        // the table's RVA. Resolved when the entry is added to the image base (add()).
        const Image* img = s->b->img;
        if (!x64 || (size != 4 && size != 1 && size != 2) || m.disp <= 0 || (u64)m.disp >= img->mem_size ||
            base.kind != VK_SYM)
            return fresh(s);
        rel = true;
    }
    // A rel byte / word index table is read right away assuming __ImageBase; the final table must use the same base.
    const u64 table = x64 ? ((rel ? (size == 4 ? 0 : s->b->img->base) : base.c) + (u64)m.disp) : addr_add(false, base.c, disp_u);
    if (size == 1 || size == 2) {
        // Two-level switch: the loaded byte / word is the index into the real table. Its bound is the largest entry.
        IndexBound* ib = bound_of(s, index.id);
        i64 eff_lo = 0;
        u32 eff_count = 0;
        if (!eval_bound(ib, index.bias, &eff_lo, &eff_count)) return fresh(s);
        const u64 eff_table = eff_lo ? addr_add(x64, table, x64 ? (u64)(eff_lo * (i64)size) : (u64)(u32)(eff_lo * (i64)size)) : table;
        const Image* img = s->b->img;
        if (eff_table < img->base || eff_table - img->base >= img->mem_size ||
            (u64)eff_count * size > img->mem_size - (eff_table - img->base))
            return fresh(s);
        u64 max = 0;
        for (u32 i = 0; i < eff_count; ++i) {
            u64 e = 0;
            if (!read_entry(img, eff_table + (u64)i * size, size, &e)) return fresh(s);
            if (e > max) max = e;
        }
        if (max >= MAX_BOUND) return fresh(s);
        const Val v = fresh(s);
        IndexBound* nb = set_bound_range(s, v.id, true, 0, true, (i64)max + 1);
        if (nb) {
            nb->index_table = eff_table;
            nb->index_count = eff_count;
            nb->index_size = (u8)size;
            nb->rel_base_id = rel ? base.id : 0;
        }
        return v;
    }
    if (size != 4 && size != 8) return fresh(s);
    Val v = {};
    v.kind = VK_LOAD;
    v.size = (u8)size;
    v.sext = sext;
    v.id = index.id;
    v.bias = index.bias;
    v.table = table;
    v.rel = rel;
    v.base_id = rel ? base.id : 0;      // kept after the base is resolved (checked against two-level index tables)
    return v;
}

static Val operand(Slice* s, const X86Op& o) {
    const bool x64 = s->b->img->arch == ARCH_X64;
    switch (o.type) {
        case XOP_REG: return o.reg < GPR_COUNT ? s->regs[o.reg] : fresh(s);
        case XOP_IMM: return constant(x64 ? o.imm : (u64)(u32)o.imm);
        case XOP_MEM: return load(s, o, o.size, false);
        default: return fresh(s);
    }
}

static Val add(Slice* s, Val x, Val y) {
    const bool x64 = s->b->img->arch == ARCH_X64;
    if (x.kind == VK_CONST && y.kind == VK_CONST) return constant(addr_add(x64, x.c, y.c));
    if (x.kind == VK_CONST && y.kind == VK_LOAD) { const Val t = x; x = y; y = t; }
    if (x.kind == VK_LOAD && y.kind == VK_CONST) {
        if (x.rel) {                    // entry + __ImageBase materialized after the load
            if (y.c != s->b->img->base) return fresh(s);
            x.table += y.c;
            x.rel = 0;
            x.base_id = 0;
        }
        x.kind = VK_SUM;
        x.c = y.c;
        return x;
    }
    if (x.kind == VK_SYM && y.kind == VK_LOAD) { const Val t = x; x = y; y = t; }
    if (x.kind == VK_LOAD && x.rel && y.kind == VK_SYM && y.id == x.base_id) {
        // [base + idx*4 + rva] + base, base unknown on this path: the MSVC image-relative form, base = __ImageBase.
        const u64 ib = s->b->img->base;
        x.table += ib;
        x.rel = 0;
        x.kind = VK_SUM;
        x.c = ib;
        return x;
    }
    if (x.kind == VK_SYM && y.kind == VK_SYM && x.id == y.id && x.bias == 0 && y.bias == 0 && x.shift == y.shift && x.shift < 3) {
        ++x.shift;
        return x;
    }
    if (x.kind == VK_CONST && y.kind == VK_SYM) { const Val t = x; x = y; y = t; }
    if (x.kind == VK_SYM && x.shift == 0 && y.kind == VK_CONST) {
        const i64 delta = x64 ? (i64)y.c : (i64)(i32)(u32)y.c;
        if (delta >= -0x100000 && delta <= 0x100000 && x.bias + delta >= -0x100000 && x.bias + delta <= 0x100000) {
            x.bias += delta;
            return x;
        }
    }
    return fresh(s);
}

static void set_reg(Slice* s, const X86Op& o, Val v) {
    if (o.type == XOP_REG && o.reg < GPR_COUNT) s->regs[o.reg] = v;
}

static bool keeps_flags(u8 kind) {
    switch (kind) {
        case X86K_MOV: case X86K_MOVSX: case X86K_MOVZX: case X86K_LEA: case X86K_PUSH: case X86K_POP: case X86K_NOP:
        case X86K_JCC: case X86K_CDQE:
            return true;
        default: return false;
    }
}

// Abstract effect of one instruction on the slice state. `taken`: for a jcc, whether the path follows the branch.
static void step(Slice* s, Rva rva, const X86Ins& in, bool taken) {
    const X86Op& d = in.ops[0];
    const X86Op& o = in.ops[1];
    const bool two = in.visible >= 2;
    const bool x64 = s->b->img->arch == ARCH_X64;
    const Rva prev_call = s->prev_call_next;
    s->prev_call_next = RVA_NONE;
    switch (in.kind) {
        case X86K_MOV:
            if (!two) break;
            if (d.type == XOP_REG) set_reg(s, d, operand(s, o));
            else if (StackSlot* sl = slot_of(s, d, true)) sl->v = o.type == XOP_MEM ? fresh(s) : operand(s, o);
            break;
        case X86K_MOVSX:
        case X86K_MOVZX:
            if (two) set_reg(s, d, o.type == XOP_MEM ? load(s, o, o.size, in.kind == X86K_MOVSX) : operand(s, o));
            break;
        case X86K_LEA: {
            if (!two || o.type != XOP_MEM) break;
            Val v;
            if (o.base == GPR_IP || (o.base == GPR_NONE && o.index == GPR_NONE)) {
                v = constant(disp_va(x64, o.disp));
            } else if (o.base < GPR_COUNT && o.index == GPR_NONE) {
                const Val bv = s->regs[o.base];
                if (!o.disp) {
                    v = bv;
                } else if (bv.kind == VK_CONST) {
                    v = constant(addr_add(x64, bv.c, disp_va(x64, o.disp)));
                } else if (bv.kind == VK_SYM && bv.shift == 0) {
                    const i64 delta = x64 ? o.disp : (i64)(i32)(u32)o.disp;
                    if (delta >= -0x100000 && delta <= 0x100000 && bv.bias + delta >= -0x100000 && bv.bias + delta <= 0x100000) {
                        v = bv;
                        v.bias += delta;
                    } else {
                        v = fresh(s);
                    }
                } else {
                    v = fresh(s);
                }
            } else if (o.base == GPR_NONE && o.index < GPR_COUNT && !o.disp) {
                const Val iv = s->regs[o.index];
                const u8 k = o.scale == 2 ? 1u : o.scale == 4 ? 2u : o.scale == 8 ? 3u : 0u;
                if (iv.kind == VK_SYM && iv.bias == 0 && iv.shift + k <= 3) {
                    v = iv;
                    v.shift = (u8)(v.shift + k);
                } else {
                    v = fresh(s);
                }
            } else if (o.base < GPR_COUNT && o.index < GPR_COUNT && o.scale <= 1 && !o.disp) {
                v = add(s, s->regs[o.base], s->regs[o.index]);
            } else {
                v = fresh(s);
            }
            set_reg(s, d, v);
            break;
        }
        case X86K_ADD:
            if (two && d.type == XOP_REG) set_reg(s, d, add(s, operand(s, d), operand(s, o)));
            break;
        case X86K_SUB:
            if (!two || d.type != XOP_REG) break;
            if (o.type == XOP_REG && o.reg == d.reg) {
                set_reg(s, d, constant(0));
            } else if (o.type == XOP_IMM && d.reg < GPR_COUNT && s->regs[d.reg].kind == VK_CONST) {
                const u64 imm = x64 ? o.imm : (u64)(u32)o.imm;
                set_reg(s, d, constant(addr_add(x64, s->regs[d.reg].c, 0ull - imm)));
            } else if (o.type == XOP_IMM && d.reg < GPR_COUNT && s->regs[d.reg].kind == VK_SYM && s->regs[d.reg].shift == 0) {
                // `sub idx, N; ja default` compares the old value like `cmp idx, N`, and shifts the register by -N.
                Val v = s->regs[d.reg];
                s->cmp_valid = true;
                s->cmp_id = v.id;
                s->cmp_bias = v.bias;
                s->cmp_imm = x64 ? o.imm : (u64)(u32)o.imm;
                const i64 delta = x64 ? (i64)o.imm : (i64)(i32)(u32)o.imm;
                if (delta >= -0x100000 && delta <= 0x100000 && v.bias - delta >= -0x100000 && v.bias - delta <= 0x100000) {
                    v.bias -= delta;
                    set_reg(s, d, v);
                } else {
                    set_reg(s, d, fresh(s));
                }
                return;
            } else {
                set_reg(s, d, fresh(s));
            }
            break;
        case X86K_DEC:
        case X86K_INC:
            if (in.visible >= 1 && d.type == XOP_REG && d.reg < GPR_COUNT) {
                Val v = s->regs[d.reg];
                const i64 delta = in.kind == X86K_INC ? 1 : -1;
                if (v.kind == VK_CONST) {
                    set_reg(s, d, constant(addr_add(x64, v.c, (u64)delta)));
                } else if (v.kind == VK_SYM && v.shift == 0 && v.bias > -0x100000 && v.bias < 0x100000) {
                    v.bias += delta;
                    set_reg(s, d, v);
                } else {
                    set_reg(s, d, fresh(s));
                }
            }
            break;
        case X86K_SHL:
            if (two && d.type == XOP_REG && d.reg < GPR_COUNT) {
                Val v = s->regs[d.reg];
                if (o.type == XOP_IMM && o.imm >= 1 && o.imm <= 3 && v.kind == VK_SYM && v.bias == 0 && v.shift + o.imm <= 3) {
                    v.shift = (u8)(v.shift + o.imm);
                    set_reg(s, d, v);
                } else if (o.type == XOP_IMM && o.imm < 64 && v.kind == VK_CONST) {
                    const u64 nv = v.c << o.imm;
                    set_reg(s, d, constant(x64 ? nv : nv & 0xFFFFFFFFull));
                } else {
                    set_reg(s, d, fresh(s));
                }
            }
            break;
        case X86K_XOR:
            if (!two || d.type != XOP_REG) break;
            set_reg(s, d, o.type == XOP_REG && o.reg == d.reg ? constant(0) : fresh(s));
            break;
        case X86K_AND:
            if (!two || d.type != XOP_REG) break;
            if (o.type == XOP_IMM && o.imm < MAX_BOUND && ((o.imm + 1) & o.imm) == 0) {
                const Val v = fresh(s);
                set_bound_range(s, v.id, true, 0, true, (i64)o.imm + 1);
                set_reg(s, d, v);
            } else {
                set_reg(s, d, fresh(s));
            }
            break;
        case X86K_CMP: {
            s->cmp_valid = false;
            if (!two || o.type != XOP_IMM) break;
            Val v;
            if (d.type == XOP_REG && d.reg < GPR_COUNT) v = s->regs[d.reg];
            else if (StackSlot* sl = slot_of(s, d, true)) v = sl->v;
            else break;
            if (v.kind != VK_SYM || v.shift != 0) break;
            s->cmp_valid = true;
            s->cmp_id = v.id;
            s->cmp_bias = v.bias;
            s->cmp_imm = x64 ? o.imm : (u64)(u32)o.imm;
            return;
        }
        case X86K_JCC:
            if (s->cmp_valid && s->cmp_imm < MAX_BOUND) {
                const i64 imm = (i64)s->cmp_imm;
                const i64 b0 = s->cmp_bias;
                bool has_lo = false, has_hi = false;
                i64 lo = 0, hi = 0;
                switch (in.cond) {          // which way the path goes decides whether it is the in-range side
                    case XCC_A: case XCC_G:
                        if (!taken) { has_lo = true; lo = -b0; has_hi = true; hi = imm + 1 - b0; }
                        else        { has_lo = true; lo = imm + 1 - b0; }
                        break;
                    case XCC_AE: case XCC_GE:
                        if (!taken) { if (imm > 0) { has_lo = true; lo = -b0; has_hi = true; hi = imm - b0; } }
                        else        { has_lo = true; lo = imm - b0; }
                        break;
                    case XCC_B: case XCC_L:
                        if (taken)  { if (imm > 0) { has_lo = true; lo = -b0; has_hi = true; hi = imm - b0; } }
                        else        { has_lo = true; lo = imm - b0; }
                        break;
                    case XCC_BE: case XCC_LE:
                        if (taken)  { has_lo = true; lo = -b0; has_hi = true; hi = imm + 1 - b0; }
                        else        { has_lo = true; lo = imm + 1 - b0; }
                        break;
                    default: break;
                }
                if (has_lo || has_hi) set_bound_range(s, s->cmp_id, has_lo, lo, has_hi, hi);
            }
            return;
        case X86K_CDQE:         // sign extension keeps the index identity
            break;
        case X86K_POP:
            if (!x64 && prev_call == rva && in.visible >= 1 && d.type == XOP_REG && d.reg < GPR_COUNT && d.reg != GPR_SP) {
                set_reg(s, d, constant((s->b->img->base + rva) & 0xFFFFFFFFull));
            } else if (in.visible >= 1 && d.type == XOP_REG && d.reg < GPR_COUNT && d.reg != GPR_SP) {
                set_reg(s, d, fresh(s, ORG_MEM));
            }
            break;
        case X86K_CALL: {
            if (!x64 && in.visible >= 1 && in.ops[0].type == XOP_IMM) {
                const Rva ct = image_rva(s->b->img, in.ops[0].imm & 0xFFFFFFFFull);
                if (ct == rva + in.len) {
                    s->prev_call_next = ct;
                    break;
                }
                const u8 treg = x86_pic_thunk_reg(s->b->img, ct);
                if (treg != GPR_NONE) {
                    s->regs[treg] = constant((s->b->img->base + rva + in.len) & 0xFFFFFFFFull);
                    break;
                }
            }
            static const u8 vol64[] = { GPR_AX, GPR_CX, GPR_DX, GPR_R8, GPR_R9, GPR_R10, GPR_R11 };
            const u32 n = x64 ? 7 : 3;
            for (u32 i = 0; i < n; ++i) s->regs[vol64[i]] = fresh(s, ORG_CALL);
            break;
        }
        default: {
            for (u32 i = 0; i < in.op_count; ++i)
                if (in.ops[i].type == XOP_REG && in.ops[i].reg < GPR_COUNT && in.ops[i].reg != GPR_SP &&
                    (in.ops[i].access & XACC_WRITE))
                    s->regs[in.ops[i].reg] = fresh(s, ORG_OTHER);
            break;
        }
    }
    if (!keeps_flags(in.kind)) s->cmp_valid = false;
}

// Instruction ending exactly at `cur` that falls through into it.
static bool fall_pred(const Builder* b, Rva cur, Rva* prev) {
    for (u32 k = 1; k <= 15 && k <= cur; ++k) {
        const u8 f = b->bytes[cur - k];
        if (f & BF_CODE) {
            X86Ins in;
            if (!x86_decode_at(b->img, cur - k, &in) || in.len != k) return false;
            if (in.kind == X86K_JMP || in.kind == X86K_RET || in.kind == X86K_INT3) return false;
            *prev = cur - k;
            return true;
        }
        if (!(f & BF_CODE_TAIL)) return false;
    }
    return false;
}

namespace {
struct RefView {                        // the branches by (target, insn): DepthState.sw_refs + sw_recent
    const JccRef* a; u32 na;
    const JccRef* b; u32 nb;
};
struct RefRun {                         // the branches to one target, in insn order across both lists
    const JccRef *a, *a_end, *b, *b_end;
    bool next(Rva* from) {
        if (a == a_end && b == b_end) return false;
        const bool take_a = a != a_end && (b == b_end || a->insn < b->insn);
        *from = take_a ? (a++)->from : (b++)->from;
        return true;
    }
};
}  // namespace

static u32 refs_lower(const JccRef* r, u32 n, Rva t) {
    u32 lo = 0, hi = n;
    while (lo < hi) {
        const u32 mid = (lo + hi) / 2;
        if (r[mid].target < t) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static RefRun refs_to(const RefView& v, Rva t) {
    RefRun r;
    u32 i = refs_lower(v.a, v.na, t), k = i;
    while (k < v.na && v.a[k].target == t) ++k;
    r.a = v.a + i;
    r.a_end = v.a + k;
    i = k = refs_lower(v.b, v.nb, t);
    while (k < v.nb && v.b[k].target == t) ++k;
    r.b = v.b + i;
    r.b_end = v.b + k;
    return r;
}

// Branches to `cur`: returns how many, *prev = the first one.
static u32 branch_preds(const RefView& v, Rva cur, Rva* prev) {
    RefRun r = refs_to(v, cur);
    const u32 k = (u32)((r.a_end - r.a) + (r.b_end - r.b));
    if (k) r.next(prev);
    return k;
}

// Unbounded tables (no guard found) run while entries are plausible case labels: near the jump and not a frame
// prologue (the next table in .rdata is often a function-pointer table).
static bool plausible_case(const Image* img, Rva jmp, Rva t) {
    if ((t > jmp ? t - jmp : jmp - t) > 0x10000) return false;
    if (arch_is_arm(img->arch)) return !has_frame_prologue(img, t);
    if (t + 3 > img->mem_size) return false;
    const u8* p = img->mem + t;
    const u8* q = p[0] == 0x55 && p[1] == 0x48 && t + 4 <= img->mem_size ? p + 1 : p;     // x64: push rbp; REX.W mov
    return !(p[0] == 0x55 && ((q[1] == 0x8B && q[2] == 0xEC) || (q[1] == 0x89 && q[2] == 0xE5)));
}

static bool valid_target(const Builder* b, ExecRange* ex, const RtFunc* jrt, Rva t) {
    const Image* img = b->img;
    if (t == RVA_NONE || !in_exec(img, ex, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA))) return false;
    if ((arch_is_64(img->arch) || arch_is_arm(img->arch)) && img->rtfunc_count) {
        const RtFunc* trt = image_rtfunc_at(img, t);
        if (jrt) return trt && trt->root == jrt->root;
        return !trt;
    }
    return true;
}

static bool table_site_free(const Builder* b, u64 rva, u32 size) {
    if (rva >= b->img->mem_size || size > b->img->mem_size - rva) return false;
    for (u32 k = 0; k < size; ++k)
        if (b->bytes[rva + k] & (BF_CODE | BF_CODE_TAIL)) return false;
    return true;
}

namespace {
enum Resolution : u8 {
    RES_NONE,               // not resolved (yet): stays pending
    RES_SWITCH,             // jump table: cases pushed
    RES_JUMP,               // constant target: now a direct jump
    RES_POINTER,            // through a function pointer variable: a tail call like jmp [slot]
    RES_COMPUTED,           // through a value from memory / a call: dispatch or tail call, not a table
};
}  // namespace

// Tries to resolve the indirect jump insns[ii]. On success the cases are pushed as work.
// Register `reg` reaches `from` unchanged from every entry within a few dozen instructions (all predecessors walked):
// a dispatch stub jumping to a target passed in a register.
static bool live_in_from_entries(const Builder* b, const RefView& refs, Rva from, u8 reg) {
    Rva stack[64], seen[128];
    u32 sp = 0, ns = 0;
    stack[sp++] = from;
    while (sp) {
        const Rva cur = stack[--sp];
        bool dup = false;
        for (u32 i = 0; i < ns; ++i) dup |= seen[i] == cur;
        if (dup) continue;
        if (ns == ARRAY_COUNT(seen)) return false;
        seen[ns++] = cur;
        X86Ins in;
        if (cur != from) {
            if (!x86_decode_at(b->img, cur, &in) || x86_writes_gpr(&in, reg) || in.kind == X86K_CALL) return false;
        }
        Rva p;
        if (fall_pred(b, cur, &p)) {
            if (sp == ARRAY_COUNT(stack)) return false;
            stack[sp++] = p;
        }
        RefRun run = refs_to(refs, cur);
        for (Rva f; run.next(&f);) {
            if (sp == ARRAY_COUNT(stack)) return false;
            stack[sp++] = f;
        }
    }
    return true;
}

static bool is_volatile_gpr(const Image* img, u8 reg) {
    if (img->arch == ARCH_X64) {
        if (reg == GPR_AX || reg == GPR_CX || reg == GPR_DX || reg == 8 || reg == 9 || reg == 10 || reg == 11) return true;
        return img->format != FMT_PE && img->format != FMT_TE && (reg == GPR_SI || reg == GPR_DI);
    }
    return reg == GPR_AX || reg == GPR_CX || reg == GPR_DX;
}

// Constant loaded into `reg` (lea reg, [rip+X] / mov reg, imm / x86 PIC get_pc_thunk / call $+5; pop reg + add imm)
// along every reaching path into `from` within a small predecessor window.
static bool const_reaching(const Builder* b, const RefView& refs, const RtFunc* jrt, Rva from, u8 reg, u64* out) {
    const Image* img = b->img;
    const bool x64 = img->arch == ARCH_X64;
    struct ReachItem { Rva rva; u64 delta; };
    ReachItem stack[64];
    ReachItem seen[256];
    u32 sp = 0, ns = 0;
    bool have = false;
    u64 val = 0;
    stack[sp++] = { from, 0 };
    while (sp) {
        const ReachItem item = stack[--sp];
        const Rva cur = item.rva;
        const u64 delta = item.delta;
        bool dup = false;
        for (u32 i = 0; i < ns; ++i) {
            if (seen[i].rva == cur) {
                if (seen[i].delta != delta) return false;
                dup = true;
                break;
            }
        }
        if (dup) continue;
        if (ns == ARRAY_COUNT(seen)) return false;
        seen[ns++] = item;
        u64 next_delta = delta;
        if (cur != from) {
            X86Ins in;
            if (!x86_decode_at(img, cur, &in)) return false;
            if (in.kind == X86K_CALL) {
                if (!x64 && in.visible >= 1 && in.ops[0].type == XOP_IMM) {
                    const Rva ct = image_rva(img, in.ops[0].imm & 0xFFFFFFFFull);
                    if (ct == cur + in.len) {
                        // call $+5 does not modify GPRs
                    } else if (const u8 treg = x86_pic_thunk_reg(img, ct); treg != GPR_NONE) {
                        if (treg == reg) {
                            const u64 c = addr_add(false, img->base + cur + in.len, delta);
                            if (have && val != c) return false;
                            have = true;
                            val = c;
                            continue;
                        }
                    } else if (is_volatile_gpr(img, reg)) {
                        return false;
                    }
                } else if (is_volatile_gpr(img, reg)) {
                    return false;
                }
            } else if (x86_writes_gpr(&in, reg)) {
                u64 c = 0;
                bool is_c = false;
                bool step_delta = false;
                if (in.kind == X86K_LEA && in.visible >= 2 && in.ops[0].type == XOP_REG && in.ops[0].reg == reg &&
                    in.ops[1].type == XOP_MEM) {
                    const X86Op& m = in.ops[1];
                    if (m.base == GPR_IP || (m.base == GPR_NONE && m.index == GPR_NONE)) {
                        c = addr_add(x64, disp_va(x64, m.disp), delta);
                        is_c = true;
                    } else if (m.base == reg && m.index == GPR_NONE) {
                        next_delta = addr_add(x64, delta, disp_va(x64, m.disp));
                        step_delta = true;
                    }
                } else if (in.kind == X86K_MOV && in.visible >= 2 && in.ops[0].type == XOP_REG && in.ops[0].reg == reg &&
                           in.ops[1].type == XOP_IMM) {
                    c = addr_add(x64, x64 ? in.ops[1].imm : (u64)(u32)in.ops[1].imm, delta);
                    is_c = true;
                } else if ((in.kind == X86K_ADD || in.kind == X86K_SUB) && in.visible >= 2 && in.ops[0].type == XOP_REG &&
                           in.ops[0].reg == reg && in.ops[1].type == XOP_IMM) {
                    const u64 imm = x64 ? in.ops[1].imm : (u64)(u32)in.ops[1].imm;
                    next_delta = addr_add(x64, delta, in.kind == X86K_ADD ? imm : (0ull - imm));
                    step_delta = true;
                } else if (!x64 && in.kind == X86K_POP && in.visible >= 1 && in.ops[0].type == XOP_REG && in.ops[0].reg == reg) {
                    Rva fp = RVA_NONE;
                    if (fall_pred(b, cur, &fp) && cur - fp == 5 && fp + 5 <= img->mem_size &&
                        img->mem[fp] == 0xE8 && !img->mem[fp + 1] && !img->mem[fp + 2] && !img->mem[fp + 3] && !img->mem[fp + 4]) {
                        c = addr_add(false, img->base + cur, delta);
                        is_c = true;
                    }
                }
                if (is_c) {
                    if (have && val != c) return false;
                    have = true;
                    val = c;
                    continue;
                }
                if (!step_delta) return false;
            }
        }
        u32 pushed = 0;
        Rva p;
        if (fall_pred(b, cur, &p)) {
            if (sp == ARRAY_COUNT(stack)) return false;
            stack[sp++] = { p, next_delta };
            ++pushed;
        }
        RefRun run = refs_to(refs, cur);
        for (Rva f; run.next(&f);) {
            if (sp == ARRAY_COUNT(stack)) return false;
            stack[sp++] = { f, next_delta };
            ++pushed;
        }
        if (!pushed) {
            // Reached a real entry (function start or forward entry before the merge) without defining `reg`: not constant.
            // Unlinked blocks strictly after `from` inside the same .pdata function (e.g. a switch case whose jump is
            // being resolved right now) don't contradict a constant defined on the forward entry path.
            if (!jrt || cur == jrt->begin || cur <= from) return false;
        }
    }
    if (!have) return false;
    *out = val;
    return true;
}

static u8 resolve_one(Builder* b, u32 ii, const RefView& refs, bool require_bounded = false) {
    const Image* img = b->img;
    const Rva jmp = b->insns.data[ii].rva;
    Rva path[MAX_PATH];
    bool entry = false;         // the path starts where nothing flows in: a function / funclet entry
    u32 n = 0;
    path[n++] = jmp;
    // Backwards along the only predecessor; a merge point (several ways in) ends the path there: facts from
    // beyond it would belong to one incoming path only.
    while (n < MAX_PATH) {
        Rva p, q;
        const bool fall = fall_pred(b, path[n - 1], &p);
        const u32 branches = branch_preds(refs, path[n - 1], &q);
        if (fall + branches != 1) {
            entry = fall + branches == 0;
            break;
        }
        if (!fall) p = q;
        bool seen = false;
        for (u32 i = 0; i < n; ++i) seen |= path[i] == p;
        if (seen) break;
        path[n++] = p;
    }

    const u32 ptr = img->arch == ARCH_X64 ? 8 : 4;
    const bool x64 = img->arch == ARCH_X64;
    const RtFunc* jrt = x64 ? image_rtfunc_at(img, jmp) : nullptr;
    Slice s = {};
    X86Ins in;
    Val v = {};
    u32 init_const_mask = 0;
    u64 init_const_val[GPR_COUNT] = {};
    auto eval_path = [&]() -> bool {
        s = {};
        s.b = b;
        s.prev_call_next = RVA_NONE;
        for (u32 r = 0; r < GPR_COUNT; ++r)
            s.regs[r] = (init_const_mask & (1u << r)) ? constant(init_const_val[r]) : fresh(&s, ORG_INIT);
        for (u32 i = n; i-- > 1;) {
            if (!x86_decode_at(img, path[i], &in)) return false;
            bool taken = false;
            if (in.kind == X86K_JCC && in.visible >= 1 && in.ops[0].type == XOP_IMM)
                taken = image_rva(img, in.ops[0].imm) == path[i - 1] && path[i] + in.len != path[i - 1];
            step(&s, path[i], in, taken);
        }
        if (!x86_decode_at(img, jmp, &in) || in.kind != X86K_JMP || !in.visible) return false;
        const X86Op& op = in.ops[0];
        v = op.type == XOP_REG && op.reg < GPR_COUNT ? s.regs[op.reg] : op.type == XOP_MEM ? load(&s, op, ptr, false) : fresh(&s);
        return true;
    };
    if (!eval_path()) return RES_NONE;
    // Loop-hoisted or x86 PIC table base (e.g. `lea rbx, [table]` / `call get_pc_thunk.bx; add ebx, off` before a
    // merge): resolve constant base registers reaching the merge point and re-evaluate the short slice.
    if (!entry && (v.kind == VK_SYM || ((v.kind == VK_LOAD || v.kind == VK_SUM) && (v.rel || !bound_of(&s, v.id))))) {
        u32 cand_mask = 0;
        for (u32 i = 0; i < n; ++i) {
            X86Ins pi;
            if (!x86_decode_at(img, path[i], &pi)) continue;
            for (u32 k = 0; k < pi.visible; ++k) {
                const X86Op& o = pi.ops[k];
                if (o.type == XOP_MEM) {
                    if (o.base < GPR_COUNT && o.base != GPR_SP && o.base != GPR_BP) cand_mask |= 1u << o.base;
                    if (o.index != GPR_NONE && o.scale <= 1 && o.index < GPR_COUNT && o.index != GPR_SP && o.index != GPR_BP)
                        cand_mask |= 1u << o.index;
                } else if (pi.kind == X86K_ADD && o.type == XOP_REG && o.reg < GPR_COUNT && o.reg != GPR_SP && o.reg != GPR_BP) {
                    cand_mask |= 1u << o.reg;
                }
            }
        }
        for (u32 r = 0; r < GPR_COUNT; ++r) {
            if (!(cand_mask & (1u << r))) continue;
            u64 cv = 0;
            if (const_reaching(b, refs, jrt, path[n - 1], (u8)r, &cv)) {
                init_const_mask |= 1u << r;
                init_const_val[r] = cv;
            }
        }
        if (init_const_mask && !eval_path()) return RES_NONE;
    }
    const X86Op& op = in.ops[0];
    Insn& ji = b->insns.data[ii];
    ExecRange ex = {};
    u8 kind;
    switch (v.kind) {
        case VK_SUM:
            if (v.rel) return RES_NONE;
            kind = v.c == img->base ? SWK_IMAGE_REL : v.c == v.table ? SWK_TABLE_REL : SWK_OTHER_REL;
            break;
        case VK_LOAD:
            if (v.size != ptr || v.rel) return RES_NONE;
            kind = SWK_ABS;
            break;
        case VK_CONST: {
            const Rva t = image_rva(img, ptr == 4 ? (v.c & 0xFFFFFFFFull) : v.c);
            if (t == RVA_NONE) return RES_COMPUTED;          // patched at run time (CFG dispatch placeholders)
            if (!in_exec(img, &ex, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA))) return RES_NONE;
            ji.flow = FLOW_JMP;
            ji.target = t;
            if (after_padding(img, t)) add_seed(b, t, FN_JUMP);
            push_work(b, t);
            return RES_JUMP;
        }
        case VK_PTR: {
            const Rva slot = image_rva(img, ptr == 4 ? (v.c & 0xFFFFFFFFull) : v.c);
            if (slot == RVA_NONE) return RES_COMPUTED;
            ji.target = slot;
            return RES_POINTER;
        }
        default:
            if (ji.flow == FLOW_JMP_TABLE) return RES_NONE;  // keep pending for recover_table fallback
            // Values from memory / calls, or registers live into an entry (dispatch stubs taking the target
            // in a register), never were table entries on this path.
            if (v.origin == ORG_MEM || v.origin == ORG_CALL || (v.origin == ORG_INIT && entry)) return RES_COMPUTED;
            if (v.origin == ORG_INIT && op.type == XOP_REG && live_in_from_entries(b, refs, jmp, op.reg)) return RES_COMPUTED;
            return RES_NONE;
    }

    const IndexBound* ib = bound_of(&s, v.id);
    if (ib && ib->rel_base_id && ib->rel_base_id != v.base_id) return RES_NONE;
    i64 eff_lo = 0;
    u32 bound = 0;
    if (!eval_bound(ib, v.bias, &eff_lo, &bound)) {
        eff_lo = 0;
        bound = 0;
    }
    if (require_bounded && !bound) return RES_NONE;
    if (bound > MAX_BOUND) return RES_NONE;
    const u32 max = bound ? bound : MAX_UNBOUNDED;
    const u64 table_va = eff_lo ? addr_add(x64, v.table, x64 ? (u64)(eff_lo * (i64)v.size) : (u64)(u32)(eff_lo * (i64)v.size)) : v.table;
    if (table_va < img->base || table_va - img->base >= img->mem_size) return RES_NONE;
    const Rva table = (Rva)(table_va - img->base);
    const u32 first_case = b->cases.count;
    u32 count = 0;
    for (; count < max; ++count) {
        const u64 site = (u64)table + (u64)count * v.size;
        if (!table_site_free(b, site, v.size)) break;
        u64 e = 0;
        if (!read_entry(img, table_va + (u64)count * v.size, v.size, &e)) break;
        u64 tva;
        if (kind == SWK_ABS) {
            // Unbounded absolute tables run while entries are relocated; images without any relocations (non-PIE ELF,
            // fixed-base executables) rely on the target checks below (valid_target + plausible_case) instead.
            if (!bound && img->reloc_count && !has_reloc(img, (Rva)site)) break;
            tva = ptr == 4 ? (e & 0xFFFFFFFFull) : e;
        } else {
            if (img->reloc_count && has_reloc(img, (Rva)site)) break;     // relative entries are never relocated
            const u64 off = v.sext ? (u64)(i64)(i32)(u32)e : (e & 0xFFFFFFFFull);
            tva = v.c + off;
            if (ptr == 4) tva &= 0xFFFFFFFFull;
        }
        const Rva t = image_rva(img, tva);
        if (!valid_target(b, &ex, jrt, t) || (!bound && !plausible_case(img, jmp, t))) {
            if (bound && !e) continue;          // hole: MSVC leaves 0 for values handled before the table
            break;
        }
        if (!vec_push(&b->cases, SwitchCase{ jmp, t })) return RES_NONE;
    }
    if (first_case == b->cases.count || (!bound && count < 2)) {
        b->cases.count = first_case;
        return RES_NONE;
    }
    for (u32 i = 0; i < count * v.size; ++i) b->bytes[table + i] |= BF_DATA;
    Rva index_table = RVA_NONE;
    if (ib && ib->index_table) {
        index_table = image_rva(img, ib->index_table);
        if (index_table != RVA_NONE && table_site_free(b, index_table, ib->index_count * ib->index_size))
            for (u32 i = 0; i < ib->index_count * ib->index_size; ++i) b->bytes[index_table + i] |= BF_DATA;
    }
    for (u32 c = first_case; c < b->cases.count; ++c) push_work(b, b->cases.data[c].target);
    ji.flow = FLOW_JMP_TABLE;
    ji.target = table;
    SwitchTable st = {};
    st.jmp = jmp;
    st.table = table;
    st.index_table = index_table;
    st.base = kind == SWK_ABS ? RVA_NONE : image_rva(img, v.c);
    st.count = count;
    st.index_count = index_table != RVA_NONE ? ib->index_count : 0;
    st.kind = kind;
    st.entry_size = v.size;
    st.index_size = index_table != RVA_NONE ? ib->index_size : 0;
    st.signed_entries = v.sext;
    st.bounded = bound != 0;
    vec_push(&b->d.switches, st);
    return RES_SWITCH;
}

// ---- ARM64 & ARM32 / Thumb-2 switch table recovery -------------------------------------------------

namespace {

enum ArmVKind : u8 {
    AVK_SYM = 0,            // opaque value with an identity
    AVK_CONST,              // constant 64-bit / 32-bit value
    AVK_MOVW,               // ARM32 partial 16-bit MOVW
    AVK_LOAD,               // table load: entry read from table[index]
    AVK_SUM,                // constant base + (entry << scale_shift)
    AVK_PTR,                // fixed memory load from VA `c` (GOT / function pointer slot)
};

struct ArmVal {
    u8 kind;                // ArmVKind
    u8 origin;              // VOrigin
    u8 size;                // AVK_LOAD / AVK_SUM: entry size (1, 2, 4, 8)
    u8 sext;                // entries are sign-extended
    u8 shift;               // AVK_SYM: left-shift factor (0..3)
    u8 scale_shift;         // AVK_LOAD / AVK_SUM: left-shift applied to loaded entry (0..4)
    u32 id;                 // AVK_SYM: identity; AVK_LOAD / AVK_SUM: index identity
    i64 bias;               // additive bias from sym(id)
    u64 c;                  // AVK_CONST: value; AVK_SUM: base VA; AVK_PTR: slot VA
    u64 table;              // AVK_LOAD / AVK_SUM: VA of entry 0
    u64 lit_va;             // ARM32 literal slot VA (if loaded from literal pool), else 0
};

struct ArmBoundState {
    IndexBound bounds[16];
    u32 bound_count;
    u32 next_id;
    bool cmp_valid;
    u32 cmp_id;
    i64 cmp_bias;
    u64 cmp_imm;
};

struct Arm64Slice {
    const Builder* b;
    ArmVal regs[31];        // X0..X30
    ArmBoundState bs;
};

struct Arm32Slice {
    const Builder* b;
    ArmVal regs[15];        // R0..R14
    ArmBoundState bs;
    u8 it_state;
};

ArmVal arm_fresh(ArmBoundState* bs, u8 origin = ORG_OTHER) {
    ArmVal v = {};
    v.kind = AVK_SYM;
    v.origin = origin;
    v.id = ++bs->next_id;
    return v;
}

ArmVal arm_const(u64 c, u64 lit_va = 0) {
    ArmVal v = {};
    v.kind = AVK_CONST;
    v.c = c;
    v.lit_va = lit_va;
    return v;
}

IndexBound* arm_bound_of(ArmBoundState* bs, u32 id) {
    for (u32 i = 0; i < bs->bound_count; ++i)
        if (bs->bounds[i].id == id) return &bs->bounds[i];
    return nullptr;
}

IndexBound* arm_set_bound(ArmBoundState* bs, u32 id, bool has_lo, i64 lo, bool has_hi, i64 hi) {
    IndexBound* ib = arm_bound_of(bs, id);
    if (!ib) {
        if (bs->bound_count == ARRAY_COUNT(bs->bounds)) return nullptr;
        ib = &bs->bounds[bs->bound_count++];
        *ib = {};
        ib->id = id;
    }
    if (has_lo && (!ib->has_lo || lo > ib->lo)) { ib->lo = lo; ib->has_lo = true; }
    if (has_hi && (!ib->has_hi || hi < ib->hi)) { ib->hi = hi; ib->has_hi = true; }
    return ib;
}

void arm_apply_cond_bound(ArmBoundState* bs, u8 cond, bool taken) {
    if (!bs->cmp_valid || bs->cmp_imm >= MAX_BOUND) return;
    const i64 imm = (i64)bs->cmp_imm;
    const i64 b0 = bs->cmp_bias;
    bool has_lo = false, has_hi = false;
    i64 lo = 0, hi = 0;
    // ARM64 and ARM32 share identical architectural 4-bit condition codes (CS/CC/HI/LS/GE/LT/GT/LE).
    switch (cond) {
        case A64C_HI:
        case A64C_GT:
            if (!taken) { has_lo = true; lo = -b0; has_hi = true; hi = imm + 1 - b0; }
            else        { has_lo = true; lo = imm + 1 - b0; }
            break;
        case A64C_CS:
        case A64C_GE:
            if (!taken) { if (imm > 0) { has_lo = true; lo = -b0; has_hi = true; hi = imm - b0; } }
            else        { has_lo = true; lo = imm - b0; }
            break;
        case A64C_CC:
        case A64C_LT:
            if (taken)  { if (imm > 0) { has_lo = true; lo = -b0; has_hi = true; hi = imm - b0; } }
            else        { has_lo = true; lo = imm - b0; }
            break;
        case A64C_LS:
        case A64C_LE:
            if (taken)  { has_lo = true; lo = -b0; has_hi = true; hi = imm + 1 - b0; }
            else        { has_lo = true; lo = imm + 1 - b0; }
            break;
        default:
            return;
    }
    if (has_lo || has_hi) arm_set_bound(bs, bs->cmp_id, has_lo, lo, has_hi, hi);
}

bool arm_fall_pred(const Builder* b, u8 isa, Rva cur, Rva* prev) {
    const Image* img = b->img;
    if (isa == ISA_ARM64 || isa == ISA_ARM32) {
        if (cur < 4 || !(b->bytes[cur - 4] & BF_CODE)) return false;
        Insn in;
        const u32 len = isa == ISA_ARM64 ? arm64_decode(img->mem + cur - 4, 4, img->base, cur - 4, &in)
                                         : arm32_decode(img->mem + cur - 4, 4, img->base, cur - 4, &in);
        if (len != 4) return false;
        if (flow_ends_block(in.flow) && in.flow != FLOW_JCC) return false;
        *prev = cur - 4;
        return true;
    }
    if (isa == ISA_THUMB) {
        for (u32 k = 2; k <= 4; k += 2) {
            if (cur < k) break;
            if (!(b->bytes[cur - k] & BF_CODE)) {
                if (!(b->bytes[cur - k] & BF_CODE_TAIL)) break;
                continue;
            }
            bool tail_ok = true;
            for (u32 j = 1; j < k; ++j) tail_ok &= (b->bytes[cur - k + j] & BF_CODE_TAIL) != 0;
            if (!tail_ok) continue;
            Insn in;
            const u32 avail = img->mem_size - (cur - k) < 4 ? img->mem_size - (cur - k) : 4;
            const u32 len = thumb_decode(img->mem + cur - k, avail, img->base, cur - k, &in);
            if (len != k) continue;
            if (flow_ends_block(in.flow) && in.flow != FLOW_JCC) return false;
            *prev = cur - k;
            return true;
        }
    }
    return false;
}

u32 build_arm_path(const Builder* b, u8 isa, const RefView& refs, Rva jmp, Rva path[MAX_PATH], bool* entry) {
    *entry = false;
    u32 n = 0;
    path[n++] = jmp;
    while (n < MAX_PATH) {
        Rva p = 0, q = 0;
        const bool fall = arm_fall_pred(b, isa, path[n - 1], &p);
        const u32 branches = branch_preds(refs, path[n - 1], &q);
        if (fall + branches != 1) {
            *entry = (fall + branches) == 0;
            break;
        }
        if (!fall) p = q;
        if (builder_isa_at(b, p) != isa) break;
        bool seen = false;
        for (u32 i = 0; i < n; ++i) seen |= path[i] == p;
        if (seen) break;
        path[n++] = p;
    }
    return n;
}

// Resolves a two-level byte/half index table on demand when a second table load indexes by an AVK_LOAD.
bool arm_collapse_two_level(const Image* img, ArmBoundState* bs, const ArmVal& ld, ArmVal* out_idx) {
    if (ld.kind != AVK_LOAD || (ld.size != 1 && ld.size != 2)) return false;
    IndexBound* ib = arm_bound_of(bs, ld.id);
    i64 eff_lo = 0;
    u32 eff_count = 0;
    if (!eval_bound(ib, ld.bias, &eff_lo, &eff_count)) return false;
    const u64 eff_table = ld.table + (u64)(eff_lo * (i64)ld.size);
    if (eff_table < img->base || eff_table - img->base >= img->mem_size ||
        (u64)eff_count * ld.size > img->mem_size - (eff_table - img->base))
        return false;
    u64 max_v = 0;
    for (u32 i = 0; i < eff_count; ++i) {
        u64 e = 0;
        if (!read_entry(img, eff_table + (u64)i * ld.size, ld.size, &e)) return false;
        if (e > max_v) max_v = e;
    }
    if (max_v >= MAX_BOUND) return false;
    *out_idx = arm_fresh(bs);
    IndexBound* nb = arm_set_bound(bs, out_idx->id, true, 0, true, (i64)max_v + 1);
    if (nb) {
        nb->index_table = eff_table;
        nb->index_count = eff_count;
        nb->index_size = ld.size;
    }
    return true;
}

// ---- ARM64 slice evaluator -------------------------------------------------------------------------

ArmVal a64_read_reg(Arm64Slice* s, const Arm64Operand& op) {
    if (op.kind != A64O_REG) return arm_fresh(&s->bs);
    if ((op.reg_class == A64R_X || op.reg_class == A64R_W) && op.reg == 31) return arm_const(0);
    if ((op.reg_class == A64R_X || op.reg_class == A64R_W) && op.reg < 31) return s->regs[op.reg];
    return arm_fresh(&s->bs);
}

void a64_write_reg(Arm64Slice* s, const Arm64Operand& op, ArmVal v) {
    if (op.kind == A64O_REG && (op.reg_class == A64R_X || op.reg_class == A64R_W) && op.reg < 31)
        s->regs[op.reg] = v;
}

ArmVal a64_apply_ext_shift(ArmVal v, u8 shift, u8 shift_amt) {
    if (v.kind == AVK_LOAD) {
        if (shift == A64SH_SXTB && v.size == 1) v.sext = 1;
        else if (shift == A64SH_SXTH && v.size <= 2) v.sext = 1;
        else if (shift == A64SH_SXTW && v.size <= 4) v.sext = 1;
        else if (shift == A64SH_UXTB || shift == A64SH_UXTH || shift == A64SH_UXTW) v.sext = 0;
        if (shift_amt && v.scale_shift + shift_amt <= 4) v.scale_shift = (u8)(v.scale_shift + shift_amt);
        return v;
    }
    if (v.kind == AVK_SYM && shift == A64SH_LSL && v.bias == 0 && shift_amt && v.shift + shift_amt <= 3) {
        v.shift = (u8)(v.shift + shift_amt);
        return v;
    }
    if (v.kind == AVK_CONST && shift == A64SH_LSL && shift_amt < 64) {
        v.c <<= shift_amt;
        return v;
    }
    return v;
}

u8 a64_load_size(const Arm64Insn& ai, bool* sext) {
    *sext = false;
    switch (ai.op) {
        case A64_LDRB: case A64_LDURB: return 1;
        case A64_LDRSB: case A64_LDURSB: *sext = true; return 1;
        case A64_LDRH: case A64_LDURH: return 2;
        case A64_LDRSH: case A64_LDURSH: *sext = true; return 2;
        case A64_LDRSW: case A64_LDURSW: *sext = true; return 4;
        case A64_LDR: case A64_LDUR:
            if (ai.mem_size) return ai.mem_size;
            return (ai.nops >= 1 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg_class == A64R_X) ? 8 : 4;
        default:
            return 0;
    }
}

void a64_slice_step(Arm64Slice* s, Rva rva, Rva next_rva) {
    const Image* img = s->b->img;
    if (rva >= img->mem_size || img->mem_size - rva < 4) return;
    Arm64Insn ai;
    if (!arm64_decode_full(img->mem + rva, 4, img->base + rva, &ai)) return;

    auto set_cmp_imm = [&](const ArmVal& v, u64 imm) {
        s->bs.cmp_valid = false;
        if (v.kind == AVK_SYM && v.shift == 0) {
            s->bs.cmp_valid = true;
            s->bs.cmp_id = v.id;
            s->bs.cmp_bias = v.bias;
            s->bs.cmp_imm = imm;
        }
    };

    switch (ai.op) {
        case A64_ADRP:
        case A64_ADR:
            if (ai.nops >= 2) {
                const u64 va = ai.target != ~0ull ? ai.target : (u64)ai.ops[1].imm;
                a64_write_reg(s, ai.ops[0], arm_const(va));
            }
            return;
        case A64_MOVZ:
            if (ai.nops >= 2 && ai.ops[1].kind == A64O_IMM) {
                u64 v = (u64)ai.ops[1].imm;
                if (ai.ops[1].shift == A64SH_LSL && ai.ops[1].shift_amt < 64 && v <= 0xFFFFu) v <<= ai.ops[1].shift_amt;
                a64_write_reg(s, ai.ops[0], arm_const(v));
            }
            return;
        case A64_MOVK:
            if (ai.nops >= 2 && ai.ops[0].kind == A64O_REG && ai.ops[0].reg < 31 && ai.ops[1].kind == A64O_IMM) {
                ArmVal cur = a64_read_reg(s, ai.ops[0]);
                if (cur.kind == AVK_CONST && ai.ops[1].shift_amt < 64) {
                    const u32 sh = ai.ops[1].shift_amt;
                    cur.c = (cur.c & ~(0xFFFFull << sh)) | (((u64)ai.ops[1].imm & 0xFFFFull) << sh);
                    a64_write_reg(s, ai.ops[0], cur);
                } else {
                    a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
                }
            }
            return;
        case A64_MOV:
            if (ai.nops >= 2) {
                if (ai.ops[1].kind == A64O_IMM) a64_write_reg(s, ai.ops[0], arm_const((u64)ai.ops[1].imm));
                else a64_write_reg(s, ai.ops[0], a64_read_reg(s, ai.ops[1]));
            }
            return;
        case A64_ORR:
            if (ai.nops >= 3 && ai.ops[1].kind == A64O_REG && ai.ops[1].reg == 31 &&
                ai.ops[2].kind == A64O_REG && ai.ops[2].shift == A64SH_NONE) {
                a64_write_reg(s, ai.ops[0], a64_read_reg(s, ai.ops[2]));
                return;
            }
            if (ai.nops >= 1) a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            return;
        case A64_CMP:
            s->bs.cmp_valid = false;
            if (ai.nops >= 2 && ai.ops[1].kind == A64O_IMM)
                set_cmp_imm(a64_read_reg(s, ai.ops[0]), (u64)ai.ops[1].imm);
            return;
        case A64_SUB:
        case A64_SUBS:
            if (ai.op == A64_SUBS) s->bs.cmp_valid = false;
            if (ai.nops >= 3) {
                const ArmVal lhs = a64_read_reg(s, ai.ops[1]);
                if (ai.ops[2].kind == A64O_IMM) {
                    u64 imm = (u64)ai.ops[2].imm;
                    if (ai.ops[2].shift == A64SH_LSL && ai.ops[2].shift_amt > 0 && ai.ops[2].shift_amt < 64 && imm < 4096)
                        imm <<= ai.ops[2].shift_amt;
                    if (ai.op == A64_SUBS) set_cmp_imm(lhs, imm);
                    if (lhs.kind == AVK_CONST) {
                        a64_write_reg(s, ai.ops[0], arm_const(lhs.c - imm));
                    } else if (lhs.kind == AVK_SYM && lhs.shift == 0 && (i64)imm >= -0x100000 && (i64)imm <= 0x100000 &&
                               lhs.bias - (i64)imm >= -0x100000 && lhs.bias - (i64)imm <= 0x100000) {
                        ArmVal nv = lhs;
                        nv.bias -= (i64)imm;
                        a64_write_reg(s, ai.ops[0], nv);
                    } else {
                        a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
                    }
                    return;
                }
                a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            }
            return;
        case A64_ADD:
        case A64_ADDS:
            if (ai.op == A64_ADDS) s->bs.cmp_valid = false;
            if (ai.nops >= 3) {
                ArmVal x = a64_read_reg(s, ai.ops[1]);
                ArmVal y = ai.ops[2].kind == A64O_IMM ? arm_const((u64)ai.ops[2].imm) : a64_read_reg(s, ai.ops[2]);
                if (ai.ops[2].kind == A64O_IMM && ai.ops[2].shift == A64SH_LSL && ai.ops[2].shift_amt > 0 &&
                    ai.ops[2].shift_amt < 64 && y.c < 4096)
                    y.c <<= ai.ops[2].shift_amt;
                else if (ai.ops[2].kind == A64O_REG)
                    y = a64_apply_ext_shift(y, ai.ops[2].shift, ai.ops[2].shift_amt);

                if (x.kind == AVK_CONST && y.kind == AVK_CONST) {
                    a64_write_reg(s, ai.ops[0], arm_const(x.c + y.c));
                } else if ((x.kind == AVK_CONST && y.kind == AVK_LOAD) || (x.kind == AVK_LOAD && y.kind == AVK_CONST)) {
                    ArmVal ld = x.kind == AVK_LOAD ? x : y;
                    const u64 base = x.kind == AVK_CONST ? x.c : y.c;
                    ld.kind = AVK_SUM;
                    ld.c = base;
                    a64_write_reg(s, ai.ops[0], ld);
                } else if (x.kind == AVK_SYM && x.shift == 0 && y.kind == AVK_CONST &&
                           (i64)y.c >= -0x100000 && (i64)y.c <= 0x100000 &&
                           x.bias + (i64)y.c >= -0x100000 && x.bias + (i64)y.c <= 0x100000) {
                    x.bias += (i64)y.c;
                    a64_write_reg(s, ai.ops[0], x);
                } else if (x.kind == AVK_SYM && y.kind == AVK_SYM && x.id == y.id && x.bias == 0 && y.bias == 0 &&
                           x.shift == y.shift && x.shift < 3) {
                    ++x.shift;
                    a64_write_reg(s, ai.ops[0], x);
                } else {
                    a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
                }
            }
            return;
        case A64_AND:
        case A64_ANDS:
            if (ai.op == A64_ANDS) s->bs.cmp_valid = false;
            if (ai.nops >= 3 && ai.ops[2].kind == A64O_IMM) {
                const u64 imm = (u64)ai.ops[2].imm;
                if (imm > 0 && imm < MAX_BOUND && ((imm + 1) & imm) == 0) {
                    const ArmVal v = arm_fresh(&s->bs);
                    arm_set_bound(&s->bs, v.id, true, 0, true, (i64)imm + 1);
                    a64_write_reg(s, ai.ops[0], v);
                    return;
                }
            }
            if (ai.nops >= 1) a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            return;
        case A64_LSL:
            if (ai.nops >= 3 && ai.ops[2].kind == A64O_IMM && ai.ops[2].imm >= 1 && ai.ops[2].imm <= 4) {
                ArmVal v = a64_read_reg(s, ai.ops[1]);
                v = a64_apply_ext_shift(v, A64SH_LSL, (u8)ai.ops[2].imm);
                a64_write_reg(s, ai.ops[0], v);
                return;
            }
            if (ai.nops >= 1) a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            return;
        case A64_UXTB: case A64_UXTH: case A64_SXTB: case A64_SXTH: case A64_SXTW:
            if (ai.nops >= 2) {
                ArmVal v = a64_read_reg(s, ai.ops[1]);
                if (v.kind == AVK_LOAD) {
                    if (ai.op == A64_SXTB && v.size == 1) v.sext = 1;
                    else if (ai.op == A64_SXTH && v.size <= 2) v.sext = 1;
                    else if (ai.op == A64_SXTW && v.size <= 4) v.sext = 1;
                    else if (ai.op == A64_UXTB || ai.op == A64_UXTH) v.sext = 0;
                    a64_write_reg(s, ai.ops[0], v);
                    return;
                }
                if (v.kind == AVK_SYM) {
                    a64_write_reg(s, ai.ops[0], v);
                    return;
                }
            }
            if (ai.nops >= 1) a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            return;
        case A64_UBFM:
        case A64_SBFM:
            if (ai.nops >= 4 && ai.ops[2].kind == A64O_IMM && ai.ops[3].kind == A64O_IMM) {
                const u32 width = ai.ops[0].reg_class == A64R_X ? 64u : 32u;
                const u32 immr = (u32)ai.ops[2].imm;
                const u32 imms = (u32)ai.ops[3].imm;
                ArmVal v = a64_read_reg(s, ai.ops[1]);
                if (immr == 0 && (imms == 7 || imms == 15 || imms == 31)) {
                    if (v.kind == AVK_LOAD && ai.op == A64_SBFM) v.sext = 1;
                    if (v.kind == AVK_LOAD || v.kind == AVK_SYM) { a64_write_reg(s, ai.ops[0], v); return; }
                } else if (imms + 1 == immr && width > immr && width - immr <= 4) {
                    if (v.kind == AVK_LOAD && ai.op == A64_SBFM) v.sext = 1;
                    v = a64_apply_ext_shift(v, A64SH_LSL, (u8)(width - immr));
                    if (v.kind == AVK_LOAD || v.kind == AVK_SYM || v.kind == AVK_CONST) { a64_write_reg(s, ai.ops[0], v); return; }
                }
            }
            if (ai.nops >= 1) a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            return;
        case A64_B_COND: {
            const Rva target = ai.target != ~0ull ? image_rva(img, ai.target) : RVA_NONE;
            const bool taken = target == next_rva && rva + 4 != next_rva;
            arm_apply_cond_bound(&s->bs, ai.cond, taken);
            return;
        }
        case A64_BL:
        case A64_BLR:
        case A64_BLRAA:
        case A64_BLRAB:
            s->bs.cmp_valid = false;
            for (u32 r = 0; r <= 18; ++r) s->regs[r] = arm_fresh(&s->bs, ORG_CALL);
            return;
        default:
            break;
    }

    // Loads
    bool sext = false;
    const u8 lsz = a64_load_size(ai, &sext);
    if (lsz) {
        const Arm64Operand* m = nullptr;
        for (u32 k = 0; k < ai.nops && k < 5; ++k)
            if (ai.ops[k].kind == A64O_MEM) { m = &ai.ops[k]; break; }
        if ((m && m->addr_mode == A64M_LITERAL) || (ai.nops >= 2 && ai.ops[1].kind == A64O_ADDR)) {
            const u64 lva = ai.target != ~0ull ? ai.target : (m ? (u64)m->imm : (u64)ai.ops[1].imm);
            ArmVal pv = {};
            pv.kind = AVK_PTR;
            pv.c = lva;
            a64_write_reg(s, ai.ops[0], pv);
            return;
        }
        if (m && m->reg_class == A64R_X && m->reg < 31) {
            const ArmVal base = s->regs[m->reg];
            if (m->idx_reg == 0xFF) {
                if (base.kind == AVK_CONST) {
                    ArmVal pv = {};
                    pv.kind = AVK_PTR;
                    pv.c = base.c + (u64)m->imm;
                    a64_write_reg(s, ai.ops[0], pv);
                    return;
                }
            } else if (m->idx_reg < 31 && base.kind == AVK_CONST) {
                ArmVal idx = s->regs[m->idx_reg];
                if (idx.kind == AVK_LOAD) {
                    ArmVal collapsed;
                    if (!arm_collapse_two_level(img, &s->bs, idx, &collapsed)) {
                        a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs, ORG_MEM));
                        return;
                    }
                    idx = collapsed;
                }
                if (idx.kind == AVK_SYM) {
                    const u32 msh = (m->shift == A64SH_LSL || m->shift == A64SH_UXTW || m->shift == A64SH_SXTW ||
                                     m->shift == A64SH_UXTX || m->shift == A64SH_SXTX)
                                        ? m->shift_amt
                                        : 0u;
                    const u32 eff_scale = 1u << (msh + idx.shift);
                    if (eff_scale == lsz) {
                        ArmVal lv = {};
                        lv.kind = AVK_LOAD;
                        lv.size = lsz;
                        lv.sext = (u8)sext;
                        lv.id = idx.id;
                        lv.bias = idx.bias;
                        lv.table = base.c;
                        a64_write_reg(s, ai.ops[0], lv);
                        return;
                    }
                }
            }
        }
        a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs, ORG_MEM));
        return;
    }

    if (ai.setflags) s->bs.cmp_valid = false;
    // Generic write invalidation
    if (ai.op != A64_STR && ai.op != A64_STRB && ai.op != A64_STRH && ai.op != A64_STUR && ai.op != A64_STURB &&
        ai.op != A64_STURH && ai.op != A64_STP && ai.op != A64_STNP && ai.op != A64_CBZ && ai.op != A64_CBNZ &&
        ai.op != A64_TBZ && ai.op != A64_TBNZ && ai.op != A64_TST && ai.op != A64_CMN && ai.op != A64_NOP &&
        ai.op != A64_HINT && ai.op != A64_BTI && ai.op != A64_PRFM && ai.nops >= 1) {
        a64_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
        if ((ai.op == A64_LDP || ai.op == A64_LDPSW || ai.op == A64_LDNP) && ai.nops >= 2)
            a64_write_reg(s, ai.ops[1], arm_fresh(&s->bs, ORG_MEM));
    }
}

u8 resolve_arm64_one(Builder* b, u32 ii, const RefView& refs, bool require_bounded) {
    const Image* img = b->img;
    const Rva jmp = b->insns.data[ii].rva;
    if (jmp >= img->mem_size || img->mem_size - jmp < 4) return RES_NONE;
    Arm64Insn jins;
    if (!arm64_decode_full(img->mem + jmp, 4, img->base + jmp, &jins)) return RES_NONE;
    if (jins.op != A64_BR && jins.op != A64_BRAA && jins.op != A64_BRAB) return RES_NONE;
    if (jins.nops < 1 || jins.ops[0].kind != A64O_REG || jins.ops[0].reg >= 31) return RES_NONE;

    Rva path[MAX_PATH];
    bool entry = false;
    const u32 n = build_arm_path(b, ISA_ARM64, refs, jmp, path, &entry);

    Arm64Slice s = {};
    s.b = b;
    for (u32 r = 0; r < 31; ++r) s.regs[r] = arm_fresh(&s.bs, ORG_INIT);
    for (u32 i = n; i-- > 1;) a64_slice_step(&s, path[i], path[i - 1]);

    const ArmVal v = s.regs[jins.ops[0].reg];
    Insn& ji = b->insns.data[ii];
    ExecRange ex = {};
    const RtFunc* jrt = img->rtfunc_count ? image_rtfunc_at(img, jmp) : nullptr;
    u8 kind = SWK_OTHER_REL;
    switch (v.kind) {
        case AVK_SUM:
            kind = v.c == img->base ? SWK_IMAGE_REL : v.c == v.table ? SWK_TABLE_REL : SWK_OTHER_REL;
            break;
        case AVK_LOAD:
            if (v.size != 8) return RES_NONE;
            kind = SWK_ABS;
            break;
        case AVK_CONST: {
            const Rva t = image_rva(img, v.c);
            if (t == RVA_NONE) return RES_COMPUTED;
            if ((t & 3u) || !in_exec(img, &ex, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA))) return RES_NONE;
            ji.flow = FLOW_JMP;
            ji.target = t;
            if (after_padding(img, t)) add_seed(b, t, FN_JUMP);
            push_work_isa(b, t, ISA_ARM64);
            return RES_JUMP;
        }
        case AVK_PTR: {
            const Rva slot = image_rva(img, v.c);
            if (slot == RVA_NONE) return RES_COMPUTED;
            ji.target = slot;
            return RES_POINTER;
        }
        default:
            if (v.origin == ORG_MEM || v.origin == ORG_CALL || (v.origin == ORG_INIT && entry)) return RES_COMPUTED;
            return RES_NONE;
    }

    const IndexBound* ib = arm_bound_of(&s.bs, v.id);
    i64 eff_lo = 0;
    u32 bound = 0;
    if (!eval_bound(ib, v.bias, &eff_lo, &bound)) { eff_lo = 0; bound = 0; }
    if (require_bounded && !bound) return RES_NONE;
    if (bound > MAX_BOUND) return RES_NONE;
    const u32 max = bound ? bound : MAX_UNBOUNDED;
    const u64 table_va = v.table + (u64)(eff_lo * (i64)v.size);
    if (table_va < img->base || table_va - img->base >= img->mem_size) return RES_NONE;
    const Rva table = (Rva)(table_va - img->base);
    const u32 first_case = b->cases.count;
    u32 count = 0;
    for (; count < max; ++count) {
        const u64 site = (u64)table + (u64)count * v.size;
        if (!table_site_free(b, site, v.size)) break;
        u64 e = 0;
        if (!read_entry(img, table_va + (u64)count * v.size, v.size, &e)) break;
        u64 tva = 0;
        if (kind == SWK_ABS) {
            if (!bound && img->reloc_count && !has_reloc(img, (Rva)site)) break;
            tva = e;
        } else {
            if (img->reloc_count && has_reloc(img, (Rva)site)) break;
            i64 se = 0;
            if (v.sext) {
                if (v.size == 1) se = (i8)e;
                else if (v.size == 2) se = (i16)e;
                else if (v.size == 4) se = (i32)e;
                else se = (i64)e;
            } else {
                se = (i64)e;
            }
            tva = v.c + (u64)(se << v.scale_shift);
        }
        const Rva t = image_rva(img, tva);
        if ((t & 3u) || !valid_target(b, &ex, jrt, t) || (!bound && !plausible_case(img, jmp, t))) {
            if (bound && !e) continue;
            break;
        }
        if (!vec_push(&b->cases, SwitchCase{ jmp, t })) return RES_NONE;
    }
    if (first_case == b->cases.count || (!bound && count < 2)) {
        b->cases.count = first_case;
        return RES_NONE;
    }
    for (u32 i = 0; i < count * v.size; ++i) b->bytes[table + i] |= BF_DATA;
    Rva index_table = RVA_NONE;
    if (ib && ib->index_table) {
        index_table = image_rva(img, ib->index_table);
        if (index_table != RVA_NONE && table_site_free(b, index_table, ib->index_count * ib->index_size))
            for (u32 i = 0; i < ib->index_count * ib->index_size; ++i) b->bytes[index_table + i] |= BF_DATA;
    }
    for (u32 c = first_case; c < b->cases.count; ++c) push_work_isa(b, b->cases.data[c].target, ISA_ARM64);
    ji.flow = FLOW_JMP_TABLE;
    ji.target = table;
    SwitchTable st = {};
    st.jmp = jmp;
    st.table = table;
    st.index_table = index_table;
    st.base = kind == SWK_ABS ? RVA_NONE : image_rva(img, v.c);
    st.count = count;
    st.index_count = index_table != RVA_NONE ? ib->index_count : 0;
    st.kind = kind;
    st.entry_size = v.size;
    st.index_size = index_table != RVA_NONE ? ib->index_size : 0;
    st.signed_entries = v.sext;
    st.bounded = bound != 0;
    vec_push(&b->d.switches, st);
    return RES_SWITCH;
}

// ---- ARM32 / Thumb-2 slice evaluator ---------------------------------------------------------------

ArmVal a32_read_reg(Arm32Slice* s, const Arm32Operand& op, u32 pc_val) {
    if (op.kind != A32O_REG || op.reg_class != A32R_GPR) return arm_fresh(&s->bs);
    if (op.reg == 15) return arm_const(pc_val);
    if (op.reg < 15) return s->regs[op.reg];
    return arm_fresh(&s->bs);
}

void a32_write_reg(Arm32Slice* s, const Arm32Operand& op, ArmVal v) {
    if (op.kind == A32O_REG && op.reg_class == A32R_GPR && op.reg < 15)
        s->regs[op.reg] = v;
}

u8 a32_load_size(u16 op, bool* sext) {
    *sext = false;
    switch (op) {
        case A32_LDRB: return 1;
        case A32_LDRSB: *sext = true; return 1;
        case A32_LDRH: return 2;
        case A32_LDRSH: *sext = true; return 2;
        case A32_LDR: return 4;
        default: return 0;
    }
}

void a32_slice_step(Arm32Slice* s, bool thumb, Rva rva, Rva next_rva) {
    const Image* img = s->b->img;
    if (rva >= img->mem_size) return;
    const u32 avail = img->mem_size - rva < 4 ? img->mem_size - rva : 4;
    const u64 va = img->base + rva;
    Arm32Insn ai;
    if (!arm32_decode_full(img->mem + rva, avail, va, thumb, &ai, thumb ? &s->it_state : nullptr)) return;
    const u32 pc_val = (u32)(va + (thumb ? 4u : 8u));

    auto set_cmp_imm = [&](const ArmVal& v, u64 imm) {
        s->bs.cmp_valid = false;
        if (v.kind == AVK_SYM && v.shift == 0) {
            s->bs.cmp_valid = true;
            s->bs.cmp_id = v.id;
            s->bs.cmp_bias = v.bias;
            s->bs.cmp_imm = imm & 0xFFFFFFFFull;
        }
    };

    switch (ai.op) {
        case A32_IT:
        case A32_NOP:
        case A32_HINT:
            return;
        case A32_ADR:
            if (ai.nops >= 2) {
                const u64 tva = ai.target != ~0ull ? ai.target : (u64)(u32)ai.ops[1].imm;
                a32_write_reg(s, ai.ops[0], arm_const(tva & 0xFFFFFFFFull));
            }
            return;
        case A32_MOVW:
            if (ai.nops >= 2 && ai.ops[1].kind == A32O_IMM) {
                ArmVal v = {};
                v.kind = AVK_MOVW;
                v.c = (u32)ai.ops[1].imm & 0xFFFFu;
                a32_write_reg(s, ai.ops[0], v);
            }
            return;
        case A32_MOVT:
            if (ai.nops >= 2 && ai.ops[0].kind == A32O_REG && ai.ops[0].reg < 15 && ai.ops[1].kind == A32O_IMM) {
                if (s->regs[ai.ops[0].reg].kind == AVK_MOVW) {
                    const u32 full = (u32)(s->regs[ai.ops[0].reg].c & 0xFFFFu) | (((u32)ai.ops[1].imm & 0xFFFFu) << 16);
                    a32_write_reg(s, ai.ops[0], arm_const(full));
                } else {
                    a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
                }
            }
            return;
        case A32_MOV:
            if (ai.nops >= 2) {
                if (ai.ops[1].kind == A32O_IMM) {
                    a32_write_reg(s, ai.ops[0], arm_const((u32)ai.ops[1].imm));
                } else {
                    ArmVal v = a32_read_reg(s, ai.ops[1], pc_val);
                    if (ai.ops[1].shift == A32SH_LSL && ai.ops[1].shift_amt) {
                        if (v.kind == AVK_SYM && v.bias == 0 && v.shift + ai.ops[1].shift_amt <= 3)
                            v.shift = (u8)(v.shift + ai.ops[1].shift_amt);
                        else if (v.kind == AVK_LOAD && v.scale_shift + ai.ops[1].shift_amt <= 4)
                            v.scale_shift = (u8)(v.scale_shift + ai.ops[1].shift_amt);
                        else if (v.kind == AVK_CONST && ai.ops[1].shift_amt < 32)
                            v.c = (v.c << ai.ops[1].shift_amt) & 0xFFFFFFFFull;
                        else
                            v = arm_fresh(&s->bs);
                    }
                    a32_write_reg(s, ai.ops[0], v);
                }
            }
            if (ai.setflags) s->bs.cmp_valid = false;
            return;
        case A32_CMP:
            s->bs.cmp_valid = false;
            if (ai.nops >= 2 && ai.ops[1].kind == A32O_IMM)
                set_cmp_imm(a32_read_reg(s, ai.ops[0], pc_val), (u32)ai.ops[1].imm);
            return;
        case A32_ADD:
        case A32_SUB: {
            if (ai.setflags) s->bs.cmp_valid = false;
            if (ai.nops < 2) return;
            const Arm32Operand& s1 = ai.nops >= 3 ? ai.ops[1] : ai.ops[0];
            const Arm32Operand& s2 = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
            const bool is_add = ai.op == A32_ADD;
            ArmVal x = a32_read_reg(s, s1, pc_val);
            ArmVal y = s2.kind == A32O_IMM ? arm_const((u32)s2.imm) : a32_read_reg(s, s2, pc_val);
            if (s2.kind == A32O_REG && s2.shift == A32SH_LSL && s2.shift_amt) {
                if (y.kind == AVK_LOAD && y.scale_shift + s2.shift_amt <= 4)
                    y.scale_shift = (u8)(y.scale_shift + s2.shift_amt);
                else if (y.kind == AVK_CONST && s2.shift_amt < 32)
                    y.c = (y.c << s2.shift_amt) & 0xFFFFFFFFull;
            }
            if (!is_add && ai.setflags && s2.kind == A32O_IMM) set_cmp_imm(x, (u32)s2.imm);
            if (x.kind == AVK_CONST && y.kind == AVK_CONST) {
                const u32 r = is_add ? (u32)(x.c + y.c) : (u32)(x.c - y.c);
                a32_write_reg(s, ai.ops[0], arm_const(r));
            } else if (is_add && ((x.kind == AVK_CONST && y.kind == AVK_LOAD) || (x.kind == AVK_LOAD && y.kind == AVK_CONST))) {
                ArmVal ld = x.kind == AVK_LOAD ? x : y;
                ld.kind = AVK_SUM;
                ld.c = (x.kind == AVK_CONST ? x.c : y.c) & 0xFFFFFFFFull;
                a32_write_reg(s, ai.ops[0], ld);
            } else if (x.kind == AVK_SYM && x.shift == 0 && y.kind == AVK_CONST) {
                const i64 delta = is_add ? (i64)(i32)(u32)y.c : -(i64)(i32)(u32)y.c;
                if (delta >= -0x100000 && delta <= 0x100000 && x.bias + delta >= -0x100000 && x.bias + delta <= 0x100000) {
                    x.bias += delta;
                    a32_write_reg(s, ai.ops[0], x);
                } else {
                    a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
                }
            } else {
                a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            }
            return;
        }
        case A32_AND:
            if (ai.setflags) s->bs.cmp_valid = false;
            if (ai.nops >= 2) {
                const Arm32Operand& s2 = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
                if (s2.kind == A32O_IMM) {
                    const u32 imm = (u32)s2.imm;
                    if (imm > 0 && imm < MAX_BOUND && ((imm + 1u) & imm) == 0) {
                        const ArmVal v = arm_fresh(&s->bs);
                        arm_set_bound(&s->bs, v.id, true, 0, true, (i64)imm + 1);
                        a32_write_reg(s, ai.ops[0], v);
                        return;
                    }
                }
                a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            }
            return;
        case A32_LSL:
            if (ai.setflags) s->bs.cmp_valid = false;
            if (ai.nops >= 2) {
                const Arm32Operand& s1 = ai.nops >= 3 ? ai.ops[1] : ai.ops[0];
                const Arm32Operand& s2 = ai.nops >= 3 ? ai.ops[2] : ai.ops[1];
                ArmVal v = a32_read_reg(s, s1, pc_val);
                if (s2.kind == A32O_IMM && s2.imm >= 1 && s2.imm <= 4) {
                    const u8 sh = (u8)s2.imm;
                    if (v.kind == AVK_SYM && v.bias == 0 && v.shift + sh <= 3) v.shift = (u8)(v.shift + sh);
                    else if (v.kind == AVK_LOAD && v.scale_shift + sh <= 4) v.scale_shift = (u8)(v.scale_shift + sh);
                    else if (v.kind == AVK_CONST) v.c = (v.c << sh) & 0xFFFFFFFFull;
                    else v = arm_fresh(&s->bs);
                    a32_write_reg(s, ai.ops[0], v);
                    return;
                }
                a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            }
            return;
        case A32_UXTB: case A32_UXTH: case A32_SXTB: case A32_SXTH:
            if (ai.nops >= 2) {
                ArmVal v = a32_read_reg(s, ai.ops[1], pc_val);
                if (v.kind == AVK_LOAD) {
                    if (ai.op == A32_SXTB && v.size == 1) v.sext = 1;
                    else if (ai.op == A32_SXTH && v.size <= 2) v.sext = 1;
                    else if (ai.op == A32_UXTB || ai.op == A32_UXTH) v.sext = 0;
                    a32_write_reg(s, ai.ops[0], v);
                    return;
                }
                if (v.kind == AVK_SYM) { a32_write_reg(s, ai.ops[0], v); return; }
            }
            if (ai.nops >= 1) a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
            return;
        case A32_B:
            if (ai.cond != A32C_AL) {
                const Rva target = ai.target != ~0ull ? image_rva(img, ai.target) : RVA_NONE;
                const bool taken = target == next_rva && rva + ai.len != next_rva;
                arm_apply_cond_bound(&s->bs, ai.cond, taken);
            }
            return;
        case A32_BL:
        case A32_BLX:
            s->bs.cmp_valid = false;
            for (u32 r = 0; r <= 3; ++r) s->regs[r] = arm_fresh(&s->bs, ORG_CALL);
            s->regs[12] = arm_fresh(&s->bs, ORG_CALL);
            s->regs[14] = arm_fresh(&s->bs, ORG_CALL);
            return;
        case A32_LDM:
        case A32_POP:
            for (u32 r = 0; r < 15; ++r)
                if (ai.reglist & (1u << r)) s->regs[r] = arm_fresh(&s->bs, ORG_MEM);
            return;
        default:
            break;
    }

    // Loads
    bool sext = false;
    const u8 lsz = a32_load_size(ai.op, &sext);
    if (lsz) {
        const Arm32Operand* m = nullptr;
        for (u32 k = 0; k < ai.nops && k < 5; ++k)
            if (ai.ops[k].kind == A32O_MEM) { m = &ai.ops[k]; break; }
        const bool is_lit = (m && (m->addr_mode == A32M_LITERAL || (m->reg == 15 && m->idx_reg == 0xFF))) ||
                            (ai.nops >= 2 && ai.ops[1].kind == A32O_ADDR);
        if (is_lit && lsz == 4) {
            u64 lva = ai.target != ~0ull ? ai.target
                    : (m && m->addr_mode == A32M_LITERAL) ? (u64)m->imm
                    : m                                   ? (thumb ? ((va + 4u) & ~3ull) : (va + 8u)) + (u64)m->imm
                                                          : (u64)ai.ops[1].imm;
            u64 word = 0;
            if (read_entry(img, lva & 0xFFFFFFFFull, 4, &word)) {
                a32_write_reg(s, ai.ops[0], arm_const(word & 0xFFFFFFFFull, lva & 0xFFFFFFFFull));
                return;
            }
        } else if (m && m->reg_class == A32R_GPR) {
            const ArmVal base = m->reg == 15 ? arm_const(thumb ? ((va + 4u) & ~3ull) : (va + 8u))
                              : m->reg < 15  ? s->regs[m->reg]
                                             : arm_fresh(&s->bs);
            if (m->idx_reg == 0xFF) {
                if (base.kind == AVK_CONST) {
                    ArmVal pv = {};
                    pv.kind = AVK_PTR;
                    pv.c = (base.c + (u32)m->imm) & 0xFFFFFFFFull;
                    a32_write_reg(s, ai.ops[0], pv);
                    return;
                }
            } else if (m->idx_reg < 15 && base.kind == AVK_CONST) {
                ArmVal idx = s->regs[m->idx_reg];
                if (idx.kind == AVK_LOAD) {
                    ArmVal collapsed;
                    if (!arm_collapse_two_level(img, &s->bs, idx, &collapsed)) {
                        a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs, ORG_MEM));
                        return;
                    }
                    idx = collapsed;
                }
                if (idx.kind == AVK_SYM) {
                    const u32 msh = m->shift == A32SH_LSL ? m->shift_amt : 0u;
                    const u32 eff_scale = 1u << (msh + idx.shift);
                    if (eff_scale == lsz) {
                        ArmVal lv = {};
                        lv.kind = AVK_LOAD;
                        lv.size = lsz;
                        lv.sext = (u8)sext;
                        lv.id = idx.id;
                        lv.bias = idx.bias;
                        lv.table = base.c & 0xFFFFFFFFull;
                        a32_write_reg(s, ai.ops[0], lv);
                        return;
                    }
                }
            }
        }
        a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs, ORG_MEM));
        return;
    }

    if (ai.setflags) s->bs.cmp_valid = false;
    if (ai.op != A32_STR && ai.op != A32_STRB && ai.op != A32_STRH && ai.op != A32_STRD &&
        ai.op != A32_STM && ai.op != A32_PUSH && ai.op != A32_TST && ai.op != A32_TEQ &&
        ai.op != A32_CMN && ai.op != A32_CBZ && ai.op != A32_CBNZ && ai.op != A32_PLD && ai.nops >= 1)
        a32_write_reg(s, ai.ops[0], arm_fresh(&s->bs));
}

u8 resolve_arm32_one(Builder* b, u32 ii, u8 isa, const RefView& refs, bool require_bounded) {
    const Image* img = b->img;
    const bool thumb = isa == ISA_THUMB;
    const Rva jmp = b->insns.data[ii].rva;
    if (jmp >= img->mem_size) return RES_NONE;
    const u32 avail = img->mem_size - jmp < 4 ? img->mem_size - jmp : 4;
    const u64 va = img->base + jmp;

    Rva path[MAX_PATH];
    bool entry = false;
    const u32 n = build_arm_path(b, isa, refs, jmp, path, &entry);

    Arm32Slice s = {};
    s.b = b;
    for (u32 r = 0; r < 15; ++r) s.regs[r] = arm_fresh(&s.bs, ORG_INIT);
    for (u32 i = n; i-- > 1;) a32_slice_step(&s, thumb, path[i], path[i - 1]);

    Arm32Insn jins;
    if (!arm32_decode_full(img->mem + jmp, avail, va, thumb, &jins, thumb ? &s.it_state : nullptr)) return RES_NONE;

    Insn& ji = b->insns.data[ii];
    ExecRange ex = {};
    const RtFunc* jrt = img->rtfunc_count ? image_rtfunc_at(img, jmp) : nullptr;

    // Helper: derive bound for `idx` taking into account predicated ARM32 switch (`LS`/`CC`/`LE`/`LT`).
    auto get_bound = [&](const ArmVal& idx, u8 pred_cond, i64* out_lo, u32* out_bound) {
        *out_lo = 0;
        *out_bound = 0;
        if (idx.kind != AVK_SYM) return;
        if (pred_cond != A32C_AL && s.bs.cmp_valid && s.bs.cmp_id == idx.id && s.bs.cmp_imm < MAX_BOUND) {
            const i64 imm = (i64)s.bs.cmp_imm;
            const i64 b0 = s.bs.cmp_bias;
            if (pred_cond == A32C_LS || pred_cond == A32C_LE)
                arm_set_bound(&s.bs, idx.id, true, -b0, true, imm + 1 - b0);
            else if ((pred_cond == A32C_CC || pred_cond == A32C_LT) && imm > 0)
                arm_set_bound(&s.bs, idx.id, true, -b0, true, imm - b0);
        }
        const IndexBound* ib = arm_bound_of(&s.bs, idx.id);
        if (!eval_bound(ib, idx.bias, out_lo, out_bound)) { *out_lo = 0; *out_bound = 0; }
    };

    // Case 1: Thumb-2 `TBB [Rn, Rm]` / `TBH [Rn, Rm, LSL #1]`
    if (thumb && (jins.op == A32_TBB || jins.op == A32_TBH)) {
        const u8 esz = jins.op == A32_TBH ? 2 : 1;
        u8 base_reg = 0xFF, idx_reg = 0xFF;
        if (jins.nops >= 1 && jins.ops[0].kind == A32O_MEM) {
            base_reg = jins.ops[0].reg;
            idx_reg = jins.ops[0].idx_reg;
        } else if (jins.nops >= 2 && jins.ops[0].kind == A32O_REG && jins.ops[1].kind == A32O_REG) {
            base_reg = jins.ops[0].reg;
            idx_reg = jins.ops[1].reg;
        }
        if ((base_reg == 0xFF || idx_reg == 0xFF) && avail >= 4) {
            u16 h1 = 0, h2 = 0;
            memcpy(&h1, img->mem + jmp, 2);
            memcpy(&h2, img->mem + jmp + 2, 2);
            if ((h1 & 0xFFF0u) == 0xE8D0u && (h2 & 0xFFE0u) == 0xF000u) {
                base_reg = (u8)(h1 & 0xFu);
                idx_reg = (u8)(h2 & 0xFu);
            }
        }
        u64 table_va = 0;
        if (base_reg == 15) table_va = va + 4u;
        else if (base_reg < 15 && s.regs[base_reg].kind == AVK_CONST) table_va = s.regs[base_reg].c;
        else return RES_NONE;

        const ArmVal idx = idx_reg < 15 ? s.regs[idx_reg] : arm_fresh(&s.bs);
        i64 eff_lo = 0;
        u32 bound = 0;
        get_bound(idx, jins.cond, &eff_lo, &bound);
        if (require_bounded && !bound) return RES_NONE;
        if (bound > MAX_BOUND) return RES_NONE;
        const u64 eff_table_va = (table_va + (u64)(eff_lo * (i64)esz)) & 0xFFFFFFFFull;
        const Rva table = image_rva(img, eff_table_va);
        if (table == RVA_NONE || (u64)jmp + 4u >= img->mem_size) return RES_NONE;
        const Rva base_rva = jmp + 4u;
        const u32 max = bound ? bound : MAX_UNBOUNDED;
        const bool inline_table = table == base_rva;
        Rva min_target = RVA_NONE;
        const u32 first_case = b->cases.count;
        u32 count = 0;
        for (; count < max; ++count) {
            const u64 site = (u64)table + (u64)count * esz;
            if (!bound && inline_table && min_target != RVA_NONE && site + esz > min_target) break;
            if (!table_site_free(b, site, esz)) break;
            u64 e = 0;
            if (!read_entry(img, eff_table_va + (u64)count * esz, esz, &e)) break;
            if (!bound && e == 0) break;
            const u64 t64 = (u64)base_rva + 2ull * e;
            if (t64 >= img->mem_size) break;
            const Rva t = (Rva)t64;
            if ((t & 1u) || !valid_target(b, &ex, jrt, t) || (!bound && !plausible_case(img, jmp, t))) {
                if (bound && !e) continue;
                break;
            }
            if (inline_table && t > table && (min_target == RVA_NONE || t < min_target)) min_target = t;
            if (!vec_push(&b->cases, SwitchCase{ jmp, t })) return RES_NONE;
        }
        if (first_case == b->cases.count || (!bound && count < 2)) {
            b->cases.count = first_case;
            return RES_NONE;
        }
        for (u32 i = 0; i < count * esz; ++i) b->bytes[table + i] |= BF_DATA;
        for (u32 c = first_case; c < b->cases.count; ++c) push_work_isa(b, b->cases.data[c].target, ISA_THUMB);
        ji.flow = FLOW_JMP_TABLE;
        ji.target = table;
        SwitchTable st = {};
        st.jmp = jmp;
        st.table = table;
        st.index_table = RVA_NONE;
        st.base = base_rva;
        st.count = count;
        st.kind = inline_table ? SWK_TABLE_REL : SWK_OTHER_REL;
        st.entry_size = esz;
        st.bounded = bound != 0;
        vec_push(&b->d.switches, st);
        return RES_SWITCH;
    }

    // Case 2: ARM32 `ADD<cond> pc, pc, Rm, LSL #2` (branch table of `B target_i` right after va + 8)
    if (!thumb && avail >= 4) {
        u32 w = 0;
        memcpy(&w, img->mem + jmp, 4);
        if ((w & 0x0FFFFFF0u) == 0x008FF100u) {
            const u8 rm = (u8)(w & 0xFu);
            const u8 cond = (u8)(w >> 28);
            const ArmVal idx = rm < 15 ? s.regs[rm] : arm_fresh(&s.bs);
            i64 eff_lo = 0;
            u32 bound = 0;
            get_bound(idx, cond, &eff_lo, &bound);
            if (require_bounded && !bound) return RES_NONE;
            if (bound > MAX_BOUND) return RES_NONE;
            const i64 table64 = (i64)jmp + 8 + eff_lo * 4;
            if (table64 < 0 || (u64)table64 >= img->mem_size) return RES_NONE;
            const Rva table = (Rva)table64;
            if (!in_exec(img, &ex, table)) return RES_NONE;
            const u32 max = bound ? bound : MAX_UNBOUNDED;
            const u32 first_case = b->cases.count;
            u32 count = 0;
            for (; count < max; ++count) {
                const u64 slot64 = (u64)table + (u64)count * 4u;
                if (slot64 + 4 > img->mem_size) break;
                const Rva slot = (Rva)slot64;
                if (!in_exec(img, &ex, slot) || (b->bytes[slot] & BF_DATA)) break;
                if (!bound) {
                    u32 bw = 0;
                    memcpy(&bw, img->mem + slot, 4);
                    if ((bw & 0xFF000000u) != 0xEA000000u) break;   // unconditional ARM32 B
                    Insn bin;
                    if (arm32_decode(img->mem + slot, 4, img->base, slot, &bin) != 4 ||
                        bin.flow != FLOW_JMP || !valid_target(b, &ex, jrt, bin.target))
                        break;
                }
                if (!vec_push(&b->cases, SwitchCase{ jmp, slot })) return RES_NONE;
            }
            if (first_case == b->cases.count || (!bound && count < 2)) {
                b->cases.count = first_case;
                return RES_NONE;
            }
            // Branch table entries are executable instructions (not BF_DATA): push each slot onto the worklist.
            for (u32 c = first_case; c < b->cases.count; ++c) push_work_isa(b, b->cases.data[c].target, ISA_ARM32);
            if (cond != A32C_AL && in_exec(img, &ex, jmp + 4)) push_work_isa(b, jmp + 4, ISA_ARM32);
            ji.flow = FLOW_JMP_TABLE;
            ji.target = table;
            SwitchTable st = {};
            st.jmp = jmp;
            st.table = table;
            st.index_table = RVA_NONE;
            st.base = jmp + 8;
            st.count = count;
            st.kind = SWK_OTHER_REL;
            st.entry_size = 4;
            st.bounded = bound != 0;
            vec_push(&b->d.switches, st);
            return RES_SWITCH;
        }
    }

    // Case 3: ARM32 / Thumb-2 `LDR<cond> pc, [pc/Rtbl, Rm, LSL #2]` (word table of target addresses)
    if (jins.op == A32_LDR && jins.nops >= 2 && jins.ops[0].kind == A32O_REG &&
        jins.ops[0].reg_class == A32R_GPR && jins.ops[0].reg == 15 && jins.ops[1].kind == A32O_MEM) {
        const Arm32Operand& m = jins.ops[1];
        u8 base_reg = m.reg;
        u8 idx_reg = m.idx_reg;
        if (!thumb && idx_reg == 0xFF && avail >= 4) {
            u32 w = 0;
            memcpy(&w, img->mem + jmp, 4);
            if ((w & 0x0FFFFFF0u) == 0x079FF100u) {
                base_reg = 15;
                idx_reg = (u8)(w & 0xFu);
            }
        }
        if (idx_reg < 15) {
            u64 table_va = 0;
            if (base_reg == 15) table_va = thumb ? ((va + 4u) & ~3ull) : (va + 8u);
            else if (base_reg < 15 && s.regs[base_reg].kind == AVK_CONST) table_va = s.regs[base_reg].c;
            if (table_va) {
                const ArmVal idx = s.regs[idx_reg];
                i64 eff_lo = 0;
                u32 bound = 0;
                get_bound(idx, jins.cond, &eff_lo, &bound);
                if (!require_bounded || bound) {
                    if (bound <= MAX_BOUND) {
                        const u64 eff_table_va = (table_va + (u64)(eff_lo * 4)) & 0xFFFFFFFFull;
                        const Rva table = image_rva(img, eff_table_va);
                        if (table != RVA_NONE) {
                            const u32 max = bound ? bound : MAX_UNBOUNDED;
                            const u32 first_case = b->cases.count;
                            u32 count = 0;
                            for (; count < max; ++count) {
                                const u64 site = (u64)table + (u64)count * 4u;
                                if (!table_site_free(b, site, 4)) break;
                                u64 e = 0;
                                if (!read_entry(img, eff_table_va + (u64)count * 4u, 4, &e)) break;
                                const u8 tisa = (e & 1u) ? ISA_THUMB : (thumb ? ISA_THUMB : ISA_ARM32);
                                const Rva t = image_rva(img, e & ~1ull);
                                const u32 align = arch_insn_align(tisa);
                                if ((align > 1 && (t & (align - 1))) || !valid_target(b, &ex, jrt, t) ||
                                    (!bound && !plausible_case(img, jmp, t))) {
                                    if (bound && !e) continue;
                                    break;
                                }
                                if (!vec_push(&b->cases, SwitchCase{ jmp, t })) return RES_NONE;
                            }
                            if (first_case < b->cases.count && (bound || count >= 2)) {
                                for (u32 i = 0; i < count * 4u; ++i) b->bytes[table + i] |= BF_DATA;
                                u32 ci = first_case;
                                for (u32 i = 0; i < count && ci < b->cases.count; ++i) {
                                    u64 e = 0;
                                    if (!read_entry(img, eff_table_va + (u64)i * 4u, 4, &e)) break;
                                    if (bound && !e) continue;
                                    const u8 tisa = (e & 1u) ? ISA_THUMB : (thumb ? ISA_THUMB : ISA_ARM32);
                                    push_work_isa(b, b->cases.data[ci++].target, tisa);
                                }
                                if (!thumb && jins.cond != A32C_AL && in_exec(img, &ex, jmp + 4))
                                    push_work_isa(b, jmp + 4, ISA_ARM32);
                                ji.flow = FLOW_JMP_TABLE;
                                ji.target = table;
                                SwitchTable st = {};
                                st.jmp = jmp;
                                st.table = table;
                                st.index_table = RVA_NONE;
                                st.base = RVA_NONE;
                                st.count = count;
                                st.kind = SWK_ABS;
                                st.entry_size = 4;
                                st.bounded = bound != 0;
                                vec_push(&b->d.switches, st);
                                return RES_SWITCH;
                            }
                            b->cases.count = first_case;
                        }
                    }
                }
            }
        }
    }

    // Case 4: General `BX Rt` / `MOV pc, Rt` / `ADD pc, Rbase, Rt[, LSL #k]`
    ArmVal v = arm_fresh(&s.bs);
    const u32 pc_val = (u32)(va + (thumb ? 4u : 8u));
    if (jins.op == A32_BX && jins.nops >= 1 && jins.ops[0].kind == A32O_REG && jins.ops[0].reg < 15) {
        v = s.regs[jins.ops[0].reg];
    } else if (jins.op == A32_MOV && jins.nops >= 2 && jins.ops[0].kind == A32O_REG && jins.ops[0].reg == 15 &&
               jins.ops[1].kind == A32O_REG && jins.ops[1].reg < 15) {
        v = s.regs[jins.ops[1].reg];
    } else if (jins.op == A32_ADD && jins.nops >= 2 && jins.ops[0].kind == A32O_REG && jins.ops[0].reg == 15) {
        const Arm32Operand& s1 = jins.nops >= 3 ? jins.ops[1] : jins.ops[0];
        const Arm32Operand& s2 = jins.nops >= 3 ? jins.ops[2] : jins.ops[1];
        ArmVal x = a32_read_reg(&s, s1, pc_val);
        ArmVal y = a32_read_reg(&s, s2, pc_val);
        if (s2.kind == A32O_REG && s2.shift == A32SH_LSL && s2.shift_amt && y.kind == AVK_LOAD &&
            y.scale_shift + s2.shift_amt <= 4)
            y.scale_shift = (u8)(y.scale_shift + s2.shift_amt);
        if ((x.kind == AVK_CONST && y.kind == AVK_LOAD) || (x.kind == AVK_LOAD && y.kind == AVK_CONST)) {
            v = x.kind == AVK_LOAD ? x : y;
            v.kind = AVK_SUM;
            v.c = (x.kind == AVK_CONST ? x.c : y.c) & 0xFFFFFFFFull;
        }
    } else {
        return RES_NONE;
    }

    u8 kind = SWK_OTHER_REL;
    switch (v.kind) {
        case AVK_SUM:
            kind = v.c == img->base ? SWK_IMAGE_REL : v.c == v.table ? SWK_TABLE_REL : SWK_OTHER_REL;
            break;
        case AVK_LOAD:
            if (v.size != 4) return RES_NONE;
            kind = SWK_ABS;
            break;
        case AVK_CONST: {
            const u8 tisa = (v.c & 1u) ? ISA_THUMB : (thumb ? ISA_THUMB : ISA_ARM32);
            const Rva t = image_rva(img, v.c & ~1ull);
            if (t == RVA_NONE) return RES_COMPUTED;
            const u32 align = arch_insn_align(tisa);
            if ((align > 1 && (t & (align - 1))) || !in_exec(img, &ex, t) || (b->bytes[t] & (BF_CODE_TAIL | BF_DATA)))
                return RES_NONE;
            ji.flow = FLOW_JMP;
            ji.target = t;
            if (after_padding(img, t)) add_seed(b, t, FN_JUMP);
            push_work_isa(b, t, tisa);
            return RES_JUMP;
        }
        case AVK_PTR: {
            const Rva slot = image_rva(img, v.c & 0xFFFFFFFFull);
            if (slot == RVA_NONE) return RES_COMPUTED;
            ji.target = slot;
            return RES_POINTER;
        }
        default:
            if (v.origin == ORG_MEM || v.origin == ORG_CALL || (v.origin == ORG_INIT && entry)) return RES_COMPUTED;
            return RES_NONE;
    }

    const IndexBound* ib = arm_bound_of(&s.bs, v.id);
    i64 eff_lo = 0;
    u32 bound = 0;
    if (!eval_bound(ib, v.bias, &eff_lo, &bound)) { eff_lo = 0; bound = 0; }
    if (require_bounded && !bound) return RES_NONE;
    if (bound > MAX_BOUND) return RES_NONE;
    const u32 max = bound ? bound : MAX_UNBOUNDED;
    const u64 table_va = (v.table + (u64)(eff_lo * (i64)v.size)) & 0xFFFFFFFFull;
    const Rva table = image_rva(img, table_va);
    if (table == RVA_NONE) return RES_NONE;
    const u32 first_case = b->cases.count;
    u32 count = 0;
    for (; count < max; ++count) {
        const u64 site = (u64)table + (u64)count * v.size;
        if (!table_site_free(b, site, v.size)) break;
        u64 e = 0;
        if (!read_entry(img, table_va + (u64)count * v.size, v.size, &e)) break;
        u64 tva = 0;
        if (kind == SWK_ABS) {
            if (!bound && img->reloc_count && !has_reloc(img, (Rva)site)) break;
            tva = e & 0xFFFFFFFFull;
        } else {
            if (img->reloc_count && has_reloc(img, (Rva)site)) break;
            i64 se = 0;
            if (v.sext) {
                if (v.size == 1) se = (i8)e;
                else if (v.size == 2) se = (i16)e;
                else se = (i32)e;
            } else {
                se = (i64)e;
            }
            tva = (v.c + (u64)(se << v.scale_shift)) & 0xFFFFFFFFull;
        }
        const u8 tisa = (tva & 1u) ? ISA_THUMB : isa;
        const Rva t = image_rva(img, tva & ~1ull);
        const u32 align = arch_insn_align(tisa);
        if ((align > 1 && (t & (align - 1))) || !valid_target(b, &ex, jrt, t) || (!bound && !plausible_case(img, jmp, t))) {
            if (bound && !e) continue;
            break;
        }
        if (!vec_push(&b->cases, SwitchCase{ jmp, t })) return RES_NONE;
    }
    if (first_case == b->cases.count || (!bound && count < 2)) {
        b->cases.count = first_case;
        return RES_NONE;
    }
    for (u32 i = 0; i < count * v.size; ++i) b->bytes[table + i] |= BF_DATA;
    Rva index_table = RVA_NONE;
    if (ib && ib->index_table) {
        index_table = image_rva(img, ib->index_table);
        if (index_table != RVA_NONE && table_site_free(b, index_table, ib->index_count * ib->index_size))
            for (u32 i = 0; i < ib->index_count * ib->index_size; ++i) b->bytes[index_table + i] |= BF_DATA;
    }
    for (u32 c = first_case; c < b->cases.count; ++c) push_work_isa(b, b->cases.data[c].target, isa);
    ji.flow = FLOW_JMP_TABLE;
    ji.target = table;
    SwitchTable st = {};
    st.jmp = jmp;
    st.table = table;
    st.index_table = index_table;
    st.base = kind == SWK_ABS ? RVA_NONE : image_rva(img, v.c);
    st.count = count;
    st.index_count = index_table != RVA_NONE ? ib->index_count : 0;
    st.kind = kind;
    st.entry_size = v.size;
    st.index_size = index_table != RVA_NONE ? ib->index_size : 0;
    st.signed_entries = v.sext;
    st.bounded = bound != 0;
    vec_push(&b->d.switches, st);
    return RES_SWITCH;
}

u8 resolve_arm_one(Builder* b, u32 ii, const RefView& refs, bool require_bounded = false) {
    const u8 isa = builder_isa_at(b, b->insns.data[ii].rva);
    if (isa == ISA_ARM64) return resolve_arm64_one(b, ii, refs, require_bounded);
    if (isa == ISA_ARM32 || isa == ISA_THUMB) return resolve_arm32_one(b, ii, isa, refs, require_bounded);
    if (isa_is_x86(isa)) return resolve_one(b, ii, refs, require_bounded);
    return RES_NONE;
}

}  // namespace

bool resolve_table_now(Builder* b, u32 ii) {
    const u8 r = arch_is_arm(b->img->arch) ? resolve_arm_one(b, ii, RefView{}, true) : resolve_one(b, ii, RefView{}, true);
    if (r != RES_SWITCH) return false;
    ++b->switches;
    return true;
}

// Merges the sorted runs x (nx) and y (ny) by (target, insn) into out.
static void merge_refs(const JccRef* x, u32 nx, const JccRef* y, u32 ny, JccRef* out) {
    u32 i = 0, j = 0, k = 0;
    while (i < nx || j < ny)
        out[k++] = j == ny || (i < nx && (x[i].target < y[j].target || (x[i].target == y[j].target && x[i].insn < y[j].insn)))
                       ? x[i++] : y[j++];
}

// Brings the branch lists up to the current instructions: those added since the last call, and listed ones that
// became direct jumps (sw_jumped), are sorted by (target, insn) and merged into sw_recent; sw_recent goes into
// sw_refs once it holds more than a sixteenth of it (each call then costs the recent list, not all branches).
static bool update_refs(Builder* b) {
    Vec<JccRef>* refs = &b->d.sw_refs;
    Vec<JccRef>* recent = &b->d.sw_recent;
    Vec<u32>* jumped = &b->d.sw_jumped;
    u32 from = b->d.sw_refs_insns;
    if (from > b->insns.count) from = 0;
    if (!from) refs->count = recent->count = jumped->count = 0;
    // New ones at the end of sw_refs (when empty) or of sw_recent: jumped ones first (all below `from`), in insn order.
    Vec<JccRef>* dst = refs->count ? recent : refs;
    const u32 old = dst->count;
    if (jumped->count > 1)
        qsort(jumped->data, jumped->count, sizeof(u32), [](const void* x, const void* y) {
            const u32 p = *(const u32*)x, q = *(const u32*)y;
            return p < q ? -1 : p > q ? 1 : 0;
        });
    for (u32 k = 0; k < jumped->count; ++k) {
        const u32 i = jumped->data[k];
        const Insn& in = b->insns.data[i];
        if (i < from && in.flow == FLOW_JMP && in.target != RVA_NONE && !vec_push(dst, JccRef{ in.target, in.rva, i })) return false;
    }
    jumped->count = 0;
    const u32 span = b->insns.count > from ? b->insns.count - from : 0;
    const u32 threads = job_threads(16);
    if (threads > 1 && span >= 65536) {
        const u32 parts = threads < 16 ? threads : 16;
        u32 counts[16] = {}, offs[16] = {};
        const Insn* insns = b->insns.data;
        job_for(parts, 1, parts, [&](u32 p0, u32 p1) {
            for (u32 p = p0; p < p1; ++p) {
                const u32 ilo = from + (u32)((u64)span * p / parts);
                const u32 ihi = from + (u32)((u64)span * (p + 1) / parts);
                u32 c = 0;
                for (u32 i = ilo; i < ihi; ++i)
                    c += (insns[i].flow == FLOW_JCC || insns[i].flow == FLOW_JMP) && insns[i].target != RVA_NONE;
                counts[p] = c;
            }
        });
        u32 added = 0;
        for (u32 p = 0; p < parts; ++p) { offs[p] = dst->count + added; added += counts[p]; }
        if (added) {
            if (!vec_reserve(dst, dst->count + added)) return false;
            JccRef* out = dst->data;
            job_for(parts, 1, parts, [&](u32 p0, u32 p1) {
                for (u32 p = p0; p < p1; ++p) {
                    const u32 ilo = from + (u32)((u64)span * p / parts);
                    const u32 ihi = from + (u32)((u64)span * (p + 1) / parts);
                    u32 w = offs[p];
                    for (u32 i = ilo; i < ihi; ++i) {
                        const Insn& in = insns[i];
                        if ((in.flow == FLOW_JCC || in.flow == FLOW_JMP) && in.target != RVA_NONE)
                            out[w++] = JccRef{ in.target, in.rva, i };
                    }
                }
            });
            dst->count += added;
        }
    } else {
        for (u32 i = from; i < b->insns.count; ++i) {
            const Insn& in = b->insns.data[i];
            if ((in.flow == FLOW_JCC || in.flow == FLOW_JMP) && in.target != RVA_NONE && !vec_push(dst, JccRef{ in.target, in.rva, i }))
                return false;
        }
    }
    b->d.sw_refs_insns = b->insns.count;
    const u32 add = dst->count - old;
    if (add) {
        JccRef* tmp = (JccRef*)malloc((size_t)dst->count * sizeof(JccRef));
        if (!tmp) return false;
        radix_sort(dst->data + old, tmp, add, [](const JccRef& r) { return r.target; });
        if (old) {
            memcpy(tmp, dst->data, (size_t)dst->count * sizeof(JccRef));
            merge_refs(tmp, old, tmp + old, add, dst->data);
        }
        free(tmp);
    }
    if (recent->count && recent->count > refs->count / 16) {
        if (!vec_reserve(refs, refs->count + recent->count)) return false;
        JccRef* tmp = (JccRef*)malloc((size_t)refs->count * sizeof(JccRef));
        if (!tmp) return false;
        memcpy(tmp, refs->data, (size_t)refs->count * sizeof(JccRef));
        merge_refs(tmp, refs->count, recent->data, recent->count, refs->data);
        refs->count += recent->count;
        recent->count = 0;
        free(tmp);
    }
    return true;
}

u32 resolve_switches(Builder* b) {
    if (!arch_is_x86(b->img->arch) && !arch_is_arm(b->img->arch)) return 0;
    Vec<u32>* pending = &b->d.ind_jumps;
    // Pending jumps failed with exactly this code: nothing to gain from another try until more is decoded.
    if (!pending->count || b->insns.count == b->d.sw_tried_insns) return 0;
    b->d.sw_tried_insns = b->insns.count;
    // Conditional jumps by target: the guard of a table block that is reached by `jbe` / `jb`.
    if (!update_refs(b)) return 0;
    const RefView refs = { b->d.sw_refs.data, b->d.sw_refs.count, b->d.sw_recent.data, b->d.sw_recent.count };
    const bool is_arm = arch_is_arm(b->img->arch);
    u32 resolved = 0, keep = 0;
    for (u32 i = 0; i < pending->count; ++i) {
        const u32 ii = pending->data[i];
        const u8 r = ii < b->insns.count ? (is_arm ? resolve_arm_one(b, ii, refs) : resolve_one(b, ii, refs)) : (u8)RES_COMPUTED;
        // A known instruction became a direct jump: listed at the next update (or all listed again).
        if (r == RES_JUMP && ii < b->d.sw_refs_insns && !vec_push(&b->d.sw_jumped, ii)) b->d.sw_refs_insns = 0;
        if (r != RES_NONE) {
            resolved += r == RES_SWITCH || r == RES_JUMP;
            b->switches += r == RES_SWITCH;
            b->d.computed_jumps += r == RES_COMPUTED || r == RES_POINTER;
            if (b->indirect_jumps) --b->indirect_jumps;
        } else {
            pending->data[keep++] = ii;
        }
    }
    pending->count = keep;
    return resolved;
}
