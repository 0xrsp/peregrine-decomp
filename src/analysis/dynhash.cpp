// Where a looked-up export goes (dynimport.h DI_HASH / DI_PROC `use` / `slot`): values followed forwards through
// registers, stack slots, globals and pointers held in stack slots, back to callers when returned, into tail jumps.
//   Hash lookups (dyn_hash_use): the path taken when the hash compare matches (the jz / jnz after the compare, found
//   through the registers / stack slots / calls the constant flows into when it is no `cmp` operand) computes the
//   export's address from its ordinal (a 16-bit table load, or the return value of the first call there); that value
//   is followed to the first indirect call through it (`use`) and the first global it is stored in (`slot`). Finding
//   and cracking the hashes is the dynimports pass with the scheme catalog (apihash.h).
//   Resolver calls (dyn_follow_result): the result register of a GetProcAddress-like call, followed the same way.
#include "analysis/dynimport.h"
#include "analysis/dynimport_internal.h"
#include "arch/zyd.h"
#include <stdlib.h>
#include <string.h>

namespace {

constexpr u32 MAX_WALK_BLOCKS = 96;     // forward walks
constexpr u32 MAX_WALK_INSNS = 3000;
constexpr u32 MAX_SLOTS = 12;
constexpr u32 MAX_RET_DEPTH = 5;        // returned to callers, and their callers (unoptimised wrappers)
constexpr u32 MAX_RET_CALLERS = 4;

// ---- decoding ------------------------------------------------------------------------------------------------

struct HDec {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand op[ZYDIS_MAX_OPERAND_COUNT];
};

struct HScan {
    const Analysis* a;
    const Image* img;
    bool x64;
    ZydisDecoder dec;
};

bool hdecode(const HScan* S, Rva rva, HDec* d) {
    if (rva >= S->img->mem_size) return false;
    const u32 left = S->img->mem_size - rva;
    return ZYAN_SUCCESS(ZydisDecoderDecodeFull(&S->dec, S->img->mem + rva, left < 15 ? left : 15, &d->in, d->op));
}

u8 hgpr(const HScan* S, ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return 0xFF;
    const ZydisRegister big = ZydisRegisterGetLargestEnclosing(S->dec.machine_mode, r);
    const ZydisRegisterClass cls = ZydisRegisterGetClass(big);
    if (cls != ZYDIS_REGCLASS_GPR64 && cls != ZYDIS_REGCLASS_GPR32) return 0xFF;
    const i32 id = (i32)ZydisRegisterGetId(big);
    return id >= 0 && id < 16 ? (u8)id : 0xFF;
}

u32 hfunc_of(const Analysis* a, u32 i) { return a->blocks[a->insns[i].block].func; }

// ---- following values forwards -------------------------------------------------------------------------------

struct HSlot {
    u8 base;                            // 4: rsp / esp (offset from the walk's stack pointer), 5: rbp / ebp, 0xFE: global
    i64 off;
};

struct HState {
    u16 regs;
    u8 nslots;
    bool started;
    bool pending;                       // a pushed / argument constant: the next call's result is derived from it
    bool esp_known;
    i64 esp;                            // stack pointer relative to the walk's start
    i64 pushed;                         // bytes pushed since the last call (x86 stdcall callees pop them)
    HSlot slots[MAX_SLOTS];
    // Unoptimised code keeps pointers in stack slots: the slot each register was loaded from (base 0xFF: none), and
    // the locations written through such a pointer (`*ref = value` in one place, `return *ref` in another).
    HSlot origin[16];
    u8 nind;
    struct { HSlot org; i64 disp; } ind[4];
};

bool ind_has(const HState& s, const HSlot& org, i64 disp) {
    for (u32 i = 0; i < s.nind; ++i)
        if (s.ind[i].org.base == org.base && s.ind[i].org.off == org.off && s.ind[i].disp == disp) return true;
    return false;
}

void ind_set(HState* s, const HSlot& org, i64 disp, bool on) {
    for (u32 i = 0; i < s->nind; ++i)
        if (s->ind[i].org.base == org.base && s->ind[i].org.off == org.off && s->ind[i].disp == disp) {
            if (!on) s->ind[i] = s->ind[--s->nind];
            return;
        }
    if (on && s->nind < ARRAY_COUNT(s->ind)) {
        s->ind[s->nind].org = org;
        s->ind[s->nind++].disp = disp;
    }
}

void clear_origins(HState* s, u16 regs) {
    for (u32 r = 0; r < 16; ++r)
        if (regs & (1u << r)) s->origin[r].base = 0xFF;
}

bool slot_has(const HState& s, u8 base, i64 off) {
    for (u32 i = 0; i < s.nslots; ++i)
        if (s.slots[i].base == base && s.slots[i].off == off) return true;
    return false;
}

void slot_set(HState* s, u8 base, i64 off, bool on) {
    for (u32 i = 0; i < s->nslots; ++i)
        if (s->slots[i].base == base && s->slots[i].off == off) {
            if (!on) s->slots[i] = s->slots[--s->nslots];
            return;
        }
    if (on && s->nslots < MAX_SLOTS) s->slots[s->nslots++] = HSlot{ base, off };
}

u16 caller_saved(const HScan* S) { return S->x64 ? (u16)0x0F07 : (u16)0x0007; }

// What a walk looks for.
enum WalkMode : u8 {
    WALK_CMP,                           // the compare of a constant: stops at the first jz / jnz after `cmp` reading it
    WALK_USE,                           // the matched export: its global and the first call through it
};

struct WalkOut {
    u32 cmp_insn;                       // WALK_CMP: the conditional jump
    Rva use, slot;
    bool returned;
};

struct Mem {
    u8 kind;                            // 0 none, 1 stack slot, 2 global, 3 other
    u8 base;
    i64 off;
    Rva global;
    u16 addr_regs;                      // registers in the address (kind 3: a derived load / store)
    bool ind;                           // kind 3 through a pointer loaded from a stack slot: org + disp
    HSlot org;
    i64 disp;
};

Mem mem_of(const HScan* S, const Insn& in, const ZydisDecodedOperand& o, const HState& st) {
    Mem m = {};
    m.kind = 3;
    const u8 b = hgpr(S, o.mem.base), x = hgpr(S, o.mem.index);
    if (b != 0xFF) m.addr_regs |= (u16)(1u << b);
    if (x != 0xFF) m.addr_regs |= (u16)(1u << x);
    if (b < 16 && x == 0xFF && st.origin[b].base != 0xFF) {
        m.ind = true;
        m.org = st.origin[b];
        m.disp = o.mem.disp.value;
    }
    if (o.mem.segment == ZYDIS_REGISTER_FS || o.mem.segment == ZYDIS_REGISTER_GS) return m;
    if (o.mem.base == ZYDIS_REGISTER_RIP || (b == 0xFF && x == 0xFF)) {
        const Rva t = in.target != RVA_NONE ? in.target : S->x64 ? RVA_NONE : image_rva(S->img, (u64)(u32)o.mem.disp.value);
        if (t != RVA_NONE) { m.kind = 2; m.global = t; }
        return m;
    }
    if (x == 0xFF && b == 4 && st.esp_known) { m.kind = 1; m.base = 4; m.off = st.esp + o.mem.disp.value; }
    else if (x == 0xFF && b == 5) { m.kind = 1; m.base = 5; m.off = o.mem.disp.value; }
    return m;
}

bool is_jz(ZydisMnemonic m) { return m == ZYDIS_MNEMONIC_JZ || m == ZYDIS_MNEMONIC_JNZ; }

// One instruction of a walk. Returns false when the walk stops on this path.
bool walk_insn(const HScan* S, WalkMode mode, u32 i, HState* st, WalkOut* out, bool* done) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[i];
    HDec d;
    if (!hdecode(S, in.rva, &d)) return false;
    const ZydisMnemonic mn = d.in.mnemonic;
    u16 rd = 0, wr = 0;
    bool mem_read_tainted = false, derived = false;
    Mem wmem = {};
    HSlot load_slot = { 0xFF, 0 };          // `mov reg, [stack slot]` of a pointer-sized value
    for (u32 k = 0; k < d.in.operand_count; ++k) {
        const ZydisDecodedOperand& o = d.op[k];
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
            const u8 r = hgpr(S, o.reg.value);
            if (r == 0xFF || r == 4) continue;          // the stack pointer: tracked by esp
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) rd |= (u16)(1u << r);
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) wr |= (u16)(1u << r);
        } else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const Mem m = mem_of(S, in, o, *st);
            if (o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) {     // lea: the address is the value
                rd |= m.addr_regs & (u16)~0x10;
                continue;
            }
            if (o.visibility == ZYDIS_OPERAND_VISIBILITY_HIDDEN && (mn == ZYDIS_MNEMONIC_PUSH || mn == ZYDIS_MNEMONIC_CALL ||
                                                               mn == ZYDIS_MNEMONIC_POP || mn == ZYDIS_MNEMONIC_RET))
                continue;
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) {
                if (m.kind == 1 && slot_has(*st, m.base, m.off)) mem_read_tainted = true;
                if (m.kind == 2 && slot_has(*st, 0xFE, m.global)) mem_read_tainted = true;
                if (m.kind == 3 && (m.addr_regs & st->regs)) derived = true;
                if (m.ind && ind_has(*st, m.org, m.disp)) mem_read_tainted = true;
                if (m.kind == 1 && mn == ZYDIS_MNEMONIC_MOV && S->x64 == (o.size == 64)) load_slot = HSlot{ m.base, m.off };
            }
            if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) wmem = m;
        }
    }
    const bool zero_idiom = (mn == ZYDIS_MNEMONIC_XOR || mn == ZYDIS_MNEMONIC_SUB) && d.in.operand_count_visible == 2 &&
                            d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                            d.op[0].reg.value == d.op[1].reg.value;
    bool src = !zero_idiom && ((rd & st->regs) || mem_read_tainted || derived);
    if (mn == ZYDIS_MNEMONIC_CMP || mn == ZYDIS_MNEMONIC_TEST) {
        if (mode == WALK_CMP && mn == ZYDIS_MNEMONIC_CMP && src) {
            // the jz / jnz deciding on it, past moves that keep the flags
            const Block& b = a->blocks[in.block];
            for (u32 j = i + 1; j < b.first_insn + b.insn_count; ++j) {
                const u16 m = a->insns[j].mnemonic;
                if (is_jz((ZydisMnemonic)m)) { out->cmp_insn = j; *done = true; return false; }
                if (m != ZYDIS_MNEMONIC_MOV && m != ZYDIS_MNEMONIC_LEA && m != ZYDIS_MNEMONIC_MOVZX && m != ZYDIS_MNEMONIC_MOVSX &&
                    m != ZYDIS_MNEMONIC_MOVSXD)
                    break;
            }
        }
        return true;
    }
    // Calls: through the value (its use, also a tail jump), or anything else (results, clobbers, stack arguments).
    if (in.flow == FLOW_JMP_IND) {
        if (mode == WALK_USE && st->started && d.in.operand_count_visible >= 1) {
            const ZydisDecodedOperand& o = d.op[0];
            const u8 r = o.type == ZYDIS_OPERAND_TYPE_REGISTER ? hgpr(S, o.reg.value) : (u8)0xFF;
            if ((r != 0xFF && (st->regs & (1u << r))) || (o.type == ZYDIS_OPERAND_TYPE_MEMORY && mem_read_tainted)) {
                out->use = in.rva;
                *done = true;
            }
        }
        return false;
    }
    if (in.flow == FLOW_CALL || in.flow == FLOW_CALL_IND || in.flow == FLOW_CALL_NORET) {
        if (mode == WALK_USE && st->started) {
            const bool guard = in.target != RVA_NONE && ((S->img->guard_dispatch_slot && in.target == S->img->guard_dispatch_slot) ||
                                                         (S->img->guard_xfg_dispatch_slot && in.target == S->img->guard_xfg_dispatch_slot));
            bool through = false;
            if (guard) through = (st->regs & 1) != 0;   // CFG: the target is in rax
            else if (in.flow != FLOW_CALL && d.in.operand_count_visible >= 1) {
                const ZydisDecodedOperand& o = d.op[0];
                if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) through = hgpr(S, o.reg.value) != 0xFF && (st->regs & (1u << hgpr(S, o.reg.value)));
                else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) through = mem_read_tainted;
            }
            if (through) { out->use = in.rva; *done = true; return false; }
        }
        const bool args = st->pending || (S->x64 && (st->regs & 0x0306));          // rcx rdx r8 r9
        st->regs &= (u16)~caller_saved(S);
        clear_origins(st, caller_saved(S));
        if (mode == WALK_CMP && args) st->regs |= 1;
        st->pending = false;
        if (mode == WALK_USE && !st->started && in.flow == FLOW_CALL) { st->started = true; st->regs |= 1; }   // address(i)
        if (!S->x64 && st->esp_known) {        // a stdcall callee pops what was pushed; `add esp, n` right after is cdecl
            const u32 nx = i + 1;
            const bool caller_pops = nx < a->insn_count && a->insns[nx].mnemonic == ZYDIS_MNEMONIC_ADD &&
                                     a->insns[nx].rva == in.rva + in.len;
            if (!caller_pops) st->esp += st->pushed;
        }
        st->pushed = 0;
        return in.flow != FLOW_CALL_NORET;
    }
    if (in.flow == FLOW_RET) {
        if (mode == WALK_USE && st->started && (st->regs & 1)) out->returned = true;
        return false;
    }
    if (mode == WALK_USE && !st->started) {     // the ordinal: a 16-bit table load (`ord_table[index]`, no stack slot)
        if (mn == ZYDIS_MNEMONIC_MOVZX && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].size == 16 && wr &&
            d.op[1].mem.index != ZYDIS_REGISTER_NONE && hgpr(S, d.op[1].mem.base) != 4) {
            st->started = true;
            st->regs |= wr;
            return true;
        }
    }
    // Stack pointer.
    if (mn == ZYDIS_MNEMONIC_PUSH) {
        st->esp -= S->x64 ? 8 : 4;
        st->pushed += S->x64 ? 8 : 4;
        const bool v = d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE ? false : src;
        if (st->esp_known) slot_set(st, 4, st->esp, v);
        if (v) st->pending = true;
        return true;
    }
    if (mn == ZYDIS_MNEMONIC_POP) {
        const bool v = st->esp_known && slot_has(*st, 4, st->esp);
        st->esp += S->x64 ? 8 : 4;
        st->regs = (u16)((st->regs & ~wr) | (v ? wr : 0));
        clear_origins(st, wr);
        return true;
    }
    if (d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && hgpr(S, d.op[0].reg.value) == 4 &&
        (d.op[0].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
        if ((mn == ZYDIS_MNEMONIC_SUB || mn == ZYDIS_MNEMONIC_ADD) && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)
            st->esp += mn == ZYDIS_MNEMONIC_SUB ? -(i64)d.op[1].imm.value.s : (i64)d.op[1].imm.value.s;
        else {
            st->esp_known = false;
            for (u32 k = st->nslots; k-- > 0;)
                if (st->slots[k].base == 4) st->slots[k] = st->slots[--st->nslots];
        }
        return true;
    }
    // Stores.
    if (wmem.kind) {
        if (wmem.kind == 1) slot_set(st, wmem.base, wmem.off, src);
        if (wmem.ind) ind_set(st, wmem.org, wmem.disp, src);
        if (wmem.kind == 2) {
            if (src && mode == WALK_USE && out->slot == RVA_NONE) out->slot = wmem.global;
            slot_set(st, 0xFE, wmem.global, src);
        }
        if (src && mode == WALK_CMP && wmem.kind == 1 && st->esp_known && wmem.base == 4 && !S->x64) st->pending = true;
        if (!wr) return true;
    }
    st->regs = (u16)((st->regs & ~wr) | (src ? wr : 0));
    clear_origins(st, wr);
    if (load_slot.base != 0xFF && wr && !(wr & (wr - 1))) {
        u32 r = 0;
        while (!(wr & (1u << r))) ++r;
        st->origin[r] = load_slot;
    }
    return true;
}

// Walks forwards from instruction `from` (its block from there on, then successors, nearest first) with state `st`.
void walk(const HScan* S, WalkMode mode, u32 from, const HState& st0, WalkOut* out) {
    const Analysis* a = S->a;
    struct Item { u32 insn; HState st; };
    Item work[MAX_WALK_BLOCKS + 1];
    u32 head = 0, nwork = 0, nseen = 0, insns = 0;
    u32 seen[MAX_WALK_BLOCKS];
    work[nwork++] = Item{ from, st0 };
    bool done = false;
    while (head < nwork && !done) {
        Item it = work[head++];
        if (it.insn >= a->insn_count) continue;
        const u32 blk = a->insns[it.insn].block;
        const Block& b = a->blocks[blk];
        u32 i = it.insn;
        bool go = true;
        for (; i < b.first_insn + b.insn_count && go && !done; ++i) {
            if (++insns > MAX_WALK_INSNS) return;
            go = walk_insn(S, mode, i, &it.st, out, &done);
        }
        if (!go || done) continue;
        for (u32 e = 0; e < b.edge_count; ++e) {
            const u32 to = a->edges[b.first_edge + e].to;
            bool dup = false;
            for (u32 k = 0; k < nseen && !dup; ++k) dup = seen[k] == to;
            if (dup || nseen >= MAX_WALK_BLOCKS || nwork >= ARRAY_COUNT(work)) continue;
            seen[nseen++] = to;
            work[nwork++] = Item{ a->blocks[to].first_insn, it.st };
        }
    }
}

HState fresh_state() {
    HState s = {};
    s.esp_known = true;
    clear_origins(&s, 0xFFFF);
    return s;
}

// The first instruction of the path taken when the hash compare of `site` matches, NONE when there is none.
u32 match_start(const HScan* S, u32 site) {
    const Analysis* a = S->a;
    const Insn& in = a->insns[site];
    u32 jcc = NONE;
    HDec d;
    if (!hdecode(S, in.rva, &d)) return NONE;
    const ZydisMnemonic m = d.in.mnemonic;
    if (m == ZYDIS_MNEMONIC_CMP || m == ZYDIS_MNEMONIC_SUB || (m == ZYDIS_MNEMONIC_XOR && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE)) {
        const Block& b = a->blocks[in.block];
        for (u32 j = site + 1; j < b.first_insn + b.insn_count && jcc == NONE; ++j) {
            const u16 n = a->insns[j].mnemonic;
            if (is_jz((ZydisMnemonic)n)) jcc = j;
            else if (n != ZYDIS_MNEMONIC_MOV && n != ZYDIS_MNEMONIC_LEA) break;
        }
        if (jcc == NONE && m != ZYDIS_MNEMONIC_CMP) return NONE;
    }
    if (jcc == NONE) {                          // a moved / pushed constant: where it is compared
        HState st = fresh_state();
        st.pending = m == ZYDIS_MNEMONIC_PUSH || (S->x64 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                                  (hgpr(S, d.op[0].reg.value) == 1 || hgpr(S, d.op[0].reg.value) == 2));
        if (d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER && hgpr(S, d.op[0].reg.value) < 16)
            st.regs = (u16)(1u << hgpr(S, d.op[0].reg.value));
        else if (d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const Mem mm = mem_of(S, in, d.op[0], st);
            if (mm.kind == 1) slot_set(&st, mm.base, mm.off, true);
            if (mm.kind == 2) slot_set(&st, 0xFE, mm.global, true);
        }
        if (m == ZYDIS_MNEMONIC_PUSH) {
            st.esp -= S->x64 ? 8 : 4;
            st.pushed += S->x64 ? 8 : 4;
            slot_set(&st, 4, st.esp, true);
        }
        if (m == ZYDIS_MNEMONIC_CMP) return NONE;
        WalkOut o = { NONE, RVA_NONE, RVA_NONE, false };
        walk(S, WALK_CMP, site + 1, st, &o);
        jcc = o.cmp_insn;
        if (jcc == NONE) return NONE;
    }
    const Insn& j = a->insns[jcc];
    if (j.mnemonic == ZYDIS_MNEMONIC_JZ) return j.target != RVA_NONE ? an_insn_lower_bound(a, j.target) : NONE;
    return jcc + 1 < a->insn_count ? jcc + 1 : NONE;
}

// Where the export of a matched hash goes: `use` / `slot`, also through returns to the callers.
void follow_export(const HScan* S, u32 start, Rva* use, Rva* slot) {
    const Analysis* a = S->a;
    WalkOut o = { NONE, RVA_NONE, RVA_NONE, false };
    walk(S, WALK_USE, start, fresh_state(), &o);
    *use = o.use;
    *slot = o.slot;
    u32 func = hfunc_of(a, start);
    for (u32 depth = 0; depth < MAX_RET_DEPTH && o.returned && *use == RVA_NONE && func < a->func_count; ++depth) {
        u32 first;
        const u32 nx = an_xrefs_to(a, a->funcs[func].start, &first);
        u32 callers = 0, next_func = NONE;
        bool returned = false;
        for (u32 k = 0; k < nx && callers < MAX_RET_CALLERS && *use == RVA_NONE; ++k) {
            if (a->xrefs[first + k].kind != XREF_CALL) continue;
            const u32 ci = an_insn_lower_bound(a, a->xrefs[first + k].from);
            if (ci >= a->insn_count || a->insns[ci].rva != a->xrefs[first + k].from) continue;
            ++callers;
            HState st = fresh_state();
            st.started = true;
            st.regs = 1;
            WalkOut c = { NONE, RVA_NONE, RVA_NONE, false };
            walk(S, WALK_USE, ci + 1, st, &c);
            if (c.use != RVA_NONE) *use = c.use;
            if (*slot == RVA_NONE) *slot = c.slot;
            if (c.returned && !returned) { returned = true; next_func = hfunc_of(a, ci); }
        }
        o.returned = returned;
        func = next_func;
    }
}

}  // namespace

void dyn_follow_result(const Analysis* a, u32 call, Rva* use, Rva* slot) {
    *use = *slot = RVA_NONE;
    if (call + 1 >= a->insn_count || hfunc_of(a, call + 1) != hfunc_of(a, call)) return;
    HScan S = {};
    S.a = a;
    S.img = &a->prog->img;
    S.x64 = S.img->arch == ARCH_X64;
    zyd_decoder(&S.dec, S.img->arch);
    HState st = fresh_state();
    st.started = true;
    st.regs = 1;
    WalkOut o = { NONE, RVA_NONE, RVA_NONE, false };
    walk(&S, WALK_USE, call + 1, st, &o);
    *use = o.use;
    *slot = o.slot;
}

void dyn_hash_use(const Analysis* a, Rva site, Rva* use, Rva* slot) {
    *use = *slot = RVA_NONE;
    const u32 i = an_insn_at(a, site);
    if (i >= a->insn_count) return;
    HScan S = {};
    S.a = a;
    S.img = &a->prog->img;
    S.x64 = S.img->arch == ARCH_X64;
    zyd_decoder(&S.dec, S.img->arch);
    const u32 m = match_start(&S, i);
    if (m != NONE) follow_export(&S, m, use, slot);
}

bool dyn_hash_compared(const Analysis* a, Rva site) {
    const u32 i = an_insn_at(a, site);
    if (i >= a->insn_count) return false;
    HScan S = {};
    S.a = a;
    S.img = &a->prog->img;
    S.x64 = S.img->arch == ARCH_X64;
    zyd_decoder(&S.dec, S.img->arch);
    return match_start(&S, i) != NONE;
}
