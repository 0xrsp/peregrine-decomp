// Callee information for call sites: prototypes from the type system (callback) or a summary computed from the
// callee's code — register arguments live at entry (callee liveness), stack arguments read, `ret N`, x87 returns.
#include "ir/x86_code.h"
#include <string.h>

static const char* target_name(Decompiler* d, Rva target, char* buf, u32 cap) {
    const Program* p = d->an->prog;
    if (const Import* imp = import_at(p, target)) return imp->name;
    if (an_func_at(d->an, target) != NONE) return decomp_name(d, target, true, buf, cap);
    return nullptr;
}

const char* decomp_name(Decompiler* d, Rva rva, bool func, char* buf, u32 cap) {
    if (d->opt.name)
        if (const char* n = d->opt.name(d->opt.user, rva, func, buf, cap)) return n;
    if (func) {
        const u32 f = an_func_at(d->an, rva);
        if (f != NONE) return an_func_name(d->an, f, buf, cap);
    }
    return an_name_at(d->an, rva, buf, cap);
}

bool decomp_proto(Decompiler* d, Rva target, DecompProto* out) {
    memset(out, 0, sizeof(*out));
    out->nargs = 0xFF;
    out->stack_pop = 0xFFFF;
    if (!d->opt.proto || target == RVA_NONE) return false;
    char buf[64];
    const char* name = target_name(d, target, buf, sizeof(buf));
    if (!d->opt.proto(d->opt.user, target, name, out)) {
        memset(out, 0, sizeof(*out));
        out->nargs = 0xFF;
        out->stack_pop = 0xFFFF;
        return false;
    }
    if (out->nargs > 16 && out->nargs != 0xFF) out->nargs = 16;
    return true;
}

static bool zero_idiom(const DInsn& d) {
    switch (d.in.mnemonic) {
        case ZYDIS_MNEMONIC_XOR: case ZYDIS_MNEMONIC_SUB: case ZYDIS_MNEMONIC_SBB: case ZYDIS_MNEMONIC_PXOR:
        case ZYDIS_MNEMONIC_XORPS: case ZYDIS_MNEMONIC_XORPD: case ZYDIS_MNEMONIC_VPXOR: case ZYDIS_MNEMONIC_VXORPS:
        case ZYDIS_MNEMONIC_VXORPD: case ZYDIS_MNEMONIC_PCMPEQD: case ZYDIS_MNEMONIC_PCMPEQB:
            break;
        default: return false;
    }
    const u32 n = d.in.operand_count_visible;
    if (n < 2) return false;
    const ZydisDecodedOperand& a = d.op[n - 2];
    const ZydisDecodedOperand& b = d.op[n - 1];
    return a.type == ZYDIS_OPERAND_TYPE_REGISTER && b.type == ZYDIS_OPERAND_TYPE_REGISTER && a.reg.value == b.reg.value;
}

// Bit for a register in the summary masks: GPR 0..15, vector 16..47; ~0 for anything else.
static int reg_bit(ZydisRegister r) {
    u32 size, off;
    const int g = gpr_of(r, &size, &off);
    if (g >= 0) return g;
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    if (cls == ZYDIS_REGCLASS_XMM || cls == ZYDIS_REGCLASS_YMM || cls == ZYDIS_REGCLASS_ZMM) {
        const int id = ZydisRegisterGetId(r);
        if (id >= 0 && id < 32) return 16 + id;
    }
    return -1;
}

// Argument registers of a prototype (the callee reads them).
static u64 proto_uses(Decompiler* dc, Rva target) {
    DecompProto p;
    if (target == RVA_NONE || !decomp_proto(dc, target, &p) || p.nargs == 0xFF) return 0;
    const CallConvDesc* cc = abi_cc(dc->cc);
    u64 u = 0;
    u32 ni = 0, nf = 0;
    for (u32 i = 0; i < p.nargs && i < 16; ++i) {
        const bool fl = p.arg_kind[i] == ARGK_FLOAT;
        const u32 k = cc->positional ? i : fl ? nf++ : ni++;
        if (fl && k < cc->float_arg_count) u |= 1ull << cc->float_args[k];
        else if (!fl && k < cc->int_arg_count) u |= 1ull << cc->int_args[k];
    }
    return u;
}

static void use_def(Decompiler* dc, const DInsn& d, u64* use, u64* def) {
    *use = *def = 0;
    if (!d.ok) return;
    const bool x64 = d.in.machine_mode == ZYDIS_MACHINE_MODE_LONG_64;
    // a call, or a tail jump to a function / import: the callee's arguments are read here
    const bool call = d.in.meta.category == ZYDIS_CATEGORY_CALL;
    if (call || d.in.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
        u32 fn;
        const Import* imp;
        const u8 kind = callee_of(dc, &d, &fn, &imp);
        if (kind == CALLEE_FUNC) {
            const FuncSummary* s = decomp_summary(dc, fn);
            if (s && s->state == 2) {
                const CallConvDesc* cc = abi_cc(dc->cc);
                const u8 fast[2] = { AR_CX, AR_DX };
                for (u32 i = 0; i < s->int_args; ++i) *use |= 1ull << (cc->int_arg_count ? cc->int_args[i % 6] : fast[i & 1]);
                for (u32 i = 0; i < 8; ++i)
                    if ((s->float_mask >> i) & 1 && i < cc->float_arg_count) *use |= 1ull << cc->float_args[i];
            }
            *use |= proto_uses(dc, dc->an->funcs[fn].start);
        } else if (kind == CALLEE_IMPORT) {
            *use |= proto_uses(dc, imp->iat);
        } else if (kind == CALLEE_GUARD_DISPATCH) {
            *use |= 1ull << AR_AX;              // the CFG dispatch calls the target in rax
        } else if (kind == CALLEE_GUARD_CHECK) {
            *use |= 1ull << AR_CX;              // the target checked; registers are preserved
            return;
        }
        if (call) {
            *def = abi_cc(dc->cc)->volatile_mask;
            return;
        }
        if (kind == CALLEE_FUNC || kind == CALLEE_IMPORT) return;      // the tail jump ends the function
        *use = 0;
    }
    if (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH) return;        // register saves are not argument uses
    const bool zero = zero_idiom(d);
    for (u32 i = 0; i < d.in.operand_count; ++i) {
        const ZydisDecodedOperand& o = d.op[i];
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
            const int b = reg_bit(o.mem.base), x = reg_bit(o.mem.index);
            if (b >= 0) *use |= 1ull << b;
            if (x >= 0) *use |= 1ull << x;
            continue;
        }
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER) continue;
        const int bit = reg_bit(o.reg.value);
        if (bit < 0 || bit == AR_SP) continue;
        if ((o.actions & (ZYDIS_OPERAND_ACTION_MASK_READ)) && !zero) *use |= 1ull << bit;
        if (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) {
            u32 size = 0, off = 0;
            const bool g = gpr_of(o.reg.value, &size, &off) >= 0;
            if (!g || size >= 4 || (!x64 && size == 4)) *def |= 1ull << bit;
        }
    }
}

// Widths at which the callee of a call / tail jump reads its integer register arguments (prototype, else summary);
// 0 = unknown or not read.
static void callee_widths(Decompiler* dc, const DInsn& d, u8 w[6]) {
    for (u32 i = 0; i < 6; ++i) w[i] = 0;
    if (!d.ok || (d.in.meta.category != ZYDIS_CATEGORY_CALL && d.in.meta.category != ZYDIS_CATEGORY_UNCOND_BR)) return;
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, &d, &fn, &imp);
    if (kind != CALLEE_FUNC && kind != CALLEE_IMPORT) return;
    const CallConvDesc* cc = abi_cc(dc->cc);
    DecompProto p;
    if (decomp_proto(dc, kind == CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat, &p) && p.nargs != 0xFF) {
        if (!cc->int_arg_count || (p.cc != ACC_DEFAULT && abi_cc((AbiCc)p.cc) != cc)) return;
        u32 ni = 0;
        for (u32 i = 0; i < p.nargs && i < 16; ++i) {
            const bool fl = p.arg_kind[i] == ARGK_FLOAT;
            const u32 k = cc->positional ? i : fl ? NONE : ni++;
            if (!fl && k < 6 && k < cc->int_arg_count) w[k] = p.arg_size[i] ? p.arg_size[i] : (u8)cc->ptr_size;
        }
        return;
    }
    if (kind != CALLEE_FUNC) return;
    const FuncSummary* s = decomp_summary(dc, fn);
    if (s && s->state == 2)
        for (u32 i = 0; i < 6; ++i) w[i] = s->int_width[i];
}

// Argument widths: how wide each argument register is read while it may still hold the value the caller passed (int
// vs pointer parameters; a byte parameter lets the caller write only `r9b`). Reads after the function wrote the
// register itself (`mov r9d, 0x10; cmp ebp, r9d`) don't count: a forward pass marks where the entry value can live.
static void arg_widths(Decompiler* dc, FuncCode* c, const u64* def, u32 entry, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const u32 n = c->nblocks;
    if (entry >= n) return;
    u64* held = arena_push_array<u64>(&dc->arena, n);
    if (!held) return;
    for (u32 b = 0; b < n; ++b) held[b] = 0;
    held[entry] = ~0ull;
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            const u64 out = held[b] & ~def[b];
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n && (held[to] | out) != held[to]) { held[to] |= out; changed = true; }
            }
        }
        if (!changed) break;
    }
    const u8* regs = cc->int_arg_count ? cc->int_args : nullptr;
    const u32 nr = cc->int_arg_count ? cc->int_arg_count : 2;
    for (u32 b = 0; b < n; ++b) {
        u64 m = held[b];
        const u32 end = c->blk_insn[b + 1];
        for (u32 i = c->blk_insn[b]; i < end && m; ++i) {
            const DInsn& d = c->insns[i];
            if (d.ok && d.in.mnemonic != ZYDIS_MNEMONIC_PUSH && !zero_idiom(d))
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const ZydisDecodedOperand& o = d.op[k];
                    u32 sz = 0, off = 0;
                    int gs[2] = { -1, -1 };
                    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) {
                        gs[0] = gpr_of(o.reg.value, &sz, &off);
                    } else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                        // a dereference needs the full pointer; lea only the destination's width
                        gs[0] = gpr_of(o.mem.base, &sz, &off);
                        gs[1] = gpr_of(o.mem.index, &sz, &off);
                        sz = o.mem.type == ZYDIS_MEMOP_TYPE_AGEN ? d.op[0].size / 8 : cc->ptr_size;
                    }
                    for (u32 q = 0; q < 2; ++q) {
                        if (gs[q] < 0 || !((m >> gs[q]) & 1)) continue;
                        for (u32 r = 0; r < nr && r < 6; ++r)
                            if ((regs ? regs[r] : (r ? AR_DX : AR_CX)) == (u8)gs[q] && s->int_width[r] < sz) s->int_width[r] = (u8)sz;
                    }
                }
            // a call / tail jump passing an argument on: the callee's width
            u8 cw[6];
            callee_widths(dc, d, cw);
            for (u32 r = 0; r < nr && r < 6; ++r) {
                const u8 reg = regs ? regs[r] : (r ? AR_DX : AR_CX);
                if (cw[r] && ((m >> reg) & 1) && s->int_width[r] < cw[r]) s->int_width[r] = cw[r];
            }
            u64 iu, id;
            use_def(dc, d, &iu, &id);
            m &= ~id;
        }
    }
}

static void compute(Decompiler* dc, FuncCode* c, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const bool x64 = a->prog->img.arch == ARCH_X64;
    const u32 n = c->nblocks;
    u64* live = arena_push_array<u64>(&dc->arena, n ? n : 1);
    u64* use = arena_push_array<u64>(&dc->arena, n ? n : 1);
    u64* def = arena_push_array<u64>(&dc->arena, n ? n : 1);
    if (!live || !use || !def) return;
    u32 stack_args = 0;
    bool writes_ax = false, x87_ret = false;
    for (u32 b = 0; b < n; ++b) {
        u64 bu = 0, bd = 0;
        Track t = c->entry[b];
        const u32 end = c->blk_insn[b + 1];
        for (u32 i = c->blk_insn[b]; i < end; ++i) {
            const DInsn& d = c->insns[i];
            u64 iu, id;
            use_def(dc, d, &iu, &id);
            bu |= iu & ~bd;
            bd |= id;
            if (!d.ok) continue;
            if ((id & 1) && d.in.meta.category != ZYDIS_CATEGORY_CALL) writes_ax = true;
            for (u32 k = 0; k < d.in.operand_count; ++k) {
                const ZydisDecodedOperand& o = d.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type != ZYDIS_MEMOP_TYPE_AGEN) continue;
                u32 sz = 0, off = 0;
                const int g = gpr_of(o.mem.base, &sz, &off);
                if (g < 0 || !t.valid || t.r[g].kind != AV_SP || t.r[g].v + o.mem.disp.value < (i64)cc->ptr_size) continue;
                s->variadic = 1;                            // address of the argument area: va_start
                // one slot per argument (Win64 home slots, x86 stack): the named ones come before it
                const i64 slot = (t.r[g].v + o.mem.disp.value - (i64)cc->ptr_size) / (i64)cc->ptr_size;
                if ((cc->positional || !cc->int_arg_count) && slot > 0 && slot < 16 && (!s->va_fixed || slot < s->va_fixed))
                    s->va_fixed = (u8)slot;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_RET) {
                if (d.in.operand_count_visible && d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) s->ret_pop = (u16)d.op[0].imm.value.u;
                if (!x64 && t.ftop == -1) x87_ret = true;
            }
            // Stack arguments: reads through a stack-relative register above the return address.
            if (t.valid) {
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const ZydisDecodedOperand& o = d.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) continue;
                    if (o.mem.index != ZYDIS_REGISTER_NONE) continue;
                    u32 sz, off;
                    const int g = gpr_of(o.mem.base, &sz, &off);
                    if (g < 0 || t.r[g].kind != AV_SP) continue;
                    const i64 so = t.r[g].v + o.mem.disp.value;
                    if (so >= cc->stack_arg_offset && so < 0x400) {
                        const u32 top = (u32)(so - cc->stack_arg_offset) + (o.size / 8 ? o.size / 8 : 1);
                        const u32 k2 = (top + cc->ptr_size - 1) / cc->ptr_size;
                        if (k2 > stack_args) stack_args = k2;
                    }
                }
            }
            track_insn(dc, c, &t, &d, i + 1 < end ? &c->insns[i + 1] : nullptr);
        }
        use[b] = bu;
        def[b] = bd;
        live[b] = bu;
    }
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = n; b-- > 0;) {
            const Block& blk = a->blocks[c->first_block + b];
            u64 out = 0;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n) out |= live[to];
            }
            const u64 in = use[b] | (out & ~def[b]);
            if (in != live[b]) { live[b] = in; changed = true; }
        }
        if (!changed) break;
    }
    const u32 entry = a->funcs[c->func].entry_block - c->first_block;
    arg_widths(dc, c, def, entry, s);
    const u64 in = entry < n ? live[entry] : 0;
    if (cc->int_arg_count) {
        for (u32 i = 0; i < cc->int_arg_count; ++i)
            if ((in >> cc->int_args[i]) & 1) s->int_args = (u8)(i + 1);
    } else {
        // x86 without register arguments by default: ecx / edx live at entry means thiscall / fastcall.
        if ((in >> AR_CX) & 1) s->int_args = 1;
        if ((in >> AR_DX) & 1) s->int_args = 2;
    }
    for (u32 i = 0; i < cc->float_arg_count && i < 8; ++i)
        if ((in >> cc->float_args[i]) & 1) s->float_mask |= (u8)(1u << i);
    if (cc->positional) {
        // Win64: float arguments take the same positions; the highest position used fixes the count.
        for (u32 i = 0; i < 4; ++i)
            if ((s->float_mask >> i) & 1 && s->int_args < i + 1) s->int_args = (u8)(i + 1);
    }
    s->stack_args = (u8)(stack_args > 32 ? 32 : stack_args);
    s->ret = x87_ret ? RET_X87 : writes_ax ? RET_INT : RET_UNKNOWN;
    s->noreturn = (a->funcs[c->func].flags & FN_NORETURN) ? 1 : 0;
}

const FuncSummary* decomp_summary(Decompiler* d, u32 func) {
    if (!d->sums || func >= d->an->func_count) return nullptr;
    FuncSummary* s = &d->sums[func];
    if (s->state) return s;
    if (d->depth >= 4) return nullptr;
    s->state = 1;
    ++d->depth;
    const u64 mark = d->arena.used;
    FuncCode c;
    if (code_load(d, func, &c)) compute(d, &c, s);
    d->arena.used = mark;
    --d->depth;
    s->state = 2;
    return s;
}
