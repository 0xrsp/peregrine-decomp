// Callee information for call sites: prototypes from the type system (callback) or a summary computed from the
// callee's code — register arguments live at entry (callee liveness), stack arguments read, `ret N`, x87 returns.
#include "ir/x86_code.h"
#include "analysis/dynimport.h"
#include "decomp/trace.h"
#include "ir/vl.h"
#include <stdlib.h>
#include <string.h>

// Prototype answers (decomp_proto_ref; the cache itself is at "prototype cache" below).
namespace {
constexpr u32 PROTO_KEEP = 16384;
}  // namespace

struct DcProtoEntry {
    const DecompProto* p;           // null: nothing known
    Rva target;                     // RVA_NONE = empty slot
};

struct DcSumMemo {
    DcProtoEntry* phash;            // inline open addressing (target == RVA_NONE = empty), pcap slots
    u32 pcap;
    u32 pcount;                     // occupied slots
    u32 npos;                       // prototypes in the arena
    Arena arena;
};

static const char* target_name(Decompiler* d, Rva target, char* buf, u32 cap) {
    if (const Import* imp = import_at(d, target)) return imp->name;
    if (an_func_at(d->an, target) != NONE) return decomp_name(d, target, true, buf, cap);
    if (const DynImport* di = an_dynimport_slot(d->an, target))     // GetProcAddress result in a global: its prototype
        if (di->kind != DI_MODULE) return di->name;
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

static void proto_reset(DecompProto* p) {
    memset(p, 0, sizeof(*p));
    p->nargs = 0xFF;
    p->stack_pop = 0xFFFF;
}

static DcSumMemo* family_memo(Decompiler* d);
static DcProtoEntry* proto_slot(DcSumMemo* m, Rva target);

// Answers are cached per top-level decompile (decomp_calls_begin; with DecompOptions.frozen for the decompiler's life):
// the same call targets are asked for again and again by summaries and nested decompilations, and a lookup (names,
// type libraries, type text) is not cheap.
const DecompProto* decomp_proto_ref(Decompiler* d, Rva target) {
    if (target == RVA_NONE) return nullptr;
    const bool vm = d->an->prog->img.vm != nullptr;
    if (!d->opt.proto && !vm) return nullptr;
    DcSumMemo* m = family_memo(d);
    DcProtoEntry* slot = m ? proto_slot(m, target) : nullptr;
    if (!slot) return nullptr;
    if (slot->target == target) return slot->p;
    DecompProto* out = arena_push_array<DecompProto>(&m->arena, 1);
    if (!out) return nullptr;
    proto_reset(out);
    bool ok;
    if (!d->opt.proto) {
        ok = vl_proto(d->an, target, out);                                  // bytecode: module signatures
    } else if (vm && vl_proto_first(d->an, target) && vl_proto(d->an, target, out)) {
        ok = true;                                                          // managed metadata
    } else {
        proto_reset(out);
        char buf[64];
        const char* name = target_name(d, target, buf, sizeof(buf));
        ok = true;
        if (!d->opt.proto(d->opt.user, target, name, out)) {
            proto_reset(out);
            ok = vm && vl_proto(d->an, target, out);                        // bytecode: module signatures
        }
        if (ok && out->nargs > 16 && out->nargs != 0xFF) out->nargs = 16;
    }
    if (!ok) m->arena.used -= sizeof(DecompProto);      // the last allocation: no proto is the shared answer
    else {
        // Keep string pointers inside the memo's arena so cached prototypes stay valid across functions (frozen).
        if (out->name) out->name = arena_strdup(&m->arena, out->name, strlen(out->name));
        for (u32 i = 0; i < 16; ++i)
            if (out->arg_names[i]) out->arg_names[i] = arena_strdup(&m->arena, out->arg_names[i], strlen(out->arg_names[i]));
        ++m->npos;
    }
    slot->target = target;
    slot->p = ok ? out : nullptr;
    ++m->pcount;
    return ok ? out : nullptr;
}

bool decomp_proto(Decompiler* d, Rva target, DecompProto* out) {
    if (const DecompProto* p = decomp_proto_ref(d, target)) {
        *out = *p;
        return true;
    }
    proto_reset(out);
    return false;
}

// Argument registers of a prototype (the callee reads them).
static u64 proto_uses(Decompiler* dc, Rva target) {
    const DecompProto* p = decomp_proto_ref(dc, target);
    if (!p || p->nargs == 0xFF) return 0;
    const CallConvDesc* cc = abi_cc(dc->cc);
    u64 u = 0;
    u32 ni = 0, nf = 0;
    for (u32 i = 0; i < p->nargs && i < 16; ++i) {
        const bool fl = p->arg_kind[i] == ARGK_FLOAT;
        const u32 k = cc->positional ? i : fl ? nf++ : ni++;
        if (fl && k < cc->float_arg_count) u |= 1ull << cc->float_args[k];
        else if (!fl && k < cc->int_arg_count) u |= 1ull << cc->int_args[k];
    }
    return u;
}

// Registers a call / tail jump to a callee of `kind` may write: its summary's, else every volatile register.
static u64 callee_writes(Decompiler* dc, u8 kind, u32 fn) {
    const CallConvDesc* cc = abi_cc(dc->cc);
    if (kind == CALLEE_GUARD_CHECK) return 0;
    if (kind == CALLEE_CHKSTK && cc->ptr_size == 8) return (1ull << AR_R10) | (1ull << AR_R11);
    if (kind == CALLEE_FUNC) {
        const FuncSummary* s = decomp_summary(dc, fn);
        if (s && s->state == 2) return s->written;
    }
    return cc->volatile_mask;
}

// Registers an instruction reads (`use`) and writes whole (`def`; x64: 32 bits or more). `self`: the function the
// instruction belongs to (a conditional jump to another function's start is a tail call; NONE: not looked at).
static void use_def(Decompiler* dc, const DInsn& d, u64* use, u64* def, u32 self = NONE) {
    *use = *def = 0;
    if (!d.ok) return;
    // a call, or a tail jump to a function / import: the callee's arguments are read here
    const bool call = d.in.meta.category == ZYDIS_CATEGORY_CALL;
    const bool cond = d.in.meta.category == ZYDIS_CATEGORY_COND_BR;
    if (cond) {
        u32 fn;
        const Import* imp;
        if (self == NONE || callee_of(dc, &d, &fn, &imp) != CALLEE_FUNC || fn == self) return;
    }
    if (call || cond || d.in.meta.category == ZYDIS_CATEGORY_UNCOND_BR) {
        u32 fn;
        const Import* imp;
        const u8 kind = callee_of(dc, &d, &fn, &imp);
        if (kind == CALLEE_FUNC) {
            const FuncSummary* s = decomp_summary(dc, fn);
            if (s && s->state == 2) {
                const CallConvDesc* cc = abi_cc(dc->cc);
                const u8 fast[2] = { AR_CX, AR_DX };
                // a variadic callee spills every register, but only its named arguments must come from here
                const u32 named = s->va_fixed ? s->va_fixed : 1u;
                const u32 na = s->variadic && s->int_args > named ? named : s->int_args;
                for (u32 i = 0; i < na; ++i) *use |= 1ull << (cc->int_arg_count ? cc->int_args[i % 6] : fast[i & 1]);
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
            *def = callee_writes(dc, kind, fn) & abi_cc(dc->cc)->volatile_mask;
            return;
        }
        if (kind == CALLEE_FUNC || kind == CALLEE_IMPORT) return;      // the tail jump ends the function
        *use = 0;
        if (cond) return;
    }
    *use = d.use;                                          // operands (decode time, x86_code.cpp insn_regs)
    *def = d.def;
}

// Widths at which the callee of a call / tail jump reads its integer register arguments (prototype, else summary);
// 0 = unknown or not read.
static void callee_widths(Decompiler* dc, const DInsn& d, u8 w[6]) {
    for (u32 i = 0; i < 6; ++i) w[i] = 0;
    if (!d.ok || (d.in.meta.category != ZYDIS_CATEGORY_CALL && d.in.meta.category != ZYDIS_CATEGORY_UNCOND_BR &&
                  d.in.meta.category != ZYDIS_CATEGORY_COND_BR))
        return;
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, &d, &fn, &imp);
    if (kind != CALLEE_FUNC && kind != CALLEE_IMPORT) return;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const DecompProto* p = decomp_proto_ref(dc, kind == CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->nargs != 0xFF) {
        if (!cc->int_arg_count || (p->cc != ACC_DEFAULT && abi_cc((AbiCc)p->cc) != cc)) return;
        u32 ni = 0;
        for (u32 i = 0; i < p->nargs && i < 16; ++i) {
            const bool fl = p->arg_kind[i] == ARGK_FLOAT;
            const u32 k = cc->positional ? i : fl ? NONE : ni++;
            if (!fl && k < 6 && k < cc->int_arg_count) w[k] = p->arg_size[i] ? p->arg_size[i] : (u8)cc->ptr_size;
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
// False when out of memory.
static bool arg_widths(Decompiler* dc, FuncCode* c, const u64* def, u32 entry, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const u32 n = c->nblocks;
    if (entry >= n) return true;
    const u8* regs = cc->int_arg_count ? cc->int_args : nullptr;
    const u32 nr = cc->int_arg_count ? cc->int_arg_count : 2;
    u64 arg_mask = 0;
    for (u32 r = 0; r < nr && r < 6; ++r) arg_mask |= 1ull << (regs ? regs[r] : (r ? AR_DX : AR_CX));
    u64* held = arena_push_array<u64>(&dc->arena, n);
    if (!held) return false;
    held[entry] = arg_mask;
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            const u64 out = held[b] & ~def[b];
            if (!out) continue;
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n && (held[to] | out) != held[to]) { held[to] |= out; changed = true; }
            }
        }
        if (!changed) break;
    }
    for (u32 b = 0; b < n; ++b) {
        u64 m = held[b];
        const u32 end = c->blk_insn[b + 1];
        for (u32 i = c->blk_insn[b]; i < end && m; ++i) {
            const DInsn& d = c->insns[i];
            if (d.ok) {
                if ((d.use & m) && d.in.mnemonic != ZYDIS_MNEMONIC_PUSH && !zero_idiom(d)) {
                    for (u32 k = 0; k < d.in.operand_count; ++k) {
                        const XOp& o = d.op[k];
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
                }
                const u8 cat = d.in.meta.category;
                if (cat == ZYDIS_CATEGORY_CALL || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) {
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
                } else {
                    m &= ~d.def;
                }
            }
        }
    }
    return true;
}

// A tail jump (also a conditional one) passes the stack arguments on in place: returns the slots its target reads
// (prototype, else its summary; 0 = no tail jump to another function / an import). With `widths` (Win64, the frame
// gone) the target's widths are this function's too, so `int` arguments of an import wrapper stay 4 bytes.
static u32 tail_stack_args(Decompiler* dc, const DInsn& d, u32 self, FuncSummary* s, bool widths) {
    if (d.in.meta.category != ZYDIS_CATEGORY_UNCOND_BR && d.in.meta.category != ZYDIS_CATEGORY_COND_BR) return 0;
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, &d, &fn, &imp);
    if ((kind != CALLEE_FUNC || fn == self) && kind != CALLEE_IMPORT) return 0;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const DecompProto* p = decomp_proto_ref(dc, kind == CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->nargs != 0xFF) {
        if (p->variadic) return 0;
        const CallConvDesc* pcc = p->cc != ACC_DEFAULT ? abi_cc((AbiCc)p->cc) : cc;
        u32 ni = 0, nf = 0, slots = 0;
        for (u32 i = 0; i < p->nargs && i < 16; ++i) {
            const bool fl = p->arg_kind[i] == ARGK_FLOAT;
            const u32 k = pcc->positional ? i : fl ? nf++ : ni++;
            if (fl ? k < pcc->float_arg_count : k < pcc->int_arg_count) continue;
            const u32 sz = p->arg_size[i] ? p->arg_size[i] : pcc->ptr_size;
            if (widths && pcc == cc && slots < 16) {
                const u32 w = sz < cc->ptr_size ? sz : cc->ptr_size;
                if (s->stack_width[slots] < w) s->stack_width[slots] = (u8)w;
            }
            slots += sz > pcc->ptr_size && sz <= 8 ? sz / pcc->ptr_size : 1;
        }
        return slots;
    }
    if (kind != CALLEE_FUNC) return 0;
    const FuncSummary* t = decomp_summary(dc, fn);
    if (!t || t->state != 2) return 0;
    if (widths)
        for (u32 i = 0; i < 16; ++i)
            if (s->stack_width[i] < t->stack_width[i]) s->stack_width[i] = t->stack_width[i];
    return t->stack_args;
}

// Registers an instruction may write, any width; a call / tail jump (`blk`: flags of the block it ends): what the
// callee may write.
static u64 insn_writes(Decompiler* dc, const FuncCode* c, const DInsn& d, u16 blk) {
    const ZydisInstructionCategory cat = d.in.meta.category;
    if (cat == ZYDIS_CATEGORY_CALL || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) {
        u32 fn;
        const Import* imp;
        const u8 kind = callee_of(dc, &d, &fn, &imp);
        if (cat == ZYDIS_CATEGORY_CALL) return callee_writes(dc, kind, fn);
        // a jump to another function's start (tail call, also conditional), an import, through a pointer
        if ((kind == CALLEE_FUNC && fn != c->func) || kind == CALLEE_IMPORT) return callee_writes(dc, kind, fn);
        if (cat == ZYDIS_CATEGORY_UNCOND_BR && d.op[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE && !(blk & BLK_SWITCH))
            return abi_cc(dc->cc)->volatile_mask;
        return 0;
    }
    return d.wr & ~(1ull << AR_SP);
}

// What a call leaves in rax for the summary's return kind: 3 = the result of a callee that returns an int (passed on
// when nothing reads it before the return: `return g(x)`), 2 = nothing (void / float / unknown callees), 0 = rax
// untouched (CFG check, stack probe, cookie check).
static u8 call_rax(Decompiler* dc, const DInsn& d) {
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, &d, &fn, &imp);
    if (kind == CALLEE_GUARD_CHECK || kind == CALLEE_CHKSTK || kind == CALLEE_COOKIE) return 0;
    if (kind != CALLEE_FUNC && kind != CALLEE_IMPORT) return 2;
    const DecompProto* p = decomp_proto_ref(dc, kind == CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->ret != RET_UNKNOWN) return p->ret == RET_INT ? 3 : 2;
    if (kind != CALLEE_FUNC) return 2;
    const FuncSummary* t = decomp_summary(dc, fn);
    if (t && t->state == 2 && !(t->written & 1)) return 0;           // never writes rax: it keeps its value
    return t && t->state == 2 && t->ret == RET_INT ? 3 : 2;
}

// The instruction reads rax (as a value or an address).
static bool reads_rax(const DInsn& d) {
    for (u32 k = 0; d.ok && k < d.in.operand_count; ++k) {
        const XOp& o = d.op[k];
        u32 sz = 0, off = 0;
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) &&
            gpr_of(o.reg.value, &sz, &off) == AR_AX)
            return true;
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && (gpr_of(o.mem.base, &sz, &off) == AR_AX || gpr_of(o.mem.index, &sz, &off) == AR_AX))
            return true;
    }
    return false;
}

// False when out of memory.
static bool compute(Decompiler* dc, FuncCode* c, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const bool x64 = a->prog->img.arch == ARCH_X64;
    const u32 n = c->nblocks;
    u64* live = arena_push_array<u64>(&dc->arena, n ? n : 1);
    u64* use = arena_push_array<u64>(&dc->arena, n ? n : 1);
    u64* def = arena_push_array<u64>(&dc->arena, n ? n : 1);
    // rax at the end of each block (1: computed here, 2: a call's, 0: not written there); blocks ending in ret
    u8* rax_out = arena_push_array<u8>(&dc->arena, n ? n : 1);
    u8* rax_ret = arena_push_array<u8>(&dc->arena, n ? n : 1);
    // low bytes of each GPR every path has written at each block entry (a sub-register write defines them for later
    // narrow reads: `mov r9b, [rax]` in one block, `test r9b, 2` in the next)
    u8* low_in = arena_push_array<u8>(&dc->arena, (u64)(n ? n : 1) * 32);
    if (!live || !use || !def || !rax_out || !rax_ret || !low_in) return false;
    u8* wrote = low_in + (u64)n * 16;
    for (u32 b = 0; b < n; ++b) {
        u8* w = wrote + b * 16;
        memset(w, 0, 16);
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const DInsn& d = c->insns[i];
            u64 iu, id;
            use_def(dc, d, &iu, &id);
            for (u32 k = 0; d.ok && k < d.in.operand_count; ++k) {
                const XOp& o = d.op[k];
                u32 sz = 0, off = 0;
                const int g = o.type == ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                                  ? gpr_of(o.reg.value, &sz, &off) : -1;
                if (g >= 0 && g < 16 && !off && w[g] < sz) w[g] = (u8)sz;
            }
            for (u32 g = 0; g < 16; ++g)
                if ((id >> g) & 1) w[g] = 8;
        }
    }
    {
        const u32 entry_b = a->funcs[c->func].entry_block - c->first_block;
        memset(low_in, 8, (size_t)n * 16);
        if (entry_b < n) memset(low_in + entry_b * 16, 0, 16);
        for (u32 iter = 0; iter < 64; ++iter) {
            bool changed = false;
            for (u32 b = 0; b < n; ++b) {
                const Block& blk = a->blocks[c->first_block + b];
                for (u32 e = 0; e < blk.edge_count; ++e) {
                    const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                    if (to >= n) continue;
                    for (u32 g = 0; g < 16; ++g) {
                        const u8 out = low_in[b * 16 + g] > wrote[b * 16 + g] ? low_in[b * 16 + g] : wrote[b * 16 + g];
                        if (out < low_in[to * 16 + g]) { low_in[to * 16 + g] = out; changed = true; }
                    }
                }
            }
            if (!changed) break;
        }
    }
    u32 stack_args = 0;
    bool x87_ret = false;
    u64 written = 0;
    i64 va_slot = 1 << 20;                  // lowest argument slot whose address is taken
    u8 spilled = 0;                         // Win64 argument registers stored to their home slots
    u8 named_read = 0;                      // ... read otherwise in the entry block before being written
    u64 entry_wr = 0;
    const u32 entry_b = a->funcs[c->func].entry_block - c->first_block;
    for (u32 b = 0; b < n; ++b) {
        const Block& ab = a->blocks[c->first_block + b];
        if (ab.flags & BLK_INDIRECT) written = ~0ull;           // code not found: anything may be written
        u64 bu = 0, bd = 0;
        u8 rax = 0;
        rax_ret[b] = 0;
        u8 low[16];                                         // low bytes of each GPR written on every path so far
        memcpy(low, low_in + b * 16, 16);
        Track t = c->entry[b];
        const u32 end = c->blk_insn[b + 1];
        for (u32 i = c->blk_insn[b]; i < end; ++i) {
            const DInsn& d = c->insns[i];
            u64 iu, id;
            use_def(dc, d, &iu, &id, c->func);
            if (iu & ~bd & 0xFFFF) {
                // a callee reading an argument register no wider than this block wrote it (`mov r9b, 1; call f`
                // with f reading r9b) does not read the caller's entry value
                u8 cw[6];
                callee_widths(dc, d, cw);
                const u32 nr = cc->int_arg_count ? cc->int_arg_count : 2;
                for (u32 r = 0; r < nr && r < 6; ++r) {
                    const u8 reg = cc->int_arg_count ? cc->int_args[r] : (r ? AR_DX : AR_CX);
                    if (cw[r] && low[reg] >= cw[r]) iu &= ~(1ull << reg);
                }
                // so does an instruction reading only the low bytes written here (`mov r9b, [rax]; test r9b, 1`)
                if (d.ok && d.in.meta.category != ZYDIS_CATEGORY_CALL) {
                    u8 need[16] = {};
                    for (u32 k = 0; k < d.in.operand_count; ++k) {
                        const XOp& o = d.op[k];
                        u32 sz = 0, off = 0;
                        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) {
                            const int g = gpr_of(o.reg.value, &sz, &off);
                            if (g >= 0 && g < 16 && need[g] < sz + off) need[g] = (u8)(sz + off);
                        } else if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
                            const int gb = gpr_of(o.mem.base, &sz, &off), gx = gpr_of(o.mem.index, &sz, &off);
                            if (gb >= 0 && gb < 16) need[gb] = 8;
                            if (gx >= 0 && gx < 16) need[gx] = 8;
                        }
                    }
                    for (u32 g = 0; g < 16; ++g)
                        if (need[g] && low[g] >= need[g]) iu &= ~(1ull << g);
                }
            }
            bu |= iu & ~bd;
            bd |= id;
            // An indirect tail jump (no CFG edges; e.g. CFG `jmp r8` after `xor edx, edx`) forwards any earlier
            // argument registers that weren't written before it (`rcx` when `edx` was prepared for the callee).
            if (d.ok && !ab.edge_count && i + 1 == end && d.in.meta.category == ZYDIS_CATEGORY_UNCOND_BR &&
                d.in.operand_count_visible >= 1 && d.op[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE && cc->int_arg_count) {
                u32 sz = 0, off = 0;
                const int target_reg = d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(d.op[0].reg.value, &sz, &off) : -1;
                u32 hi = 0;
                for (u32 k = 0; k < cc->int_arg_count; ++k) {
                    const u8 reg = cc->int_args[k];
                    if ((int)reg != target_reg && ((bd >> reg) & 1)) hi = k;
                }
                for (u32 k = 0; k < hi; ++k) bu |= (1ull << cc->int_args[k]) & ~bd;
            }
            if (!d.ok) {
                written = ~0ull;
                continue;
            }
            written |= insn_writes(dc, c, d, ab.flags);
            if (rax == 3 && d.in.meta.category != ZYDIS_CATEGORY_CALL && reads_rax(d)) rax = 2;   // used here, not passed on
            for (u32 k = 0; k < d.in.operand_count; ++k) {
                const XOp& o = d.op[k];
                u32 sz = 0, off = 0;
                const int g = o.type == ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)
                                  ? gpr_of(o.reg.value, &sz, &off) : -1;
                if (g >= 0 && g < 16 && !off && low[g] < sz) low[g] = (u8)sz;
                if (g == AR_AX && d.in.meta.category != ZYDIS_CATEGORY_CALL) rax = 1;     // also `mov al, 1`
            }
            for (u32 g = 0; g < 16; ++g)
                if ((id >> g) & 1) low[g] = 8;
            if (d.in.meta.category == ZYDIS_CATEGORY_CALL) {
                if (const u8 r = call_rax(dc, d)) rax = r;
            } else if (id & 1) {
                rax = 1;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_RET) rax_ret[b] = 1;
            for (u32 k = 0; k < d.in.operand_count; ++k) {
                const XOp& o = d.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type != ZYDIS_MEMOP_TYPE_AGEN) continue;
                u32 sz = 0, off = 0;
                const int g = gpr_of(o.mem.base, &sz, &off);
                if (g < 0 || !t.valid || t.r[g].kind != AV_SP || t.r[g].v + o.mem.disp.value < (i64)cc->ptr_size) continue;
                s->variadic = 1;                            // address of the argument area: va_start
                // the slot whose address is taken is read whole (slots read through the pointer stay 0: not narrowed)
                const i64 ao = t.r[g].v + o.mem.disp.value - (i64)cc->stack_arg_offset;
                if (ao >= 0 && ao / cc->ptr_size < 16) s->stack_width[ao / cc->ptr_size] = (u8)cc->ptr_size;
                // one slot per argument (Win64 home slots, x86 stack): the named ones come before it
                const i64 slot = (t.r[g].v + o.mem.disp.value - (i64)cc->ptr_size) / (i64)cc->ptr_size;
                if (slot >= 0 && slot < va_slot) va_slot = slot;
                if ((cc->positional || !cc->int_arg_count) && slot > 0 && slot < 16 && (!s->va_fixed || slot < s->va_fixed))
                    s->va_fixed = (u8)slot;
            }
            // Win64 home slot spills of the argument registers (`mov [rsp+18h], r8`); in the entry block, other reads of
            // an argument register still holding its value (`mov rdi, r9`: a named parameter in use)
            bool spill = false;
            if (cc->home_space && t.valid && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                u32 sz = 0, off = 0;
                const int g = gpr_of(d.op[0].mem.base, &sz, &off);
                const int r = gpr_of(d.op[1].reg.value, &sz, &off);
                if (g >= 0 && t.r[g].kind == AV_SP && d.op[0].mem.index == ZYDIS_REGISTER_NONE) {
                    const i64 so = t.r[g].v + d.op[0].mem.disp.value - (i64)cc->ptr_size;
                    for (u32 k = 0; k < cc->int_arg_count && k < 8; ++k)
                        if (so == (i64)k * cc->ptr_size && r == cc->int_args[k]) {
                            spilled |= (u8)(1u << k);
                            spill = true;
                        }
                }
            }
            if (b == entry_b && !spill)
                for (u32 k = 0; k < cc->int_arg_count && k < 8; ++k)
                    if (((iu >> cc->int_args[k]) & 1) && !((entry_wr >> cc->int_args[k]) & 1)) named_read |= (u8)(1u << k);
            if (b == entry_b) entry_wr |= id;
            // a tail jump passes the stack arguments on in place (`jmp [__imp_MultiByteToWideChar]`)
            if (t.valid && t.r[AR_SP].kind == AV_SP && t.r[AR_SP].v >= 0 && t.r[AR_SP].v < 0x400) {
                const u32 ts = tail_stack_args(dc, d, c->func, s, cc->positional && t.r[AR_SP].v == 0);
                const u32 k2 = ts ? (u32)((t.r[AR_SP].v + (i64)ts * cc->ptr_size + cc->ptr_size - 1) / cc->ptr_size) : 0;
                if (k2 > stack_args) stack_args = k2;
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_RET) {
                if (d.in.operand_count_visible && d.op[0].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) s->ret_pop = (u16)d.op[0].imm.value.u;
                if (!x64 && t.ftop == -1) x87_ret = true;
            }
            // Stack arguments: reads through a stack-relative register above the return address.
            if (t.valid) {
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const XOp& o = d.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) continue;
                    if (o.mem.index != ZYDIS_REGISTER_NONE) continue;
                    u32 sz, off;
                    const int g = gpr_of(o.mem.base, &sz, &off);
                    if (g < 0 || t.r[g].kind != AV_SP) continue;
                    const i64 so = t.r[g].v + o.mem.disp.value;
                    if (so >= cc->stack_arg_offset && so < 0x400) {
                        const u32 rel = (u32)(so - cc->stack_arg_offset), w = o.size / 8 ? o.size / 8 : 1;
                        const u32 k2 = (rel + w + cc->ptr_size - 1) / cc->ptr_size;
                        if (k2 > stack_args) stack_args = k2;
                        // the width each slot is read at: only a read from the slot's start narrows it
                        for (u32 sl = rel / cc->ptr_size; sl < k2 && sl < 16; ++sl) {
                            const u32 sw = sl * cc->ptr_size == rel && w < cc->ptr_size ? w : cc->ptr_size;
                            if (s->stack_width[sl] < sw) s->stack_width[sl] = (u8)sw;
                        }
                    }
                }
            }
            track_step(dc, c, &t, &d, i + 1 < end ? &c->insns[i + 1] : nullptr);
        }
        use[b] = bu;
        def[b] = bd;
        live[b] = bu;
        rax_out[b] = rax;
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
    if (!arg_widths(dc, c, def, entry, s)) return false;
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
    // va_start points past a named argument, and Win64 variadic functions store every register from there on to its
    // home slot and use it nowhere else: the address of the first argument is `&a1`, a home slot without its register
    // a local buffer (MSVC keeps small ones there), one of a register also used directly `&a3` of a named parameter
    const u32 rest = va_slot < (i64)cc->int_arg_count ? ((1u << cc->int_arg_count) - 1) & ~((1u << va_slot) - 1) : 0;
    if (s->variadic && (va_slot == 0 || (cc->home_space && ((spilled & rest) != rest || (named_read & rest))))) {
        s->variadic = 0;
        s->va_fixed = 0;
    }
    s->stack_args = (u8)(stack_args > 32 ? 32 : stack_args);
    s->written = written;
    // An int result: some ret reached by a value this function computed in rax (a write followed by a call before
    // the ret is no result: `mov eax, 1; ... call f; ret` in a void function).
    bool ret_int = false;
    {
        u8* rin = arena_push_array<u8>(&dc->arena, n ? n : 1);
        if (rin) {
            for (u32 b = 0; b < n; ++b) rin[b] = 0;
            if (entry < n) rin[entry] = 2;
            for (u32 iter = 0; iter < 64; ++iter) {
                bool changed = false;
                for (u32 b = 0; b < n; ++b) {
                    const u8 out = rax_out[b] ? rax_out[b] : rin[b];
                    const Block& blk = a->blocks[c->first_block + b];
                    for (u32 e = 0; e < blk.edge_count; ++e) {
                        const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                        if (to < n && (rin[to] | out) != rin[to]) { rin[to] |= out; changed = true; }
                    }
                }
                if (!changed) break;
            }
            for (u32 b = 0; b < n && !ret_int; ++b) {
                if (rax_ret[b]) ret_int = ((rax_out[b] ? rax_out[b] : rin[b]) & 1) != 0;
            }
        } else {
            ret_int = true;
        }
    }
    s->ret = x87_ret ? RET_X87 : ret_int ? RET_INT : RET_UNKNOWN;
    s->noreturn = (a->funcs[c->func].flags & FN_NORETURN) ? 1 : 0;
    return true;
}

// ---- prototype cache ----
// decomp_proto answers are cached per top-level decompile (decomp_calls_begin) in a cache shared with the nested
// decompilers: the same call targets are asked for again and again by summaries and nested decompilations. With
// DecompOptions.frozen nothing behind the callbacks changes, and the answers are kept across functions (up to
// PROTO_KEEP prototypes). Prototypes live in the memo's arena: decomp_proto_ref pointers stay valid until the next
// top-level decompile. Summaries need no cache of their own: nested decompilers use their parent's table
// (decomp_init_nested), so each function is summarized once per root decompiler.

static DcSumMemo* family_memo(Decompiler* d) {
    if (d->memo) return d->memo;
    DcSumMemo* m = (DcSumMemo*)calloc(1, sizeof(DcSumMemo));
    if (!m) return nullptr;
    if (!arena_init(&m->arena, 4 * GiB)) { free(m); return nullptr; }
    d->memo = m;
    d->memo_owned = true;
    return m;
}

bool decomp_sums_init(Decompiler* d, Decompiler* parent) {
    if (parent) {
        d->memo = family_memo(parent);
        d->memo_owned = false;
    }
    return true;
}

void decomp_sums_free(Decompiler* d) {
    if (d->memo && d->memo_owned) {
        free(d->memo->phash);
        arena_free(&d->memo->arena);
        free(d->memo);
    }
    d->memo = nullptr;
}

void decomp_calls_begin(Decompiler* d) {
    DcSumMemo* m = d->memo;
    if (!m || (d->opt.frozen && m->npos < PROTO_KEEP)) return;
    m->pcount = 0;
    m->npos = 0;
    arena_reset(&m->arena);
    if (m->phash) memset(m->phash, 0xFF, m->pcap * sizeof(DcProtoEntry));
}

static DcProtoEntry* proto_find(DcProtoEntry* h, u32 mask, Rva target) {
    u32 i = (u32)(((u64)target * 0x9E3779B97F4A7C15ull) >> 32) & mask;     // high bits: RVAs are aligned
    while (h[i].target != RVA_NONE && h[i].target != target) i = (i + 1) & mask;
    return &h[i];
}

// The cache slot of `target` (slot->target == target: cached); null when out of memory.
static DcProtoEntry* proto_slot(DcSumMemo* m, Rva target) {
    if ((m->pcount + 1) * 2 > m->pcap) {                     // grow: at most half full
        const u32 old_cap = m->pcap;
        const u32 cap = old_cap ? old_cap * 2 : 256;
        DcProtoEntry* h = (DcProtoEntry*)malloc(cap * sizeof(DcProtoEntry));
        if (!h) return nullptr;
        memset(h, 0xFF, cap * sizeof(DcProtoEntry));
        const u32 mask = cap - 1;
        DcProtoEntry* old = m->phash;
        for (u32 k = 0; k < old_cap; ++k) {
            if (old[k].target != RVA_NONE) *proto_find(h, mask, old[k].target) = old[k];
        }
        free(old);
        m->phash = h;
        m->pcap = cap;
    }
    return proto_find(m->phash, m->pcap - 1, target);
}

// Summaries of the functions `root` calls or tail-jumps to (transitively, direct targets, conditional tail jumps
// included), callees first, so none recurses along a call chain or is computed with its callees cut off at the nesting
// limit (a 4-level cut cached such summaries: jmp wrapper chains lost their arguments depending on which function was
// decompiled first). An explicit stack, so no depth limit; at most SUM_WALK_MAX functions per walk (a first decompile
// in a 75k-function DLL would summarize most of it). A callee still missing during the walk lies on a call cycle (or
// past the budget) and counts as unknown, like one in progress: the result does not depend on the order of requests.
enum : u32 { SUM_WALK_MAX = 2048 };

static bool have_summary(Decompiler* d, u32 func);

static void summaries_callees_first(Decompiler* d, u32 root) {
    const Analysis* a = d->an;
    const u32 nf = a->func_count;
    if (!d->sum_seen) d->sum_seen = (u32*)calloc((size_t)nf + 1, sizeof(u32));
    if (!d->sum_seen) return;
    const u32 gen = ++d->sum_seen[nf];
    struct Frame { u32 f, b, i; };
    const u64 mark = d->arena.used;
    const u32 depth_max = nf < SUM_WALK_MAX + 2 ? nf : SUM_WALK_MAX + 2;     // n <= visited + 1 and n < nf
    Frame* st = arena_push_array<Frame>(&d->arena, depth_max ? depth_max : 1);
    if (!st) return;
    u32 n = 0, visited = 0;
    st[n++] = Frame{ root, a->funcs[root].first_block, 0 };
    d->sum_seen[root] = gen;
    d->sum_walk = true;
    while (n) {
        Frame& fr = st[n - 1];
        const Func& fn = a->funcs[fr.f];
        u32 next = NONE;
        while (fr.b < fn.first_block + fn.block_count && next == NONE) {
            const Block& blk = a->blocks[fr.b];
            if (fr.i >= blk.insn_count) { ++fr.b; fr.i = 0; continue; }
            const Insn& in = a->insns[blk.first_insn + fr.i++];
            if (in.target == RVA_NONE ||
                (in.flow != FLOW_CALL && in.flow != FLOW_CALL_NORET && in.flow != FLOW_JMP && in.flow != FLOW_JCC))
                continue;
            const u32 g = an_func_at(a, in.target);
            if (g == NONE || g == fr.f || have_summary(d, g) || d->sum_seen[g] == gen) continue;
            d->sum_seen[g] = gen;
            next = g;
        }
        if (next != NONE && visited < SUM_WALK_MAX && n < nf) {
            ++visited;
            st[n++] = Frame{ next, a->funcs[next].first_block, 0 };
            continue;
        }
        if (next != NONE) continue;
        const u32 done = st[--n].f;
        if (done != root) decomp_summary(d, done);
    }
    d->sum_walk = false;
    d->arena.used = mark;
}

// ---- summaries shared with speculative workers (trace.h DcSumSpec) ----
// Each computation records the answers it got for its callees (once per callee: they don't change while it runs).

struct DcSumRec {
    Vec<DcSumDep> deps;
    Vec<u32> frames;                // per computation in progress: (first dep, id) pairs
    u32* seen;                      // per function: id of the computation that recorded it last
    u32 next_id;
};

static DcSumRec* sum_rec(Decompiler* d) {
    Decompiler* r = d->root ? d->root : d;
    if (!r->sum_rec && (r->sum_rec = (DcSumRec*)calloc(1, sizeof(DcSumRec)))) {
        r->sum_rec->seen = (u32*)calloc(d->an->func_count ? d->an->func_count : 1, sizeof(u32));
        if (!r->sum_rec->seen) { free(r->sum_rec); r->sum_rec = nullptr; }
    }
    return r->sum_rec;
}

void dc_sum_rec_free(Decompiler* d) {
    DcSumRec* r = d->sum_rec;
    if (!r) return;
    vec_free(&r->deps);
    vec_free(&r->frames);
    free(r->seen);
    free(r);
    d->sum_rec = nullptr;
}

void dc_sum_shared_free(DcSumSpec* s) {
    free(s->shared);                        // the results live in the threads' arenas
    s->shared = nullptr;
}

static void rec_dep(Decompiler* d, u32 func, const FuncSummary* s) {
    if (!d->spec) return;
    DcSumRec* r = sum_rec(d);
    if (!r || !r->frames.count) return;
    const u32 id = r->frames.data[r->frames.count - 1];
    if (r->seen[func] == id) return;
    r->seen[func] = id;
    DcSumDep* p = vec_push(&r->deps);
    if (!p) return;
    p->func = func;
    p->code = s ? (s->state == 2 ? 2 : 1) : 0;
    if (p->code == 2) p->s = *s;
}

static bool dep_same(const DcSumDep& p, const FuncSummary* s) {
    const u8 code = s ? (s->state == 2 ? 2 : 1) : 0;
    return code == p.code && (code != 2 || !memcmp(&p.s, s, sizeof(*s)));
}

// A result computed elsewhere with the same callee answers (asked again here, in the same order).
static bool shared_take(Decompiler* d, u32 func, FuncSummary* s) {
    const DcSumShared* m = d->spec->shared ? dc_observe(&d->spec->shared[func]) : nullptr;
    if (!m) return false;
    for (u32 i = 0; i < m->ndeps; ++i)
        if (!dep_same(m->deps[i], decomp_summary(d, m->deps[i].func))) return false;
    FuncSummary r = m->s;
    r.state = 1;
    *s = r;
    return true;
}

static void shared_publish(Decompiler* d, u32 func, const FuncSummary* s, u32 first) {
    DcSumRec* r = sum_rec(d);
    Arena* ar = d->spec->arena;             // the publishing thread's own (results live until the end of the run)
    if (!ar || !d->spec->shared || dc_observe(&d->spec->shared[func])) return;
    const u32 n = r->deps.count - first;
    const u64 mark = ar->used;
    DcSumShared* m = (DcSumShared*)arena_push(ar, sizeof(DcSumShared) + (u64)(n ? n - 1 : 0) * sizeof(DcSumDep), 8);
    if (!m) return;
    m->s = *s;
    m->s.state = 2;
    m->ndeps = n;
    if (n) memcpy(m->deps, r->deps.data + first, (size_t)n * sizeof(DcSumDep));
    DcSumShared* none = nullptr;
    if (!__atomic_compare_exchange_n(&d->spec->shared[func], &none, m, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED)) ar->used = mark;
}

// ---- shared summary cache across concurrent worker pools (decomp.h DecompSumCache) ----

struct DecompSumCache {
    u32 count;
    FuncSummary* entries;               // per function; state == 2 published with release
    u8* claim;                          // per function; 0 -> 1 atomic CAS before writing entries[f]
};

DecompSumCache* decomp_sums_new(const Analysis* a) {
    if (!a) return nullptr;
    DecompSumCache* s = (DecompSumCache*)calloc(1, sizeof(DecompSumCache));
    if (!s) return nullptr;
    const u32 n = a->func_count ? a->func_count : 1;
    s->count = a->func_count;
    s->entries = (FuncSummary*)calloc(n, sizeof(FuncSummary));
    s->claim = (u8*)calloc(n, 1);
    if (!s->entries || !s->claim) {
        decomp_sums_free(s);
        return nullptr;
    }
    return s;
}

void decomp_sums_free(DecompSumCache* s) {
    if (!s) return;
    free(s->entries);
    free(s->claim);
    free(s);
}

// A worker takes a finished summary from the main thread's table or a shared pool summary cache.
static bool pull_summary(Decompiler* d, u32 func) {
    const FuncSummary* b = d->spec && d->spec->base ? &d->spec->base[func] : nullptr;
    if (b && dc_observe(&b->state) == 2) {
        d->sums[func] = *b;
        return true;
    }
    if (const DecompSumCache* sc = d->opt.sums) {
        if (func < sc->count && dc_observe(&sc->entries[func].state) == 2) {
            d->sums[func] = sc->entries[func];
            return true;
        }
    }
    return false;
}

static bool have_summary(Decompiler* d, u32 func) { return d->sums[func].state || pull_summary(d, func); }

static const FuncSummary* summary_get(Decompiler* d, u32 func) {
    if (!d->sums || func >= d->an->func_count) return nullptr;
    if (!isa_is_x86(d->an->funcs[func].isa)) return nullptr;      // bytecode: prototypes come from the module (ir/vl.h)
    FuncSummary* s = &d->sums[func];
    if (s->state || pull_summary(d, func)) {
        rec_dep(d, func, s);
        return s;
    }
    if ((d->sum_walk && d->depth > 0) || d->depth >= 4) {
        rec_dep(d, func, nullptr);
        return nullptr;
    }
    if (!d->depth && !d->sum_walk) summaries_callees_first(d, func);
    s->state = 1;
    ++d->depth;
    const u64 mark = d->arena.used;
    DcSumRec* r = d->spec ? sum_rec(d) : nullptr;
    const u32 first = r ? r->deps.count : 0;
    const bool framed = r && vec_reserve(&r->frames, r->frames.count + 2);
    if (framed) {
        r->frames.data[r->frames.count++] = first;
        r->frames.data[r->frames.count++] = ++r->next_id;
    }
    if (!d->spec || !shared_take(d, func, s)) {
        FuncCode c;
        if (code_load(d, func, &c)) {
            compute(d, &c, s);
            code_release(d, &c);
        }
        if (framed) shared_publish(d, func, s, first);
        if (DecompSumCache* sc = d->opt.sums) {
            if (func < sc->count) {
                u8 expected = 0;
                if (__atomic_compare_exchange_n(&sc->claim[func], &expected, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                    FuncSummary pub = *s;
                    pub.state = 1;
                    sc->entries[func] = pub;
                    dc_publish(&sc->entries[func].state, (u8)2);
                }
            }
        }
    }
    if (framed) {
        r->frames.count -= 2;
        r->deps.count = first;
    }
    d->arena.used = mark;
    --d->depth;
    dc_publish(&s->state, (u8)2);
    rec_dep(d, func, s);
    return s;
}

const FuncSummary* decomp_summary(Decompiler* d, u32 func) {
    if (!d->tr || d->depth || d->sum_walk) return summary_get(d, func);
    // a worker's own summary gives way to the main thread's once that exists (its traces would fail on it)
    if (d->spec && d->spec->base && func < d->an->func_count && d->sums[func].state == 2) {
        const FuncSummary* b = &d->spec->base[func];
        if (dc_observe(&b->state) == 2 && memcmp(b, &d->sums[func], sizeof(*b))) d->sums[func] = *b;
    }
    return dc_trace_summary(d, summary_get(d, func), func);
}
