// Callee information for call sites: prototypes from the type system (callback) or a summary computed from the
// callee's code — register arguments live at entry (callee liveness), stack arguments read, `ret N`, x87 returns.
#include "ir/x86_code.h"
#include "decomp/internal.h"
#include <stdlib.h>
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

static u32* proto_slot(Decompiler* d, Rva target);
static void proto_store(Decompiler* d, u32* slot, Rva target, bool ok, const DecompProto* p);
static bool proto_get(Decompiler* d, u32 slot, DecompProto* out);

// Answers are cached per top-level decompile (decomp_calls_begin): the same call targets are asked for again and again
// by summaries and nested decompilations, and a lookup (names, type libraries, type text) is not cheap.
bool decomp_proto(Decompiler* d, Rva target, DecompProto* out) {
    memset(out, 0, sizeof(*out));
    out->nargs = 0xFF;
    out->stack_pop = 0xFFFF;
    if (!d->opt.proto || target == RVA_NONE) return false;
    u32* slot = proto_slot(d, target);
    if (slot && *slot != NONE) return proto_get(d, *slot, out);
    char buf[64];
    const char* name = target_name(d, target, buf, sizeof(buf));
    bool ok = true;
    if (!d->opt.proto(d->opt.user, target, name, out)) {
        memset(out, 0, sizeof(*out));
        out->nargs = 0xFF;
        out->stack_pop = 0xFFFF;
        ok = false;
    }
    if (ok && out->nargs > 16 && out->nargs != 0xFF) out->nargs = 16;
    if (slot) proto_store(d, slot, target, ok, out);
    return ok;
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
// False when out of memory.
static bool arg_widths(Decompiler* dc, FuncCode* c, const u64* def, u32 entry, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const u32 n = c->nblocks;
    if (entry >= n) return true;
    u64* held = arena_push_array<u64>(&dc->arena, n);
    if (!held) return false;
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
    return true;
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
    if (!live || !use || !def) return false;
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
    s->stack_args = (u8)(stack_args > 32 ? 32 : stack_args);
    s->ret = x87_ret ? RET_X87 : writes_ax ? RET_INT : RET_UNKNOWN;
    s->noreturn = (a->funcs[c->func].flags & FN_NORETURN) ? 1 : 0;
    return true;
}

// ---- summary memo ----
// A summary depends on the state of the table when it is computed: recursion stops at depth 4, a callee already in
// the table is reused as is (whatever depth it was computed at) and one in progress (a cycle) answers partially. Every
// decompiler starts with an empty table, so each nested (callee / caller / inlining / funclet) decompilation used to
// recompute the summaries of its callees from their code. Every computation is now recorded as the tree of requests
// it made (reused entry + the value it had, cut off by depth, computed: its own tree) in a memo shared with the nested
// decompilers. A later request of the same function at the same depth replays a recording when every request in it
// would find the table the same way (same reused values, the same entries still missing): the computation is then the
// same, so it fills the same entries with the same summaries, and the output does not change. Failing that, a
// recording's requests are asked again one by one (replay_requests) and its result taken when every answer is the
// same, which skips loading the function. callee_of remembers the first cookie check it finds (dc->cookie_check),
// which changes how later calls classify, so it is part of the key. Recordings are dropped between top-level
// decompiles once there are many (memory).

namespace {
constexpr u32 SUM_MAX_DEPTH = 4;
constexpr u32 SUM_FRAMES = SUM_MAX_DEPTH + 1;
constexpr u32 SUM_ALTS = 4;                 // recordings kept per function and depth (contexts differ)
constexpr u32 SUM_KEEP_NODES = 1u << 21;    // more at the start of a top-level decompile: start over (80 MiB)
constexpr u32 SUM_MAX_NODES = 1u << 23;     // recordings stop within one top-level decompile (320 MiB)

enum SumNodeKind : u8 { SN_READ, SN_CUT, SN_COMPUTE };

struct SumNode {
    FuncSummary val;                // SN_READ: the entry the request returned; SN_COMPUTE: the result
    u32 func;
    u32 first;                      // SN_COMPUTE: its first request (NONE: none)
    u32 next;                       // the parent's next request (NONE: last)
    Rva ck;                         // cookie check when it was asked
    Rva ck1;                        // SN_COMPUTE: ... after it was computed
    u8 kind;                        // SumNodeKind
};

struct SumFrame {
    u32 node;                       // the SN_COMPUTE being recorded
    u32 last;                       // its last request so far (NONE: none)
    bool broken;                    // a request could not be recorded: not registered
};
}  // namespace

struct DcSumState {
    SumFrame frames[SUM_FRAMES];
    u32 top;
};

struct DcProtoEntry {
    Rva target;
    bool ok;
    DecompProto p;
};

struct DcSumMemo {
    u32 count;
    Vec<DcProtoEntry> protos;       // decomp_proto answers of the current top-level decompile
    u32* phash;                     // open addressing over protos (NONE = empty), pcap slots
    u32 pcap;
    Rva ck_x;                       // the cookie check slot 1 is for
    u32* slot[2];                   // per cookie-check slot (0: none known, 1: ck_x): (func * 4 + depth) * SUM_ALTS
                                    // -> SN_COMPUTE, newest first
    Vec<SumNode> nodes;
    u32* mark;                      // replay walk: entry touched in walk `epoch`
    u32* over;                      // ... its SN_COMPUTE node
    u8* busy;                       // ... still in progress
    u32 epoch;
    Vec<u32> fill;                  // SN_COMPUTE nodes the walk would fill
};

static DcSumMemo* memo_new(u32 count) {
    DcSumMemo* m = (DcSumMemo*)calloc(1, sizeof(DcSumMemo));
    if (!m) return nullptr;
    m->count = count;
    m->ck_x = RVA_NONE;
    m->mark = (u32*)calloc(count, sizeof(u32));
    m->over = (u32*)calloc(count, sizeof(u32));
    m->busy = (u8*)calloc(count, 1);
    if (!m->mark || !m->over || !m->busy) {
        free(m->mark); free(m->over); free(m->busy); free(m);
        return nullptr;
    }
    return m;
}

bool decomp_sums_init(Decompiler* d, Decompiler* parent) {
    d->sst = (DcSumState*)calloc(1, sizeof(DcSumState));
    if (!d->sst) return false;
    if (parent) {
        if (!parent->memo && (parent->memo = memo_new(parent->an->func_count ? parent->an->func_count : 1)))
            parent->memo_owned = true;
        d->memo = parent->memo;
        d->memo_owned = false;
    }
    return true;
}

void decomp_sums_free(Decompiler* d) {
    free(d->sst);
    if (d->memo && d->memo_owned) {
        DcSumMemo* m = d->memo;
        free(m->slot[0]);
        free(m->slot[1]);
        free(m->mark);
        free(m->over);
        free(m->busy);
        free(m->phash);
        vec_free(&m->protos);
        vec_free(&m->nodes);
        vec_free(&m->fill);
        free(m);
    }
    d->sst = nullptr;
    d->memo = nullptr;
}

// The memo's slot table for the current cookie check (null when there is none / out of memory).
static u32* memo_slots(Decompiler* d, bool make) {
    if (!d->memo) {
        if (!make || !(d->memo = memo_new(d->an->func_count ? d->an->func_count : 1))) return nullptr;
        d->memo_owned = true;
    }
    DcSumMemo* m = d->memo;
    u32 k = 0;
    if (d->cookie_check != RVA_NONE) {
        if (m->ck_x == RVA_NONE && make) m->ck_x = d->cookie_check;
        if (m->ck_x != d->cookie_check) return nullptr;
        k = 1;
    }
    if (!m->slot[k] && make) {
        const size_t bytes = (size_t)m->count * SUM_MAX_DEPTH * SUM_ALTS * sizeof(u32);
        m->slot[k] = (u32*)malloc(bytes);
        if (m->slot[k]) memset(m->slot[k], 0xFF, bytes);
    }
    return m->slot[k];
}

static DcSumMemo* family_memo(Decompiler* d) {
    if (!d->memo && (d->memo = memo_new(d->an->func_count ? d->an->func_count : 1))) d->memo_owned = true;
    return d->memo;
}

void decomp_calls_begin(Decompiler* d) {
    DcSumMemo* m = d->memo;
    if (!m) return;
    m->protos.count = 0;
    if (m->phash) memset(m->phash, 0xFF, m->pcap * sizeof(u32));
    if (m->nodes.count > SUM_KEEP_NODES) {                         // no recording is in use between top-level decompiles
        m->nodes.count = 0;
        for (u32 k = 0; k < 2; ++k)
            if (m->slot[k]) memset(m->slot[k], 0xFF, (size_t)m->count * SUM_MAX_DEPTH * SUM_ALTS * sizeof(u32));
    }
}

static u32* proto_find(DcSumMemo* m, Rva target) {
    u32 i = (target * 2654435761u) & (m->pcap - 1);
    while (m->phash[i] != NONE && m->protos.data[m->phash[i]].target != target) i = (i + 1) & (m->pcap - 1);
    return &m->phash[i];
}

// The cache slot of `target` (*slot != NONE: cached); null when there is no cache (out of memory).
static u32* proto_slot(Decompiler* d, Rva target) {
    DcSumMemo* m = family_memo(d);
    if (!m) return nullptr;
    if ((m->protos.count + 1) * 2 > m->pcap) {                     // grow: at most half full
        const u32 cap = m->pcap ? m->pcap * 2 : 256;
        u32* h = (u32*)malloc(cap * sizeof(u32));
        if (!h) return nullptr;
        memset(h, 0xFF, cap * sizeof(u32));
        free(m->phash);
        m->phash = h;
        m->pcap = cap;
        for (u32 k = 0; k < m->protos.count; ++k) *proto_find(m, m->protos.data[k].target) = k;
    }
    return proto_find(m, target);
}

static bool proto_get(Decompiler* d, u32 slot, DecompProto* out) {
    const DcProtoEntry& e = d->memo->protos.data[slot];
    *out = e.p;
    return e.ok;
}

static void proto_store(Decompiler* d, u32* slot, Rva target, bool ok, const DecompProto* p) {
    DcSumMemo* m = d->memo;
    DcProtoEntry* e = vec_push(&m->protos);
    if (!e) return;
    e->target = target;
    e->ok = ok;
    e->p = *p;
    *slot = m->protos.count - 1;
}

// Appends a request to the frame being recorded; the new node's index (NONE when out of memory).
static u32 record(Decompiler* d, SumFrame* up, u8 kind, u32 func, const FuncSummary* val) {
    DcSumMemo* m = d->memo;
    SumNode* n = m && m->nodes.count < SUM_MAX_NODES ? vec_push(&m->nodes) : nullptr;
    if (!n) {
        if (up) up->broken = true;
        return NONE;
    }
    const u32 id = m->nodes.count - 1;
    n->kind = kind;
    n->func = func;
    n->first = n->next = NONE;
    n->ck = d->cookie_check;
    if (val) n->val = *val;
    if (up) {
        if (up->last == NONE) m->nodes.data[up->node].first = id;
        else m->nodes.data[up->last].next = id;
        up->last = id;
    }
    return id;
}

// Would the computation recorded in `r` (function not in the table, at depth `level`) run the same way now? Every
// request must find the table as it did then. Collects the computations it would fill in m->fill.
static bool replay_walk(Decompiler* d, DcSumMemo* m, u32 r, u32 level) {
    const u32 f = m->nodes.data[r].func;
    m->mark[f] = m->epoch;
    m->over[f] = r;
    m->busy[f] = 1;
    for (u32 c = m->nodes.data[r].first; c != NONE; c = m->nodes.data[c].next) {
        const SumNode& n = m->nodes.data[c];
        const bool walked = m->mark[n.func] == m->epoch;
        const FuncSummary& cur = d->sums[n.func];
        const u8 state = walked ? (m->busy[n.func] ? 1 : 2) : cur.state;
        if (n.kind == SN_COMPUTE) {
            if (state || level + 1 >= SUM_MAX_DEPTH || !replay_walk(d, m, c, level + 1)) return false;
        } else if (n.kind == SN_CUT) {
            if (state || level + 1 < SUM_MAX_DEPTH) return false;
        } else {
            if (state != n.val.state) return false;
            // an entry in progress inside this walk has the content the same computation gave it then
            if (!walked && memcmp(&cur, &n.val, sizeof(cur))) return false;
            if (walked && state == 2 && memcmp(&m->nodes.data[m->over[n.func]].val, &n.val, sizeof(n.val))) return false;
        }
    }
    m->busy[f] = 0;
    return vec_push(&m->fill, r);
}

// Replays the recording of `func` at the current depth when it applies; `up` (the frame asking) records it too.
static bool replay(Decompiler* d, u32 func, SumFrame* up) {
    const u32* slots = memo_slots(d, false);
    if (!slots) return false;
    DcSumMemo* m = d->memo;
    u32 r = NONE;
    for (u32 a = 0; a < SUM_ALTS && r == NONE; ++a) {
        const u32 t = slots[(func * SUM_MAX_DEPTH + d->depth) * SUM_ALTS + a];
        if (t == NONE) break;
        if (++m->epoch == 0) {
            memset(m->mark, 0, m->count * sizeof(u32));
            m->epoch = 1;
        }
        m->fill.count = 0;
        if (replay_walk(d, m, t, d->depth)) r = t;
    }
    if (r == NONE) return false;
    if (up) {                       // a node of its own: the recorded one is linked into its first parent
        const SumNode src = m->nodes.data[r];
        const u32 id = record(d, up, SN_COMPUTE, func, &src.val);
        if (id == NONE) return false;
        SumNode& n = m->nodes.data[id];
        n.first = src.first;
        n.ck1 = src.ck1;
    }
    for (u32 i = 0; i < m->fill.count; ++i) {
        const SumNode& n = m->nodes.data[m->fill.data[i]];
        d->sums[n.func] = n.val;
    }
    d->cookie_check = m->nodes.data[r].ck1;
    return true;
}

// Asks the requests a recording of the function (its slots `fslots`) made, in order, while each answer is the one recorded: the computation
// would then make the same next request (its code is the same, so its requests depend only on the answers so far), and
// with all answers the same it ends with the recorded summary, without decoding the function. Stops at the first
// different answer; the requests asked up to there are the ones the real computation makes first anyway, and asking
// them again (an entry is filled once, a cut stays cut) answers the same. The function's own first cookie check (its
// callee_of side effect) is set where the recording saw it. Answers are compared, so a recording made at another
// depth is as good (recordings at the asking depth first).
static bool replay_requests(Decompiler* d, const u32* fslots, u32 level, FuncSummary* s) {
    for (u32 k = 0; k < SUM_MAX_DEPTH * SUM_ALTS; ++k) {
        const u32 lv = k / SUM_ALTS == 0 ? level : k / SUM_ALTS <= level ? k / SUM_ALTS - 1 : k / SUM_ALTS;
        const u32 r = fslots[lv * SUM_ALTS + k % SUM_ALTS];
        if (r == NONE) {
            k = (k / SUM_ALTS + 1) * SUM_ALTS - 1;                  // the next depth
            continue;
        }
        bool same = true;
        for (u32 c = d->memo->nodes.data[r].first; c != NONE && same;) {
            const SumNode n = d->memo->nodes.data[c];       // a copy: the requests below record nodes
            if (n.ck != d->cookie_check) {
                if (d->cookie_check != RVA_NONE) { same = false; break; }
                d->cookie_check = n.ck;
            }
            const FuncSummary* got = decomp_summary(d, n.func);
            if (n.kind == SN_CUT) same = !got;
            else same = got && !memcmp(got, &n.val, sizeof(n.val));
            c = n.next;
        }
        if (!same) continue;
        const SumNode& root = d->memo->nodes.data[r];
        if (root.ck1 != d->cookie_check) {
            if (d->cookie_check != RVA_NONE) continue;
            d->cookie_check = root.ck1;
        }
        *s = root.val;
        return true;
    }
    return false;
}

const FuncSummary* decomp_summary(Decompiler* d, u32 func) {
    if (!d->sums || func >= d->an->func_count) return nullptr;
    DcSumState* st = d->sst;
    SumFrame* up = st->top ? &st->frames[st->top - 1] : nullptr;
    FuncSummary* s = &d->sums[func];
    if (s->state) {
        if (up) record(d, up, SN_READ, func, s);
        return s;
    }
    if (d->depth >= SUM_MAX_DEPTH) {
        if (up) record(d, up, SN_CUT, func, nullptr);
        return nullptr;
    }
    if (replay(d, func, up)) return s;
    // compute, recorded (a frame that could not record a request is dropped: not registered)
    const u32 level = d->depth;
    u32* slots = memo_slots(d, true);
    u32* alts = slots ? slots + (func * SUM_MAX_DEPTH + level) * SUM_ALTS : nullptr;
    u32 id = NONE;
    if (slots && st->top < SUM_FRAMES) id = record(d, up, SN_COMPUTE, func, nullptr);
    else if (up) up->broken = true;
    if (id != NONE) st->frames[st->top++] = { id, NONE, false };
    s->state = 1;
    ++d->depth;
    bool ok = true;
    FuncSummary got;
    const bool replayed = alts && replay_requests(d, slots + func * SUM_MAX_DEPTH * SUM_ALTS, level, &got);
    if (replayed) {
        *s = got;
    } else {
        const u64 mark = d->arena.used;
        FuncCode c;
        ok = code_load(d, func, &c) && compute(d, &c, s);
        d->arena.used = mark;
    }
    --d->depth;
    s->state = 2;
    if (id != NONE) {
        const bool broken = st->frames[--st->top].broken || !ok;
        SumNode& n = d->memo->nodes.data[id];
        n.val = *s;
        n.ck1 = d->cookie_check;
        // registered under the cookie check it started with (memo_slots picked the table by it); a replay adds nothing new
        if (!broken && !replayed) {
            memmove(alts + 1, alts, (SUM_ALTS - 1) * sizeof(u32));
            alts[0] = id;
        }
        else if (broken && up) up->broken = true;
    }
    return s;
}
