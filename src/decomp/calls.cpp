// Callee information for call sites: prototypes from the type system (callback) or a summary computed from the
// callee's code — register arguments live at entry (callee liveness), stack arguments read, `ret N`, x87 returns.
#include "ir/x86_code.h"
#include "ir/arm64_code.h"
#include "ir/arm32_code.h"
#include "analysis/dynimport.h"
#include "decomp/trace.h"
#include "ir/vl.h"
#include <stdio.h>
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

static bool is_main_name(const char* name, bool* wide) {
    if (!name || !name[0]) return false;
    if (!strcmp(name, "main") || !strcmp(name, "_main")) { if (wide) *wide = false; return true; }
    if (!strcmp(name, "wmain") || !strcmp(name, "_wmain")) { if (wide) *wide = true; return true; }
    return false;
}

// Built-in prototypes for standard program / DLL entry functions when neither debug info, user prototypes nor the
// bundled type libraries declare them (main / wmain / DllMain / _DllMainCRTStartup / dllmain_dispatch / PE DLL entry).
static bool entry_proto(Decompiler* d, Rva target, const char* name, DecompProto* out) {
    const Image& img = d->an->prog->img;
    if (d->opt.no_debug_vars || img.vm || an_func_at(d->an, target) == NONE) return false;
    const bool pe = img.format == FMT_PE;
    const bool x86 = img.arch == ARCH_X86;
    bool wide = false;
    if (is_main_name(name, &wide)) {
        out->cc = x86 ? ACC_CDECL : ACC_DEFAULT;
        out->nargs = 2;
        out->ret = RET_INT;
        out->ret_size = 4;
        snprintf(out->ret_type, sizeof(out->ret_type), "int");
        out->arg_kind[0] = ARGK_INT; out->arg_size[0] = 4; out->arg_names[0] = "argc";
        snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "int");
        out->arg_kind[1] = ARGK_INT; out->arg_size[1] = 0; out->arg_names[1] = "argv";
        snprintf(out->arg_type[1], sizeof(out->arg_type[1]), "%s", wide ? "wchar_t **" : "char **");
        // Optional 3rd parameter (only shown if the function actually reads it).
        out->arg_kind[2] = ARGK_INT; out->arg_size[2] = 0; out->arg_names[2] = "envp";
        snprintf(out->arg_type[2], sizeof(out->arg_type[2]), "%s", wide ? "wchar_t **" : "char **");
        return true;
    }
    const bool dll_std = pe && ((img.is_dll && target == img.entry) ||
                                (name && (!strcmp(name, "DllMain") || !strcmp(name, "_DllMainCRTStartup") ||
                                          !strcmp(name, "DllMainCRTStartup") || !strcmp(name, "DllEntryPoint"))));
    const bool dll_cdecl = pe && name && !strcmp(name, "dllmain_dispatch");
    if (dll_std || dll_cdecl) {
        out->cc = x86 ? (dll_std ? ACC_STDCALL : ACC_CDECL) : ACC_WIN64;
        out->nargs = 3;
        out->ret = RET_INT;
        out->ret_size = 4;
        snprintf(out->ret_type, sizeof(out->ret_type), "BOOL");
        out->arg_kind[0] = ARGK_INT; out->arg_size[0] = 0; out->arg_names[0] = "hinstDLL";
        snprintf(out->arg_type[0], sizeof(out->arg_type[0]), "HINSTANCE");
        out->arg_kind[1] = ARGK_INT; out->arg_size[1] = 4; out->arg_names[1] = "fdwReason";
        snprintf(out->arg_type[1], sizeof(out->arg_type[1]), "DWORD");
        out->arg_kind[2] = ARGK_INT; out->arg_size[2] = 0; out->arg_names[2] = "lpvReserved";
        snprintf(out->arg_type[2], sizeof(out->arg_type[2]), "LPVOID");
        return true;
    }
    return false;
}

// Answers are cached per top-level decompile (decomp_calls_begin; with DecompOptions.frozen for the decompiler's life):
// the same call targets are asked for again and again by summaries and nested decompilations, and a lookup (names,
// type libraries, type text) is not cheap.
const DecompProto* decomp_proto_ref(Decompiler* d, Rva target) {
    if (target == RVA_NONE) return nullptr;
    const bool vm = d->an->prog->img.vm != nullptr;
    DcSumMemo* m = family_memo(d);
    DcProtoEntry* slot = m ? proto_slot(m, target) : nullptr;
    if (!slot) return nullptr;
    if (slot->target == target) return slot->p;
    DecompProto* out = arena_push_array<DecompProto>(&m->arena, 1);
    if (!out) return nullptr;
    proto_reset(out);
    bool ok;
    if (!d->opt.proto) {
        if (vm) ok = vl_proto(d->an, target, out);                          // bytecode: module signatures
        else {
            char buf[64];
            ok = entry_proto(d, target, target_name(d, target, buf, sizeof(buf)), out);
        }
    } else if (vm && vl_proto_first(d->an, target) && vl_proto(d->an, target, out)) {
        ok = true;                                                          // managed metadata
    } else {
        proto_reset(out);
        char buf[64];
        const char* name = target_name(d, target, buf, sizeof(buf));
        ok = d->opt.proto(d->opt.user, target, name, out);
        if (!ok) {
            proto_reset(out);
            ok = vm ? vl_proto(d->an, target, out) : entry_proto(d, target, name, out);
        } else if (!vm) {
            bool wide = false;
            if (is_main_name(name, &wide) && out->nargs == 2 && !out->arg_names[2]) {
                out->arg_kind[2] = ARGK_INT;
                out->arg_size[2] = 0;
                out->arg_names[2] = "envp";
                if (!out->arg_type[2][0]) snprintf(out->arg_type[2], sizeof(out->arg_type[2]), "%s", wide ? "wchar_t **" : "char **");
            }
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
                const u32 nreg = cc->int_arg_count ? (cc->int_arg_count < 8 ? (u32)cc->int_arg_count : 8u) : 2u;
                for (u32 i = 0; i < na && i < nreg; ++i)
                    if ((s->int_mask >> i) & 1) *use |= 1ull << (cc->int_arg_count ? cc->int_args[i] : fast[i & 1]);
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
static void callee_widths(Decompiler* dc, const DInsn& d, u8 w[8]) {
    for (u32 i = 0; i < 8; ++i) w[i] = 0;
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
            if (!fl && k < 8 && k < cc->int_arg_count) w[k] = p->arg_size[i] ? p->arg_size[i] : (u8)cc->ptr_size;
        }
        return;
    }
    if (kind != CALLEE_FUNC) return;
    const FuncSummary* s = decomp_summary(dc, fn);
    if (s && s->state == 2)
        for (u32 i = 0; i < 8; ++i) w[i] = s->int_width[i];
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
    const u32 nr = cc->int_arg_count ? (cc->int_arg_count < 8 ? (u32)cc->int_arg_count : 8u) : 2u;
    u64 arg_mask = 0;
    for (u32 r = 0; r < nr; ++r) arg_mask |= 1ull << (regs ? regs[r] : (r ? AR_DX : AR_CX));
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
                            for (u32 r = 0; r < nr; ++r)
                                if ((regs ? regs[r] : (r ? AR_DX : AR_CX)) == (u8)gs[q] && s->int_width[r] < sz) s->int_width[r] = (u8)sz;
                        }
                    }
                }
                const u8 cat = d.in.meta.category;
                if (cat == ZYDIS_CATEGORY_CALL || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) {
                    // a call / tail jump passing an argument on: the callee's width
                    u8 cw[8];
                    callee_widths(dc, d, cw);
                    for (u32 r = 0; r < nr; ++r) {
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

namespace {
constexpr u8 ARG_EXT_TOP = 0xFE;        // uninitialized / not reached yet
constexpr u8 ARG_EXT_UNK = 0xFF;        // unknown / clobbered / conflicting
constexpr i32 ARG_EXT_MAX = 4096;
constexpr u32 ARG_EXT_SPILLS = 8;

struct ArgPtrState {
    u8 arg;                             // 0..5 = entry int arg k, ARG_EXT_TOP, ARG_EXT_UNK
    i32 off;                            // constant byte offset from entry arg k
};

struct ArgBlkState {
    ArgPtrState r[16];                  // GPRs
    ArgPtrState sp[ARG_EXT_SPILLS];     // tracked stack spill slots (entry SP-relative offsets)
};
}  // namespace

static bool arg_state_meet(ArgPtrState* dst, const ArgPtrState& src) {
    if (src.arg == ARG_EXT_TOP) return false;
    if (dst->arg == ARG_EXT_TOP) { *dst = src; return true; }
    if (dst->arg == ARG_EXT_UNK) return false;
    if (src.arg == ARG_EXT_UNK || dst->arg != src.arg || dst->off != src.off) {
        dst->arg = ARG_EXT_UNK;
        dst->off = 0;
        return true;
    }
    return false;
}

static void record_extent(u16 ext[8], u8 arg, i64 total, u32 sz) {
    if (arg >= 8 || !sz) return;
    if (total < 0 || total >= ARG_EXT_MAX) return;
    const i64 end = total + (i64)sz;
    if (end <= 0 || end > ARG_EXT_MAX) return;
    if ((u16)end > ext[arg]) ext[arg] = (u16)end;
}

// Common memory copy / fill / zero routines whose constant byte count gives the accessed extent:
// 1 = (dst, src, size), 2 = (dst, val, size), 3 = (dst, size).
static u8 mem_intrinsic_kind(const char* name) {
    if (!name) return 0;
    if (name[0] == 'j' && name[1] == '_') name += 2;
    while (*name == '_') ++name;
    if (!strcmp(name, "memcpy") || !strcmp(name, "memmove") || !strcmp(name, "memcmp") ||
        !strcmp(name, "RtlCopyMemory") || !strcmp(name, "RtlMoveMemory"))
        return 1;
    if (!strcmp(name, "memset") || !strcmp(name, "RtlFillMemory")) return 2;
    if (!strcmp(name, "RtlZeroMemory") || !strcmp(name, "ZeroMemory") || !strcmp(name, "RtlSecureZeroMemory")) return 3;
    return 0;
}

static void arg_ext_step_block(Decompiler* dc, const FuncCode* c, u32 b, u32 entry,
                               ArgBlkState* cur, ArgBlkState* in, u8* dirty,
                               i32 spill_off[ARG_EXT_SPILLS], u32* nspills, bool* changed,
                               u16* ext) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const u8 ptr_size = cc->ptr_size;
    const u8* regs = cc->int_arg_count ? cc->int_args : nullptr;
    const u32 nr = cc->int_arg_count ? (cc->int_arg_count < 8 ? (u32)cc->int_arg_count : 8u) : 2u;
    Track t = c->entry[b];
    const u32 end = c->blk_insn[b + 1];
    for (u32 i = c->blk_insn[b]; i < end; ++i) {
        const DInsn& d = c->insns[i];
        const DInsn* next = i + 1 < end ? &c->insns[i + 1] : nullptr;
        if (!d.ok) {
            for (u32 g = 0; g < 16; ++g) cur->r[g] = { ARG_EXT_UNK, 0 };
            continue;
        }
        const ZydisInstructionCategory cat = d.in.meta.category;
        // Recording pass: inspect accesses and calls / tail jumps before mutating destination registers.
        if (ext) {
            if (cat != ZYDIS_CATEGORY_NOP) {
                if (cat == ZYDIS_CATEGORY_STRINGOP && (d.in.attributes & (ZYDIS_ATTRIB_HAS_REP | ZYDIS_ATTRIB_HAS_REPE)) &&
                    t.valid && t.r[AR_CX].kind == AV_CONST && t.r[AR_CX].v > 0 && t.r[AR_CX].v <= ARG_EXT_MAX) {
                    u32 esz = 0;
                    bool is_movs = false;
                    switch (d.in.mnemonic) {
                        case ZYDIS_MNEMONIC_MOVSB: esz = 1; is_movs = true; break;
                        case ZYDIS_MNEMONIC_MOVSW: esz = 2; is_movs = true; break;
                        case ZYDIS_MNEMONIC_MOVSD: esz = 4; is_movs = true; break;
                        case ZYDIS_MNEMONIC_MOVSQ: esz = 8; is_movs = true; break;
                        case ZYDIS_MNEMONIC_STOSB: esz = 1; break;
                        case ZYDIS_MNEMONIC_STOSW: esz = 2; break;
                        case ZYDIS_MNEMONIC_STOSD: esz = 4; break;
                        case ZYDIS_MNEMONIC_STOSQ: esz = 8; break;
                        default: break;
                    }
                    if (esz) {
                        const i64 bytes = t.r[AR_CX].v * (i64)esz;
                        if (bytes > 0 && bytes <= ARG_EXT_MAX) {
                            if (cur->r[AR_DI].arg < 8) record_extent(ext, cur->r[AR_DI].arg, cur->r[AR_DI].off, (u32)bytes);
                            if (is_movs && cur->r[AR_SI].arg < 8)
                                record_extent(ext, cur->r[AR_SI].arg, cur->r[AR_SI].off, (u32)bytes);
                        }
                    }
                }
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const XOp& o = d.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
                    if (o.mem.type == ZYDIS_MEMOP_TYPE_AGEN || o.mem.type == ZYDIS_MEMOP_TYPE_MIB) continue;
                    if (!(o.actions & (ZYDIS_OPERAND_ACTION_MASK_READ | ZYDIS_OPERAND_ACTION_MASK_WRITE))) continue;
                    if (o.mem.index != ZYDIS_REGISTER_NONE) continue;
                    if (o.mem.segment == ZYDIS_REGISTER_FS || o.mem.segment == ZYDIS_REGISTER_GS) continue;
                    u32 bsz = 0, boff = 0;
                    const int gb = gpr_of(o.mem.base, &bsz, &boff);
                    if (gb >= 0 && gb < 16 && cur->r[gb].arg < 8) {
                        const i64 total = (i64)cur->r[gb].off + o.mem.disp.value;
                        const u32 sz = o.size / 8 ? (u32)(o.size / 8) : 1u;
                        record_extent(ext, cur->r[gb].arg, total, sz);
                    }
                }
            }
            if (cat == ZYDIS_CATEGORY_CALL || cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) {
                u32 fn;
                const Import* imp;
                const u8 kind = callee_of(dc, &d, &fn, &imp);
                if (kind == CALLEE_FUNC && fn != c->func) {
                    const FuncSummary* cs = decomp_summary(dc, fn);
                    if (cs && cs->state == 2) {
                        for (u32 m = 0; m < nr; ++m) {
                            const u8 reg = regs ? regs[m] : (m ? AR_DX : AR_CX);
                            if (cur->r[reg].arg < 8 && cs->arg_extent[m] > 0)
                                record_extent(ext, cur->r[reg].arg, cur->r[reg].off, cs->arg_extent[m]);
                        }
                    }
                }
                if (cc->int_arg_count >= 2 && t.valid &&
                    ((kind == CALLEE_FUNC && fn != c->func) || kind == CALLEE_IMPORT)) {
                    const char* cname = nullptr;
                    if (kind == CALLEE_IMPORT && imp) {
                        cname = imp->name;
                    } else if (kind == CALLEE_FUNC) {
                        cname = a->funcs[fn].name;
                        if (!cname)
                            if (const Symbol* sym = program_symbol_at(a->prog, a->funcs[fn].start)) cname = sym->name;
                    }
                    const u8 mik = mem_intrinsic_kind(cname);
                    if (mik == 1 || mik == 2) {
                        if (cc->int_arg_count >= 3 && t.r[cc->int_args[2]].kind == AV_CONST &&
                            t.r[cc->int_args[2]].v > 0 && t.r[cc->int_args[2]].v <= ARG_EXT_MAX) {
                            const u32 sz = (u32)t.r[cc->int_args[2]].v;
                            const u8 r0 = cc->int_args[0], r1 = cc->int_args[1];
                            if (cur->r[r0].arg < 8) record_extent(ext, cur->r[r0].arg, cur->r[r0].off, sz);
                            if (mik == 1 && cur->r[r1].arg < 8) record_extent(ext, cur->r[r1].arg, cur->r[r1].off, sz);
                        }
                    } else if (mik == 3) {
                        if (t.r[cc->int_args[1]].kind == AV_CONST &&
                            t.r[cc->int_args[1]].v > 0 && t.r[cc->int_args[1]].v <= ARG_EXT_MAX) {
                            const u8 r0 = cc->int_args[0];
                            if (cur->r[r0].arg < 8)
                                record_extent(ext, cur->r[r0].arg, cur->r[r0].off, (u32)t.r[cc->int_args[1]].v);
                        }
                    }
                }
            }
        }
        // State transition.
        if (cat == ZYDIS_CATEGORY_CALL) {
            u32 fn;
            const Import* imp;
            const u8 kind = callee_of(dc, &d, &fn, &imp);
            const u64 clob = callee_writes(dc, kind, fn) & cc->volatile_mask;
            for (u32 g = 0; g < 16; ++g)
                if ((clob >> g) & 1) cur->r[g] = { ARG_EXT_UNK, 0 };
            if (t.valid) track_step(dc, c, &t, &d, next);
            continue;
        }
        if (cat == ZYDIS_CATEGORY_UNCOND_BR || cat == ZYDIS_CATEGORY_COND_BR) {
            if (t.valid) track_step(dc, c, &t, &d, next);
            continue;
        }
        // Tracked stack spill stores and invalidations (Win64 home slots and local spills).
        bool spill_store = false;
        if (t.valid) {
            if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA && d.in.operand_count_visible >= 2 &&
                d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].mem.index == ZYDIS_REGISTER_NONE) {
                u32 bsz = 0, boff = 0;
                const int gb = gpr_of(d.op[1].mem.base, &bsz, &boff);
                if (gb >= 0 && t.r[gb].kind == AV_SP) {
                    const i64 so = t.r[gb].v + d.op[1].mem.disp.value;
                    for (u32 si = 0; si < *nspills; ++si)
                        if (spill_off[si] == so) cur->sp[si] = { ARG_EXT_UNK, 0 };
                }
            } else if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2 &&
                       d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[0].mem.index == ZYDIS_REGISTER_NONE &&
                       d.op[0].mem.segment != ZYDIS_REGISTER_FS && d.op[0].mem.segment != ZYDIS_REGISTER_GS &&
                       d.op[0].size == (u16)(ptr_size * 8) && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                u32 bsz = 0, boff = 0, ssz = 0, soff = 0;
                const int gb = gpr_of(d.op[0].mem.base, &bsz, &boff);
                const int gs = gpr_of(d.op[1].reg.value, &ssz, &soff);
                if (gb >= 0 && t.r[gb].kind == AV_SP && gs >= 0 && !soff && ssz == ptr_size) {
                    spill_store = true;
                    const i64 so = t.r[gb].v + d.op[0].mem.disp.value;
                    u32 match = ARG_EXT_SPILLS;
                    for (u32 si = 0; si < *nspills; ++si) {
                        if (spill_off[si] == so) {
                            match = si;
                        } else if (so < (i64)spill_off[si] + (i64)ptr_size &&
                                   (i64)spill_off[si] < so + (i64)ptr_size) {
                            cur->sp[si] = { ARG_EXT_UNK, 0 };
                        }
                    }
                    const ArgPtrState sv = cur->r[gs].arg < 8 ? cur->r[gs] : ArgPtrState{ ARG_EXT_UNK, 0 };
                    if (match < *nspills) {
                        cur->sp[match] = sv;
                    } else if (!ext && sv.arg < 8 && *nspills < ARG_EXT_SPILLS &&
                               so >= -0x100000 && so <= 0x100000) {
                        const u32 si = (*nspills)++;
                        spill_off[si] = (i32)so;
                        in[entry].sp[si] = { ARG_EXT_UNK, 0 };
                        if (b != entry) { dirty[entry] = 1; *changed = true; }
                        cur->sp[si] = sv;
                    }
                }
            }
            if (!spill_store && *nspills) {
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const XOp& o = d.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) continue;
                    if (!(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) || o.mem.index != ZYDIS_REGISTER_NONE) continue;
                    if (o.mem.segment == ZYDIS_REGISTER_FS || o.mem.segment == ZYDIS_REGISTER_GS) continue;
                    u32 bsz = 0, boff = 0;
                    const int gb = gpr_of(o.mem.base, &bsz, &boff);
                    if (gb < 0 || t.r[gb].kind != AV_SP) continue;
                    const i64 so = t.r[gb].v + o.mem.disp.value -
                                   (d.in.mnemonic == ZYDIS_MNEMONIC_PUSH ? (i64)ptr_size : 0);
                    const u32 wsz = o.size / 8 ? (u32)(o.size / 8) : 1u;
                    for (u32 si = 0; si < *nspills; ++si)
                        if (so < (i64)spill_off[si] + (i64)ptr_size && (i64)spill_off[si] < so + (i64)wsz)
                            cur->sp[si] = { ARG_EXT_UNK, 0 };
                }
            }
        }
        // GPR transfers.
        bool handled = false;
        if (d.in.operand_count_visible >= 1 && d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
            u32 dsz = 0, doff = 0;
            const int gd = gpr_of(d.op[0].reg.value, &dsz, &doff);
            if (gd >= 0 && !doff && dsz == ptr_size) {
                if (d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.in.operand_count_visible >= 2) {
                    if (d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                        u32 ssz = 0, soff = 0;
                        const int gs = gpr_of(d.op[1].reg.value, &ssz, &soff);
                        if (gs >= 0 && !soff && ssz == ptr_size) {
                            cur->r[gd] = cur->r[gs];
                            handled = true;
                        }
                    } else if (t.valid && *nspills && d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                               d.op[1].mem.index == ZYDIS_REGISTER_NONE &&
                               d.op[1].mem.segment != ZYDIS_REGISTER_FS && d.op[1].mem.segment != ZYDIS_REGISTER_GS &&
                               d.op[1].size == (u16)(ptr_size * 8)) {
                        u32 bsz = 0, boff = 0;
                        const int gb = gpr_of(d.op[1].mem.base, &bsz, &boff);
                        if (gb >= 0 && t.r[gb].kind == AV_SP) {
                            const i64 so = t.r[gb].v + d.op[1].mem.disp.value;
                            for (u32 si = 0; si < *nspills; ++si) {
                                if (spill_off[si] == so) {
                                    cur->r[gd] = cur->sp[si].arg < 8 ? cur->sp[si] : ArgPtrState{ ARG_EXT_UNK, 0 };
                                    handled = true;
                                    break;
                                }
                            }
                        }
                    }
                } else if (d.in.mnemonic == ZYDIS_MNEMONIC_LEA && d.in.operand_count_visible >= 2 &&
                           d.op[1].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].mem.index == ZYDIS_REGISTER_NONE) {
                    u32 bsz = 0, boff = 0;
                    const int gb = gpr_of(d.op[1].mem.base, &bsz, &boff);
                    if (gb >= 0 && cur->r[gb].arg < 8) {
                        const i64 noff = (i64)cur->r[gb].off + d.op[1].mem.disp.value;
                        if (noff >= -ARG_EXT_MAX && noff <= ARG_EXT_MAX)
                            cur->r[gd] = { cur->r[gb].arg, (i32)noff };
                        else
                            cur->r[gd] = { ARG_EXT_UNK, 0 };
                    } else {
                        cur->r[gd] = { ARG_EXT_UNK, 0 };
                    }
                    handled = true;
                } else if ((d.in.mnemonic == ZYDIS_MNEMONIC_ADD || d.in.mnemonic == ZYDIS_MNEMONIC_SUB) &&
                           d.in.operand_count_visible >= 2 && d.op[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
                    const i64 iv = d.op[1].imm.is_signed ? d.op[1].imm.value.s : (i64)d.op[1].imm.value.u;
                    if (cur->r[gd].arg < 8 && iv >= -ARG_EXT_MAX * 2 && iv <= ARG_EXT_MAX * 2) {
                        const i64 noff = d.in.mnemonic == ZYDIS_MNEMONIC_ADD ? (i64)cur->r[gd].off + iv : (i64)cur->r[gd].off - iv;
                        if (noff >= -ARG_EXT_MAX && noff <= ARG_EXT_MAX) cur->r[gd].off = (i32)noff;
                        else cur->r[gd] = { ARG_EXT_UNK, 0 };
                    } else {
                        cur->r[gd] = { ARG_EXT_UNK, 0 };
                    }
                    handled = true;
                } else if (d.in.mnemonic == ZYDIS_MNEMONIC_INC || d.in.mnemonic == ZYDIS_MNEMONIC_DEC) {
                    if (cur->r[gd].arg < 8) {
                        const i64 noff = (i64)cur->r[gd].off + (d.in.mnemonic == ZYDIS_MNEMONIC_INC ? 1 : -1);
                        if (noff >= -ARG_EXT_MAX && noff <= ARG_EXT_MAX) cur->r[gd].off = (i32)noff;
                        else cur->r[gd] = { ARG_EXT_UNK, 0 };
                    } else {
                        cur->r[gd] = { ARG_EXT_UNK, 0 };
                    }
                    handled = true;
                }
            }
        }
        if (!handled) {
            for (u32 m = (u32)(d.wr & 0xFFFFu); m; m &= m - 1)
                cur->r[__builtin_ctz(m)] = { ARG_EXT_UNK, 0 };
        }
        if (t.valid) track_step(dc, c, &t, &d, next);
    }
}

// Max byte extent accessed through each integer argument register (0..5), tracking copies, LEA/ADD/SUB constant
// offsets, stack spills (home slots and local slots), and transitive direct calls / tail jumps. False when out of memory.
static bool arg_extents(Decompiler* dc, FuncCode* c, u32 entry, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const u32 n = c->nblocks;
    if (!n || entry >= n || !s->int_args) return true;
    const u8* regs = cc->int_arg_count ? cc->int_args : nullptr;
    const u32 nr = cc->int_arg_count ? (cc->int_arg_count < 8 ? (u32)cc->int_arg_count : 8u) : 2u;
    const u64 mark = dc->arena.used;
    ArgBlkState* in = arena_push_array_raw<ArgBlkState>(&dc->arena, n);
    u8* dirty = arena_push_array<u8>(&dc->arena, n);
    u8* reached = arena_push_array<u8>(&dc->arena, n);
    if (!in || !dirty || !reached) {
        dc->arena.used = mark;
        return false;
    }
    for (u32 b = 0; b < n; ++b) {
        for (u32 g = 0; g < 16; ++g) in[b].r[g] = { ARG_EXT_TOP, 0 };
        for (u32 si = 0; si < ARG_EXT_SPILLS; ++si) in[b].sp[si] = { ARG_EXT_TOP, 0 };
    }
    for (u32 g = 0; g < 16; ++g) in[entry].r[g] = { ARG_EXT_UNK, 0 };
    for (u32 k = 0; k < nr && k < s->int_args; ++k) {
        const u8 reg = regs ? regs[k] : (k ? AR_DX : AR_CX);
        in[entry].r[reg] = { (u8)k, 0 };
    }
    reached[entry] = 1;
    dirty[entry] = 1;
    i32 spill_off[ARG_EXT_SPILLS] = {};
    u32 nspills = 0;
    for (u32 iter = 0; iter < 32; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < n; ++b) {
            if (!reached[b] || !dirty[b]) continue;
            dirty[b] = 0;
            ArgBlkState cur = in[b];
            arg_ext_step_block(dc, c, b, entry, &cur, in, dirty, spill_off, &nspills, &changed, nullptr);
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to >= n) continue;
                bool edge_ch = false;
                if (!reached[to]) { reached[to] = 1; edge_ch = true; }
                for (u32 g = 0; g < 16; ++g)
                    if (arg_state_meet(&in[to].r[g], cur.r[g])) edge_ch = true;
                for (u32 si = 0; si < nspills; ++si)
                    if (arg_state_meet(&in[to].sp[si], cur.sp[si])) edge_ch = true;
                if (edge_ch) { dirty[to] = 1; changed = true; }
            }
        }
        if (!changed) break;
    }
    u16 ext[8] = {};
    for (u32 b = 0; b < n; ++b) {
        if (!reached[b]) continue;
        ArgBlkState cur = in[b];
        arg_ext_step_block(dc, c, b, entry, &cur, in, dirty, spill_off, &nspills, nullptr, ext);
    }
    for (u32 k = 0; k < 8; ++k) s->arg_extent[k] = k < s->int_args ? ext[k] : 0;
    dc->arena.used = mark;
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

// x86-32: what a call leaves in edx (1 = 64-bit int callee, 2 = clobbered/other, 0 = edx untouched).
static u8 call_rdx(Decompiler* dc, const DInsn& d) {
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, &d, &fn, &imp);
    if (kind == CALLEE_GUARD_CHECK || kind == CALLEE_CHKSTK || kind == CALLEE_COOKIE) return 0;
    if (kind != CALLEE_FUNC && kind != CALLEE_IMPORT) return 2;
    const DecompProto* p = decomp_proto_ref(dc, kind == CALLEE_FUNC ? dc->an->funcs[fn].start : imp->iat);
    if (p && p->ret != RET_UNKNOWN) return (p->ret == RET_INT && p->ret_size == 8) ? 1 : 2;
    if (kind != CALLEE_FUNC) return 2;
    const FuncSummary* t = decomp_summary(dc, fn);
    if (t && t->state == 2 && !(t->written & (1ull << AR_DX))) return 0;
    return t && t->state == 2 && t->ret == RET_INT && t->ret_size == 8 ? 1 : 2;
}

// The instruction reads GPR `gpr` (as a value or an address).
static bool reads_gpr(const DInsn& d, int gpr) {
    for (u32 k = 0; d.ok && k < d.in.operand_count; ++k) {
        const XOp& o = d.op[k];
        u32 sz = 0, off = 0;
        if (o.type == ZYDIS_OPERAND_TYPE_REGISTER && (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) &&
            gpr_of(o.reg.value, &sz, &off) == gpr)
            return true;
        if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && (gpr_of(o.mem.base, &sz, &off) == gpr || gpr_of(o.mem.index, &sz, &off) == gpr))
            return true;
    }
    return false;
}

static bool reads_rax(const DInsn& d) { return reads_gpr(d, AR_AX); }

// False when out of memory.
static bool compute(Decompiler* dc, FuncCode* c, FuncSummary* s) {
    const Analysis* a = dc->an;
    const CallConvDesc* cc = abi_cc(dc->cc);
    const bool x64 = a->prog->img.arch == ARCH_X64;
    const bool is_sysv64 = !cc->home_space && cc->int_arg_count == 6;
    const u32 n = c->nblocks;
    const u32 n1 = n ? n : 1;
    u64* live = arena_push_array<u64>(&dc->arena, n1);
    u64* use = arena_push_array<u64>(&dc->arena, n1);
    u64* def = arena_push_array<u64>(&dc->arena, n1);
    u64* bu_spill = arena_push_array<u64>(&dc->arena, n1);
    // rax at the end of each block (1: computed here, 2: a call's, 0: not written there); blocks ending in ret
    u8* rax_out = arena_push_array<u8>(&dc->arena, n1);
    u8* rax_ret = arena_push_array<u8>(&dc->arena, n1);
    u8* rdx_out = !x64 ? arena_push_array<u8>(&dc->arena, n1) : nullptr;
    // low bytes of each GPR every path has written at each block entry (a sub-register write defines them for later
    // narrow reads: `mov r9b, [rax]` in one block, `test r9b, 2` in the next)
    u8* low_in = arena_push_array<u8>(&dc->arena, (u64)n1 * 32);
    u8* reached = arena_push_array<u8>(&dc->arena, n1);
    u32* wl = arena_push_array_raw<u32>(&dc->arena, n1);
    u8* in_wl = arena_push_array<u8>(&dc->arena, n1);
    if (!live || !use || !def || !bu_spill || !rax_out || !rax_ret || (!x64 && !rdx_out) ||
        !low_in || !reached || !wl || !in_wl)
        return false;
    u8* wrote = low_in + (u64)n * 16;
    for (u32 b = 0; b < n; ++b) {
        u8* w = wrote + b * 16;
        memset(w, 0, 16);
        for (u32 i = c->blk_insn[b]; i < c->blk_insn[b + 1]; ++i) {
            const DInsn& d = c->insns[i];
            u64 iu, id;
            use_def(dc, d, &iu, &id, c->func);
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
    const u32 entry_b = a->funcs[c->func].entry_block - c->first_block;
    if (entry_b < n) {
        reached[entry_b] = 1;
        u32 qh = 0, qt = 0, qcnt = 0;
        wl[qt] = entry_b;
        qt = (qt + 1) % n;
        ++qcnt;
        in_wl[entry_b] = 1;
        u32 steps = 0;
        const u32 max_steps = n * 16 + 64;
        while (qcnt && steps++ < max_steps) {
            const u32 b = wl[qh];
            qh = (qh + 1) % n;
            --qcnt;
            in_wl[b] = 0;
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to >= n) continue;
                bool ch = false;
                if (!reached[to]) {
                    reached[to] = 1;
                    for (u32 g = 0; g < 16; ++g) {
                        const u8 out = low_in[b * 16 + g] > wrote[b * 16 + g] ? low_in[b * 16 + g] : wrote[b * 16 + g];
                        low_in[to * 16 + g] = out;
                    }
                    ch = true;
                } else {
                    for (u32 g = 0; g < 16; ++g) {
                        const u8 out = low_in[b * 16 + g] > wrote[b * 16 + g] ? low_in[b * 16 + g] : wrote[b * 16 + g];
                        if (out < low_in[to * 16 + g]) { low_in[to * 16 + g] = out; ch = true; }
                    }
                }
                if (ch && !in_wl[to] && qcnt < n) {
                    wl[qt] = to;
                    qt = (qt + 1) % n;
                    ++qcnt;
                    in_wl[to] = 1;
                }
            }
        }
    }
    u32 stack_args = 0;
    bool x87_ret = false;
    u64 written = 0;
    i64 va_slot = 1 << 20;                  // lowest argument slot whose address is taken
    u8 spilled = 0;                         // Win64 argument registers stored to their home slots
    u8 home_read = 0;                       // Win64 home slots read or address taken anywhere in the function
    u8 named_read = 0;                      // ... read otherwise in the entry block before being written
    u64 entry_wr = 0;
    bool sysv_overflow_lea = false;         // SysV x64: lea of overflow_arg_area (>= stack_arg_offset)
    u8 sysv_spilled = 0;                    // SysV x64: int_args[k] 8-byte stored to negative stack offset in entry_b
    i64 sysv_spill_off[6] = {};
    u8 sysv_xmm_spilled = 0;                // SysV x64: xmm0..7 16-byte stored to negative stack offset
    i64 sysv_xmm_off[8] = {};
    for (u32 b = 0; b < n; ++b) {
        const Block& ab = a->blocks[c->first_block + b];
        if (ab.flags & BLK_INDIRECT) written = ~0ull;           // code not found: anything may be written
        u64 bu = 0, bd = 0, bsp = 0, local_set = 0;
        u8 rax = 0, rdx = 0;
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
                // a callee reading an argument register no wider than every path wrote it (`mov r9b, 1; call f`
                // with f reading r9b, or full-width overwrite) does not read the caller's entry value
                u8 cw[8];
                callee_widths(dc, d, cw);
                const u32 nr = cc->int_arg_count ? (cc->int_arg_count < 8 ? (u32)cc->int_arg_count : 8u) : 2u;
                for (u32 r = 0; r < nr; ++r) {
                    const u8 reg = cc->int_arg_count ? cc->int_args[r] : (r ? AR_DX : AR_CX);
                    if ((cw[r] && low[reg] >= cw[r]) || low[reg] >= cc->ptr_size) iu &= ~(1ull << reg);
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
                            if (gb >= 0 && gb < 16) need[gb] = cc->ptr_size;
                            if (gx >= 0 && gx < 16) need[gx] = cc->ptr_size;
                        }
                    }
                    for (u32 g = 0; g < 16; ++g)
                        if ((need[g] && low[g] >= need[g]) || low[g] >= cc->ptr_size) iu &= ~(1ull << g);
                }
            }
            // Win64 home-slot spills (`mov [rsp+8..20], rcx..r9`) and SysV x64 register-save-area spills:
            // Win64 spills into unread home slots are held aside in `bsp` and dropped unless the slot is read / variadic.
            bool spill = false;
            int spill_reg = -1;
            if (cc->home_space && t.valid && d.ok && d.in.mnemonic == ZYDIS_MNEMONIC_MOV &&
                d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY && d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                u32 sz = 0, off = 0;
                const int g = gpr_of(d.op[0].mem.base, &sz, &off);
                const int r = gpr_of(d.op[1].reg.value, &sz, &off);
                if (g >= 0 && t.r[g].kind == AV_SP && d.op[0].mem.index == ZYDIS_REGISTER_NONE) {
                    const i64 so = t.r[g].v + d.op[0].mem.disp.value - (i64)cc->ptr_size;
                    for (u32 k = 0; k < cc->int_arg_count && k < 8; ++k)
                        if (so == (i64)k * cc->ptr_size && r == cc->int_args[k]) {
                            spilled |= (u8)(1u << k);
                            spill = true;
                            spill_reg = r;
                        }
                }
            } else if (is_sysv64 && t.valid && d.ok) {
                if (b == entry_b && d.in.mnemonic == ZYDIS_MNEMONIC_MOV && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                    d.op[0].mem.index == ZYDIS_REGISTER_NONE && d.op[0].mem.segment != ZYDIS_REGISTER_FS &&
                    d.op[0].mem.segment != ZYDIS_REGISTER_GS && d.op[0].size == 64 &&
                    d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    u32 bsz = 0, boff = 0, rsz = 0, roff = 0;
                    const int gb = gpr_of(d.op[0].mem.base, &bsz, &boff);
                    const int gr = gpr_of(d.op[1].reg.value, &rsz, &roff);
                    if (gb >= 0 && t.r[gb].kind == AV_SP && gr >= 0 && !roff && rsz == 8) {
                        const i64 so = t.r[gb].v + d.op[0].mem.disp.value;
                        if (so < 0) {
                            for (u32 k = 0; k < 6; ++k) {
                                if (gr == cc->int_args[k] && !((entry_wr >> gr) & 1)) {
                                    sysv_spilled |= (u8)(1u << k);
                                    sysv_spill_off[k] = so;
                                    spill = true;
                                }
                            }
                        }
                    }
                } else if (d.in.operand_count_visible >= 2 && d.op[0].type == ZYDIS_OPERAND_TYPE_MEMORY &&
                           d.op[0].mem.index == ZYDIS_REGISTER_NONE && d.op[0].size == 128 &&
                           d.op[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    u32 bsz = 0, boff = 0;
                    const int gb = gpr_of(d.op[0].mem.base, &bsz, &boff);
                    const int rb = reg_bit(d.op[1].reg.value);
                    if (gb >= 0 && t.r[gb].kind == AV_SP && rb >= AR_XMM0 && rb < AR_XMM0 + 8) {
                        const i64 so = t.r[gb].v + d.op[0].mem.disp.value;
                        if (so < 0) {
                            sysv_xmm_spilled |= (u8)(1u << (rb - AR_XMM0));
                            sysv_xmm_off[rb - AR_XMM0] = so;
                        }
                    }
                }
            }
            if (b == entry_b && !spill)
                for (u32 k = 0; k < cc->int_arg_count && k < 8; ++k)
                    if (((iu >> cc->int_args[k]) & 1) && !((entry_wr >> cc->int_args[k]) & 1)) named_read |= (u8)(1u << k);
            if (b == entry_b) entry_wr |= id;
            if (spill_reg >= 0) {
                const u64 sbit = 1ull << spill_reg;
                if ((iu & sbit) && !(bd & sbit)) bsp |= sbit;
                iu &= ~sbit;
            }
            bu |= iu & ~bd;
            bd |= id;
            if (d.ok && d.in.meta.category == ZYDIS_CATEGORY_CALL) local_set = 0;
            else local_set |= id;
            // An indirect tail jump (no CFG edges; e.g. CFG `jmp r8` after `xor edx, edx`) forwards earlier
            // argument registers unless target prototype/callee info already determined its uses.
            if (d.ok && !ab.edge_count && i + 1 == end && d.in.meta.category == ZYDIS_CATEGORY_UNCOND_BR &&
                d.in.operand_count_visible >= 1 && d.op[0].type != ZYDIS_OPERAND_TYPE_IMMEDIATE && cc->int_arg_count) {
                u32 fn;
                const Import* imp;
                const u8 kind = callee_of(dc, &d, &fn, &imp);
                if (kind != CALLEE_FUNC && kind != CALLEE_IMPORT && kind != CALLEE_GUARD_CHECK) {
                    const DecompProto* tp = d.target != RVA_NONE ? decomp_proto_ref(dc, d.target) : nullptr;
                    if (tp && tp->nargs != 0xFF) {
                        u64 pu = proto_uses(dc, d.target);
                        for (u32 g = 0; g < 16; ++g)
                            if (low[g] >= cc->ptr_size) pu &= ~(1ull << g);
                        bu |= pu & ~bd;
                    } else {
                        u32 sz = 0, off = 0;
                        const int target_reg = d.op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(d.op[0].reg.value, &sz, &off) : -1;
                        u32 hi = 0;
                        for (u32 k = 0; k < cc->int_arg_count; ++k) {
                            const u8 reg = cc->int_args[k];
                            if ((int)reg != target_reg && ((local_set >> reg) & 1)) hi = k;
                        }
                        for (u32 k = 0; k < hi; ++k) {
                            const u8 reg = cc->int_args[k];
                            if (low[reg] < cc->ptr_size) bu |= (1ull << reg) & ~bd;
                        }
                    }
                }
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
            if (!x64) {
                if (d.in.meta.category == ZYDIS_CATEGORY_CALL) {
                    if (const u8 r = call_rdx(dc, d)) rdx = r;
                } else if (d.in.mnemonic == ZYDIS_MNEMONIC_DIV || d.in.mnemonic == ZYDIS_MNEMONIC_IDIV ||
                           d.in.mnemonic == ZYDIS_MNEMONIC_POP) {
                    if ((d.wr >> AR_DX) & 1) rdx = 2;
                } else if ((id >> AR_DX) & 1) {
                    rdx = 1;
                } else if (reads_gpr(d, AR_DX) && !((d.wr >> AR_DX) & 1)) {
                    rdx = 2;
                }
            }
            if (d.in.mnemonic == ZYDIS_MNEMONIC_RET) rax_ret[b] = 1;
            for (u32 k = 0; k < d.in.operand_count; ++k) {
                const XOp& o = d.op[k];
                if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type != ZYDIS_MEMOP_TYPE_AGEN) continue;
                u32 sz = 0, off = 0;
                const int g = gpr_of(o.mem.base, &sz, &off);
                if (g < 0 || !t.valid || t.r[g].kind != AV_SP || t.r[g].v + o.mem.disp.value < (i64)cc->ptr_size) continue;
                const i64 so = t.r[g].v + o.mem.disp.value;
                if (cc->home_space && so < (i64)cc->stack_arg_offset) {
                    const i64 hs = (so - (i64)cc->ptr_size) / (i64)cc->ptr_size;
                    for (u32 h = hs > 0 ? (u32)hs : 0u; h < cc->int_arg_count && h < 8; ++h)
                        home_read |= (u8)(1u << h);
                }
                if (is_sysv64 && so >= (i64)cc->stack_arg_offset) sysv_overflow_lea = true;
                s->variadic = 1;                            // address of the argument area: va_start
                // the slot whose address is taken is read whole (slots read through the pointer stay 0: not narrowed)
                const i64 ao = so - (i64)cc->stack_arg_offset;
                if (ao >= 0 && ao / cc->ptr_size < 16) s->stack_width[ao / cc->ptr_size] = (u8)cc->ptr_size;
                // one slot per argument (Win64 home slots, x86 stack): the named ones come before it
                const i64 slot = (so - (i64)cc->ptr_size) / (i64)cc->ptr_size;
                if (slot >= 0 && slot < va_slot) va_slot = slot;
                if ((cc->positional || !cc->int_arg_count) && slot > 0 && slot < 16 && (!s->va_fixed || slot < s->va_fixed))
                    s->va_fixed = (u8)slot;
            }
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
            // Stack arguments & Win64 home-slot reads through a stack-relative register.
            if (t.valid) {
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const XOp& o = d.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) continue;
                    u32 sz = 0, off = 0;
                    const int g = gpr_of(o.mem.base, &sz, &off);
                    if (g < 0 || t.r[g].kind != AV_SP) continue;
                    if (o.mem.index != ZYDIS_REGISTER_NONE) {
                        if (cc->home_space && (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ))
                            home_read |= (u8)((1u << cc->int_arg_count) - 1);
                        continue;
                    }
                    const i64 so = t.r[g].v + o.mem.disp.value;
                    const u32 w = o.size / 8 ? o.size / 8 : 1;
                    if (cc->home_space && (o.actions & ZYDIS_OPERAND_ACTION_MASK_READ) &&
                        so < (i64)cc->stack_arg_offset && so + (i64)w > (i64)cc->ptr_size) {
                        for (u32 h = 0; h < cc->int_arg_count && h < 8; ++h) {
                            const i64 hlo = (i64)(h + 1) * cc->ptr_size, hhi = hlo + cc->ptr_size;
                            if (so < hhi && so + (i64)w > hlo) home_read |= (u8)(1u << h);
                        }
                    }
                    if (so >= cc->stack_arg_offset && so < 0x400) {
                        const u32 rel = (u32)(so - cc->stack_arg_offset);
                        const u32 k2 = (rel + w + cc->ptr_size - 1) / cc->ptr_size;
                        if (k2 > stack_args) stack_args = k2;
                        // the width each slot is read at: only a read from the slot's start narrows it
                        for (u32 sl = rel / cc->ptr_size; sl < k2 && sl < 16; ++sl) {
                            const u32 sw = sl * cc->ptr_size == rel && w < cc->ptr_size ? w : cc->ptr_size;
                            if (s->stack_width[sl] < sw) s->stack_width[sl] = (u8)sw;
                        }
                    }
                }
            } else if (cc->home_space) {
                for (u32 k = 0; k < d.in.operand_count; ++k) {
                    const XOp& o = d.op[k];
                    if (o.type != ZYDIS_OPERAND_TYPE_MEMORY || o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) continue;
                    if (!(o.actions & ZYDIS_OPERAND_ACTION_MASK_READ)) continue;
                    u32 sz = 0, off = 0;
                    const int g = gpr_of(o.mem.base, &sz, &off);
                    if (g == AR_SP || g == AR_BP) home_read |= (u8)((1u << cc->int_arg_count) - 1);
                }
            }
            track_step(dc, c, &t, &d, i + 1 < end ? &c->insns[i + 1] : nullptr);
        }
        use[b] = bu;
        def[b] = bd;
        bu_spill[b] = bsp;
        rax_out[b] = rax;
        if (!x64) rdx_out[b] = rdx;
    }
    // Finalize variadic / va_fixed before backward liveness so Win64 variadic functions retain their home-slot spills.
    if (is_sysv64) {
        bool sysv_va = false;
        u8 sysv_fixed = 0;
        if (sysv_overflow_lea) {
            for (u32 k = 0; k < 6; ++k) {
                const u8 smask = (u8)(((1u << 6) - 1u) & ~((1u << k) - 1u));
                if ((sysv_spilled & smask) != smask || (named_read & smask)) continue;
                bool contig = true;
                for (u32 j = k + 1; j < 6 && contig; ++j)
                    if (sysv_spill_off[j] != sysv_spill_off[k] + (i64)(j - k) * 8) contig = false;
                if (contig) {
                    sysv_va = true;
                    sysv_fixed = (u8)k;
                    break;
                }
            }
            if (!sysv_va && sysv_xmm_spilled == 0xFF) {
                bool xcontig = true;
                for (u32 j = 1; j < 8 && xcontig; ++j)
                    if (sysv_xmm_off[j] != sysv_xmm_off[0] + (i64)j * 16) xcontig = false;
                if (xcontig) {
                    sysv_va = true;
                    sysv_fixed = (u8)(6 + (va_slot >= 0 && va_slot < 10 ? va_slot : 0));
                }
            }
        }
        if (sysv_va) {
            s->variadic = 1;
            s->va_fixed = sysv_fixed;
        } else {
            s->variadic = 0;
            s->va_fixed = 0;
        }
    } else {
        // va_start points past a named argument, and Win64 variadic functions store every register from there on to its
        // home slot and use it nowhere else: the address of the first argument is `&a1`, a home slot without its register
        // a local buffer (MSVC keeps small ones there), one of a register also used directly `&a3` of a named parameter
        const u32 rest = va_slot < (i64)cc->int_arg_count ? ((1u << cc->int_arg_count) - 1) & ~((1u << va_slot) - 1) : 0;
        if (s->variadic && (va_slot == 0 || (cc->home_space && ((spilled & rest) != rest || (named_read & rest))))) {
            s->variadic = 0;
            s->va_fixed = 0;
        }
    }
    if (cc->home_space) {
        u64 keep_spills = 0;
        for (u32 k = 0; k < cc->int_arg_count && k < 8; ++k)
            if ((home_read & (1u << k)) || s->variadic) keep_spills |= 1ull << cc->int_args[k];
        for (u32 b = 0; b < n; ++b) use[b] |= bu_spill[b] & keep_spills;
    }
    for (u32 b = 0; b < n; ++b) live[b] = use[b];
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = n; b-- > 0;) {
            const Block& blk = a->blocks[c->first_block + b];
            u64 out = 0;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < n) out |= live[to];
            }
            u64 mk = 0;
            if (reached[b])
                for (u32 g = 0; g < 16; ++g)
                    if (low_in[b * 16 + g] >= cc->ptr_size) mk |= 1ull << g;
            const u64 in = (use[b] | (out & ~def[b])) & ~mk;
            if (in != live[b]) { live[b] = in; changed = true; }
        }
        if (!changed) break;
    }
    const u32 entry = entry_b;
    if (!arg_widths(dc, c, def, entry, s)) return false;
    const u64 in = entry < n ? live[entry] : 0;
    s->int_mask = 0;
    if (cc->int_arg_count) {
        for (u32 i = 0; i < cc->int_arg_count && i < 8; ++i)
            if ((in >> cc->int_args[i]) & 1) {
                s->int_args = (u8)(i + 1);
                s->int_mask |= (u8)(1u << i);
            }
    } else {
        // x86 without register arguments by default: ecx / edx live at entry means thiscall / fastcall.
        if ((in >> AR_CX) & 1) { s->int_args = 1; s->int_mask |= 1u; }
        if ((in >> AR_DX) & 1) { s->int_args = 2; s->int_mask |= 2u; }
    }
    for (u32 k = 0; k < 8; ++k)
        if (!((s->int_mask >> k) & 1)) s->int_width[k] = 0;
    for (u32 i = 0; i < cc->float_arg_count && i < 8; ++i)
        if ((in >> cc->float_args[i]) & 1) s->float_mask |= (u8)(1u << i);
    if (cc->positional) {
        // Win64: float arguments take the same positions; the highest position used fixes the count.
        for (u32 i = 0; i < 4; ++i)
            if ((s->float_mask >> i) & 1 && s->int_args < i + 1) s->int_args = (u8)(i + 1);
    }
    if (!arg_extents(dc, c, entry, s)) return false;
    for (u32 k = 0; k < 8; ++k)
        if (!((s->int_mask >> k) & 1)) s->arg_extent[k] = 0;
    s->stack_args = (u8)(stack_args > 32 ? 32 : stack_args);
    s->written = written;
    // An int result: some ret reached by a value this function computed in rax (a write followed by a call before
    // the ret is no result: `mov eax, 1; ... call f; ret` in a void function).
    bool ret_int = false;
    bool ret_dx = false;
    {
        u8* rin = arena_push_array<u8>(&dc->arena, n1);
        u8* din = !x64 ? arena_push_array<u8>(&dc->arena, n1) : nullptr;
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
            if (din) {
                if (entry < n) din[entry] = 2;
                for (u32 iter = 0; iter < 64; ++iter) {
                    bool changed = false;
                    for (u32 b = 0; b < n; ++b) {
                        const u8 out = rdx_out[b] ? rdx_out[b] : din[b];
                        const Block& blk = a->blocks[c->first_block + b];
                        for (u32 e = 0; e < blk.edge_count; ++e) {
                            const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                            if (to < n && (din[to] | out) != din[to]) { din[to] |= out; changed = true; }
                        }
                    }
                    if (!changed) break;
                }
            }
            bool dx_all = din != nullptr;
            for (u32 b = 0; b < n; ++b) {
                if (!rax_ret[b]) continue;
                const bool ax_ok = ((rax_out[b] ? rax_out[b] : rin[b]) & 1) != 0;
                if (ax_ok) {
                    ret_int = true;
                    if (din && (rdx_out[b] ? rdx_out[b] : din[b]) != 1) dx_all = false;
                }
            }
            ret_dx = ret_int && dx_all;
        } else {
            ret_int = true;
        }
    }
    s->ret = x87_ret ? RET_X87 : ret_int ? RET_INT : RET_UNKNOWN;
    s->ret_size = (!x64 && s->ret == RET_INT && ret_dx) ? 8 : 0;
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
    if (!isa_is_native(d->an->funcs[func].isa)) return nullptr;      // bytecode: prototypes come from the module (ir/vl.h)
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
        const Arch arch = d->an->prog->img.arch;
        if (arch == ARCH_ARM64) {
            arm64_summarize(d, func, s);
        } else if (arch == ARCH_ARM32) {
            arm32_summarize(d, func, s);
        } else {
            FuncCode c;
            if (code_load(d, func, &c)) {
                compute(d, &c, s);
                code_release(d, &c);
            }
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
