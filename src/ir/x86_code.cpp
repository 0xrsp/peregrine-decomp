// Decoding a function with full operands, lazy-flag liveness and abstract stack tracking (stack pointer delta,
// frame registers, x87 TOP) per block. Shared by the lifter and the callee summaries.
#include "ir/x86_code.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

namespace {
struct Decoders {
    ZydisDecoder d32, d64;
};
}  // namespace

static Decoders make_decoders() {
    Decoders d;
    ZydisDecoderInit(&d.d32, ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisDecoderInit(&d.d64, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    return d;
}

const ZydisDecoder* decoder_for(Arch arch) {
    static const Decoders s = make_decoders();      // thread-safe static init
    return arch == ARCH_X64 ? &s.d64 : &s.d32;
}

static int gpr_slow(ZydisRegister r, u32* size, u32* off) {
    *off = 0;
    switch (r) {
        case ZYDIS_REGISTER_AH: *size = 1; *off = 1; return 0;
        case ZYDIS_REGISTER_CH: *size = 1; *off = 1; return 1;
        case ZYDIS_REGISTER_DH: *size = 1; *off = 1; return 2;
        case ZYDIS_REGISTER_BH: *size = 1; *off = 1; return 3;
        default: break;
    }
    const ZydisRegisterClass cls = ZydisRegisterGetClass(r);
    if (cls != ZYDIS_REGCLASS_GPR8 && cls != ZYDIS_REGCLASS_GPR16 && cls != ZYDIS_REGCLASS_GPR32 &&
        cls != ZYDIS_REGCLASS_GPR64)
        return -1;
    *size = ZydisRegisterGetWidth(ZYDIS_MACHINE_MODE_LONG_64, r) / 8;
    const ZydisRegister full = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    const int id = ZydisRegisterGetId(full);
    return id >= 0 && id < 16 ? id : -1;
}

namespace {
struct GprTable {
    i8 id[ZYDIS_REGISTER_MAX_VALUE + 1];
    u8 size[ZYDIS_REGISTER_MAX_VALUE + 1], off[ZYDIS_REGISTER_MAX_VALUE + 1];
    u8 wsize[ZYDIS_REGISTER_MAX_VALUE + 1];     // gpr_slow writes *size
};
}  // namespace

static GprTable make_gpr_table() {
    GprTable t;
    for (u32 r = 0; r <= ZYDIS_REGISTER_MAX_VALUE; ++r) {
        u32 size = ~0u, off = 0;
        t.id[r] = (i8)gpr_slow((ZydisRegister)r, &size, &off);
        t.wsize[r] = size != ~0u;
        t.size[r] = (u8)size;
        t.off[r] = (u8)off;
    }
    return t;
}

// A table lookup: operand registers are classified for every instruction of every summary and lift.
int gpr_of(ZydisRegister r, u32* size, u32* off) {
    static const GprTable t = make_gpr_table();
    if ((u32)r > ZYDIS_REGISTER_MAX_VALUE) return gpr_slow(r, size, off);
    *off = 0;
    if (t.wsize[r]) *size = t.size[r];
    if (t.id[r] < 0) return -1;
    *off = t.off[r];
    return t.id[r];
}

bool is_x87_push(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_FLD: case ZYDIS_MNEMONIC_FILD: case ZYDIS_MNEMONIC_FBLD: case ZYDIS_MNEMONIC_FLD1:
        case ZYDIS_MNEMONIC_FLDZ: case ZYDIS_MNEMONIC_FLDPI: case ZYDIS_MNEMONIC_FLDL2E: case ZYDIS_MNEMONIC_FLDL2T:
        case ZYDIS_MNEMONIC_FLDLG2: case ZYDIS_MNEMONIC_FLDLN2: case ZYDIS_MNEMONIC_FXTRACT: case ZYDIS_MNEMONIC_FPTAN:
        case ZYDIS_MNEMONIC_FSINCOS:
            return true;
        default: return false;
    }
}

int x87_pops(ZydisMnemonic m) {
    switch (m) {
        case ZYDIS_MNEMONIC_FSTP: case ZYDIS_MNEMONIC_FISTP: case ZYDIS_MNEMONIC_FISTTP: case ZYDIS_MNEMONIC_FBSTP:
        case ZYDIS_MNEMONIC_FCOMP: case ZYDIS_MNEMONIC_FUCOMP: case ZYDIS_MNEMONIC_FICOMP: case ZYDIS_MNEMONIC_FCOMIP:
        case ZYDIS_MNEMONIC_FUCOMIP: case ZYDIS_MNEMONIC_FADDP: case ZYDIS_MNEMONIC_FSUBP: case ZYDIS_MNEMONIC_FSUBRP:
        case ZYDIS_MNEMONIC_FMULP: case ZYDIS_MNEMONIC_FDIVP: case ZYDIS_MNEMONIC_FDIVRP: case ZYDIS_MNEMONIC_FFREEP:
        case ZYDIS_MNEMONIC_FYL2X: case ZYDIS_MNEMONIC_FYL2XP1: case ZYDIS_MNEMONIC_FPATAN:
            return 1;
        case ZYDIS_MNEMONIC_FCOMPP: case ZYDIS_MNEMONIC_FUCOMPP:
            return 2;
        default: return 0;
    }
}

const Import* import_at(const Program* p, Rva slot) {
    for (u32 i = 0; i < p->img.import_count; ++i)
        if (p->img.imports[i].iat == slot) return &p->img.imports[i];
    return nullptr;
}

static bool bytes_at(const Image* img, Rva rva, const u8* pat, u32 n) {
    return rva < img->mem_size && img->mem_size - rva >= n && !memcmp(img->mem + rva, pat, n);
}

static bool name_has(const char* name, const char* part) { return name && strstr(name, part); }

// __chkstk / _alloca_probe: probes the stack for a large frame (x86: also moves esp down by eax).
static bool is_chkstk(const Analysis* a, Rva rva) {
    static const u8 x64[] = { 0x48, 0x83, 0xEC, 0x10, 0x4C, 0x89, 0x14, 0x24, 0x4C, 0x89, 0x5C, 0x24, 0x08 };
    static const u8 x86[] = { 0x51, 0x8D, 0x4C, 0x24, 0x04, 0x2B, 0xC8, 0x1B, 0xC0 };
    const Image* img = &a->prog->img;
    if (img->arch == ARCH_X64 ? bytes_at(img, rva, x64, sizeof(x64)) : bytes_at(img, rva, x86, sizeof(x86))) return true;
    const Symbol* s = program_symbol_at(a->prog, rva);
    return s && (name_has(s->name, "chkstk") || name_has(s->name, "alloca_probe"));
}

// __security_check_cookie: starts with `cmp rcx, [__security_cookie]` (x86: `cmp ecx, [abs]`).
static bool is_cookie_check(const Analysis* a, Rva rva) {
    const Image* img = &a->prog->img;
    if (rva >= img->mem_size || img->mem_size - rva < 12) return false;
    const u8* p = img->mem + rva;
    Rva slot = RVA_NONE;
    u32 len = 0;
    if (img->arch == ARCH_X64 && p[0] == 0x48 && p[1] == 0x3B && p[2] == 0x0D) {
        i32 disp;
        memcpy(&disp, p + 3, 4);
        slot = rva + 7 + (u32)disp;
        len = 7;
    } else if (img->arch != ARCH_X64 && p[0] == 0x3B && p[1] == 0x0D) {
        u32 abs;
        memcpy(&abs, p + 2, 4);
        slot = image_rva(img, abs);
        len = 6;
    } else {
        return false;
    }
    if (img->security_cookie != RVA_NONE) return slot == img->security_cookie;
    return p[len] == 0x75 || (p[len] == 0xF2 && p[len + 1] == 0x75);
}

u32 code_cookie_candidates(const Analysis* a) {
    Rva first = RVA_NONE;
    for (u32 i = 0; i < a->insn_count; ++i) {
        const Rva t = a->insns[i].target;
        if (t == RVA_NONE || t == first || !is_cookie_check(a, t)) continue;
        if (first != RVA_NONE) return 2;
        first = t;
    }
    return first != RVA_NONE;
}

u8 callee_of(Decompiler* dc, const DInsn* d, u32* func, const Import** imp) {
    *func = NONE;
    *imp = nullptr;
    if (!d->ok || d->target == RVA_NONE) return CALLEE_UNKNOWN;
    const Analysis* a = dc->an;
    const ZydisDecodedOperand& o = d->op[0];
    if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        if (is_chkstk(a, d->target)) return CALLEE_CHKSTK;
        if (d->target == dc->cookie_check || (dc->cookie_check == RVA_NONE && is_cookie_check(a, d->target))) {
            dc->cookie_check = d->target;
            return CALLEE_COOKIE;
        }
        *func = an_func_at(a, d->target);
        return *func != NONE ? CALLEE_FUNC : CALLEE_UNKNOWN;
    }
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY) {
        const Image* img = &a->prog->img;
        if (img->guard_dispatch_slot && d->target == img->guard_dispatch_slot) return CALLEE_GUARD_DISPATCH;
        if (img->guard_xfg_dispatch_slot && d->target == img->guard_xfg_dispatch_slot) return CALLEE_GUARD_DISPATCH;
        if (img->guard_check_slot && d->target == img->guard_check_slot) return CALLEE_GUARD_CHECK;
        if (img->guard_xfg_check_slot && d->target == img->guard_xfg_check_slot) return CALLEE_GUARD_CHECK;
        *imp = import_at(a->prog, d->target);
        if (*imp) return CALLEE_IMPORT;
        // A pointer to a function in the image (x86 `call [abs]` through a function-pointer variable is left alone).
    }
    return CALLEE_UNKNOWN;
}

static u8 fbits(u32 m) {
    u8 r = 0;
    if (m & ZYDIS_CPUFLAG_CF) r |= FB_CF;
    if (m & ZYDIS_CPUFLAG_PF) r |= FB_PF;
    if (m & ZYDIS_CPUFLAG_ZF) r |= FB_ZF;
    if (m & ZYDIS_CPUFLAG_SF) r |= FB_SF;
    if (m & ZYDIS_CPUFLAG_OF) r |= FB_OF;
    return r;
}

bool track_call_returns_x87(Decompiler* dc, const DInsn* d, const DInsn* rest, u32 rest_count) {
    for (u32 i = 0; i < rest_count; ++i) {
        const DInsn& r = rest[i];
        if (!r.ok) break;
        if (r.in.meta.category == ZYDIS_CATEGORY_CALL) break;
        if (r.in.meta.isa_ext != ZYDIS_ISA_EXT_X87) continue;
        switch (r.in.mnemonic) {
            case ZYDIS_MNEMONIC_FNINIT: case ZYDIS_MNEMONIC_FLDCW: case ZYDIS_MNEMONIC_FNSTCW: case ZYDIS_MNEMONIC_FWAIT:
            case ZYDIS_MNEMONIC_FNCLEX:
                continue;
            default: break;
        }
        return !is_x87_push(r.in.mnemonic);
    }
    u32 fn;
    const Import* imp;
    if (callee_of(dc, d, &fn, &imp) == CALLEE_FUNC) {
        const FuncSummary* s = decomp_summary(dc, fn);
        return s && s->ret == RET_X87;
    }
    return false;
}

i32 track_call_pop(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d, const DInsn* next) {
    const Analysis* a = dc->an;
    if (a->prog->img.arch == ARCH_X64) return 0;
    u32 fn;
    const Import* imp;
    const u8 kind = callee_of(dc, d, &fn, &imp);
    if (kind == CALLEE_CHKSTK) return 0;
    if (kind == CALLEE_COOKIE || kind == CALLEE_GUARD_CHECK) return 0;     // the check is __fastcall (ecx)
    const Rva target = kind == CALLEE_FUNC ? a->funcs[fn].start : kind == CALLEE_IMPORT ? imp->iat : RVA_NONE;
    DecompProto p;
    if (target != RVA_NONE && decomp_proto(dc, target, &p)) {
        if (p.stack_pop != 0xFFFF) return p.stack_pop;
        const CallConvDesc* cc = abi_cc(p.cc == ACC_DEFAULT ? dc->cc : (AbiCc)p.cc);
        if (!cc->callee_pops) return 0;
        if (p.nargs != 0xFF) {
            u32 bytes = 0;
            for (u32 i = cc->int_arg_count; i < p.nargs && i < 16; ++i) bytes += p.arg_size[i] > 4 ? 8 : 4;
            return (i32)bytes;
        }
    }
    if (kind == CALLEE_FUNC) {
        const FuncSummary* s = decomp_summary(dc, fn);
        if (s && s->state == 2) return s->ret_pop;
    }
    if (c->unknown_pops_zero) return 0;
    if (next && next->ok && next->in.mnemonic == ZYDIS_MNEMONIC_ADD && next->op[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
        next->op[0].reg.value == ZYDIS_REGISTER_ESP)
        return 0;
    return t->pushed > 0 ? t->pushed : 0;
}

static AbsVal abs_of_operand(const Track* t, const ZydisDecodedOperand& o, u8 ptr, u64 next_va) {
    AbsVal r = { 0, AV_UNK };
    if (o.type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
        r.kind = AV_CONST;
        r.v = o.imm.is_signed ? o.imm.value.s : (i64)o.imm.value.u;
        return r;
    }
    if (o.type == ZYDIS_OPERAND_TYPE_REGISTER) {
        u32 size, off;
        const int g = gpr_of(o.reg.value, &size, &off);
        if (g < 0 || off) return r;
        const AbsVal& s = t->r[g];
        if (size == ptr) return s;
        if (size == 4 && s.kind == AV_CONST) { r.kind = AV_CONST; r.v = (i64)(u32)s.v; }
        return r;
    }
    if (o.type == ZYDIS_OPERAND_TYPE_MEMORY && o.mem.type == ZYDIS_MEMOP_TYPE_AGEN) {
        // lea: base + index * scale + disp
        i64 v = o.mem.disp.value;
        bool sp = false;
        if (o.mem.base == ZYDIS_REGISTER_RIP || o.mem.base == ZYDIS_REGISTER_EIP) {
            v += (i64)next_va;
        } else if (o.mem.base != ZYDIS_REGISTER_NONE) {
            u32 size, off;
            const int g = gpr_of(o.mem.base, &size, &off);
            if (g < 0 || t->r[g].kind == AV_UNK) return r;
            sp = t->r[g].kind == AV_SP;
            v += t->r[g].v;
        }
        if (o.mem.index != ZYDIS_REGISTER_NONE) {
            u32 size, off;
            const int g = gpr_of(o.mem.index, &size, &off);
            if (g < 0 || t->r[g].kind != AV_CONST) return r;
            v += t->r[g].v * o.mem.scale;
        }
        r.kind = sp ? AV_SP : AV_CONST;
        r.v = v;
    }
    return r;
}

// `sub rsp, reg` (any size register; the stack pointer itself at full width).
static bool is_sub_sp_reg(const DInsn* d) {
    const ZydisDecodedInstruction& in = d->in;
    if (in.mnemonic != ZYDIS_MNEMONIC_SUB || in.operand_count_visible < 2 || d->op[0].type != ZYDIS_OPERAND_TYPE_REGISTER ||
        d->op[1].type != ZYDIS_OPERAND_TYPE_REGISTER)
        return false;
    u32 s, off;
    return gpr_of(d->op[0].reg.value, &s, &off) == AR_SP && s * 8 == in.stack_width;
}

u32 track_dyn_alloc(Decompiler* dc, const FuncCode* c, const Track* t, const DInsn* d) {
    if (!d->ok || t->r[AR_SP].kind != AV_SP || !c->nzones) return 0;
    if (is_sub_sp_reg(d)) {
        u32 s, off;
        const int g = gpr_of(d->op[1].reg.value, &s, &off);
        if (g < 0 || t->r[g].kind != AV_UNK) return 0;     // a constant size is a fixed frame (__chkstk)
    } else if (d->in.mnemonic == ZYDIS_MNEMONIC_CALL && d->in.machine_mode != ZYDIS_MACHINE_MODE_LONG_64) {
        u32 fn;
        const Import* imp;
        if (t->r[AR_AX].kind == AV_CONST || callee_of(dc, d, &fn, &imp) != CALLEE_CHKSTK) return 0;
    } else {
        return 0;
    }
    for (u32 i = 0; i < c->nzones; ++i)
        if (c->zone_site[i] == d->rva) return i + 1;
    return 0;
}

void track_insn(Decompiler* dc, const FuncCode* c, Track* t, const DInsn* d, const DInsn* next) {
    if (!d->ok) return;
    const ZydisDecodedInstruction& in = d->in;
    const ZydisDecodedOperand* op = d->op;
    const bool x64 = in.machine_mode == ZYDIS_MACHINE_MODE_LONG_64;
    const u8 ptr = x64 ? 8 : 4;
    AbsVal& sp = t->r[AR_SP];
    const u32 w = in.operand_width / 8;
    if (const u32 z = track_dyn_alloc(dc, c, t, d)) {
        // alloca: the stack pointer continues in the site's zone (x86 __alloca_probe returns with eax clobbered)
        sp = { sp_zone_base(z), AV_SP };
        if (in.mnemonic == ZYDIS_MNEMONIC_CALL) t->r[AR_AX].kind = AV_UNK;
        t->pushed = 0;
        return;
    }

    if (in.meta.isa_ext == ZYDIS_ISA_EXT_X87) {
        if (in.mnemonic == ZYDIS_MNEMONIC_FNINIT) t->ftop = 0;
        else t->ftop = (i8)(t->ftop - (is_x87_push(in.mnemonic) ? 1 : 0) + x87_pops(in.mnemonic));
    }

    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_PUSH:
            if (sp.kind == AV_SP) sp.v -= w;
            t->pushed += (i32)w;
            return;
        case ZYDIS_MNEMONIC_POP: {
            u32 size, off;
            const int g = op[0].type == ZYDIS_OPERAND_TYPE_REGISTER ? gpr_of(op[0].reg.value, &size, &off) : -1;
            if (sp.kind == AV_SP) sp.v += w;
            if (g >= 0 && g != AR_SP) t->r[g].kind = AV_UNK;
            if (g == AR_SP) sp.kind = AV_UNK;
            t->pushed -= (i32)w;
            return;
        }
        case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ:
            if (sp.kind == AV_SP) sp.v -= w;
            return;
        case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ:
            if (sp.kind == AV_SP) sp.v += w;
            return;
        case ZYDIS_MNEMONIC_PUSHA: case ZYDIS_MNEMONIC_PUSHAD:
            if (sp.kind == AV_SP) sp.v -= 8 * w;
            return;
        case ZYDIS_MNEMONIC_POPA: case ZYDIS_MNEMONIC_POPAD:
            for (u32 i = 0; i < 8; ++i)
                if (i != AR_SP) t->r[i].kind = AV_UNK;
            if (sp.kind == AV_SP) sp.v += 8 * w;
            return;
        case ZYDIS_MNEMONIC_CALL: {
            u32 fn;
            const Import* imp;
            const u8 kind = callee_of(dc, d, &fn, &imp);
            if (kind == CALLEE_GUARD_CHECK) return;      // CFG target check: registers and stack unchanged
            const i32 pop = track_call_pop(dc, c, t, d, next);
            if (kind == CALLEE_CHKSTK && !x64 && t->r[AR_AX].kind == AV_CONST && sp.kind == AV_SP) sp.v -= t->r[AR_AX].v;
            // x64 __chkstk only probes: it preserves every register but r10 / r11
            const u64 vol = kind == CALLEE_CHKSTK && x64 ? (1ull << AR_R10) | (1ull << AR_R11)
                            : dc->f.cc                   ? dc->f.cc->volatile_mask
                                                         : abi_cc(dc->cc)->volatile_mask;
            for (u32 i = 0; i < 16; ++i)
                if ((vol >> i) & 1 && !(kind == CALLEE_CHKSTK && i == AR_AX)) t->r[i].kind = AV_UNK;
            if (sp.kind == AV_SP) sp.v += pop;
            t->pushed = 0;
            const u32 rest = (u32)(c->insns + c->count - (d + 1));
            u32 lim = 0;
            while (lim < rest && d[1 + lim].rva > d->rva && lim < 32) ++lim;
            if (!x64 && track_call_returns_x87(dc, d, d + 1, lim)) t->ftop = (i8)(t->ftop - 1);
            return;
        }
        case ZYDIS_MNEMONIC_LEAVE:
            if (t->r[AR_BP].kind == AV_SP) sp = { t->r[AR_BP].v + ptr, AV_SP };
            else sp.kind = AV_UNK;
            t->r[AR_BP].kind = AV_UNK;
            return;
        case ZYDIS_MNEMONIC_ENTER:
            if (sp.kind == AV_SP) {
                sp.v -= ptr;
                t->r[AR_BP] = sp;
                sp.v -= (i64)op[0].imm.value.u;
            }
            return;
        case ZYDIS_MNEMONIC_RET:
            return;
        default: break;
    }

    const u64 next_va = dc->an->prog->img.base + d->rva + in.length;
    for (u32 i = 0; i < in.operand_count; ++i) {
        const ZydisDecodedOperand& o = op[i];
        if (o.type != ZYDIS_OPERAND_TYPE_REGISTER || !(o.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) continue;
        u32 size, off;
        const int g = gpr_of(o.reg.value, &size, &off);
        if (g < 0) continue;
        AbsVal nv = { 0, AV_UNK };
        const bool full = !off && (size == ptr || (x64 && size == 4));
        if (i == 0 && full && in.operand_count_visible >= 1) {
            const AbsVal cur = t->r[g];
            const AbsVal src = in.operand_count_visible >= 2 ? abs_of_operand(t, op[1], ptr, next_va) : AbsVal{ 0, AV_UNK };
            const bool same_reg = in.operand_count_visible >= 2 && op[1].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                                  op[1].reg.value == o.reg.value;
            switch (in.mnemonic) {
                case ZYDIS_MNEMONIC_MOV: case ZYDIS_MNEMONIC_LEA: nv = src; break;
                case ZYDIS_MNEMONIC_ADD:
                    if (src.kind == AV_CONST && cur.kind != AV_UNK) nv = { cur.v + src.v, cur.kind };
                    break;
                case ZYDIS_MNEMONIC_SUB:
                    if (same_reg) nv = { 0, AV_CONST };
                    else if (src.kind == AV_CONST && cur.kind != AV_UNK) nv = { cur.v - src.v, cur.kind };
                    break;
                case ZYDIS_MNEMONIC_XOR:
                    if (same_reg) nv = { 0, AV_CONST };
                    else if (src.kind == AV_CONST && cur.kind == AV_CONST) nv = { cur.v ^ src.v, AV_CONST };
                    break;
                case ZYDIS_MNEMONIC_AND:
                    if (src.kind == AV_CONST && cur.kind == AV_CONST) nv = { cur.v & src.v, AV_CONST };
                    // stack realignment (and esp, -16): keep tracking as if the entry stack pointer were aligned;
                    // locals below are then addressed consistently through the realigned pointer. Below an alloca
                    // the realignment may go through another register (`mov edi, esp; and edi, -16; mov esp, edi`).
                    else if (src.kind == AV_CONST && cur.kind == AV_SP && (g == AR_SP || sp_zone_of(cur.v)))
                        nv = { cur.v & src.v, AV_SP };
                    break;
                case ZYDIS_MNEMONIC_OR:
                    if (src.kind == AV_CONST && cur.kind == AV_CONST) nv = { cur.v | src.v, AV_CONST };
                    break;
                case ZYDIS_MNEMONIC_INC: if (cur.kind == AV_CONST) nv = { cur.v + 1, AV_CONST }; break;
                case ZYDIS_MNEMONIC_DEC: if (cur.kind == AV_CONST) nv = { cur.v - 1, AV_CONST }; break;
                default: break;
            }
            if (size == 4 && x64) {            // 32-bit writes zero-extend; stack addresses don't survive that
                if (nv.kind == AV_CONST) nv.v = (i64)(u32)nv.v;
                else nv.kind = AV_UNK;
            } else if (!x64 && nv.kind == AV_CONST) {
                nv.v = (i64)(u32)nv.v;
            }
        }
        t->r[g] = nv;
    }
}

// Flags read later (backward liveness over the blocks). Calls clobber every flag.
static void flag_liveness(Decompiler* dc, FuncCode* c, u8* live_in) {
    const Analysis* a = dc->an;
    memset(live_in, 0, c->nblocks);
    for (u32 iter = 0; iter < 64; ++iter) {
        bool changed = false;
        for (u32 b = c->nblocks; b-- > 0;) {
            const Block& blk = a->blocks[c->first_block + b];
            u8 live = 0;
            for (u32 e = 0; e < blk.edge_count; ++e) {
                const u32 to = a->edges[blk.first_edge + e].to - c->first_block;
                if (to < c->nblocks) live |= live_in[to];
            }
            for (u32 i = c->blk_insn[b + 1]; i-- > c->blk_insn[b];) {
                DInsn& d = c->insns[i];
                d.live_after = live;
                live = (u8)((live & ~d.fl_write) | d.fl_read);
            }
            if (live != live_in[b]) { live_in[b] = live; changed = true; }
        }
        if (!changed) break;
    }
}

// Round-based (rounds in block order, at most 16, conflicts counted in the first): a block whose entry state did not
// change since it was last simulated is skipped, since merging the same exit state again changes nothing.
static void track_blocks(Decompiler* dc, FuncCode* c, u8* dirty) {
    const Analysis* a = dc->an;
    const u8 ptr = a->prog->img.arch == ARCH_X64 ? 8 : 4;
    memset(c->entry, 0, c->nblocks * sizeof(Track));
    memset(dirty, 1, c->nblocks);
    c->conflicts = c->bad_rets = 0;
    const u32 entry = a->funcs[c->func].entry_block - c->first_block;
    if (entry >= c->nblocks) return;
    Track& e = c->entry[entry];
    e.valid = 1;
    e.r[AR_SP] = { 0, AV_SP };
    for (u32 iter = 0; iter < 16; ++iter) {
        bool changed = false;
        for (u32 b = 0; b < c->nblocks; ++b) {
            if (!c->entry[b].valid || !dirty[b]) continue;
            dirty[b] = 0;
            Track t = c->entry[b];
            t.pushed = 0;
            const u32 end = c->blk_insn[b + 1];
            for (u32 i = c->blk_insn[b]; i < end; ++i) {
                const DInsn& d = c->insns[i];
                track_insn(dc, c, &t, &d, i + 1 < end ? &c->insns[i + 1] : nullptr);
                if (iter == 0 && d.ok && d.in.mnemonic == ZYDIS_MNEMONIC_RET && t.r[AR_SP].kind == AV_SP && t.r[AR_SP].v != 0)
                    ++c->bad_rets;
            }
            const Block& blk = a->blocks[c->first_block + b];
            for (u32 k = 0; k < blk.edge_count; ++k) {
                const u32 to = a->edges[blk.first_edge + k].to - c->first_block;
                if (to >= c->nblocks) continue;
                Track& s = c->entry[to];
                if (!s.valid) { s = t; s.valid = 1; changed = true; dirty[to] = 1; continue; }
                for (u32 r = 0; r < 16; ++r) {
                    if (r == AR_SP && s.r[r].kind == AV_UNK && t.r[r].kind == AV_SP) {
                        s.r[r] = t.r[r];    // a known delta beats one lost on another path
                        changed = true;
                        dirty[to] = 1;
                        continue;
                    }
                    if (s.r[r].kind == AV_UNK) continue;
                    if (s.r[r].kind != t.r[r].kind || s.r[r].v != t.r[r].v) {
                        if (r == AR_SP) {
                            // keep the first delta seen; a join of paths with and without an alloca is expected
                            const bool dyn = t.r[r].kind == AV_SP && (sp_zone_of(s.r[r].v) || sp_zone_of(t.r[r].v));
                            if (iter == 0 && !dyn) ++c->conflicts;
                            continue;
                        }
                        s.r[r].kind = AV_UNK;
                        changed = true;
                        dirty[to] = 1;
                    }
                }
            }
        }
        if (!changed) break;
    }
    (void)ptr;
}

static bool load(Decompiler* dc, u32 func, FuncCode* c) {
    const Analysis* a = dc->an;
    const Image* img = &a->prog->img;
    const Func& F = a->funcs[func];
    memset(c, 0, sizeof(*c));
    c->func = func;
    c->first_block = F.first_block;
    c->nblocks = F.block_count;
    u32 count = 0;
    for (u32 b = 0; b < c->nblocks; ++b) count += a->blocks[c->first_block + b].insn_count;
    c->insns = arena_push_array<DInsn>(&dc->arena, count ? count : 1);
    c->blk_insn = arena_push_array<u32>(&dc->arena, c->nblocks + 1);
    c->entry = arena_push_array<Track>(&dc->arena, c->nblocks ? c->nblocks : 1);
    u8* live_in = (u8*)arena_push(&dc->arena, c->nblocks + 1, 1);
    u8* dirty = (u8*)arena_push(&dc->arena, c->nblocks + 1, 1);
    if (!c->insns || !c->blk_insn || !c->entry || !live_in || !dirty) return false;
    const ZydisDecoder* dec = decoder_for(img->arch);
    u32 k = 0;
    for (u32 b = 0; b < c->nblocks; ++b) {
        const Block& blk = a->blocks[c->first_block + b];
        c->blk_insn[b] = k;
        for (u32 i = 0; i < blk.insn_count; ++i) {
            const Insn& in = a->insns[blk.first_insn + i];
            DInsn& d = c->insns[k++];
            d.rva = in.rva;
            d.flow = in.flow;
            d.target = in.target;
            if (in.rva >= img->mem_size) continue;
            const u32 avail = img->mem_size - in.rva < 15 ? img->mem_size - in.rva : 15;
            d.ok = ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, img->mem + in.rva, avail, &d.in, d.op)) ? 1 : 0;
            if (!d.ok) continue;
            if (d.in.cpu_flags) {
                d.fl_read = fbits(d.in.cpu_flags->tested);
                d.fl_write = fbits(d.in.cpu_flags->modified | d.in.cpu_flags->set_0 | d.in.cpu_flags->set_1 |
                                   d.in.cpu_flags->undefined);
            }
            if (d.in.meta.category == ZYDIS_CATEGORY_CALL) { d.fl_read = 0; d.fl_write = FB_ALL; }
        }
    }
    c->blk_insn[c->nblocks] = k;
    c->count = k;
    // candidate dynamic stack allocation sites (zones); track_dyn_alloc decides per state
    for (u32 i = 0; i < k && c->nzones < SP_ZONE_MAX; ++i) {
        const DInsn& d = c->insns[i];
        if (!d.ok) continue;
        u32 fn;
        const Import* imp;
        if (is_sub_sp_reg(&d) || (img->arch != ARCH_X64 && d.in.mnemonic == ZYDIS_MNEMONIC_CALL &&
                                  callee_of(dc, &d, &fn, &imp) == CALLEE_CHKSTK))
            c->zone_site[c->nzones++] = d.rva;
    }
    flag_liveness(dc, c, live_in);
    track_blocks(dc, c, dirty);
    if (img->arch != ARCH_X64 && (c->conflicts || c->bad_rets)) {
        // Second attempt: unknown callees are cdecl. Keep it if it is more consistent.
        Track* first = arena_push_array<Track>(&dc->arena, c->nblocks ? c->nblocks : 1);
        if (first) {
            memcpy(first, c->entry, c->nblocks * sizeof(Track));
            const u32 conflicts = c->conflicts, bad_rets = c->bad_rets;
            c->unknown_pops_zero = true;
            track_blocks(dc, c, dirty);
            if (c->conflicts + c->bad_rets > conflicts + bad_rets) {
                memcpy(c->entry, first, c->nblocks * sizeof(Track));
                c->unknown_pops_zero = false;
                c->conflicts = conflicts;
                c->bad_rets = bad_rets;
            }
        }
    }
    return true;
}

// ---- loaded code cache ----
// The same functions are loaded over and over: by callee summaries (every nested decompiler starts with an empty
// summary table) and by the lifter of nested callee / caller / inlining decompilations. On x64 a load depends on
// nothing but the analysis (x86 asks callee summaries for stdcall pops), so the root decompiler keeps loaded functions
// in a compact form (each instruction with its used operands; Zydis zeroes the others) within a budget, evicting with
// a clock. The one side effect, callee_of remembering the first cookie check it meets, is recorded per entry.

namespace {
constexpr u64 CODE_CACHE_BUDGET = 64ull << 20;

struct CodeHdr {
    u64 size;
    FuncCode fc;                    // pointers cleared
    Rva ck_after_none;              // the cookie check a load sets when none is known yet (RVA_NONE: none)
    u8 none_known;                  // ck_after_none is valid (loaded once without a cookie check known)
};

constexpr u64 align8(u64 x) { return (x + 7) & ~7ull; }
constexpr u64 TAIL = sizeof(DInsn) - offsetof(DInsn, rva);
}  // namespace

struct DcCodeCache {
    u32 count;
    u8** data;                      // per function: CodeHdr, blk_insn, entry states, instruction records
    u8* ref;                        // clock: used since the hand last passed
    u32* ring;                      // cached functions in insertion order (head, n)
    u32 head, n;
    u64 bytes;
    u64 budget;                     // Decompiler.code_budget (0 = CODE_CACHE_BUDGET)
};

void code_cache_free(DcCodeCache* cc) {
    if (!cc) return;
    for (u32 i = 0; i < cc->count; ++i) free(cc->data[i]);
    free(cc->data);
    free(cc->ref);
    free(cc->ring);
    free(cc);
}

static DcCodeCache* code_cache(Decompiler* dc) {
    Decompiler* r = dc->root ? dc->root : dc;
    if (r->codes) return r->codes;
    DcCodeCache* cc = (DcCodeCache*)calloc(1, sizeof(DcCodeCache));
    if (!cc) return nullptr;
    cc->count = dc->an->func_count ? dc->an->func_count : 1;
    cc->data = (u8**)calloc(cc->count, sizeof(u8*));
    cc->ref = (u8*)calloc(cc->count, 1);
    cc->ring = (u32*)calloc(cc->count, sizeof(u32));
    if (!cc->data || !cc->ref || !cc->ring) {
        code_cache_free(cc);
        return nullptr;
    }
    cc->budget = r->code_budget;
    r->codes = cc;
    return cc;
}

static u32 rec_ops(const DInsn& d) { return d.ok ? d.in.operand_count : ZYDIS_MAX_OPERAND_COUNT; }

static bool cache_get(Decompiler* dc, DcCodeCache* cc, u32 func, FuncCode* c) {
    const u8* p = cc->data[func];
    if (!p) return false;
    const CodeHdr* h = (const CodeHdr*)p;
    if (dc->cookie_check == RVA_NONE && !h->none_known) return false;
    *c = h->fc;
    const u32 count = c->count;
    c->insns = arena_push_array<DInsn>(&dc->arena, count ? count : 1);
    c->blk_insn = arena_push_array<u32>(&dc->arena, c->nblocks + 1);
    c->entry = arena_push_array<Track>(&dc->arena, c->nblocks ? c->nblocks : 1);
    if (!c->insns || !c->blk_insn || !c->entry) return false;
    p += align8(sizeof(CodeHdr));
    memcpy(c->blk_insn, p, (c->nblocks + 1) * sizeof(u32));
    p += align8((c->nblocks + 1) * sizeof(u32));
    memcpy(c->entry, p, c->nblocks * sizeof(Track));
    p += align8(c->nblocks * sizeof(Track));
    for (u32 i = 0; i < count; ++i) {
        DInsn& d = c->insns[i];
        const u32 nops = *(const u32*)p;
        p += 8;
        memcpy(&d.in, p, sizeof(d.in));
        p += align8(sizeof(d.in));
        memcpy(d.op, p, nops * sizeof(d.op[0]));
        p += align8(nops * sizeof(d.op[0]));
        memcpy((u8*)&d + offsetof(DInsn, rva), p, TAIL);
        p += align8(TAIL);
    }
    if (dc->cookie_check == RVA_NONE) dc->cookie_check = h->ck_after_none;
    cc->ref[func] = 1;
    return true;
}

static void cache_put(DcCodeCache* cc, u32 func, const FuncCode* c, Rva ck_before, Rva ck_after) {
    if (u8* p = cc->data[func]) {
        CodeHdr* h = (CodeHdr*)p;
        if (ck_before == RVA_NONE && !h->none_known) {
            h->none_known = 1;
            h->ck_after_none = ck_after;
        }
        return;
    }
    u64 size = align8(sizeof(CodeHdr)) + align8((c->nblocks + 1) * sizeof(u32)) + align8(c->nblocks * sizeof(Track));
    for (u32 i = 0; i < c->count; ++i)
        size += 8 + align8(sizeof(c->insns[i].in)) + align8(rec_ops(c->insns[i]) * sizeof(c->insns[i].op[0])) + align8(TAIL);
    const u64 budget = cc->budget ? cc->budget : CODE_CACHE_BUDGET;
    if (size > budget / 8) return;
    while (cc->bytes + size > budget && cc->n) {
        const u32 f = cc->ring[cc->head];
        cc->head = (cc->head + 1) % cc->count;
        --cc->n;
        if (cc->ref[f]) {                                       // second chance
            cc->ref[f] = 0;
            cc->ring[(cc->head + cc->n++) % cc->count] = f;
            continue;
        }
        cc->bytes -= ((CodeHdr*)cc->data[f])->size;
        free(cc->data[f]);
        cc->data[f] = nullptr;
    }
    u8* p = (u8*)calloc(1, size);
    if (!p) return;
    CodeHdr* h = (CodeHdr*)p;
    h->size = size;
    h->fc = *c;
    h->fc.insns = nullptr;
    h->fc.blk_insn = nullptr;
    h->fc.entry = nullptr;
    h->none_known = ck_before == RVA_NONE;
    h->ck_after_none = h->none_known ? ck_after : RVA_NONE;
    u8* q = p + align8(sizeof(CodeHdr));
    memcpy(q, c->blk_insn, (c->nblocks + 1) * sizeof(u32));
    q += align8((c->nblocks + 1) * sizeof(u32));
    memcpy(q, c->entry, c->nblocks * sizeof(Track));
    q += align8(c->nblocks * sizeof(Track));
    for (u32 i = 0; i < c->count; ++i) {
        const DInsn& d = c->insns[i];
        const u32 nops = rec_ops(d);
        *(u32*)q = nops;
        q += 8;
        memcpy(q, &d.in, sizeof(d.in));
        q += align8(sizeof(d.in));
        memcpy(q, d.op, nops * sizeof(d.op[0]));
        q += align8(nops * sizeof(d.op[0]));
        memcpy(q, (const u8*)&d + offsetof(DInsn, rva), TAIL);
        q += align8(TAIL);
    }
    cc->data[func] = p;
    cc->bytes += size;
    cc->ring[(cc->head + cc->n++) % cc->count] = func;
}

bool code_load(Decompiler* dc, u32 func, FuncCode* c) {
    if (dc->an->prog->img.arch != ARCH_X64 || func >= dc->an->func_count) return load(dc, func, c);
    DcCodeCache* cc = code_cache(dc);
    if (cc && cache_get(dc, cc, func, c)) return true;
    const Rva ck = dc->cookie_check;
    if (!load(dc, func, c)) return false;
    if (cc) cache_put(cc, func, c, ck, dc->cookie_check);
    return true;
}
