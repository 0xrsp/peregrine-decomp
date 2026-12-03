// Operand-level decode on top of Zydis (see x86_ops.h). Own decoders: initialized once on first use (C++ magic
// statics are thread-safe), read-only afterwards.
#include "arch/x86_ops.h"
#include "arch/x86_fast.h"
#include "arch/zyd.h"
#include <string.h>

namespace {
struct OpsDecoders {
    ZydisDecoder dec[3];        // [0] = 32-bit, [1] = 64-bit, [2] = 16-bit real mode
};
}  // namespace

static const OpsDecoders* decoders() {
    static const OpsDecoders d = [] {
        OpsDecoders o;
        ZydisDecoderInit(&o.dec[0], ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
        ZydisDecoderInit(&o.dec[1], ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        ZydisDecoderInit(&o.dec[2], ZYDIS_MACHINE_MODE_REAL_16, ZYDIS_STACK_WIDTH_16);
        return o;
    }();
    return &d;
}

static u8 gpr_slow(ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return GPR_NONE;
    if (r == ZYDIS_REGISTER_RIP || r == ZYDIS_REGISTER_EIP || r == ZYDIS_REGISTER_IP) return GPR_IP;
    const ZydisRegister big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    if (big >= ZYDIS_REGISTER_RAX && big <= ZYDIS_REGISTER_R15) return (u8)(big - ZYDIS_REGISTER_RAX);
    return GPR_OTHER;
}

namespace {
struct OpsGprTable {
    u8 gpr[ZYDIS_REGISTER_MAX_VALUE + 1];
};
}  // namespace

static OpsGprTable make_gpr_table() {
    OpsGprTable t;
    for (u32 r = 0; r <= ZYDIS_REGISTER_MAX_VALUE; ++r) t.gpr[r] = gpr_slow((ZydisRegister)r);
    return t;
}

static const OpsGprTable s_gpr = make_gpr_table();     // before main: Zydis' register tables are constant data

static u8 gpr_of(ZydisRegister r) { return (u32)r <= ZYDIS_REGISTER_MAX_VALUE ? s_gpr.gpr[r] : gpr_slow(r); }

static u8 kind_of(ZydisMnemonic m, u8* cond) {
    *cond = XCC_OTHER;
    switch (m) {
        case ZYDIS_MNEMONIC_MOV: return X86K_MOV;
        case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD: return X86K_MOVSX;
        case ZYDIS_MNEMONIC_MOVZX: return X86K_MOVZX;
        case ZYDIS_MNEMONIC_LEA: return X86K_LEA;
        case ZYDIS_MNEMONIC_ADD: return X86K_ADD;
        case ZYDIS_MNEMONIC_SUB: return X86K_SUB;
        case ZYDIS_MNEMONIC_AND: return X86K_AND;
        case ZYDIS_MNEMONIC_OR: return X86K_OR;
        case ZYDIS_MNEMONIC_XOR: return X86K_XOR;
        case ZYDIS_MNEMONIC_CMP: return X86K_CMP;
        case ZYDIS_MNEMONIC_TEST: return X86K_TEST;
        case ZYDIS_MNEMONIC_PUSH: return X86K_PUSH;
        case ZYDIS_MNEMONIC_POP: return X86K_POP;
        case ZYDIS_MNEMONIC_CALL: return X86K_CALL;
        case ZYDIS_MNEMONIC_JMP: return X86K_JMP;
        case ZYDIS_MNEMONIC_RET: return X86K_RET;
        case ZYDIS_MNEMONIC_INC: return X86K_INC;
        case ZYDIS_MNEMONIC_DEC: return X86K_DEC;
        case ZYDIS_MNEMONIC_SHL: return X86K_SHL;
        case ZYDIS_MNEMONIC_ENTER: return X86K_ENTER;
        case ZYDIS_MNEMONIC_LEAVE: return X86K_LEAVE;
        case ZYDIS_MNEMONIC_NOP: return X86K_NOP;
        case ZYDIS_MNEMONIC_PUSHA: case ZYDIS_MNEMONIC_PUSHAD: return X86K_PUSHA;
        case ZYDIS_MNEMONIC_POPA: case ZYDIS_MNEMONIC_POPAD: return X86K_POPA;
        case ZYDIS_MNEMONIC_PUSHF: case ZYDIS_MNEMONIC_PUSHFD: case ZYDIS_MNEMONIC_PUSHFQ: return X86K_PUSHF;
        case ZYDIS_MNEMONIC_POPF: case ZYDIS_MNEMONIC_POPFD: case ZYDIS_MNEMONIC_POPFQ: return X86K_POPF;
        case ZYDIS_MNEMONIC_XCHG: return X86K_XCHG;
        case ZYDIS_MNEMONIC_INT3: return X86K_INT3;
        case ZYDIS_MNEMONIC_CBW: case ZYDIS_MNEMONIC_CWDE: case ZYDIS_MNEMONIC_CDQE: return X86K_CDQE;
        case ZYDIS_MNEMONIC_JNBE: *cond = XCC_A; return X86K_JCC;
        case ZYDIS_MNEMONIC_JNB: *cond = XCC_AE; return X86K_JCC;
        case ZYDIS_MNEMONIC_JB: *cond = XCC_B; return X86K_JCC;
        case ZYDIS_MNEMONIC_JBE: *cond = XCC_BE; return X86K_JCC;
        case ZYDIS_MNEMONIC_JZ: *cond = XCC_E; return X86K_JCC;
        case ZYDIS_MNEMONIC_JNZ: *cond = XCC_NE; return X86K_JCC;
        case ZYDIS_MNEMONIC_JNLE: *cond = XCC_G; return X86K_JCC;
        case ZYDIS_MNEMONIC_JNL: *cond = XCC_GE; return X86K_JCC;
        case ZYDIS_MNEMONIC_JL: *cond = XCC_L; return X86K_JCC;
        case ZYDIS_MNEMONIC_JLE: *cond = XCC_LE; return X86K_JCC;
        case ZYDIS_MNEMONIC_JO: case ZYDIS_MNEMONIC_JNO: case ZYDIS_MNEMONIC_JS: case ZYDIS_MNEMONIC_JNS:
        case ZYDIS_MNEMONIC_JP: case ZYDIS_MNEMONIC_JNP: case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:
        case ZYDIS_MNEMONIC_JRCXZ: case ZYDIS_MNEMONIC_LOOP: case ZYDIS_MNEMONIC_LOOPE: case ZYDIS_MNEMONIC_LOOPNE:
            return X86K_JCC;
        default: return X86K_OTHER;
    }
}

static bool x86_decode_ops_zydis(Arch arch, const u8* code, u32 avail, u64 va, X86Ins* out) {
    memset(out, 0, sizeof(*out));
    if (!avail) return false;
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const bool x64 = arch == ARCH_X64;
    const u32 di = x64 ? 1 : arch == ARCH_X86_16 ? 2 : 0;
    if (!zyd_decode_ops(&decoders()->dec[di], code, avail, &in, ops)) return false;
    out->len = in.length;
    out->mnemonic = (u16)in.mnemonic;
    out->kind = kind_of(in.mnemonic, &out->cond);
    out->op_size = (u8)(in.operand_width / 8);
    u32 n = 0, vis = 0;
    for (u32 i = 0; i < in.operand_count && n < ARRAY_COUNT(out->ops); ++i) {
        const ZydisDecodedOperand& z = ops[i];
        X86Op& o = out->ops[n];
        o.size = (u8)(z.size / 8);
        o.access = (u8)(((z.actions & ZYDIS_OPERAND_ACTION_MASK_READ) ? XACC_READ : 0) |
                        ((z.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) ? XACC_WRITE : 0));
        o.hidden = z.visibility != ZYDIS_OPERAND_VISIBILITY_EXPLICIT;
        o.base = o.index = GPR_NONE;
        o.reg = GPR_NONE;
        switch (z.type) {
            case ZYDIS_OPERAND_TYPE_REGISTER:
                o.type = XOP_REG;
                o.reg = gpr_of(z.reg.value);
                break;
            case ZYDIS_OPERAND_TYPE_MEMORY:
                o.type = XOP_MEM;
                o.base = gpr_of(z.mem.base);
                o.index = gpr_of(z.mem.index);
                o.scale = o.index == GPR_NONE ? 0 : z.mem.scale;
                o.seg = z.mem.segment == ZYDIS_REGISTER_FS ? XSEG_FS : z.mem.segment == ZYDIS_REGISTER_GS ? XSEG_GS
                        : (z.mem.segment == ZYDIS_REGISTER_NONE || z.mem.segment == ZYDIS_REGISTER_DS ||
                           z.mem.segment == ZYDIS_REGISTER_SS || z.mem.segment == ZYDIS_REGISTER_ES) ? XSEG_NONE : XSEG_OTHER;
                o.agen = z.mem.type == ZYDIS_MEMOP_TYPE_AGEN || in.mnemonic == ZYDIS_MNEMONIC_LEA;
                o.disp = z.mem.disp.has_displacement ? z.mem.disp.value : 0;
                if (o.base == GPR_IP) {
                    o.disp = (i64)(va + in.length + (u64)o.disp);
                    if (!x64) o.disp &= 0xFFFFFFFF;
                } else if (!x64 && o.base == GPR_NONE && o.index == GPR_NONE) {
                    o.disp &= arch == ARCH_X86_16 && in.address_width == 16 ? 0xFFFF : 0xFFFFFFFF;
                }
                break;
            case ZYDIS_OPERAND_TYPE_IMMEDIATE:
                o.type = XOP_IMM;
                o.imm = z.imm.is_signed ? (u64)z.imm.value.s : z.imm.value.u;
                if (z.imm.is_relative) o.imm = va + in.length + o.imm;
                if (!x64 && z.imm.is_relative) o.imm &= 0xFFFFFFFF;
                break;
            default:
                continue;       // pointer operands (far jmp / call): ignored
        }
        if (i < in.operand_count_visible) ++vis;
        ++n;
    }
    out->visible = (u8)vis;
    out->op_count = (u8)n;
    return true;
}

bool x86_decode_ops(Arch arch, const u8* code, u32 avail, u64 va, X86Ins* out) {
    if (arch == ARCH_X64 && x86_fast_decode_ops64(code, avail, va, out)) return true;
    return x86_decode_ops_zydis(arch, code, avail, va, out);
}

bool x86_decode_ops64_zydis(const u8* code, u32 avail, u64 va, X86Ins* out) {
    return x86_decode_ops_zydis(ARCH_X64, code, avail, va, out);
}

bool x86_decode_at(const Image* img, Rva rva, X86Ins* out) {
    if (rva >= img->mem_size) return false;
    const u32 left = img->mem_size - rva;
    return x86_decode_ops(img->arch, img->mem + rva, left < 15 ? left : 15, img->base + rva, out);
}

bool x86_writes_gpr(const X86Ins* in, u8 gpr) {
    for (u32 i = 0; i < in->op_count; ++i)
        if (in->ops[i].type == XOP_REG && in->ops[i].reg == gpr && (in->ops[i].access & XACC_WRITE)) return true;
    return false;
}

// One-byte opcodes with a ModRM byte (bit per opcode).
static bool modrm_1byte(u8 op) {
    if (op < 0x40) return (op & 7) < 4;                         // ALU r/m forms
    switch (op) {
        case 0x62: case 0x63: case 0x69: case 0x6B: case 0xC0: case 0xC1: case 0xC4: case 0xC5: case 0xC6: case 0xC7:
        case 0xD0: case 0xD1: case 0xD2: case 0xD3: case 0xF6: case 0xF7: case 0xFE: case 0xFF:
            return true;
        default:
            return (op >= 0x80 && op <= 0x8F) || (op >= 0xD8 && op <= 0xDF);
    }
}

// Byte-level screen (the bytes were decoded once already; this only walks prefixes / opcode / ModRM).
bool x86_may_use_stack(Arch arch, const u8* code, u32 avail) {
    if (arch == ARCH_X86_16) return true;
    const bool x64 = arch == ARCH_X64;
    u32 i = 0;
    bool has_67 = false;
    while (i < avail && i < 14) {                               // legacy prefixes
        const u8 c = code[i];
        if (c == 0x67) has_67 = true;
        if (c == 0x66 || c == 0x67 || c == 0xF0 || c == 0xF2 || c == 0xF3 || c == 0x2E || c == 0x36 || c == 0x3E ||
            c == 0x26 || c == 0x64 || c == 0x65) ++i;
        else break;
    }
    bool has_rex = false;
    if (x64 && i < avail && (code[i] & 0xF0) == 0x40) { has_rex = true; ++i; }     // REX
    if (i >= avail) return true;
    const u8 op = code[i++];
    bool modrm;
    if (op == 0x0F) {
        if (i >= avail) return true;
        const u8 op2 = code[i++];
        if (op2 == 0x38 || op2 == 0x3A) {
            ++i;                                                // three-byte maps: always ModRM
            modrm = true;
        } else {
            if (op2 == 0xA0 || op2 == 0xA1 || op2 == 0xA8 || op2 == 0xA9 || op2 == 0x34 || op2 == 0x35) return true;  // push / pop fs, gs; sysenter / sysexit
            if (op2 >= 0xC8 && op2 <= 0xCF) return (op2 & 7) == 4 || (op2 & 7) == 5;      // bswap esp / ebp
            modrm = !(op2 == 0x05 || op2 == 0x06 || op2 == 0x07 || op2 == 0x08 || op2 == 0x09 || op2 == 0x0B ||
                      op2 == 0x0E || (op2 >= 0x30 && op2 <= 0x37) || op2 == 0x77 || (op2 >= 0x80 && op2 <= 0x8F) ||
                      op2 == 0xA2 || op2 == 0xAA);
        }
    } else {
        if ((op & 0xF0) == 0x50 || op == 0x60 || op == 0x61 || op == 0x68 || op == 0x6A || op == 0x8F || op == 0x9C ||
            op == 0x9D || op == 0x9A || op == 0xC2 || op == 0xC3 || op == 0xCA || op == 0xCB || op == 0xC8 || op == 0xC9 ||
            op == 0xE8 || op == 0xCF)
            return true;                                        // push / pop / call / ret / iret / enter / leave
        if (!x64 && (op == 0x06 || op == 0x07 || op == 0x0E || op == 0x16 || op == 0x17 || op == 0x1E || op == 0x1F))
            return true;                                        // push / pop es, cs, ss, ds
        if (op == 0x62 || op == 0xC4 || op == 0xC5) return true;     // EVEX / VEX (or BOUND / LES / LDS): unsure
        if ((op & 0xF8) == 0xB8 || (op >= 0xA0 && op <= 0xA3)) return true;     // mov reg, imm; mov eax, [moffs]
        if (has_rex && (op == 0xB4 || op == 0xB5)) return true;                 // mov spl/bpl, imm8
        if ((op & 0xF8) == 0x90) return (op & 7) == 4 || (op & 7) == 5;         // xchg eax, esp / ebp
        if (!x64 && (op & 0xF0) == 0x40) return (op & 7) == 4 || (op & 7) == 5;   // inc / dec esp / ebp
        modrm = modrm_1byte(op);
        if (op == 0xFF && i < avail) {
            const u8 r = (code[i] >> 3) & 7;
            if (r == 2 || r == 3 || r == 6) return true;        // call / call far / push r/m
        }
    }
    if (!modrm) return false;
    if (!x64 && has_67) return true;                            // 16-bit ModRM addressing ([bp+si/di/disp])
    if (i >= avail) return true;
    const u8 m = code[i];
    const u8 mod = m >> 6, reg = (m >> 3) & 7, rm = m & 7;
    if (reg == 4 || reg == 5) return true;                      // rsp / rbp (or r12 / r13, ah / ch: harmless)
    if (mod == 3) return rm == 4 || rm == 5;
    if (rm == 4) {
        if (i + 1 >= avail) return true;
        const u8 sib = code[i + 1];
        const u8 base = sib & 7, index = (sib >> 3) & 7;
        return base == 4 || base == 5 || index == 5;
    }
    return rm == 5 && mod != 0;                                 // [rbp + disp]; mod 0 rm 5 is rip-relative / absolute
}

bool x86_is_unusual(u16 mnemonic) {
    switch ((ZydisMnemonic)mnemonic) {
        case ZYDIS_MNEMONIC_IN: case ZYDIS_MNEMONIC_INSB: case ZYDIS_MNEMONIC_INSD: case ZYDIS_MNEMONIC_INSW:
        case ZYDIS_MNEMONIC_OUT: case ZYDIS_MNEMONIC_OUTSB: case ZYDIS_MNEMONIC_OUTSD: case ZYDIS_MNEMONIC_OUTSW:
        case ZYDIS_MNEMONIC_HLT: case ZYDIS_MNEMONIC_CLI: case ZYDIS_MNEMONIC_STI: case ZYDIS_MNEMONIC_IRET:
        case ZYDIS_MNEMONIC_IRETD: case ZYDIS_MNEMONIC_IRETQ: case ZYDIS_MNEMONIC_LDS: case ZYDIS_MNEMONIC_LES:
        case ZYDIS_MNEMONIC_LFS: case ZYDIS_MNEMONIC_LGS: case ZYDIS_MNEMONIC_LSS: case ZYDIS_MNEMONIC_ARPL:
        case ZYDIS_MNEMONIC_BOUND: case ZYDIS_MNEMONIC_INTO: case ZYDIS_MNEMONIC_AAA: case ZYDIS_MNEMONIC_AAS:
        case ZYDIS_MNEMONIC_DAA: case ZYDIS_MNEMONIC_DAS: case ZYDIS_MNEMONIC_AAM: case ZYDIS_MNEMONIC_AAD:
        case ZYDIS_MNEMONIC_SALC: case ZYDIS_MNEMONIC_XLAT: case ZYDIS_MNEMONIC_INT1: case ZYDIS_MNEMONIC_SYSEXIT:
        case ZYDIS_MNEMONIC_SYSRET: case ZYDIS_MNEMONIC_SYSENTER: case ZYDIS_MNEMONIC_LOOP: case ZYDIS_MNEMONIC_LOOPE:
        case ZYDIS_MNEMONIC_LOOPNE: case ZYDIS_MNEMONIC_JCXZ: case ZYDIS_MNEMONIC_JECXZ:
        case ZYDIS_MNEMONIC_CMC:
        case ZYDIS_MNEMONIC_ENTER: case ZYDIS_MNEMONIC_PUSHA: case ZYDIS_MNEMONIC_POPA: case ZYDIS_MNEMONIC_PUSHAD:
        case ZYDIS_MNEMONIC_POPAD: case ZYDIS_MNEMONIC_CLTS: case ZYDIS_MNEMONIC_INVD: case ZYDIS_MNEMONIC_WBINVD:
        case ZYDIS_MNEMONIC_RDMSR: case ZYDIS_MNEMONIC_WRMSR: case ZYDIS_MNEMONIC_LGDT: case ZYDIS_MNEMONIC_LIDT:
        case ZYDIS_MNEMONIC_LLDT: case ZYDIS_MNEMONIC_LTR:
        case ZYDIS_MNEMONIC_UD0: case ZYDIS_MNEMONIC_UD1:
            return true;
        default:
            return false;
    }
}
