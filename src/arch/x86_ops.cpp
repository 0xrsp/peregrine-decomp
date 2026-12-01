// Operand-level decode on top of Zydis (see x86_ops.h). Own decoders: initialized once on first use (C++ magic
// statics are thread-safe), read-only afterwards.
#include "arch/x86_ops.h"
#include <Zydis.h>
#include <string.h>

struct OpsDecoders {
    ZydisDecoder dec[2];        // [0] = 32-bit, [1] = 64-bit
};

static const OpsDecoders* decoders() {
    static const OpsDecoders d = [] {
        OpsDecoders o;
        ZydisDecoderInit(&o.dec[0], ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
        ZydisDecoderInit(&o.dec[1], ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
        return o;
    }();
    return &d;
}

static u8 gpr_of(ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return GPR_NONE;
    if (r == ZYDIS_REGISTER_RIP || r == ZYDIS_REGISTER_EIP || r == ZYDIS_REGISTER_IP) return GPR_IP;
    const ZydisRegister big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LONG_64, r);
    if (big >= ZYDIS_REGISTER_RAX && big <= ZYDIS_REGISTER_R15) return (u8)(big - ZYDIS_REGISTER_RAX);
    return GPR_OTHER;
}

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

bool x86_decode_ops(Arch arch, const u8* code, u32 avail, u64 va, X86Ins* out) {
    memset(out, 0, sizeof(*out));
    if (!avail) return false;
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const bool x64 = arch == ARCH_X64;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&decoders()->dec[x64], code, avail, &in, ops))) return false;
    out->len = in.length;
    out->mnemonic = (u16)in.mnemonic;
    out->kind = kind_of(in.mnemonic, &out->cond);
    out->op_size = (u8)(in.operand_width / 8);
    out->visible = in.operand_count_visible;
    u32 n = 0;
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
                    o.disp &= 0xFFFFFFFF;        // absolute disp32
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
        ++n;
    }
    out->op_count = (u8)n;
    return true;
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
