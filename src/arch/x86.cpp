#include "arch/x86.h"
#include <Zydis.h>
#include <stdio.h>
#include <string.h>

static ZydisDecoder s_dec[2];       // [0] = 32-bit, [1] = 64-bit
static ZydisFormatter s_fmt;
static ZydisFormatterFunc s_print_address_abs;     // Zydis' default, called when no symbol matches

struct FmtUser {
    SymbolizeFn fn;
    void* user;
};

// Appends to a formatter string. The amalgamation doesn't contain Zycore's String.c (ZyanStringAppend), so this
// writes the vector directly: the formatter's string is a fixed-capacity view of our output buffer whose
// `size` counts the terminating NUL.
static ZyanStatus append(ZyanString* s, const char* text) {
    const ZyanUSize len = strlen(text);
    ZyanVector* v = &s->vector;
    if (v->size == 0 || v->size + len > v->capacity) return ZYAN_STATUS_INSUFFICIENT_BUFFER_SIZE;
    char* data = (char*)v->data;
    memcpy(data + v->size - 1, text, len);
    v->size += len;
    data[v->size - 1] = 0;
    return ZYAN_STATUS_SUCCESS;
}

// Formatter hook: absolute addresses (branch targets, rip-relative memory) print as symbol names when known.
static ZyanStatus print_address_abs(const ZydisFormatter* f, ZydisFormatterBuffer* buf, ZydisFormatterContext* ctx) {
    const FmtUser* u = (const FmtUser*)ctx->user_data;
    ZyanU64 addr = 0;
    if (u && u->fn && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ctx->instruction, ctx->operand, ctx->runtime_address, &addr))) {
        if (const char* name = u->fn(u->user, addr)) {
            ZYAN_CHECK(ZydisFormatterBufferAppend(buf, ZYDIS_TOKEN_SYMBOL));
            ZyanString* s = nullptr;
            ZYAN_CHECK(ZydisFormatterBufferGetString(buf, &s));
            return append(s, name);
        }
    }
    return s_print_address_abs(f, buf, ctx);
}

void x86_init() {
    ZydisDecoderInit(&s_dec[0], ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisDecoderInit(&s_dec[1], ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisFormatterInit(&s_fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    s_print_address_abs = (ZydisFormatterFunc)&print_address_abs;
    ZydisFormatterSetHook(&s_fmt, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS, (const void**)&s_print_address_abs);
}

static u8 classify(const ZydisDecodedInstruction& in) {
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_UD0:
        case ZYDIS_MNEMONIC_UD1:
        case ZYDIS_MNEMONIC_UD2:
        case ZYDIS_MNEMONIC_HLT:
            return FLOW_TRAP;
        case ZYDIS_MNEMONIC_INT:
            return in.raw.imm[0].value.u == 0x29 ? FLOW_TRAP : FLOW_NONE;     // __fastfail
        default: break;
    }
    const bool direct = in.raw.imm[0].is_relative;
    switch (in.meta.category) {
        case ZYDIS_CATEGORY_COND_BR: return FLOW_JCC;
        case ZYDIS_CATEGORY_UNCOND_BR: return direct ? FLOW_JMP : FLOW_JMP_IND;
        case ZYDIS_CATEGORY_CALL: return direct ? FLOW_CALL : FLOW_CALL_IND;
        case ZYDIS_CATEGORY_RET: return FLOW_RET;
        default: return FLOW_NONE;
    }
}

u32 x86_decode(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    *out = { rva, 1, FLOW_INVALID, 0, RVA_NONE, 0 };
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    const bool x64 = arch == ARCH_X64;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&s_dec[x64], &ctx, code, avail, &in))) return 0;
    out->len = in.length;
    out->mnemonic = (u16)in.mnemonic;
    out->flow = classify(in);

    // Target without decoding operands: relative immediate, rip-relative (x64) or absolute disp32 (x86) memory.
    const u64 next = base + rva + in.length;
    u64 target = 0;
    bool has_target = false;
    if (in.raw.imm[0].is_relative) {
        target = next + (u64)in.raw.imm[0].value.s;
        has_target = true;
    } else if ((in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 0 && in.raw.modrm.rm == 5) {
        target = x64 ? next + (u64)in.raw.disp.value : (u64)(u32)in.raw.disp.value;
        has_target = true;
    } else if (out->flow == FLOW_JMP_IND && (in.attributes & ZYDIS_ATTRIB_HAS_SIB) && in.raw.modrm.mod == 0 &&
               in.raw.sib.base == 5 && in.raw.sib.index != 4 && (1u << in.raw.sib.scale) == (x64 ? 8u : 4u)) {
        // jmp [index*4 + disp32]: absolute jump table (the classic x86 switch)
        target = (u64)(u32)in.raw.disp.value;
        has_target = true;
        out->flow = FLOW_JMP_TABLE;
    }
    if (!x64) target &= 0xFFFFFFFFull;
    if (has_target && target >= base && target - base < RVA_NONE) out->target = (Rva)(target - base);
    return in.length;
}

u32 x86_format(Arch arch, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!avail || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s_dec[arch == ARCH_X64], code, avail, &in, ops))) {
        if (avail) snprintf(buf, cap, "db 0x%02X", code[0]);
        else snprintf(buf, cap, "??");
        return 0;
    }
    FmtUser u = { sym, user };
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&s_fmt, &in, ops, in.operand_count_visible, buf, cap, va, &u)))
        snprintf(buf, cap, "%s ?", ZydisMnemonicGetString(in.mnemonic));
    return in.length;
}

u8 x86_mem_access(Arch arch, const u8* code, u32 avail) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s_dec[arch == ARCH_X64], code, avail, &in, ops))) return MEM_NONE;
    for (u32 i = 0; i < in.operand_count; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type != ZYDIS_OPERAND_TYPE_MEMORY) continue;
        const bool riprel = op.mem.base == ZYDIS_REGISTER_RIP || op.mem.base == ZYDIS_REGISTER_EIP;
        const bool absolute = op.mem.base == ZYDIS_REGISTER_NONE && op.mem.index == ZYDIS_REGISTER_NONE;
        if (!riprel && !absolute) continue;
        if (op.mem.type == ZYDIS_MEMOP_TYPE_AGEN || in.mnemonic == ZYDIS_MNEMONIC_LEA) return MEM_OFFSET;
        return (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) ? MEM_WRITE : MEM_READ;
    }
    return MEM_NONE;
}

bool x86_is_jump_above(u16 mnemonic) {
    return mnemonic == ZYDIS_MNEMONIC_JNBE;
}

bool x86_cmp_imm(Arch arch, const u8* code, u32 avail, u64* imm) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s_dec[arch == ARCH_X64], code, avail, &in, ops))) return false;
    if (in.mnemonic != ZYDIS_MNEMONIC_CMP || in.operand_count_visible != 2) return false;
    if (ops[0].type != ZYDIS_OPERAND_TYPE_REGISTER || ops[1].type != ZYDIS_OPERAND_TYPE_IMMEDIATE) return false;
    *imm = ops[1].imm.value.u;
    return true;
}

const char* x86_mnemonic_name(u16 mnemonic) {
    const char* s = ZydisMnemonicGetString((ZydisMnemonic)mnemonic);
    return s ? s : "?";
}

static u8 gpr_family(ZydisRegister r) {
    const ZydisRegister big = ZydisRegisterGetLargestEnclosing(ZYDIS_MACHINE_MODE_LEGACY_32, r);
    return big >= ZYDIS_REGISTER_EAX && big <= ZYDIS_REGISTER_EDI ? (u8)(big - ZYDIS_REGISTER_EAX) : 0xFF;
}

bool x86_reg_use(Arch arch, const u8* code, u32 avail, X86RegUse* out) {
    *out = { 0, 0xFF, MEM_NONE, 0xFF, 0xFF, 0, 0 };
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (arch != ARCH_X86 || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s_dec[0], code, avail, &in, ops))) return false;
    for (u32 i = 0; i < in.operand_count; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
            const u8 f = gpr_family(op.reg.value);
            if (f != 0xFF) out->written |= (u8)(1u << f);
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && i < in.operand_count_visible && op.mem.index == ZYDIS_REGISTER_NONE &&
                   op.mem.base != ZYDIS_REGISTER_NONE && out->mem_base == 0xFF) {
            out->mem_base = gpr_family(op.mem.base);
            out->mem_disp = op.mem.disp.value;
            out->mem_access = op.mem.type == ZYDIS_MEMOP_TYPE_AGEN || in.mnemonic == ZYDIS_MNEMONIC_LEA ? MEM_OFFSET
                            : (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE) ? MEM_WRITE : MEM_READ;
        }
    }
    if (in.operand_count_visible == 2 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        const u8 dst = gpr_family(ops[0].reg.value);
        if (in.mnemonic == ZYDIS_MNEMONIC_ADD && ops[1].type == ZYDIS_OPERAND_TYPE_IMMEDIATE) {
            out->add_reg = dst;
            out->add_imm = ops[1].imm.value.s;
        } else if (in.mnemonic == ZYDIS_MNEMONIC_LEA && out->mem_base == dst) {
            out->add_reg = dst;
            out->add_imm = out->mem_disp;
        }
    }
    if (in.mnemonic == ZYDIS_MNEMONIC_POP && in.operand_count_visible == 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER)
        out->pop_reg = gpr_family(ops[0].reg.value);
    return true;
}

bool x86_imm_operand(Arch arch, const u8* code, u32 avail, u64* imm) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&s_dec[arch == ARCH_X64], code, avail, &in, ops))) return false;
    if (in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_PUSH) return false;
    for (u32 i = 0; i < in.operand_count_visible; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type != ZYDIS_OPERAND_TYPE_IMMEDIATE || op.imm.is_relative || in.raw.imm[0].size < 32) continue;
        *imm = arch == ARCH_X64 ? op.imm.value.u : op.imm.value.u & 0xFFFFFFFFull;
        return true;
    }
    return false;
}
static u8 gpr_index(ZydisMachineMode mode, ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return 0xFF;
    const ZydisRegister e = ZydisRegisterGetLargestEnclosing(mode, r);
    const ZydisRegisterClass c = ZydisRegisterGetClass(e);
    if (c != ZYDIS_REGCLASS_GPR64 && c != ZYDIS_REGCLASS_GPR32) return 0xFF;
    const ZyanI8 id = ZydisRegisterGetId(e);
    return id >= 0 && id < 16 ? (u8)id : 0xFF;
}

bool x86_reg_ops(Arch arch, const u8* code, u32 avail, X86RegOps* out) {
    *out = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0 };
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const ZydisDecoder* dec = &s_dec[arch == ARCH_X64];
    if (!avail || !ZYAN_SUCCESS(ZydisDecoderDecodeFull(dec, code, avail, &in, ops))) return false;
    const ZydisMachineMode mode = dec->machine_mode;
    bool mem_seen = false;
    for (u32 i = 0; i < in.operand_count; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type == ZYDIS_OPERAND_TYPE_REGISTER && (op.actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
            const u8 g = gpr_index(mode, op.reg.value);
            if (g != 0xFF) out->written |= (u16)(1u << g);
        } else if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && !mem_seen && op.visibility == ZYDIS_OPERAND_VISIBILITY_EXPLICIT) {
            mem_seen = true;
            out->mem_base = gpr_index(mode, op.mem.base);
            out->mem_index = gpr_index(mode, op.mem.index);
            out->mem_disp = op.mem.disp.value;
        }
    }
    const u32 nvis = in.operand_count_visible;
    const bool reg0 = nvis >= 1 && ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER;
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_MOV: case ZYDIS_MNEMONIC_MOVZX: case ZYDIS_MNEMONIC_MOVSX: case ZYDIS_MNEMONIC_MOVSXD:
        case ZYDIS_MNEMONIC_LEA:
            if (nvis != 2) break;
            if (reg0) {
                out->dst = gpr_index(mode, ops[0].reg.value);
                if (ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && in.mnemonic == ZYDIS_MNEMONIC_MOV)
                    out->src = gpr_index(mode, ops[1].reg.value);
            } else if (ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY && ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                out->store_src = gpr_index(mode, ops[1].reg.value);
            }
            break;
        case ZYDIS_MNEMONIC_POP:
            if (reg0) out->dst = gpr_index(mode, ops[0].reg.value);
            break;
        case ZYDIS_MNEMONIC_CALL: case ZYDIS_MNEMONIC_JMP:
            if (reg0) out->call_reg = gpr_index(mode, ops[0].reg.value);
            break;
        default: break;
    }
    return true;
}
