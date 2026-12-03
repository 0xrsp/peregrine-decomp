#include "arch/x86.h"
#include "arch/x86_fast.h"
#include "arch/zyd.h"
#include <stdio.h>
#include <string.h>

static ZydisDecoder s_dec[3];       // [0] = 32-bit, [1] = 64-bit, [2] = 16-bit real mode
static ZydisFormatter s_fmt;
static ZydisFormatterFunc s_print_address_abs;     // Zydis' default, called when no symbol matches

static const ZydisDecoder* decoder(Arch arch) {
    return &s_dec[arch == ARCH_X64 ? 1 : arch == ARCH_X86_16 ? 2 : 0];
}

namespace {
struct FmtUser {
    SymbolizeFn fn;
    void* user;
    u64 cs_base;        // real mode: Zydis computes 16-bit offsets, symbols are looked up by linear address
    bool real_mode;
    bool cs_known;      // real mode: CS tracked by the analysis (near branches wrap inside its 64 KiB)
};
}  // namespace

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
    const bool branch = ctx->operand->type == ZYDIS_OPERAND_TYPE_IMMEDIATE && ctx->operand->imm.is_relative;
    bool ok = false;
    if (u && u->real_mode && branch && !u->cs_known) {
        // Same rule as x86_decode: linear next + displacement (Zydis would truncate to the 16-bit IP).
        addr = (u->cs_base + ctx->runtime_address + ctx->instruction->length + (u64)ctx->operand->imm.value.s) & 0xFFFFFFFFull;
        ok = true;
    } else if (u && ZYAN_SUCCESS(ZydisCalcAbsoluteAddress(ctx->instruction, ctx->operand, ctx->runtime_address, &addr))) {
        addr += u->cs_base;
        ok = true;
    }
    if (ok) {
        if (const char* name = u->fn ? u->fn(u->user, addr) : nullptr) {
            ZYAN_CHECK(ZydisFormatterBufferAppend(buf, ZYDIS_TOKEN_SYMBOL));
            ZyanString* s = nullptr;
            ZYAN_CHECK(ZydisFormatterBufferGetString(buf, &s));
            return append(s, name);
        }
        // Real-mode branch targets print as linear addresses, like the listing; memory offsets stay segment-relative.
        if (u->real_mode && branch) {
            char text[24];
            snprintf(text, sizeof(text), "0x%llX", (unsigned long long)addr);
            ZYAN_CHECK(ZydisFormatterBufferAppend(buf, ZYDIS_TOKEN_ADDRESS_ABS));
            ZyanString* s = nullptr;
            ZYAN_CHECK(ZydisFormatterBufferGetString(buf, &s));
            return append(s, text);
        }
    }
    return s_print_address_abs(f, buf, ctx);
}

void x86_init() {
    ZydisDecoderInit(&s_dec[0], ZYDIS_MACHINE_MODE_LEGACY_32, ZYDIS_STACK_WIDTH_32);
    ZydisDecoderInit(&s_dec[1], ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);
    ZydisDecoderInit(&s_dec[2], ZYDIS_MACHINE_MODE_REAL_16, ZYDIS_STACK_WIDTH_16);
    ZydisFormatterInit(&s_fmt, ZYDIS_FORMATTER_STYLE_INTEL);
    s_print_address_abs = (ZydisFormatterFunc)&print_address_abs;
    ZydisFormatterSetHook(&s_fmt, ZYDIS_FORMATTER_FUNC_PRINT_ADDRESS_ABS, (const void**)&s_print_address_abs);
}

// jmp / call ptr16:16 (EA / 9A): the only direct far transfers. Zydis keeps the offset in imm[0], the segment in imm[1].
static bool is_far_direct(const ZydisDecodedInstruction& in) {
    return in.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR && in.raw.imm[1].size != 0;
}

static u8 classify(const ZydisDecodedInstruction& in) {
    switch (in.mnemonic) {
        case ZYDIS_MNEMONIC_INT3:
        case ZYDIS_MNEMONIC_UD0:
        case ZYDIS_MNEMONIC_UD1:
        case ZYDIS_MNEMONIC_UD2:
        case ZYDIS_MNEMONIC_HLT:
            return FLOW_TRAP;
        case ZYDIS_MNEMONIC_INT: {
            const u64 n = in.raw.imm[0].value.u;
            if (in.machine_mode == ZYDIS_MACHINE_MODE_REAL_16)       // BIOS boot failure / bootstrap, DOS exit
                return n == 0x18 || n == 0x19 || n == 0x20 ? FLOW_TRAP : FLOW_NONE;
            return n == 0x29 ? FLOW_TRAP : FLOW_NONE;               // __fastfail
        }
        case ZYDIS_MNEMONIC_IRET:
        case ZYDIS_MNEMONIC_IRETD:
        case ZYDIS_MNEMONIC_IRETQ:
            return FLOW_RET;
        default: break;
    }
    const bool direct = in.raw.imm[0].is_relative || is_far_direct(in);
    switch (in.meta.category) {
        case ZYDIS_CATEGORY_COND_BR: return FLOW_JCC;
        case ZYDIS_CATEGORY_UNCOND_BR: return direct ? FLOW_JMP : FLOW_JMP_IND;
        case ZYDIS_CATEGORY_CALL: return direct ? FLOW_CALL : FLOW_CALL_IND;
        case ZYDIS_CATEGORY_RET: return FLOW_RET;
        default: return FLOW_NONE;
    }
}

u64 x86_rm_cs_base(u64 linear) {
    return linear & ~0xFFFFull;
}

u32 x86_decode(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    return x86_decode_cs(arch, code, avail, base, rva, X86_CS_UNKNOWN, out);
}

bool x86_far_target(Arch arch, const u8* code, u32 avail, u16* seg, u32* off) {
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder(arch), &ctx, code, avail, &in)) || !is_far_direct(in))
        return false;
    *off = (u32)in.raw.imm[0].value.u;
    *seg = (u16)in.raw.imm[1].value.u;
    return true;
}

static u32 x86_decode_cs_zydis(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, u64 cs_base, Insn* out) {
    *out = { rva, 1, FLOW_INVALID, 0, RVA_NONE, 0 };
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    const bool x64 = arch == ARCH_X64;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder(arch), &ctx, code, avail, &in))) return 0;
    out->len = in.length;
    out->mnemonic = (u16)in.mnemonic;
    out->flow = classify(in);

    // Target without decoding operands: relative immediate, rip-relative (x64) or absolute disp32 (x86) memory.
    const u64 next = base + rva + in.length;
    u64 target = 0;
    bool has_target = false;
    if (arch == ARCH_X86_16) {
        // Real mode: near targets are CS offsets (a 16-bit IP wraps inside the 64 KiB segment when CS is known,
        // else linear next + displacement), far ones are seg:off; absolute memory operands are DS offsets, taken
        // from the 64 KiB-aligned window of the instruction (tiny model, boot code, ROMs).
        const bool cs_known = cs_base != X86_CS_UNKNOWN;
        const u64 data_base = cs_known ? cs_base : x86_rm_cs_base(base + rva);
        if (in.raw.imm[0].is_relative) {
            if (cs_known) {
                const u64 off = next - cs_base + (u64)in.raw.imm[0].value.s;
                target = cs_base + (in.operand_width == 16 ? off & 0xFFFF : off & 0xFFFFFFFF);
            } else {
                target = next + (u64)in.raw.imm[0].value.s;
            }
            has_target = true;
        } else if (is_far_direct(in)) {
            target = ((u64)(u16)in.raw.imm[1].value.u << 4) + (u32)in.raw.imm[0].value.u;
            has_target = true;
        } else if ((in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 0 &&
                   in.raw.modrm.rm == (in.address_width == 16 ? 6 : 5) && !(in.attributes & ZYDIS_ATTRIB_HAS_SIB)) {
            target = data_base + (in.address_width == 16 ? (u64)(u16)in.raw.disp.value : (u64)(u32)in.raw.disp.value);
            has_target = true;
        } else if (out->flow == FLOW_JMP_IND && in.address_width == 16 && in.meta.branch_type == ZYDIS_BRANCH_TYPE_NEAR &&
                   (in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 2 &&
                   (in.raw.modrm.rm == 7 || in.raw.modrm.rm == 4 || in.raw.modrm.rm == 5)) {
            // jmp [bx / si / di + table]: near jump table of 16-bit offsets (Turbo C / MSC switch)
            target = data_base + (u64)(u16)in.raw.disp.value;
            has_target = true;
            out->flow = FLOW_JMP_TABLE;
        }
    } else if (in.raw.imm[0].is_relative) {
        target = next + (u64)in.raw.imm[0].value.s;
        has_target = true;
    } else if ((in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && in.raw.modrm.mod == 0 && in.raw.modrm.rm == 5 &&
               in.mnemonic != ZYDIS_MNEMONIC_NOP && in.address_width != 16 &&
               !(in.attributes & (ZYDIS_ATTRIB_HAS_SEGMENT_FS | ZYDIS_ATTRIB_HAS_SEGMENT_GS))) {
        target = x64 ? next + (u64)in.raw.disp.value : (u64)(u32)in.raw.disp.value;
        if (x64 && in.address_width == 32) target &= 0xFFFFFFFFull;
        has_target = true;
    } else if (out->flow == FLOW_JMP_IND && (in.attributes & ZYDIS_ATTRIB_HAS_SIB) && in.raw.modrm.mod == 0 &&
               in.raw.sib.base == 5 && (in.raw.sib.index != 4 || (x64 && in.raw.rex.X)) &&
               (1u << in.raw.sib.scale) == (x64 ? 8u : 4u)) {
        // jmp [index*4 + disp32]: absolute jump table (the classic x86 switch)
        target = x64 ? (u64)in.raw.disp.value : (u64)(u32)in.raw.disp.value;
        has_target = true;
        out->flow = FLOW_JMP_TABLE;
    }
    if (!x64) target &= 0xFFFFFFFFull;
    if (has_target && target >= base && target - base < RVA_NONE) out->target = (Rva)(target - base);
    return in.length;
}

u32 x86_decode_cs(Arch arch, const u8* code, u32 avail, u64 base, Rva rva, u64 cs_base, Insn* out) {
    if (arch == ARCH_X64) {
        u32 flen = 0;
        if (x86_fast_decode64(code, avail, base, rva, out, &flen)) return flen;
    }
    return x86_decode_cs_zydis(arch, code, avail, base, rva, cs_base, out);
}

u32 x86_decode64_zydis(const u8* code, u32 avail, u64 base, Rva rva, Insn* out) {
    return x86_decode_cs_zydis(ARCH_X64, code, avail, base, rva, X86_CS_UNKNOWN, out);
}

u32 x86_format(Arch arch, const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    return x86_format_cs(arch, code, avail, va, X86_CS_UNKNOWN, buf, cap, sym, user);
}

static u32 x86_format_cs_zydis(Arch arch, const u8* code, u32 avail, u64 va, u64 cs, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!zyd_decode_visible(decoder(arch), code, avail, &in, ops)) {
        if (avail) snprintf(buf, cap, "db 0x%02X", code[0]);
        else snprintf(buf, cap, "??");
        return 0;
    }
    const bool real = arch == ARCH_X86_16;
    const bool cs_known = real && cs != X86_CS_UNKNOWN && cs <= va && va - cs <= 0xFFFF;
    const u64 cs_base = !real ? 0 : cs_known ? cs : x86_rm_cs_base(va);
    FmtUser u = { sym, user, cs_base, real, cs_known };
    if (!ZYAN_SUCCESS(ZydisFormatterFormatInstruction(&s_fmt, &in, ops, in.operand_count_visible, buf, cap, va - cs_base, &u)))
        snprintf(buf, cap, "%s ?", ZydisMnemonicGetString(in.mnemonic));
    return in.length;
}

u32 x86_format_cs(Arch arch, const u8* code, u32 avail, u64 va, u64 cs, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    if (arch == ARCH_X64) {
        u32 flen = 0;
        if (x86_fast_format64(code, avail, va, buf, cap, sym, user, &flen)) return flen;
    }
    return x86_format_cs_zydis(arch, code, avail, va, cs, buf, cap, sym, user);
}

u32 x86_format64_zydis(const u8* code, u32 avail, u64 va, char* buf, u32 cap, SymbolizeFn sym, void* user) {
    return x86_format_cs_zydis(ARCH_X64, code, avail, va, X86_CS_UNKNOWN, buf, cap, sym, user);
}

u8 x86_mem_access(Arch arch, const u8* code, u32 avail) {
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!zyd_decode_ops(decoder(arch), code, avail, &in, ops)) return MEM_NONE;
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
    if (!zyd_decode_visible(decoder(arch), code, avail, &in, ops)) return false;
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
    if (arch != ARCH_X86 || !zyd_decode_ops(&s_dec[0], code, avail, &in, ops)) return false;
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
    if (!zyd_decode_visible(decoder(arch), code, avail, &in, ops)) return false;
    if (in.mnemonic != ZYDIS_MNEMONIC_MOV && in.mnemonic != ZYDIS_MNEMONIC_PUSH) return false;
    const u32 min_size = arch == ARCH_X86_16 ? 16 : 32;            // real mode: 16-bit offsets
    for (u32 i = 0; i < in.operand_count_visible; ++i) {
        const ZydisDecodedOperand& op = ops[i];
        if (op.type != ZYDIS_OPERAND_TYPE_IMMEDIATE || op.imm.is_relative || in.raw.imm[0].size < min_size) continue;
        *imm = arch == ARCH_X64 ? op.imm.value.u
             : arch == ARCH_X86_16 && in.raw.imm[0].size == 16 ? op.imm.value.u & 0xFFFF : op.imm.value.u & 0xFFFFFFFFull;
        return true;
    }
    return false;
}

u32 x86_imm_values(Arch arch, const u8* code, u32 avail, u64* out, u32 max) {
    // Raw fields only (no operand decode): this runs over every instruction of a binary.
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder(arch), &ctx, code, avail, &in))) return 0;
    u32 n = 0;
    for (u32 i = 0; i < 2 && n < max; ++i) {
        const auto& imm = in.raw.imm[i];
        if (imm.size >= 32 && !imm.is_relative) {
            const bool sext = imm.size == 32 && in.operand_width == 64;     // imm32 sign-extended to 64 bits
            out[n++] = imm.size == 64 ? imm.value.u : sext ? (u64)(i64)(i32)(u32)imm.value.u : imm.value.u & 0xFFFFFFFFull;
        }
    }
    // lea r, [r + K] / add with a large displacement adds a constant (MD5 / SHA rounds); not rip-relative or absolute.
    const bool riprel = arch == ARCH_X64 && in.raw.modrm.mod == 0 && in.raw.modrm.rm == 5;
    const bool absolute = in.raw.modrm.mod == 0 && (in.raw.modrm.rm == 5 || (in.raw.sib.base == 5 && (in.attributes & ZYDIS_ATTRIB_HAS_SIB)));
    if (n < max && in.raw.disp.size == 32 && (in.attributes & ZYDIS_ATTRIB_HAS_MODRM) && !riprel && !absolute) {
        const i64 d = in.raw.disp.value;
        if (d >= 0x10000 || d <= -0x10000) out[n++] = (u64)d & 0xFFFFFFFFull;
    }
    return n;
}

bool x86_far_indirect(Arch arch, const u8* code, u32 avail) {
    ZydisDecoderContext ctx;
    ZydisDecodedInstruction in;
    return ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(decoder(arch), &ctx, code, avail, &in)) &&
           in.meta.branch_type == ZYDIS_BRANCH_TYPE_FAR && !is_far_direct(in);
}
static u8 gpr_index(ZydisMachineMode mode, ZydisRegister r) {
    if (r == ZYDIS_REGISTER_NONE) return 0xFF;
    const ZydisRegister e = ZydisRegisterGetLargestEnclosing(mode, r);
    const ZydisRegisterClass c = ZydisRegisterGetClass(e);
    if (c != ZYDIS_REGCLASS_GPR64 && c != ZYDIS_REGCLASS_GPR32 && c != ZYDIS_REGCLASS_GPR16) return 0xFF;
    const ZyanI8 id = ZydisRegisterGetId(e);
    return id >= 0 && id < 16 ? (u8)id : 0xFF;
}

bool x86_reg_ops(Arch arch, const u8* code, u32 avail, X86RegOps* out) {
    *out = { 0, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0xFF, 0xFF, 0 };
    ZydisDecodedInstruction in;
    ZydisDecodedOperand ops[ZYDIS_MAX_OPERAND_COUNT];
    const ZydisDecoder* dec = decoder(arch);
    if (!zyd_decode_ops(dec, code, avail, &in, ops)) return false;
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
        case ZYDIS_MNEMONIC_PUSH:
            if (nvis < 1) break;
            if (reg0) { out->push = 1; out->src = gpr_index(mode, ops[0].reg.value); }
            else out->push = ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY ? 2 : 3;
            break;
        case ZYDIS_MNEMONIC_CALL: case ZYDIS_MNEMONIC_JMP:
            if (reg0) out->call_reg = gpr_index(mode, ops[0].reg.value);
            break;
        default: break;
    }
    return true;
}
